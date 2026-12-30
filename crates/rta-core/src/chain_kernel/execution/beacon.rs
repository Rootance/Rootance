use super::*;

pub(super) struct Plan {
    verified_tkd_challenge_verdict: Option<crate::threshold_history::Verdict>,
    verified_tkd_refund_due: bool,
}

impl Chain {
    pub(super) fn plan_beacon(
        &self,
        ctx: &TxContext<'_>,
        tx: &SignedPasskeyTx,
        staged: &mut ExecutionOverlay<'_>,
    ) -> Result<Plan, String> {
        let BlockContext {
            stake_time,
            new_height,
            timestamp_unix_ms,
            effective_slot,
            witness_free_replay,
            ..
        } = *ctx.block;
        let staged_latest_strong_beacon_round = ctx.beacon.round;

        let mut verified_tkd_challenge_verdict: Option<crate::threshold_history::Verdict> = None;
        let mut verified_tkd_refund_due: bool = false;
        match &tx.payload {
            SystemPrimitivePayload::SubmitBeaconSeed {
                beacon_round,
                ciphertext,
            } => {
                let round_count = staged
                    .maps
                    .beacon_buffer
                    .iter()
                    .filter(|((r, _), _)| *r == *beacon_round)
                    .count();
                self.validate_beacon_seed_commitment_on(
                    &staged.maps.accounts,
                    staged
                        .next_beacon
                        .as_deref()
                        .unwrap_or(&self.beacon_l1_validators),
                    staged.next_window,
                    &staged.maps.beacon_buffer,
                    round_count,
                    staged_latest_strong_beacon_round,
                    *beacon_round,
                    new_height,
                    effective_slot,
                    tx.sender,
                    ciphertext,
                    witness_free_replay,
                )?;
                staged.submitted_rounds.insert(*beacon_round);
            }
            SystemPrimitivePayload::AnchorTimestampDigest { digest } => {
                let tsa_key = tsa_digest_state_key(&**digest);
                if staged
                    .maps
                    .beacon_entries
                    .contains_audited_paged_key_strict(&tsa_key)?
                {
                    return Err("TSA_DIGEST_ALREADY_ANCHORED".into());
                }
            }
            SystemPrimitivePayload::RegisterTkdTransportKey { tpk, periods } => {
                use crate::pq_tkd::lifecycle::{
                    tkd_limit_coordinate, MAX_ACCOUNT_REGISTERED_TPKS,
                    MAX_ACTIVE_REGISTERED_TPKS, MAX_TPK_PERIODS,
                };
                if !(1..=MAX_TPK_PERIODS).contains(periods) {
                    return Err("INVALID_TKD_TPK_PERIODS".into());
                }
                tpk.validate()
                    .map_err(|e| format!("INVALID_TRANSPORT_PUBLIC_KEY: {e}"))?;
                let (now_coord, period_step) =
                    tkd_limit_coordinate(stake_time.clocked, new_height, timestamp_unix_ms);
                let max_expiry = now_coord
                    .checked_add(u64::from(MAX_TPK_PERIODS) * period_step)
                    .ok_or("TKD_EXPIRY_OVERFLOW")?;
                let tpk_id = crate::pq_tkd::compute_transport_key_id(tpk);
                let key = crate::state_delta::registered_tpk_state_key(&tpk_id);
                match staged.maps.beacon_entries.get(&key) {
                    Some(BeaconNamespaceEntry::RegisteredTransportKey {
                        owner: old_owner,
                        expires_at_unix_ms: old_exp,
                        ..
                    }) if *old_exp > now_coord => {
                        let base_exp = (*old_exp).max(now_coord);
                        if base_exp >= max_expiry
                            || base_exp
                                .checked_add(u64::from(*periods - 1) * period_step)
                                .is_none_or(|p| p >= max_expiry)
                        {
                            return Err("TKD_TPK_RENEWAL_EXCEEDS_MAX_HORIZON".into());
                        }
                        if *old_owner != tx.sender
                            && staged.maps.account_tpk_count(tx.sender)
                                >= MAX_ACCOUNT_REGISTERED_TPKS
                        {
                            return Err("ACCOUNT_TKD_TPK_LIMIT_REACHED".into());
                        }
                    }
                    _ => {
                        if staged.maps.tpk_expiries.len() >= MAX_ACTIVE_REGISTERED_TPKS {
                            return Err("TKD_TPK_REGISTRY_FULL".into());
                        }
                        if staged.maps.account_tpk_count(tx.sender) >= MAX_ACCOUNT_REGISTERED_TPKS {
                            return Err("ACCOUNT_TKD_TPK_LIMIT_REACHED".into());
                        }
                        now_coord
                            .checked_add(u64::from(*periods) * period_step)
                            .ok_or("TKD_EXPIRY_OVERFLOW")?;
                    }
                }
            }
            SystemPrimitivePayload::ReserveTkdUse {
                master_key_id,
                from_recovery,
                periods,
            } => {
                use crate::pq_tkd::lifecycle::{
                    tkd_limit_coordinate, MAX_RESERVATION_PERIODS,
                    MAX_RESERVATION_SLOTS_PER_ACCOUNT,
                };
                if !(1..=MAX_RESERVATION_PERIODS).contains(periods) {
                    return Err("INVALID_TKD_RESERVATION_PERIODS".into());
                }
                let rec = staged
                    .maps
                    .masters
                    .get(&**master_key_id)
                    .ok_or("UNKNOWN_TKD_MASTER")?;
                if matches!(
                    rec.status,
                    crate::pq_tkd::lifecycle::MasterLifecycleStatus::Retired { .. }
                ) {
                    return Err("TKD_MASTER_RETIRED".into());
                }
                if matches!(rec.purpose, crate::pq_tkd::lifecycle::Purpose::Beacon { .. }) {
                    return Err("KEY_SCOPE_MISMATCH".into());
                }
                let is_extract_only = matches!(
                    rec.status,
                    crate::pq_tkd::lifecycle::MasterLifecycleStatus::ExtractOnly { .. }
                );
                if *from_recovery != is_extract_only {
                    return Err("TKD_RESERVATION_RECOVERY_STATUS_MISMATCH".into());
                }
                let (now_coord, period_step) =
                    tkd_limit_coordinate(stake_time.clocked, new_height, timestamp_unix_ms);
                now_coord
                    .checked_add(u64::from(*periods) * period_step)
                    .ok_or("TKD_EXPIRY_OVERFLOW")?;
                let res_key =
                    crate::state_delta::tkd_reservation_state_key(&**master_key_id, &tx.sender);
                if let Some(BeaconNamespaceEntry::TkdUseReservation { slots, .. }) =
                    staged.maps.beacon_entries.get(&res_key)
                {
                    if slots.len() >= MAX_RESERVATION_SLOTS_PER_ACCOUNT {
                        return Err("ACCOUNT_TKD_RESERVATION_SLOTS_FULL".into());
                    }
                }
                let mut probe = rec.budget.clone();
                probe.reserve(*from_recovery)?;
            }
            SystemPrimitivePayload::ReplenishTkdPerturbationPool {
                epoch,
                new_capacity,
                new_share_commitments,
                votes,
            } => {
                let state = staged
                    .maps
                    .committee_epochs
                    .get(&ThresholdKeySlot::Tkd)
                    .ok_or("TKD_COMMITTEE_NOT_INITIALIZED")?;
                if *epoch == 0 || *epoch != state.epoch {
                    return Err(format!(
                        "TKD_POOL_REPLENISH_EPOCH_MISMATCH: got {}, active {}",
                        epoch, state.epoch
                    ));
                }
                let cur_cap = staged.accounting.tkd_epoch_pool_capacity(*epoch);
                if *new_capacity <= cur_cap || *new_capacity > crate::threshold::MASTER_LIMIT {
                    return Err(format!(
                        "TKD_POOL_REPLENISH_INVALID_CAPACITY: new={} current={}",
                        new_capacity, cur_cap
                    ));
                }
                if !new_share_commitments.keys().eq(state.members.keys())
                    || new_share_commitments
                        .values()
                        .any(|c| rta_zk::poseidon::bytes_to_digest(c).is_err())
                {
                    return Err("TKD_POOL_REPLENISH_INVALID_COMMITMENTS".into());
                }
                for (id, new_com) in new_share_commitments {
                    if state.share_commitments.get(id) != Some(new_com)
                        && !votes.contains_key(id)
                    {
                        return Err("UNATTESTED_TKD_ANCHOR_MUTATION".into());
                    }
                }
                let eligible = stake_checked_members(
                    state.members.values(),
                    &staged.maps.l2_signers,
                    &staged.maps.accounts,
                );
                let r = crate::threshold::Roster {
                    state,
                    registrations: &eligible,
                };
                let msg = rta_zk::threshold::hash(
                    "ReplenishTkdPool",
                    &(&self.chain_id, *epoch, *new_capacity, new_share_commitments),
                )?;
                r.check("ReplenishTkdPool", msg, votes, None, false)?;
            }
            SystemPrimitivePayload::ChallengeDeliveredTkd { delivery_anchor } => {
                let rec = staged
                    .history
                    .get(delivery_anchor)
                    .filter(|r| new_height <= r.until)
                    .ok_or("UNKNOWN_OR_EXPIRED_TKD_DELIVERY_ANCHOR")?;
                let EvidenceRecord::TkdDelivery {
                    requester,
                    debited_account,
                    public_tpk_verified,
                    challenge_until_height,
                    response_deadline_height,
                    resolved,
                    ..
                } = &rec.body
                else {
                    return Err("INVALID_TKD_DELIVERY_ANCHOR_TYPE".into());
                };
                if *public_tpk_verified {
                    return Err("TKD_DELIVERY_ALREADY_VERIFIED_ON_CHAIN".into());
                }
                if *resolved || *response_deadline_height > 0 {
                    return Err("TKD_DELIVERY_CHALLENGE_ALREADY_OPEN_OR_RESOLVED".into());
                }
                if new_height > *challenge_until_height {
                    return Err("TKD_DELIVERY_CHALLENGE_WINDOW_CLOSED".into());
                }
                let payer_acct = debited_account.unwrap_or(*requester);
                if tx.sender != *requester && tx.sender != payer_acct {
                    return Err("TKD_DELIVERY_CHALLENGE_ONLY_REQUESTER".into());
                }
            }
            SystemPrimitivePayload::SubmitTkdDisputeProof {
                delivery_anchor,
                share_input,
                contribution,
            } => {
                let rec = staged
                    .history
                    .get(delivery_anchor)
                    .filter(|r| new_height <= r.until)
                    .ok_or("UNKNOWN_OR_EXPIRED_TKD_DELIVERY_ANCHOR")?;
                let EvidenceRecord::TkdDelivery {
                    derivation_anchor,
                    output_digests,
                    response_deadline_height,
                    response_deadline_unix_ms,
                    proven_signers,
                    resolved,
                    ..
                } = &rec.body
                else {
                    return Err("INVALID_TKD_DELIVERY_ANCHOR_TYPE".into());
                };
                if *resolved || *response_deadline_height == 0 {
                    return Err("TKD_DELIVERY_CHALLENGE_NOT_OPEN".into());
                }
                if stake_time.overdue(*response_deadline_height, *response_deadline_unix_ms) {
                    return Err("TKD_DELIVERY_RESPONSE_WINDOW_EXPIRED".into());
                }
                if proven_signers.contains(&contribution.node) {
                    return Err("TKD_SIGNER_ALREADY_PROVEN".into());
                }
                verified_tkd_challenge_verdict =
                    crate::threshold_history::evaluate_tkd_challenge_proof(
                        &self.chain_id,
                        new_height,
                        &staged.history,
                        *derivation_anchor,
                        output_digests.get(&contribution.node),
                        share_input,
                        contribution,
                    )?;
            }
            SystemPrimitivePayload::FinalizeTkdChallenge {
                delivery_anchor,
                refund_proof,
            } => {
                let rec = staged
                    .history
                    .get(delivery_anchor)
                    .filter(|r| new_height <= r.until)
                    .ok_or("UNKNOWN_OR_EXPIRED_TKD_DELIVERY_ANCHOR")?;
                let EvidenceRecord::TkdDelivery {
                    derivation_anchor,
                    aggregate_digest,
                    response_deadline_height,
                    response_deadline_unix_ms,
                    resolved,
                    ..
                } = &rec.body
                else {
                    return Err("INVALID_TKD_DELIVERY_ANCHOR_TYPE".into());
                };
                if *resolved || *response_deadline_height == 0 {
                    return Err("TKD_DELIVERY_CHALLENGE_NOT_OPEN".into());
                }
                if !stake_time.overdue(*response_deadline_height, *response_deadline_unix_ms) {
                    return Err("TKD_DELIVERY_RESPONSE_WINDOW_STILL_OPEN".into());
                }
                if let Some(rp) = refund_proof {
                    crate::threshold_history::verify_tkd_invalid_delivery_refund_proof(
                        &self.chain_id,
                        new_height,
                        &staged.history,
                        *derivation_anchor,
                        *aggregate_digest,
                        &self.tkd_mpk,
                        &rp.share_input,
                        &rp.delivered_aggregate,
                        &rp.tsk_cbor,
                    )?;
                    verified_tkd_refund_due = true;
                }
            }
            _ => return Err("invalid beacon action".into()),
        }
        Ok(Plan {
            verified_tkd_challenge_verdict,
            verified_tkd_refund_due,
        })
    }

    pub(super) fn settle_beacon(
        &self,
        ctx: &TxContext<'_>,
        tx: SignedPasskeyTx,
        staged: &mut ExecutionOverlay<'_>,
        tx_dirty: &mut DirtyStateTracker,
        plan: Plan,
    ) -> Result<(), String> {
        let BlockContext {
            stake_time,
            new_height,
            timestamp_unix_ms,
            next_fast_beacon,
            ..
        } = *ctx.block;
        let TxContext { user_ordinal, .. } = *ctx;
        let staged_latest_strong_beacon = ctx.beacon.latest;

        let Plan {
            mut verified_tkd_challenge_verdict,
            verified_tkd_refund_due,
        } = plan;
        match tx.payload {
            SystemPrimitivePayload::SubmitBeaconSeed {
                beacon_round,
                ciphertext,
            } => {
                let key = (beacon_round, tx.sender);
                staged.maps.beacon_buffer.insert(
                    key,
                    BeaconSeedCommitmentRecord::new(
                        beacon_round,
                        tx.sender,
                        new_height,
                        ciphertext,
                    ),
                );
                tx_dirty.beacon_buffer.insert(key);
            }
            SystemPrimitivePayload::AnchorTimestampDigest { digest } => {
                let tsa_key = tsa_digest_state_key(&*digest);
                staged.maps.beacon_entries.insert(
                    tsa_key,
                    BeaconNamespaceEntry::TimestampAnchor {
                        timestamp_anchor: TimestampAnchorRecord {
                            digest,
                            anchored_height: new_height,
                            timestamp_unix_ms,
                            source: Some(crate::state_delta::TimestampSource::Tx {
                                ordinal: u32::try_from(user_ordinal)
                                    .map_err(|_| "TSA_TX_ORDINAL_OVERFLOW")?,
                            }),
                            submitter: tx.sender,
                            fast_beacon: ByteArray::new(next_fast_beacon),
                            latest_strong_beacon: ByteArray::new(staged_latest_strong_beacon),
                        },
                    },
                );
                tx_dirty.beacon_entries.insert(tsa_key);
            }
            SystemPrimitivePayload::RegisterTkdTransportKey { tpk, periods } => {
                use crate::pq_tkd::lifecycle::{tkd_limit_coordinate, MAX_TPK_PERIODS};
                let (now_coord, period_step) =
                    tkd_limit_coordinate(stake_time.clocked, new_height, timestamp_unix_ms);
                let max_expiry = now_coord
                    .checked_add(u64::from(MAX_TPK_PERIODS) * period_step)
                    .ok_or("TKD_EXPIRY_OVERFLOW")?;
                let add_step = u64::from(periods) * period_step;
                let tpk_id = crate::pq_tkd::compute_transport_key_id(&tpk);
                let key = crate::state_delta::registered_tpk_state_key(&tpk_id);
                let (registered_height, expires_at_unix_ms) =
                    match staged.maps.beacon_entries.get(&key) {
                        Some(BeaconNamespaceEntry::RegisteredTransportKey {
                            registered_height: old_h,
                            expires_at_unix_ms: old_exp,
                            ..
                        }) if *old_exp > now_coord => {
                            let uncapped = (*old_exp)
                                .max(now_coord)
                                .checked_add(add_step)
                                .ok_or("TKD_EXPIRY_OVERFLOW")?;
                            (*old_h, uncapped.min(max_expiry))
                        }
                        _ => (
                            new_height,
                            now_coord
                                .checked_add(add_step)
                                .ok_or("TKD_EXPIRY_OVERFLOW")?,
                        ),
                    };
                staged.maps.put_tkd_limit_entry(
                    key,
                    Some(BeaconNamespaceEntry::RegisteredTransportKey {
                        tpk_id: ByteArray::new(tpk_id),
                        owner: tx.sender,
                        registered_height,
                        expires_at_unix_ms,
                        tpk: std::sync::Arc::new(tpk),
                    }),
                );
                tx_dirty.beacon_entries.insert(key);
            }
            SystemPrimitivePayload::ReserveTkdUse {
                master_key_id,
                from_recovery,
                periods,
            } => {
                use crate::pq_tkd::lifecycle::{
                    tkd_limit_coordinate, MAX_RESERVATION_SLOTS_PER_ACCOUNT,
                };
                let (now_coord, period_step) =
                    tkd_limit_coordinate(stake_time.clocked, new_height, timestamp_unix_ms);
                let expires_at_unix_ms = now_coord
                    .checked_add(u64::from(periods) * period_step)
                    .ok_or("TKD_EXPIRY_OVERFLOW")?;
                let rec = staged
                    .maps
                    .masters
                    .get_mut(&*master_key_id)
                    .ok_or("UNKNOWN_TKD_MASTER")?;
                rec.budget.reserve(from_recovery)?;
                tx_dirty.tkd_masters.insert(*master_key_id);
                let res_key =
                    crate::state_delta::tkd_reservation_state_key(&master_key_id, &tx.sender);
                let mut slots = match staged.maps.beacon_entries.get(&res_key) {
                    Some(BeaconNamespaceEntry::TkdUseReservation { slots, .. }) => slots.clone(),
                    _ => Vec::new(),
                };
                let slot_id = (0..MAX_RESERVATION_SLOTS_PER_ACCOUNT as u8)
                    .find(|id| !slots.iter().any(|s| s.slot_id == *id))
                    .ok_or("ACCOUNT_TKD_RESERVATION_SLOTS_FULL")?;
                slots.push(crate::state_delta::TkdReservationSlot {
                    slot_id,
                    from_recovery,
                    expires_at_unix_ms,
                    in_use: false,
                });
                slots.sort_by_key(|s| s.slot_id);
                staged.maps.put_tkd_limit_entry(
                    res_key,
                    Some(BeaconNamespaceEntry::TkdUseReservation {
                        master_key_id,
                        owner: tx.sender,
                        slots,
                    }),
                );
                tx_dirty.beacon_entries.insert(res_key);
            }
            SystemPrimitivePayload::ReplenishTkdPerturbationPool {
                epoch,
                new_capacity,
                new_share_commitments,
                ..
            } => {
                tx_dirty.committee_epochs.insert(ThresholdKeySlot::Tkd);
                let state = staged
                    .maps
                    .committee_epochs
                    .get_mut(&ThresholdKeySlot::Tkd)
                    .unwrap();
                state.share_commitments = new_share_commitments;
                staged
                    .accounting
                    .tkd_epoch_capacity
                    .insert(epoch, new_capacity);
            }
            SystemPrimitivePayload::ChallengeDeliveredTkd { delivery_anchor } => {
                let mut rec = staged.history.get(&delivery_anchor).unwrap().clone();
                if let EvidenceRecord::TkdDelivery {
                    response_deadline_height,
                    response_deadline_unix_ms,
                    ..
                } = &mut rec.body
                {
                    (*response_deadline_height, *response_deadline_unix_ms) = stake_time
                        .duty_deadline(
                            crate::threshold_history::TKD_DISPUTE_RESPONSE_WINDOW_BLOCKS,
                        )?;
                }
                tx_dirty.threshold_history.insert(rec.id);
                staged.history.put(rec);
            }
            SystemPrimitivePayload::SubmitTkdDisputeProof {
                delivery_anchor,
                share_input,
                contribution,
            } => {
                self.settle_tkd_dispute_proof_on_staged(
                    stake_time,
                    new_height,
                    staged,
                    tx_dirty,
                    delivery_anchor,
                    &share_input,
                    &contribution,
                    Some(verified_tkd_challenge_verdict.take()),
                )?;
            }
            SystemPrimitivePayload::FinalizeTkdChallenge {
                delivery_anchor, ..
            } => {
                let mut rec = staged.history.get(&delivery_anchor).unwrap().clone();
                let (
                    derivation_anchor_id,
                    call_id,
                    requester_acct,
                    refund_acct,
                    paid_gas_amt,
                    enqueued_h,
                    proven_set,
                    selected_nodes,
                ) = match &rec.body {
                    EvidenceRecord::TkdDelivery {
                        derivation_anchor,
                        call_id,
                        requester,
                        debited_account,
                        paid_gas,
                        enqueued_height,
                        proven_signers,
                        output_digests,
                        ..
                    } => (
                        *derivation_anchor,
                        *call_id,
                        *requester,
                        debited_account.unwrap_or(*requester),
                        *paid_gas,
                        *enqueued_height,
                        proven_signers.clone(),
                        output_digests.keys().copied().collect::<Vec<u32>>(),
                    ),
                    _ => unreachable!(),
                };
                // Protocol 21 silence rule (`FinalizeSigningDispute`): no authenticated
                // contradiction can be inferred from silence, so signer bonds are never
                // slashed on timeout; `paid_gas` is refunded as 0-hop `received_gas` iff
                // `verified_tkd_refund_due` proved the delivered aggregate invalid, and
                // silent signers on a proven-invalid delivery accrue missed-duty strikes.
                if verified_tkd_refund_due {
                    if paid_gas_amt > 0 {
                        Self::credit_tkd_challenge_refund_received_gas(
                            self.genesis_unix_ms,
                            new_height,
                            call_id,
                            requester_acct,
                            "TKD_CHALLENGE_INVALID_DELIVERY",
                            &mut staged.maps.accounts,
                            &mut staged.gas_rate,
                            &mut staged.total_gas_supply,
                            &mut staged.amounts.gas_refunded,
                            &mut staged.delivered,
                            &mut tx_dirty.accounts,
                            refund_acct,
                            paid_gas_amt,
                            enqueued_h,
                        )?;
                    }
                    let member_map = staged
                        .history
                        .get(&derivation_anchor_id)
                        .and_then(|drec| match &drec.body {
                            EvidenceRecord::Derivation { roster, .. } => staged.history.get(roster),
                            _ => None,
                        })
                        .and_then(|crec| match &crec.body {
                            EvidenceRecord::Committee { state, .. } => Some(state.members.clone()),
                            _ => None,
                        });
                    if let Some(members) = member_map {
                        for nid in selected_nodes {
                            // Proven signers already met their duty at proof submission.
                            if !proven_set.contains(&nid) {
                                if let Some(&signer_acct) = members.get(&nid) {
                                    Self::record_l2_duty(staged, tx_dirty, signer_acct, false)?;
                                }
                            }
                        }
                    }
                }
                if let EvidenceRecord::TkdDelivery { resolved, .. } = &mut rec.body {
                    *resolved = true;
                }
                tx_dirty.threshold_history.insert(rec.id);
                staged.history.put(rec);
            }
            _ => return Err("invalid beacon action".into()),
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn settle_tkd_dispute_proof_on_staged(
        &self,
        stake_time: StakeTime,
        new_height: u64,
        staged: &mut ExecutionOverlay<'_>,
        tx_dirty: &mut DirtyStateTracker,
        delivery_anchor: crate::threshold::Id,
        share_input: &crate::pq_tkd::protocol::ShareInput,
        contribution: &crate::pq_tkd::protocol::Contribution,
        precomputed_verdict: Option<Option<crate::threshold_history::Verdict>>,
    ) -> Result<(), String> {
        let mut rec = staged
            .history
            .get(&delivery_anchor)
            .filter(|r| new_height <= r.until)
            .ok_or("UNKNOWN_OR_EXPIRED_TKD_DELIVERY_ANCHOR")?
            .clone();
        let (
            derivation_anchor_id,
            call_id,
            requester_acct,
            refund_acct,
            paid_gas_amt,
            enqueued_h,
            verdict,
        ) = match &rec.body {
            EvidenceRecord::TkdDelivery {
                derivation_anchor,
                call_id,
                requester,
                debited_account,
                paid_gas,
                enqueued_height,
                output_digests,
                response_deadline_height,
                response_deadline_unix_ms,
                proven_signers,
                resolved,
                ..
            } => {
                let verdict = match precomputed_verdict {
                    Some(v) => v,
                    None => {
                        if *resolved || *response_deadline_height == 0 {
                            return Err("TKD_DELIVERY_CHALLENGE_NOT_OPEN".into());
                        }
                        if stake_time.overdue(*response_deadline_height, *response_deadline_unix_ms)
                        {
                            return Err("TKD_DELIVERY_RESPONSE_WINDOW_EXPIRED".into());
                        }
                        if proven_signers.contains(&contribution.node) {
                            return Err("TKD_SIGNER_ALREADY_PROVEN".into());
                        }
                        crate::threshold_history::evaluate_tkd_challenge_proof(
                            &self.chain_id,
                            new_height,
                            &staged.history,
                            *derivation_anchor,
                            output_digests.get(&contribution.node),
                            share_input,
                            contribution,
                        )?
                    }
                };
                (
                    *derivation_anchor,
                    *call_id,
                    *requester,
                    debited_account.unwrap_or(*requester),
                    *paid_gas,
                    *enqueued_height,
                    verdict,
                )
            }
            _ => return Err("INVALID_TKD_DELIVERY_ANCHOR_TYPE".into()),
        };
        if let Some(v) = verdict {
            let event = Record::new(new_height, EvidenceRecord::Slash { event: v.id })?;
            let active_roster = staged
                .next_beacon
                .as_deref()
                .unwrap_or(&self.beacon_l1_validators);
            Self::slash_account_on_staged(
                &mut staged.maps.rewards.header,
                &mut staged.maps.stake,
                stake_time,
                true,
                &mut staged.maps.accounts,
                &mut staged.maps.l2_signers,
                self.insurance_pool_account,
                v.culprit,
                v.bps,
                &mut staged.amounts.slashed_urta,
                &mut staged.amounts.slash_burned_urta,
                active_roster,
            )?;
            tx_dirty
                .accounts
                .extend([v.culprit, self.insurance_pool_account]);
            tx_dirty.l2_signers.insert(v.culprit);
            tx_dirty.threshold_history.insert(event.id);
            staged.history.put(event);
            if paid_gas_amt > 0 {
                Self::credit_tkd_challenge_refund_received_gas(
                    self.genesis_unix_ms,
                    new_height,
                    call_id,
                    requester_acct,
                    "TKD_CHALLENGE_SLASHED",
                    &mut staged.maps.accounts,
                    &mut staged.gas_rate,
                    &mut staged.total_gas_supply,
                    &mut staged.amounts.gas_refunded,
                    &mut staged.delivered,
                    &mut tx_dirty.accounts,
                    refund_acct,
                    paid_gas_amt,
                    enqueued_h,
                )?;
            }
            if let EvidenceRecord::TkdDelivery { resolved, .. } = &mut rec.body {
                *resolved = true;
            }
        } else {
            let (total_signers, signer_acct_opt) = staged
                .history
                .get(&derivation_anchor_id)
                .and_then(|r| match &r.body {
                    EvidenceRecord::Derivation {
                        derivation, roster, ..
                    } => {
                        let acct = staged.history.get(roster).and_then(|crec| match &crec.body {
                            EvidenceRecord::Committee { state, .. } => {
                                state.members.get(&contribution.node).copied()
                            }
                            _ => None,
                        });
                        Some((derivation.signers.len(), acct))
                    }
                    _ => None,
                })
                .unwrap_or((0, None));
            if let Some(signer_acct) = signer_acct_opt {
                Self::record_l2_duty(staged, tx_dirty, signer_acct, true)?;
            }
            if let EvidenceRecord::TkdDelivery {
                proven_signers,
                resolved,
                ..
            } = &mut rec.body
            {
                proven_signers.push(contribution.node);
                proven_signers.sort_unstable();
                proven_signers.dedup();
                if total_signers > 0 && proven_signers.len() >= total_signers {
                    *resolved = true;
                }
            }
        }
        tx_dirty.threshold_history.insert(rec.id);
        staged.history.put(rec);
        Ok(())
    }
}
