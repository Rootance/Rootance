//! Ordered block execution shared by proposal filtering, strict verification and replay.
use super::*;
mod overlay;
use overlay::{BlockAmounts, ExecutionOverlay, LedgerMaps};

impl QuantumTrustChain {
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn execute_tx_block_stage123_inner(
        &mut self,
        proposer_account: AccountId,
        candidate_txs: Vec<SignedPasskeyTx>,
        replay: Option<&FinalizedPublicBlock>,
        simplex_slot: Option<(u64, u64, Hash256, u64)>,
        simplex_randao: Option<(Hash256, Hash256)>,
        mut dirty_out: Option<&mut DirtyStateTracker>,
        mut stage4_undo_out: Option<&mut Option<Stage4OverlayUndo>>,
        mut filter_ctx: Option<&mut Stage12FilterContext>,
        witness_free_replay: bool,
        replay_settlement: Option<&StrongBeaconRecord>,
    ) -> Result<BlockSealInputs, String> {
        if replay.is_none() && simplex_slot.is_none() {
            self.check_unjournaled_mutation_before_step();
        }
        let (new_height, timestamp_unix_ms, mut block_entropy) = match simplex_slot {
            Some((h, ts, ent, _)) => (h, ts, ent),
            None => self.next_block_slot(None, replay)?,
        };
        let (effective_slot, emission_slots) = if self.genesis_unix_ms > 0 {
            let prev_ts = if self.last_block_timestamp_ms == 0 {
                self.genesis_unix_ms
            } else {
                self.last_block_timestamp_ms
            };
            (
                wall_slot(self.genesis_unix_ms, timestamp_unix_ms),
                wall_slot_emission_slots(self.genesis_unix_ms, prev_ts, timestamp_unix_ms),
            )
        } else {
            (new_height, emission_slots(self.height, new_height))
        };
        let prev_block_hash = self
            .finalized_chain
            .last()
            .map(FinalizedPublicBlock::header_hash)
            .unwrap_or(self.last_block_header_hash);

        // =========================================================================
        // STAGE 1: Execute ALL candidate_txs against zero-clone Copy-on-Write Overlays!
        // =========================================================================
        let mut staged = ExecutionOverlay {
            maps: LedgerMaps {
                accounts: OverlayMap::new(&self.accounts),
                delegations: OverlayMap::new(&self.delegations),
                smt: CertRegistryOverlay::new(&self.cert_registry),
                cert_owners: OverlayMap::new(&self.cert_owners),
                identities: OverlayMap::new(&self.identity_registry),
                beacon_buffer: OverlayMap::new(&self.beacon_buffer),
                beacon_entries: OverlayMap::new(&self.beacon_entries),
                used_dacme: OverlayMap::new(&self.used_dacme_attestations),
                l2_signers: OverlayMap::new(&self.l2_signers),
                committee_epochs: OverlayMap::new(&self.committee_epochs),
                processed_fraud_proofs: OverlaySet::new(&self.processed_fraud_proofs),
                rewards: RewardLedgerOverlay::new(&self.staking_rewards),
                masters: OverlayMap::new(&self.vetkd_masters),
                stake: OverlayMap::new(&self.stake_rows),
                apps: OverlayMap::new(&self.app_rows),
                reserve_votes: OverlayMap::new(&self.reserve_rate_votes),
            },
            amounts: BlockAmounts::default(),
            history: self.threshold_history.clone(),
            next_call_id: self.next_call_id,
            accounting: self.threshold_accounting.clone(),
            gas_rate: self.gas_rate.clone(),
            total_gas_supply: self.total_gas_supply,
            qvsp: self.qvsp,
            next_dacme: None,
            next_beacon: None,
            next_window: self.beacon_window_slots,
            queued: Vec::new(),
            delivered: Vec::new(),
            specs: BTreeMap::new(),
            payers: BTreeMap::new(),
            keyed_orders: BTreeMap::<_, (Hash256, crate::threshold::RegisteredHold)>::new(),
            submitted_rounds: BTreeSet::new(),
        };
        let mut staged_latest_strong_beacon = self.latest_strong_beacon;
        let mut staged_latest_strong_beacon_round = self.latest_strong_beacon_round;
        let mut staged_active_round_start_height = self.active_beacon_round_start_height;
        let mut staged_active_round_start_slot = self.active_beacon_round_start_slot;
        let mut tx_dirty = DirtyStateTracker::default();
        let expired_dacme: Vec<Hash256> = staged.maps.used_dacme
            .iter()
            .filter(|(_, &exp)| exp < new_height)
            .map(|(&d, _)| d)
            .collect();
        for d in expired_dacme {
            staged.maps.used_dacme.remove(&d);
            tx_dirty.dacme_attestations.insert(d);
        }
        use crate::threshold_history::{EvidenceRecord, Record};
        staged.history.expire(new_height, &mut tx_dirty.threshold_history);
        crate::qvsp::advance_protocol(&mut staged.qvsp, new_height, timestamp_unix_ms)?;
        let simplex = dirty_out.is_some();
        if self.threshold_accounting.signed_genesis && !simplex {
            return Err("signed genesis requires Simplex".into());
        }
        if !simplex && staged.accounting.vetkd_policy.is_some() {
            return Err("vetKD reservation policy requires Simplex".into());
        }
        let provided_randao = simplex_randao.or_else(|| {
            replay.and_then(|b| {
                let r = *b.pos_seal.randao_reveal;
                let c = *b.pos_seal.next_randao_commit;
                (r != [0u8; 32] || c != [0u8; 32]).then_some((r, c))
            })
        });
        let (randao_reveal, next_randao_commit, next_fast_beacon) =
            self.verify_or_derive_randao_on_staged(
                &mut staged.maps.accounts,
                Some(&mut tx_dirty.accounts),
                proposer_account,
                new_height,
                &mut block_entropy,
                staged_latest_strong_beacon,
                provided_randao,
                replay.is_some(),
                staged.accounting.signed_genesis,
                simplex,
            )?;
        // `R2-TB-05`, `R2-TB-06`, `B09`: Stamp (live) or strictly verify (replay/Simplex) block
        // height and timestamp on any pending `AnchorTimestampDigest` / `ArchivePublicTimelockKey`.
        Self::reconcile_block_time_system_ops(
            &mut self.pending_system_ops,
            &mut staged.maps.beacon_entries,
            Some(&mut tx_dirty.beacon_entries),
            new_height,
            timestamp_unix_ms,
            next_fast_beacon,
            staged_latest_strong_beacon,
            self.genesis_unix_ms,
            &mut staged_active_round_start_height,
            &mut staged_active_round_start_slot,
            replay.is_some() || simplex,
        )?;
        let stake_time = StakeTime {
            height: new_height,
            timestamp_ms: timestamp_unix_ms,
            clocked: self.genesis_unix_ms != 0,
        };
        self.activate_g0(
            new_height,
            &mut staged.maps.accounts,
            &mut staged.maps.delegations,
            &mut staged.maps.stake,
            &mut staged.maps.rewards,
            &mut tx_dirty,
        )?;
        if let Some(h) = staged.maps.rewards.g0.as_mut() {
            self.stage_system_stake(
                h,
                &mut staged.maps.accounts,
                &mut tx_dirty.accounts,
                timestamp_unix_ms,
            )?;
            h.cleanup(&self.stake_rows, &mut staged.maps.stake, timestamp_unix_ms)?;
        }
        // Block time: stamped into revocation dates (never taken from transaction payloads).
        let block_time_utc = format_x509_time_from_unix(timestamp_unix_ms / 1_000);
        let mut staged_ema = self.emission_ema.clone();
        // A skipped terminal slot settles before rate rollover and before
        // any candidate transaction can observe the payer or the serial.
        if simplex {
            let mut expired_beacons = Vec::new();
            for call in &self.pending_syscalls {
                let e = call.execution().ok_or("missing execution")?;
                if new_height <= e.context.expires_at_height {
                    continue;
                }
                if let Some(round) = e.beacon_round {
                    expired_beacons.push((
                        round,
                        call.enqueued_height(),
                        e.beacon_seed_set_root,
                        e.registered_hold.map(|_| e.context.key_id),
                    ));
                }
                if e.registered_hold.is_some() {
                    let key = *e.context.key_id;
                    let rec = staged.maps.masters.get_mut(&key).ok_or("UNKNOWN_VETKD_MASTER")?;
                    call.validate_pending(
                        &self.chain_id,
                        &rec.order_accounting(&staged.accounting),
                        &self.ica_transcript.pk_bytes,
                    )?;
                    rec.settle_order(e)?;
                    if let Some(marker) = spent_scheduled_pulse(call, e) {
                        let key = marker.state_key();
                        staged.maps.beacon_entries.insert(key, marker);
                        tx_dirty.beacon_entries.insert(key);
                    }
                    tx_dirty.vetkd_masters.insert(key);
                } else {
                    call.validate_pending(
                        &self.chain_id,
                        &staged.accounting,
                        &self.ica_transcript.pk_bytes,
                    )?;
                    staged.accounting.settle_vetkd(e)?;
                }
                let payer = e.debited_account;
                let refund = call.refundable_gas()?;
                if refund != 0 {
                    let account = staged.maps.accounts
                        .get_mut(&payer)
                        .ok_or("missing refund payer")?;
                    account.received_gas = account
                        .received_gas
                        .checked_add(refund)
                        .ok_or("refund overflow")?;
                    account
                        .received_gas
                        .checked_add(account.minted_gas)
                        .ok_or("payer gas overflow")?;
                    staged.total_gas_supply = staged.total_gas_supply
                        .checked_add(refund)
                        .ok_or("gas supply overflow")?;
                    staged.amounts.gas_refunded = staged.amounts.gas_refunded
                        .checked_add(refund)
                        .ok_or("refund overflow")?;
                    let open_h = staged.gas_rate.window_open_height.max(
                        if self.genesis_unix_ms == 0 {
                            staged.gas_rate.window_index * GAS_RATE_WINDOW_BLOCKS
                        } else {
                            0
                        },
                    );
                    if e.context.enqueued_height >= open_h {
                        staged.gas_rate.window_gas_consumed = staged.gas_rate
                            .window_gas_consumed
                            .checked_sub(refund)
                            .ok_or("refund exceeds window consumption")?;
                    }
                    tx_dirty.accounts.insert(payer);
                }
                if let QueuedThresholdSyscall::ThresholdX509Sign { serial_be, .. } = call {
                    if !serial_be.is_empty() {
                        let key = cert_smt_key(&self.ica_ski, serial_be);
                        staged.maps.cert_owners.remove(serial_be.as_slice());
                        tx_dirty.certs.insert(key);
                        if staged.maps.smt.records.get(&key).is_some_and(|r| {
                            r.status
                                == (CertLifecycleStatus::PendingIssuance {
                                    call_id: call.call_id(),
                                })
                        }) {
                            staged.maps.smt.revoke_certificate_at(
                                &key,
                                5,
                                &block_time_utc,
                                new_height,
                            )?;
                            tx_dirty.ct_events.push(staged.maps.smt.records[&key].clone());
                        }
                    }
                }
                tx_dirty.syscalls.insert(call.call_id());
                staged.delivered.push(ThresholdSyscallReceipt::Expired {
                    call_id: call.call_id(),
                    completed_height: new_height,
                    caller_account: call.caller_account(),
                    debited_account: payer,
                    refunded_gas: refund,
                });
            }
            // Decide once, after all overdue holds and refunds have settled.
            // Even the records for expired rounds use this block's policy.
            staged.accounting.begin_vetkd_block(new_height, &self.pending_syscalls)?;
            for (round, enqueued_height, seed_set_root, key) in expired_beacons {
                self.retire_failed_strong_beacon_round(
                    key.or_else(|| staged.accounting.active_vetkd_master()),
                    round,
                    enqueued_height,
                    seed_set_root,
                    new_height,
                    timestamp_unix_ms,
                    effective_slot,
                    &staged.maps.accounts,
                    &mut staged.maps.beacon_buffer,
                    &mut staged.maps.beacon_entries,
                    &mut tx_dirty,
                    staged_latest_strong_beacon,
                    &mut staged_latest_strong_beacon_round,
                    &mut staged_active_round_start_height,
                    &mut staged_active_round_start_slot,
                );
            }
        }
        let vote_median = Self::reserve_vote_median_overlay(
            &staged.maps.accounts,
            &staged.maps.delegations,
            &staged.maps.reserve_votes,
        );
        staged.gas_rate.advance_to_slot_at_height_with_reserve(
            effective_slot,
            new_height,
            crate::qvsp::liquid_gas_supply(staged.total_gas_supply, self.qvsp),
            vote_median,
        );
        let active_rate = staged.gas_rate.mint_rate_uqtn;
        let active_reserve = staged.gas_rate.reserve_rate_uqtn;

        let mut applied_txs: Vec<SignedPasskeyTx> = Vec::with_capacity(candidate_txs.len());

        let verifier = Plonky3ReshareProofVerifier;

        let user_count = candidate_txs.len();
        let mut inputs: Vec<_> = candidate_txs.into_iter().map(|tx| (tx, None)).collect();
        for op in &self.pending_system_ops {
            match op {
                SystemOp::EnqueueGatewayOrder { order } => {
                    if !simplex
                        || !matches!(
                            order.request.payload,
                            SystemPrimitivePayload::CallAppVaultDerive { .. }
                                | SystemPrimitivePayload::CallTimelockDerive { .. }
                                | SystemPrimitivePayload::DeriveVetKdIdentityKey { .. }
                                | SystemPrimitivePayload::DeriveVetKdByKey { .. }
                                | SystemPrimitivePayload::RequestThresholdX509Cert { .. }
                        )
                    {
                        return Err("invalid gateway order".into());
                    }
                    inputs.push((order.request.clone(), order.fee.clone()));
                }
                SystemOp::SubmitBeaconSeed { round, account, .. }
                | SystemOp::SubmitEphemeralBeaconSeed { round, account, .. } => {
                    if simplex && *account != proposer_account {
                        return Err(format!(
                            "BEACON_SEED_ACCOUNT_MUST_MATCH_PROPOSER: seed contributor {} != block proposer {}",
                            account, proposer_account
                        ));
                    }
                    // `R2-TB-01`: Enforce frozen collection window against the EXACT executing
                    // `(new_height, effective_slot)` on proposer system ops as well!
                    if self.is_beacon_round_frozen_at(*round, new_height, effective_slot) {
                        return Err(format!(
                            "BEACON_ROUND_COLLECTION_FROZEN: proposer beacon seed for round {} submitted at/after trigger height {} / slot {}",
                            round, new_height, effective_slot
                        ));
                    }
                    staged.submitted_rounds.insert(*round);
                }
                _ => {}
            }
        }
        let candidate_orders_for_filter: Vec<crate::threshold::GatewayOrder> =
            if let Some(ref mut fc) = filter_ctx {
                let orders = std::mem::take(&mut fc.candidate_gateway_orders);
                for order in &orders {
                    inputs.push((order.request.clone(), order.fee.clone()));
                }
                orders
            } else {
                Vec::new()
            };

        let q4 = staged.qvsp.and_then(|q| q.q4_at(new_height));
        let preverified_inputs = (!witness_free_replay && inputs.len() >= 4)
            .then(|| self.preverify_stage1_inputs_parallel(&inputs, q4));
        let mut mutated_cred_accounts: BTreeSet<AccountId> = BTreeSet::new();
        let mut accepted_ordinal: usize = 0;
        let mut background_count = 0usize;
        let mut reveal_count = 0usize;
        let q1_active = self.qvsp.is_some_and(|q| q.q1_active(new_height));
        let mut stage1_new_vetkd_count: u64 = 0;
        let (mut filter_active_user_syscalls, mut filter_active_vetkd_callers) =
            if filter_ctx.is_some() {
                let mut cnt = 0usize;
                let mut callers = BTreeSet::new();
                for q in &self.pending_syscalls {
                    let Some(e) = q.execution() else { continue };
                    if new_height > e.context.expires_at_height {
                        continue;
                    }
                    if e.crl.is_none() && e.self_test.is_none() && e.beacon_round.is_none() {
                        cnt += 1;
                        if matches!(q, QueuedThresholdSyscall::VetKdDerive { .. }) {
                            callers.insert(q.caller_account());
                        }
                    }
                }
                (cnt, callers)
            } else {
                (0, BTreeSet::new())
            };
        let mut filter_pending_refunds_by_payer: BTreeMap<AccountId, u64> = BTreeMap::new();
        let mut filter_pending_refund_total: u64 = 0;
        if filter_ctx.is_some() {
            for q in &self.pending_syscalls {
                let Some(e) = q.execution() else { continue };
                if new_height > e.context.expires_at_height || q.paid_gas() == 0 {
                    continue;
                }
                if let Ok(r) = q.refundable_gas() {
                    if r > 0 {
                        let entry = filter_pending_refunds_by_payer
                            .entry(e.debited_account)
                            .or_insert(0);
                        *entry = entry.saturating_add(r);
                        filter_pending_refund_total = filter_pending_refund_total.saturating_add(r);
                    }
                }
            }
        }

        let mut block_dirty = tx_dirty;
        for (input_idx, (tx, fee)) in inputs.into_iter().enumerate() {
            let pv = preverified_inputs.as_ref().map(|v| &v[input_idx]);
            let is_filtering = filter_ctx.is_some();
            let is_user_tx = input_idx < user_count;
            let expected_nonce_at_attempt = staged.maps.accounts
                .get(&tx.sender)
                .map_or(0, |a| a.tx_nonce)
                .saturating_add(1);
            let tx_digest_cached = pv
                .map(|p| p.tx_digest)
                .unwrap_or_else(|| tx.signing_digest());

            let tx_for_record = is_user_tx.then(|| tx.clone());
            let cred_mutated_accounts: Option<[Option<AccountId>; 2]> = match &tx.payload {
                SystemPrimitivePayload::RotateOrAddPasskey { .. }
                | SystemPrimitivePayload::SetGuardianRecovery { .. }
                | SystemPrimitivePayload::RevokePasskey { .. } => Some([Some(tx.sender), None]),
                SystemPrimitivePayload::Qvsp { request } if request.rotation_keys().is_some() => {
                    Some([Some(request.target.ns_owner.account()?), None])
                }
                SystemPrimitivePayload::ExecuteAccountRecovery {
                    recovery_target, ..
                } => Some([Some(*recovery_target), None]),
                SystemPrimitivePayload::RegisterAccount { new_account_id, .. } => {
                    Some([Some(tx.sender), Some(*new_account_id)])
                }
                _ => None,
            };
            let pulse = tx.payload.governance_pulse();
            let reveal = tx.payload.is_governance_reveal();
            let syscall_kind = match &tx.payload {
                _ if pulse.is_some() => Some(true),
                SystemPrimitivePayload::CallAppVaultDerive { .. }
                | SystemPrimitivePayload::CallTimelockDerive { .. }
                | SystemPrimitivePayload::DeriveVetKdIdentityKey { .. }
                | SystemPrimitivePayload::DeriveVetKdByKey { .. } => Some(true),
                SystemPrimitivePayload::RequestThresholdX509Cert { .. } => Some(false),
                _ => None,
            };
            let registered_key = match &tx.payload {
                _ if pulse.is_some() => pulse.map(|r| *r.master),
                SystemPrimitivePayload::DeriveVetKdByKey { master_key_id, .. }
                    if *master_key_id != staged.accounting.master.master_key_id =>
                {
                    Some(**master_key_id)
                }
                _ => None,
            };
            let mut registered_hold = None;
            let mut unbond_reserve = 0;
            let tx_sender = tx.sender;
            let tx_nonce = tx.nonce;
            let tx_index = accepted_ordinal;
            let background = q1_active && tx.payload.is_background_maintenance();

            let prev_newly_queued_len = staged.queued.len();
            let step_res = staged.attempt(is_filtering, tx, |staged, mut tx| {
                let mut tx_dirty = DirtyStateTracker::default();
                // A parent signature cache is not evidence under a newly delivered roster.
                let dacme = staged.next_dacme.as_deref().unwrap_or(&self.dacme_attestor_pks);
                let dacme_pv = if staged.next_dacme.is_some() { None } else { pv };
                if syscall_kind == Some(true)
                    && staged.qvsp.is_some_and(|q| q.derivations_paused(new_height))
                {
                    return Err("G2_DERIVATIONS_PAUSED".into());
                }
                if tx.payload.requires_g0() && staged.maps.rewards.g0.is_none() {
                    return Err("G0 inactive".into());
                }
                // Only successful transactions consume an ordinal. Filtering
                // rolls the header and every checkpoint back on rejection.
                if let (Some(h), Some(plan)) = (&mut staged.maps.rewards.g0, &self.g0_cutover) {
                    for o in &plan.mapping.observations {
                        if o.created_height == new_height
                            && o.created_tx_idx as usize == accepted_ordinal
                            && h.checkpoint_capacity()
                        {
                            h.open(*o, stake_time)?;
                        }
                    }
                }
                if !is_user_tx
                    && (!simplex
                        || !matches!(
                            tx.payload,
                            SystemPrimitivePayload::CallAppVaultDerive { .. }
                                | SystemPrimitivePayload::CallTimelockDerive { .. }
                                | SystemPrimitivePayload::DeriveVetKdIdentityKey { .. }
                                | SystemPrimitivePayload::DeriveVetKdByKey { .. }
                                | SystemPrimitivePayload::RequestThresholdX509Cert { .. }
                        ))
                {
                    return Err("invalid gateway order".into());
                }
                if is_filtering && simplex {
                    if let Some(is_vetkd) = syscall_kind {
                        new_height
                            .checked_add(crate::threshold::TTL)
                            .ok_or("threshold deadline overflow")?;
                        if filter_active_user_syscalls + 1 > crate::threshold::MAX_PENDING {
                            return Err("threshold backlog full".into());
                        }
                        if is_vetkd {
                            if registered_key.is_none()
                                && (staged.accounting.master.retired
                                    || staged.accounting
                                        .master
                                        .used
                                        .saturating_add(stage1_new_vetkd_count)
                                        >= staged.accounting.master.limit)
                            {
                                return Err("MASTER_EXHAUSTED".into());
                            }
                            if filter_active_vetkd_callers.contains(&tx.sender) {
                                return Err("vetKD order already pending for caller".into());
                            }
                        }
                    }
                }
                if reveal
                    && (reveal_count >= crate::qvsp::MAX_REVEALS_PER_BLOCK
                        || cbor2::serialized_size(&tx).map_err(|e| e.to_string())? as u64
                            > crate::qvsp::MAX_REVEAL_BYTES)
                {
                    return Err("G3_REVEAL_LIMIT".into());
                }
                if background && background_count >= crate::qvsp::MAX_BACKGROUND_TXS {
                    return Err("QVSP_BACKGROUND_LIMIT".into());
                }
                let sender_alg = Self::verify_passkey_auth_stage1(
                    &self.chain_id,
                    &staged.maps.accounts,
                    &mutated_cred_accounts,
                    &tx,
                    pv.and_then(|p| p.tx_sig_ok),
                    q4,
                    witness_free_replay,
                )?;

            let co_is_pq = |accounts: &OverlayMap<'_, AccountId, PasskeyAccountState>,
                            claim: &crate::qvsp::AccountCoSignerClaim| {
                accounts
                    .get(&claim.account)
                    .and_then(|a| a.credentials.get(&claim.cred_id))
                    .is_some_and(|c| c.alg.is_pq())
            };

            let mut qvsp_plan = if let SystemPrimitivePayload::Qvsp { request } = &tx.payload {
                let position = crate::qvsp::Position {
                    height: new_height,
                    ordinal: u32::try_from(tx_index).map_err(|_| "QVSP ordinal overflow")?,
                    timestamp_ms: timestamp_unix_ms,
                };
                use crate::state_delta as db;
                let mut budget = crate::qvsp::Budget::default();
                if let Some(pulse) = pulse {
                    budget.reserve_pulse(
                        pulse, staged.next_call_id, &staged.maps.masters, &staged.maps.beacon_entries,
                        &staged.maps.committee_epochs,
                    )?;
                }
                if request.requires_g3() {
                    budget.read(db::vetkd_directory_state_key(), || self.vetkd_directory.as_ref()
                        .map_or(Ok(vec![]), db::encode_vetkd_directory_value));
                }
                let owns_identity = |uri: &str, id: AccountId| {
                    let reg = staged.maps.identities.get(uri);
                    budget.read(db::ident_state_key(uri), || {
                        reg.map_or(Ok(vec![]), |r| db::encode_ident_value(uri, r))
                    });
                    reg.and_then(|reg| {
                        let key = &*reg.record_key;
                        let cert = staged.maps.smt.records.get(key);
                        budget.read(db::cert_state_key(key), || {
                            cert.map_or(Ok(vec![]), |r| db::encode_cert_value(key, &PersistedCertState {
                                owner: staged.maps.cert_owners.get(r.serial_bytes.as_slice()).copied(),
                                record: r.clone(),
                                revocation_date: staged.maps.smt.revocation_dates.get(key).cloned(),
                            }))
                        });
                        let cert = cert?;
                        crate::qvsp::active_identity_owner(reg, cert, new_height, timestamp_unix_ms)
                    }) == Some(id)
                };
                let plan = request.plan(
                    tx.sender,
                    sender_alg,
                    &staged.maps.apps,
                    &budget,
                    staged.qvsp,
                    position,
                    &|c| co_is_pq(&staged.maps.accounts, c),
                    &owns_identity,
                    Some(crate::qvsp::GovernanceContext {
                        chain: &self.chain_id,
                        directory: self.vetkd_directory.as_ref(),
                        masters: budget.map(&staged.maps.masters, db::vetkd_master_state_key, db::encode_vetkd_master_value),
                        beacon: budget.map(&staged.maps.beacon_entries, |k| *k, db::encode_beacon_entry_value),
                        accounts: budget.map(&staged.maps.accounts, db::acct_state_key, db::encode_acct_value),
                        stake: budget.map(&staged.maps.stake, |k| k.state_key(), StakeRow::encode),
                        header: staged.maps.rewards.g0.as_deref_mut(),
                        cutover: self.g0_cutover.as_deref(),
                        committees: budget.map(&staged.maps.committee_epochs, |k| db::comm_state_key(*k), db::encode_comm_value),
                        registrations: budget.map(&staged.maps.l2_signers, db::signer_state_key, db::encode_signer_value),
                        gas_target: staged.gas_rate.target_gas_per_window,
                        beacon_busy: staged.maps.beacon_buffer.iter().next().is_some()
                            || self.frozen_ephemeral_beacon().is_some()
                            || self
                                .pending_syscalls
                                .iter()
                                .any(|x| x.execution().is_some_and(|e| e.beacon_round.is_some())),
                    }),
                )?;
                let mut global = self.export_global_economics_state();
                global.height = new_height;
                global.last_block_timestamp_ms = timestamp_unix_ms;
                global.total_gas_supply = staged.total_gas_supply;
                global.qvsp = staged.qvsp;
                if let Some(roster) = &staged.next_dacme {
                    global.governed_dacme = Some(crate::qvsp::dacme_wire(roster));
                }
                if let Some(roster) = &staged.next_beacon {
                    global.beacon_l1_validators = roster.iter().copied().collect();
                }
                global.g0 = staged.maps.rewards.g0.clone();
                plan.check_budget(request, &budget, &staged.maps.accounts, global)?;
                Some(plan)
            } else {
                None
            };
            if let Some(r) = pulse {
                if !simplex || fee.is_some() || r.master == staged.accounting.master.master_key_id {
                    return Err("G3 requires an ordinary named public order".into());
                }
                qvsp_plan.take().ok_or("missing G3 funding plan")?.settle(
                    &mut staged.maps.accounts,
                    &mut tx_dirty.accounts,
                    &mut staged.maps.apps,
                    &mut staged.qvsp,
                )?;
                tx.payload = SystemPrimitivePayload::DeriveVetKdByKey {
                    master_key_id: r.master,
                    scope: r.scope(),
                    app_read_deps: vec![],
                    transport: crate::pq_vetkd::TransportKeyRef::PublicDeterministic,
                    sub_identity: crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY.into(),
                };
            }
                // Preserve the compact signed payload in tx_for_record and the
                // fee receipt. Expand only the local, authenticated execution copy.
                if let SystemPrimitivePayload::DeriveVetKdByKey {
                    app_read_deps,
                    scope,
                    sub_identity,
                    transport,
                    ..
                } = &tx.payload
                {
                    if !simplex || (registered_key.is_none() && !staged.accounting.vetkd_active()) {
                        return Err("MASTER_NOT_READY".into());
                    }
                    let tpk = transport.resolve_legacy(&self.chain_id, scope, sub_identity)?;
                    if let Some(key) = registered_key {
                        let rec = Self::validate_extraction(
                            staged.maps.masters.get(&key).ok_or("UNKNOWN_MASTER")?, scope, self.height,
                        )?;
                        let committee = staged.maps.committee_epochs
                            .get(&ThresholdKeySlot::VetKd)
                            .ok_or("missing vetKD epoch")?;
                        if rec.pair_commitments.is_empty()
                            || rec.activated_epoch != committee.epoch
                            || !rec.anchor_commitments.keys().eq(committee.members.keys())
                        {
                            return Err("VETKD_MASTER_COMMITTEE_NOT_READY".into());
                        }
                        let (tag, identity) =
                            scope.extraction_input(&self.chain_id, sub_identity)?;
                        let public = matches!(scope, VetKdIdentityScope::TimeLockUnixSec { .. })
                            && identity == crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY
                            && tpk
                                == crate::pq_vetkd::derive_public_transport_keypair(
                                    &self.chain_id,
                                    &tag,
                                    identity,
                                )
                                .0;
                        let first_pulse = match scope {
                            VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs } => {
                                !staged.maps.beacon_entries.contains_key(
                                    &crate::state_delta::spent_pulse_state_key(
                                        &key,
                                        *unlock_unix_secs,
                                    ),
                                )
                            }
                            _ => true,
                        };
                        registered_hold = Some(rec.funding(scope, public && first_pulse)?);
                    }
                    tx.payload = SystemPrimitivePayload::DeriveVetKdIdentityKey {
                        app_read_deps: app_read_deps.clone(),
                        scope: scope.clone(),
                        sub_identity: sub_identity.clone(),
                        tpk,
                        dacme_attestations: Vec::new(),
                    };
                }
            let mut pending_recovery = None;
            let gas_cost = match &tx.payload {
                SystemPrimitivePayload::Qvsp { .. } => qvsp_plan.as_ref().ok_or("missing QVSP plan")?.gas,
                SystemPrimitivePayload::DeriveVetKdByKey { .. } => return Err("unresolved vetKD input".into()),
                SystemPrimitivePayload::ReportThresholdFraud { .. } => GAS_COST_LIGHT_STATE,
                SystemPrimitivePayload::AuthorizeThresholdFee { .. } => {
                    return Err("detached payer authorization".into())
                }
                SystemPrimitivePayload::StageAccountRecovery { .. } => 2,
                SystemPrimitivePayload::VetoAccountRecovery { .. } => 0,
                SystemPrimitivePayload::RotateOrAddPasskey { .. }
                | SystemPrimitivePayload::RevokePasskey { .. }
                | SystemPrimitivePayload::SetGuardianRecovery { .. }
                | SystemPrimitivePayload::ExecuteAccountRecovery { .. }
                | SystemPrimitivePayload::RegisterAccount { .. }
                | SystemPrimitivePayload::TransferQtn { .. }
                | SystemPrimitivePayload::BondL2SignerStake { .. }
                | SystemPrimitivePayload::InitiateL2Unbond { .. }
                | SystemPrimitivePayload::RedelegateStake { .. }
                | SystemPrimitivePayload::BondStake { .. }
                | SystemPrimitivePayload::BurnQtnForGas { .. }
                | SystemPrimitivePayload::TransferGas { .. }
                | SystemPrimitivePayload::SetReserveGasRateVote { .. }
                | SystemPrimitivePayload::DelegateStake { .. }
                | SystemPrimitivePayload::UndelegateStake { .. }
                | SystemPrimitivePayload::InitiateUnbond { .. }
                | SystemPrimitivePayload::ClaimUnbonded
                | SystemPrimitivePayload::ClaimStakingRewards
                | SystemPrimitivePayload::RegisterL2Signer { .. }
                | SystemPrimitivePayload::ProposeCommitteeRotation { .. }
                | SystemPrimitivePayload::SubmitReshareDealing { .. }
                | SystemPrimitivePayload::FileReshareComplaint { .. }
                | SystemPrimitivePayload::RespondReshareComplaint { .. }
                | SystemPrimitivePayload::AdvanceResharePhase { .. }
                | SystemPrimitivePayload::CommitResharedEpoch { .. }
                | SystemPrimitivePayload::ActivateResharedEpoch { .. }
                | SystemPrimitivePayload::SubmitSigningFraudProof { .. }
                | SystemPrimitivePayload::OpenSigningDispute { .. }
                | SystemPrimitivePayload::RespondSigningDispute { .. }
                | SystemPrimitivePayload::FinalizeSigningDispute { .. }
                | SystemPrimitivePayload::ReplenishVetKdPerturbationPool { .. }
                | SystemPrimitivePayload::ChallengeDeliveredVetKd { .. }
                | SystemPrimitivePayload::SubmitVetKdDisputeProof { .. }
                | SystemPrimitivePayload::FinalizeVetKdChallenge { .. }
                | SystemPrimitivePayload::AnchorTimestampDigest { .. } => GAS_COST_LIGHT_STATE,
                SystemPrimitivePayload::SubmitBeaconSeed { .. } => GAS_COST_BEACON_SEED,
                SystemPrimitivePayload::RegisterMtcCert { shortlived, .. } => {
                    if *shortlived {
                        GAS_COST_MTC_SHORTLIVED
                    } else {
                        GAS_COST_MTC_ENTRY
                    }
                }
                SystemPrimitivePayload::RevokeCert { .. } => GAS_COST_REVOCATION,
                SystemPrimitivePayload::CallAppVaultDerive { .. }
                | SystemPrimitivePayload::CallTimelockDerive { .. }
                | SystemPrimitivePayload::DeriveVetKdIdentityKey { .. } => GAS_COST_PQ_VETKD,
                SystemPrimitivePayload::RequestThresholdX509Cert {
                    shortlived, validity_days_override, org_claim_ref, profile, ..
                } => {
                    let days = crate::qvsp::certificate_days(
                        *shortlived, *validity_days_override, org_claim_ref.as_ref(), *profile,
                    )?;
                    if org_claim_ref.is_some()
                        && (!simplex || !staged.accounting.signed_genesis
                            || !staged.qvsp.is_some_and(|q| q.q3_active(new_height)))
                    {
                        return Err("organization issuance requires Q3 signed Simplex genesis".into());
                    }
                    crate::qvsp::certificate_gas(days)?
                }
            };
            let next_block_gas = staged.amounts.gas_consumed
                .checked_add(gas_cost)
                .ok_or("block gas overflow")?;
            if next_block_gas > MAX_BLOCK_GAS {
                return Err(format!(
                    "BLOCK_GAS_LIMIT_EXCEEDED: block gas {} exceeds max {}",
                    next_block_gas, MAX_BLOCK_GAS
                ));
            }

            if staged.accounting.signed_genesis {
                match &tx.payload {
                    SystemPrimitivePayload::CallAppVaultDerive { .. }
                    | SystemPrimitivePayload::CallTimelockDerive { .. }
                    | SystemPrimitivePayload::DeriveVetKdIdentityKey { .. } => {
                        staged.accounting.require_active(
                            staged.maps.committee_epochs.get(&ThresholdKeySlot::VetKd),
                            ThresholdKeySlot::VetKd,
                        )?;
                    }
                    SystemPrimitivePayload::RequestThresholdX509Cert { .. } => {
                        staged.accounting.require_active(
                            staged.maps.committee_epochs.get(&ThresholdKeySlot::Ica),
                            ThresholdKeySlot::Ica,
                        )?;
                    }
                    SystemPrimitivePayload::OpenSigningDispute { .. }
                    | SystemPrimitivePayload::RespondSigningDispute { .. }
                    | SystemPrimitivePayload::FinalizeSigningDispute { .. } => {
                        return Err("legacy dispute disabled".into())
                    }
                    SystemPrimitivePayload::SubmitSigningFraudProof { evidence, .. } => {
                        let proof: crate::committee::SigningFraudEvidence =
                            qtn_zk::threshold::decode(
                                evidence,
                                crate::committee::MAX_SIGNING_FRAUD_EVIDENCE_BYTES,
                            )?;
                        if !matches!(
                            proof,
                            crate::committee::SigningFraudEvidence::L1ConsensusEquivocation { .. }
                        ) {
                            return Err("use epoch-bound threshold evidence".into());
                        }
                    }
                    _ => {}
                }
            }
            let payer = if let Some(proof) = &fee {
                Self::verify_passkey_auth_stage1(
                    &self.chain_id,
                    &staged.maps.accounts,
                    &mutated_cred_accounts,
                    proof,
                    pv.and_then(|p| p.fee_preverified.and_then(|(_, s)| s)),
                    q4,
                    witness_free_replay,
                )?;
                let SystemPrimitivePayload::AuthorizeThresholdFee {
                    order_digest,
                    max_gas,
                    valid_until,
                } = &proof.payload
                else {
                    return Err("invalid threshold payer authorization".into());
                };
                if proof.sender == tx.sender
                    || **order_digest != tx_digest_cached
                    || *max_gas < gas_cost
                    || *valid_until < new_height
                {
                    return Err("invalid or expired fee consent".into());
                }
                proof.sender
            } else {
                tx.sender
            };
            if simplex
                && matches!(
                    tx.payload,
                    SystemPrimitivePayload::CallAppVaultDerive { .. }
                        | SystemPrimitivePayload::CallTimelockDerive { .. }
                        | SystemPrimitivePayload::DeriveVetKdIdentityKey { .. }
                        | SystemPrimitivePayload::RequestThresholdX509Cert { .. }
                )
            {
                let fee_digest_opt = match (&fee, pv.and_then(|p| p.fee_preverified)) {
                    (_, Some((fd, _))) => Some(ByteArray::new(fd)),
                    (Some(f), None) => Some(ByteArray::new(f.signing_digest())),
                    (None, None) => None,
                };
                let receipt = qtn_zk::threshold::hash(
                    "FeeReceipt",
                    &(
                        payer,
                        gas_cost,
                        new_height,
                        new_height / GAS_RATE_WINDOW_BLOCKS,
                        ByteArray::new(tx_digest_cached),
                        fee_digest_opt,
                    ),
                )?;
                staged.payers.insert(staged.next_call_id, (payer, ByteArray::new(receipt)));
            }
            // Pre-validate contract / business invariants before debiting energy/QTN
            let mut x509_valid_through = u64::MAX;
            let mut verified_org = None;
            let mut caa_valid_through_secs = u64::MAX;
            let mut x509_signer_quorum: Vec<NodeId> = Vec::new();
            let mut verified_verdict = None;
            let mut verified_vetkd_challenge_verdict: Option<crate::threshold_history::Verdict> =
                None;
            let mut verified_vetkd_refund_due = false;
            let mut rotation_id = None;
            let mut verified_deal_proof_digest: Option<[u8; 32]> = None;
            let mut verified_complaint_replay: Option<bool> = None;
            let mut verified_open_dispute: Option<SigningDisputeSession> = None;
            let mut is_l1_equivocation = false;
            let mut verified_fraud_proof_key: Option<(ThresholdKeySlot, u64, u32, AccountId)> =
                None;
            match &tx.payload {
                SystemPrimitivePayload::Qvsp { .. } => {} // Already planned against staged rows.
                SystemPrimitivePayload::DeriveVetKdByKey { .. } => return Err("unresolved vetKD input".into()),
                SystemPrimitivePayload::ReportThresholdFraud { header_evidence } => {
                    verified_verdict = Some(crate::threshold_history::FraudEvidence::verify(
                        &self.chain_id,
                        new_height,
                        &staged.history,
                        header_evidence,
                    )?);
                }
                SystemPrimitivePayload::AuthorizeThresholdFee { .. } => {
                    return Err("detached payer authorization".into())
                }
                SystemPrimitivePayload::CallAppVaultDerive {
                    identity_suffix,
                    ciphertext,
                    tpk,
                } => {
                    validate_vetkd_identity_suffix(identity_suffix)?;
                    let enforced_scope = compute_kernel_vetkd_scope("dmsg-vault");
                    let bound_id = format!("{}:{}", tx.sender, identity_suffix);
                    validate_vetkd_request(&self.vetkd_mpk, &enforced_scope, &bound_id, ciphertext, tpk)?;
                }
                SystemPrimitivePayload::CallTimelockDerive {
                    unlock_height,
                    ciphertext,
                    tpk,
                } => {
                    if new_height < *unlock_height {
                        return Err(format!(
                            "TIMELOCK_LOCKED: current block #{} < required unlock_height #{}",
                            new_height, unlock_height
                        ));
                    }
                    let enforced_scope = compute_kernel_vetkd_scope("timelock-seal");
                    let bound_id = format!("unlock_height:{}", unlock_height);
                    validate_vetkd_request(&self.vetkd_mpk, &enforced_scope, &bound_id, ciphertext, tpk)?;
                }
                SystemPrimitivePayload::DeriveVetKdIdentityKey {
                    app_read_deps,
                    scope,
                    sub_identity,
                    tpk,
                    dacme_attestations,
                } => {
                    scope.validate_app_deps(app_read_deps)?;
                    let norm_sub =
                        crate::pq_vetkd::normalize_vetkd_sub_identity(scope, sub_identity);
                    validate_vetkd_identity_suffix(norm_sub)?;
                    let _ = self.vetkd_mpk.master_key_id()?;
                    tpk.validate()
                        .map_err(|e| format!("INVALID_TRANSPORT_PUBLIC_KEY: {e}"))?;
                    match scope {
                        VetKdIdentityScope::AppStateGuarded { .. } => {
                            if !simplex || !dacme_attestations.is_empty() {
                                return Err("application extraction requires a Simplex order without dACME".into());
                            }
                            scope.extraction_input(&self.chain_id, sub_identity)?;
                            let app = crate::qvsp::AppDerivation::new(
                                scope, tx.sender, sub_identity, app_read_deps,
                            )?;
                            let master = registered_key.as_ref().and_then(|k| staged.maps.masters.get(k));
                            app.check_route(staged.qvsp, new_height, master, staged.accounting.vetkd_active())?;
                            app.check_overlay(
                                staged.qvsp,
                                master.is_some(),
                                new_height,
                                timestamp_unix_ms,
                                &staged.maps.apps,
                                &staged.maps.identities,
                                &staged.maps.smt.records,
                            )?;
                        }
                        VetKdIdentityScope::AccountPrivate { owner } => {
                            if owner.is_system_reserved() || *owner != tx.sender {
                                return Err(format!(
                                    "VETKD_UNAUTHORIZED_ACCOUNT_SCOPE: sender {} != AccountPrivate owner {}",
                                    tx.sender, owner
                                ));
                            }
                            if !dacme_attestations.is_empty() {
                                return Err(
                                    "VETKD_UNEXPECTED_DACME_EVIDENCE: AccountPrivate scope does not accept dACME attestations"
                                        .into(),
                                );
                            }
                        }
                        VetKdIdentityScope::VerifiedDomain { identity_uri } => {
                            if dacme_attestations.len() > MAX_DACME_ATTESTATIONS_PER_TX {
                                return Err(format!(
                                    "DACME_REJECTED: at most {} attestations per transaction",
                                    MAX_DACME_ATTESTATIONS_PER_TX
                                ));
                            }
                            self.enforce_active_dacme_signatures_valid(
                        dacme,
                                dacme_attestations,
                                dacme_pv,
                                witness_free_replay,
                            )?;
                            let quorum = bft_quorum(dacme.len());
                            let tpk_bytes = cbor2::to_canonical_vec(tpk)
                                .map_err(|e| format!("ENCODE_TPK_FAILED: {e}"))?;
                            let tpk_sha256: Hash256 =
                                <Sha256 as sha2::Digest>::digest(&tpk_bytes).into();
                            let mut consumed_for_tx: Vec<(Hash256, u64)> = Vec::new();
                            let fresh: Vec<_> = dacme_attestations
                                .iter()
                                .filter(|a| {
                                    !staged.accounting.signed_genesis
                                        || a.caa_valid_through(timestamp_unix_ms / 1000).is_some()
                                })
                                .cloned()
                                .collect();
                            authorize_vetkd_verified_domain_extraction_at_time(
                                &staged.maps.identities,
                                &staged.maps.smt.records,
                                identity_uri,
                                tx.sender,
                                new_height,
                                timestamp_unix_ms / 1_000,
                                !dacme_attestations.is_empty(),
                                |host| {
                                    let (ids, used_pairs) = self
                                        .collect_valid_dacme_attestations_preverified(
                                dacme,
                                            &staged.maps.used_dacme,
                                            host,
                                            &tpk_sha256,
                                            tx.sender,
                                            new_height,
                                            &fresh,
                                            dacme_pv.and_then(|p| p.valid_dacme_digests.as_ref()),
                                            witness_free_replay,
                                        );
                                    if ids.len() >= quorum {
                                        consumed_for_tx.extend(used_pairs);
                                        Ok(())
                                    } else {
                                        Err(format!(
                                            "DACME_QUORUM_REQUIRED: {}/{} fresh tpk-bound attestations from distinct dACME attestors",
                                            ids.len(),
                                            quorum
                                        ))
                                    }
                                },
                            )?;
                            for (d, exp) in consumed_for_tx {
                                staged.maps.used_dacme.insert(d, exp);
                                tx_dirty.dacme_attestations.insert(d);
                            }
                        }
                        VetKdIdentityScope::TimeLock { unlock_height } => {
                            if !dacme_attestations.is_empty() {
                                return Err(
                                    "VETKD_UNEXPECTED_DACME_EVIDENCE: TimeLock scope does not accept dACME attestations"
                                        .into(),
                                );
                            }
                            if new_height < *unlock_height {
                                return Err(format!(
                                    "TIMELOCK_LOCKED: current block #{} < required unlock_height #{}",
                                    new_height, unlock_height
                                ));
                            }
                        }
                        VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs } => {
                            if !dacme_attestations.is_empty() {
                                return Err(
                                    "VETKD_UNEXPECTED_DACME_EVIDENCE: TimeLockUnixSec scope does not accept dACME attestations"
                                        .into(),
                                );
                            }
                            let now_secs = timestamp_unix_ms / 1_000;
                            if now_secs < *unlock_unix_secs {
                                return Err(format!(
                                    "TIMELOCK_LOCKED: current BFT UTC {} < required unlock_unix_secs {}",
                                    now_secs, unlock_unix_secs
                                ));
                            }
                            // `R2-TB-05`, `B18`: Deduplicate public UTC timelock derivations
                            // on-chain so an attacker cannot repeatedly extract the same public
                            // key or drain the epoch perturbation pool.
                            if norm_sub.is_empty()
                                || norm_sub == crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY
                            {
                                let enforced_scope =
                                    scope.canonical_scope_for_chain(&self.chain_id);
                                let (pub_tpk, _) =
                                    crate::pq_vetkd::derive_public_transport_keypair(
                                        &self.chain_id,
                                        &enforced_scope,
                                        norm_sub,
                                    );
                                if *tpk == pub_tpk {
                                    let tl_key = registered_key.map_or_else(|| timelock_utc_state_key(*unlock_unix_secs),
                                        |key| timelock_utc_key_scoped_state_key(&key, *unlock_unix_secs));
                                    if staged.maps.beacon_entries.contains_key(&tl_key) {
                                        return Err(format!(
                                            "TIMELOCK_ALREADY_ARCHIVED: public UTC timelock {} is already permanently archived in NS_BEACON",
                                            unlock_unix_secs
                                        ));
                                    }
                                    let dup_pending = self
                                        .pending_syscalls
                                        .iter()
                                        .chain(staged.queued.iter())
                                        .any(|q| {
                                            if q.execution().is_some_and(|e| new_height > e.context.expires_at_height) {
                                                return false;
                                            }
                                            let q_key = q.execution().and_then(|e| e.registered_hold.map(|_| *e.context.key_id))
                                                .or_else(|| staged.keyed_orders.get(&q.call_id()).map(|&(key, _)| key));
                                            q_key == registered_key && matches!(
                                                q,
                                                QueuedThresholdSyscall::VetKdDerive {
                                                    enforced_scope: q_scope,
                                                    identity: q_id,
                                                    tpk: q_tpk,
                                                    ..
                                                } if q_scope == &enforced_scope
                                                    && q_id == norm_sub
                                                    && q_tpk == &pub_tpk
                                            )
                                        });
                                    if dup_pending {
                                        return Err(format!(
                                            "TIMELOCK_DERIVATION_ALREADY_PENDING: public UTC timelock {} derivation is already in flight",
                                            unlock_unix_secs
                                        ));
                                    }
                                }
                            }
                        }
                        VetKdIdentityScope::BeaconRound { .. } => {
                            return Err(
                                "VETKD_RESERVED_BEACON_SCOPE: BeaconRound keys are extracted exclusively by L1 StrongBeacon consensus"
                                    .into(),
                            );
                        }
                    }
                }
                SystemPrimitivePayload::RotateOrAddPasskey {
                    new_cred,
                    enable_pq_lock,
                } => {
                    validate_credential_addition(
                        &staged.maps.accounts[&tx.sender],
                        new_cred,
                        *enable_pq_lock,
                    )?;
                }
                SystemPrimitivePayload::RevokePasskey { cred_id } => {
                    let acct = &staged.maps.accounts[&tx.sender];
                    if !acct.credentials.contains_key(cred_id) {
                        return Err(format!("credential '{}' does not exist on account", cred_id));
                    }
                    if acct.credentials.len() <= 1 {
                        return Err(
                            "LOCKOUT_GUARD: cannot revoke the last remaining Passkey credential"
                                .into(),
                        );
                    }
                    if acct.pq_lock {
                        let remaining_pq = acct
                            .credentials
                            .iter()
                            .filter(|(k, c)| {
                                k.as_str() != cred_id.as_str()
                                    && c.alg.is_pq()
                            })
                            .count();
                        if remaining_pq == 0 {
                            return Err(
                                "LOCKOUT_GUARD: cannot revoke the last COSE -49 ML-DSA-65 credential while pq_lock is enabled"
                                    .into(),
                            );
                        }
                    }
                }
                SystemPrimitivePayload::StageAccountRecovery { recovery } => {
                    let target = staged.maps.accounts
                        .get(&recovery.target)
                        .ok_or("unknown recovery target")?;
                    pending_recovery = Some(recovery.stage(
                        &tx,
                        sender_alg,
                        &|c| co_is_pq(&staged.maps.accounts, c),
                        target,
                        &staged.maps.apps,
                        timestamp_unix_ms,
                        q4,
                    )?);
                }
                SystemPrimitivePayload::VetoAccountRecovery { recovery_id } => {
                    staged.maps.accounts[&tx.sender].check_recovery_id(
                        *recovery_id,
                        timestamp_unix_ms,
                        false,
                    )?;
                }
                SystemPrimitivePayload::ExecuteAccountRecovery {
                    recovery_target,
                    recovery_id,
                } => {
                    let target = staged.maps.accounts
                        .get(recovery_target)
                        .ok_or("unknown recovery target")?;
                    let p = target.check_recovery_id(*recovery_id, timestamp_unix_ms, true)?;
                    target.validate_recovery(timestamp_unix_ms, q4)?;
                    if let Some(r) = p.policy_ref {
                        r.policy(*recovery_target, &staged.maps.apps)?;
                    }
                    if p.guardian_account
                        .is_some_and(|g| !staged.maps.accounts.contains_key(&g))
                    {
                        return Err("missing guardian".into());
                    }
                }
                SystemPrimitivePayload::SetGuardianRecovery {
                    guardian_account,
                    guardian_policy_ref,
                } => {
                    if let Some(r) = guardian_policy_ref {
                        if guardian_account.is_some() {
                            return Err("choose a guardian or a policy".into());
                        }
                        r.policy(tx.sender, &staged.maps.apps)?;
                    }
                    if let Some(g) = guardian_account {
                        if *g == tx.sender {
                            return Err("guardian_account cannot be self".into());
                        }
                        if g.is_system_reserved() {
                            return Err(
                                        "ACCOUNT_ID_SYSTEM_RESERVED: guardian_account cannot be a system reserved account"
                                            .into(),
                                    );
                        }
                        if !staged.maps.accounts.contains_key(g) {
                            return Err("guardian_account must be an existing registered account".into());
                        }
                    }
                }
                SystemPrimitivePayload::RegisterAccount {
                    new_account_id,
                    initial_cred,
                    derivation_nonce,
                    initial_pop,
                    pq_lock,
                    initial_bond_uqtn,
                    initial_liquid_uqtn,
                } => {
                    validate_passkey_credential(initial_cred)?;
                    verify_user_account_derivation(
                        *new_account_id,
                        initial_cred.alg,
                        &initial_cred.public_key_bytes,
                        *derivation_nonce,
                    )
                    .map_err(|e| e.to_string())?;
                    if staged.maps.accounts.contains_key(new_account_id) {
                        return Err("ACCOUNT_ID_ALREADY_EXISTS: new_account_id is already registered".into());
                    }
                    if *pq_lock && !initial_cred.alg.is_pq() {
                        return Err(
                            "cannot enable pq_lock on new account without COSE -49 ML-DSA-65 credential"
                                .into(),
                        );
                    }
                    if !witness_free_replay && !pv.is_some_and(|p| p.reg_pop_ok) {
                        verify_registration_at(
                            &self.chain_id,
                            *new_account_id,
                            *derivation_nonce,
                            initial_cred,
                            *pq_lock,
                            initial_pop,
                            q4,
                        )?;
                    }
                    initial_bond_uqtn
                        .checked_add(*initial_liquid_uqtn)
                        .ok_or("initial account funding overflow")?;
                }
                SystemPrimitivePayload::RedelegateStake { amount_uqtn, .. }
                | SystemPrimitivePayload::InitiateL2Unbond { amount_uqtn }
                | SystemPrimitivePayload::BondL2SignerStake { amount_uqtn }
                | SystemPrimitivePayload::BondStake { amount_uqtn } => {
                    if *amount_uqtn == 0 {
                        return Err("bond amount must be > 0".into());
                    }
                }
                SystemPrimitivePayload::BurnQtnForGas {
                    recipient,
                    gas_amount,
                    ..
                } => {
                    if *gas_amount == 0 {
                        return Err("INVALID_GAS_AMOUNT: gas_amount must be > 0".into());
                    }
                    if recipient.is_system_reserved() {
                        return Err(
                            "ACCOUNT_ID_SYSTEM_RESERVED: cannot mint Gas into a system reserved account"
                                .into(),
                        );
                    }
                    if !staged.maps.accounts.contains_key(recipient) {
                        return Err(
                            "recipient account must be registered with a Passkey credential first"
                                .into(),
                        );
                    }
                }
                SystemPrimitivePayload::TransferGas { to, amount } => {
                    if *amount == 0 {
                        return Err("INVALID_GAS_AMOUNT: transfer amount must be > 0".into());
                    }
                    if *to == tx.sender {
                        return Err("INVALID_GAS_TRANSFER: cannot transfer Gas to self".into());
                    }
                    if to.is_system_reserved() {
                        return Err(
                            "ACCOUNT_ID_SYSTEM_RESERVED: cannot transfer Gas to a system reserved account"
                                .into(),
                        );
                    }
                    if !staged.maps.accounts.contains_key(to) {
                        return Err(
                            "recipient account must be registered with a Passkey credential first"
                                .into(),
                        );
                    }
                }
                SystemPrimitivePayload::SetReserveGasRateVote { reserve_rate_uqtn } => {
                    if *reserve_rate_uqtn < MIN_GAS_MINT_RATE_UQTN
                        || *reserve_rate_uqtn > MAX_GAS_MINT_RATE_UQTN
                    {
                        return Err(format!(
                            "INVALID_RESERVE_RATE_VOTE: reserve_rate_uqtn {} outside [{}, {}]",
                            reserve_rate_uqtn, MIN_GAS_MINT_RATE_UQTN, MAX_GAS_MINT_RATE_UQTN
                        ));
                    }
                    let eff_stake = Self::effective_validator_stake_on(
                        &staged.maps.accounts,
                        staged.maps.delegations.iter(),
                        &tx.sender,
                    );
                    if eff_stake == 0 {
                        return Err(
                            "INSUFFICIENT_VALIDATOR_STAKE: sender must have self-bonded or delegated stake > 0 to vote on reserve gas rate"
                                .into(),
                        );
                    }
                }
                SystemPrimitivePayload::DelegateStake {
                    validator_account,
                    amount_uqtn,
                } => {
                    if *amount_uqtn == 0 {
                        return Err("delegation amount must be > 0".into());
                    }
                    if validator_account.is_system_reserved() {
                        return Err(
                            "ACCOUNT_ID_SYSTEM_RESERVED: cannot delegate stake to a system reserved account"
                                .into(),
                        );
                    }
                    if !staged.maps.accounts.contains_key(validator_account) {
                        return Err("validator_account must be a registered account".into());
                    }
                }
                SystemPrimitivePayload::UndelegateStake {
                    validator_account,
                    amount_uqtn,
                } => {
                    let cur = staged.maps.delegations
                        .get(&(tx.sender, *validator_account))
                        .copied()
                        .unwrap_or(0);
                    if *amount_uqtn == 0 || (staged.maps.rewards.g0.is_none() && cur < *amount_uqtn) {
                        return Err(format!(
                            "invalid undelegate amount: requested {}, delegated {}",
                            amount_uqtn, cur
                        ));
                    }
                }
                SystemPrimitivePayload::InitiateUnbond { amount_uqtn } => {
                    let acct = &staged.maps.accounts[&tx.sender];
                    if *amount_uqtn == 0 || acct.validator_bond() < *amount_uqtn {
                        return Err("invalid unbond amount".into());
                    }
                }
                SystemPrimitivePayload::ClaimStakingRewards => {
                    let mut balance = staged.maps.rewards
                        .pending
                        .get(&tx.sender)
                        .copied()
                        .unwrap_or_default();
                    if let Some(h) = &staged.maps.rewards.g0 {
                        let acct = &staged.maps.accounts[&tx.sender];
                        balance = acct
                            .stake_sheet
                            .as_ref()
                            .ok_or("missing G0 sheet")?
                            .pending(h, acct.is_l2_signer, balance)?;
                    }
                    let pending = balance.total().ok_or("reward total overflow")?;
                    if pending == 0 {
                        return Err("NO_STAKING_REWARDS: nothing to claim".into());
                    }
                }
                SystemPrimitivePayload::ClaimUnbonded => {
                    let acct = &staged.maps.accounts[&tx.sender];
                    if acct.unbonding_uqtn == 0 {
                        return Err("no unbonding balance to claim".into());
                    }
                    unbond_reserve = Self::handover_reserve(
                        acct,
                        staged.maps.l2_signers.get(&tx.sender).is_some_and(|reg| reg.active)
                            && staged.maps.masters.values().any(|m| Self::master_requires_authority(m, tx.sender)),
                        self.genesis_unix_ms > 0,
                        timestamp_unix_ms,
                        new_height,
                    );
                    if unbond_reserve == acct.unbonding_uqtn {
                        return Err("VETKD_HANDOVER_BOND_LOCKED".into());
                    }
                    // `B05`: Keep unbonding stake locked while the account has an unsettled
                    // `StrongBeacon` seed commitment in `NS_BEACON_BUF` so garbage commitments
                    // cannot evade 1% slashing by withdrawing stake before settlement.
                    if [
                        staged_latest_strong_beacon_round,
                        staged_latest_strong_beacon_round.saturating_add(1),
                    ]
                    .into_iter()
                    .any(|r| staged.maps.beacon_buffer.contains_key(&(r, tx.sender)))
                    {
                        return Err(
                            "BEACON_SEED_UNSETTLED_BOND_LOCKED: cannot claim unbonded stake while a StrongBeacon seed commitment is pending settlement"
                                .into(),
                        );
                    }
                    if staged.maps.rewards.g0.is_some() {
                        // Claim only matured source tranches in the transition.
                    } else if self.genesis_unix_ms > 0 {
                        if timestamp_unix_ms < acct.unbond_unlock_unix_ms {
                            return Err(format!(
                                "UNBOND_COOLDOWN_ACTIVE: unlocks at BFT UTC {} ms (current {} ms)",
                                acct.unbond_unlock_unix_ms, timestamp_unix_ms
                            ));
                        }
                    } else if new_height < acct.unbond_unlock_height {
                        return Err(format!(
                            "UNBOND_COOLDOWN_ACTIVE: unlocks at block #{} (current #{})",
                            acct.unbond_unlock_height, new_height
                        ));
                    }
                }
                SystemPrimitivePayload::RevokeCert {
                    serial_be,
                    reason_code,
                    revocation_utc,
                } => {
                    let owner = staged.maps.cert_owners
                        .get(serial_be.as_ref())
                        .ok_or("certificate serial not found")?;
                    if *owner != tx.sender {
                        return Err("UNAUTHORIZED_REVOCATION: caller does not own certificate".into());
                    }
                    validate_subscriber_revocation_reason(*reason_code)?;
                    if !revocation_utc.is_empty() && parse_x509_time(revocation_utc).is_none() {
                        return Err(
                            "INVALID_REVOCATION_TIME: revocation_utc must be empty or an RFC 5280 UTCTime/GeneralizedTime (the kernel stamps the block time)"
                                .into(),
                        );
                    }
                }
                SystemPrimitivePayload::RequestThresholdX509Cert {
                    org_claim_ref,
                    profile,
                    uri_sans,
                    email_sans,
                    common_name,
                    dns_sans,
                    subject_pk,
                    dacme_attestations,
                    ..
                } => {
                    if !simplex && *profile != crate::x509::CertProfile::EndEntityTlsServer {
                        return Err("identity profiles require Simplex".into());
                    }
                    let (mut dns, mut mail, mut uris) =
                        (dns_sans.clone(), email_sans.clone(), uri_sans.clone());
                    crate::orders::canonical_sans(&mut dns, &mut mail, &mut uris)?;
                    if let Some(reference) = org_claim_ref {
                        let org = reference.resolve(tx.sender, new_height, timestamp_unix_ms, |key| {
                            staged.maps.apps.get(key).cloned().ok_or_else(|| "missing organization evidence".into())
                        })?;
                        org.check_sans(tx.sender, *profile, &dns, &uris)?;
                        verified_org = Some(org);
                    }
                    let required = crate::orders::required_order_domains(
                        *profile, &dns, &mail, &uris, verified_org.is_some(),
                    )?;
                    if required.is_empty() && !dacme_attestations.is_empty() {
                        return Err("unexpected domain evidence".into());
                    }
                    for uri in &uris {
                        authorize_identity_claim(&staged.maps.identities, uri, tx.sender, |host| {
                            if required.iter().any(|d| d == host) {
                                Ok(())
                            } else {
                                Err("unproven DNS identity".into())
                            }
                        })?;
                    }
                    if dacme_attestations.len() > MAX_DACME_ATTESTATIONS_PER_TX {
                        return Err(format!(
                            "DACME_REJECTED: at most {} attestations per transaction",
                            MAX_DACME_ATTESTATIONS_PER_TX
                        ));
                    }
                    self.enforce_active_dacme_signatures_valid(
                        dacme,
                        dacme_attestations,
                        dacme_pv,
                        witness_free_replay,
                    )?;
                    ml_dsa_65::PublicKey::try_from_bytes(**subject_pk)
                        .map_err(|_| "malformed subject ML-DSA-65 PK")?;
                    let spki_sha256: Hash256 =
                        <Sha256 as sha2::Digest>::digest(encode_spki_ml_dsa_65(subject_pk)).into();
                    // Each SAN needs its own attestor quorum. Attestors only corroborate domain
                    // control; they do not become the signers.
                    // Select the same witnesses for the height and wall-clock cutoffs.
                    // An otherwise valid but stale attestation must not extend either one.
                    let caa_evidence: Vec<_> = dacme_attestations
                        .iter()
                        .filter(|att| {
                            !staged.accounting.signed_genesis
                                || att.caa_valid_through(timestamp_unix_ms / 1000).is_some()
                        })
                        .cloned()
                        .collect();
                    let quorum = bft_quorum(dacme.len());
                    let mut consumed_for_tx: Vec<(Hash256, u64)> = Vec::new();
                    for raw_dom in &required {
                        let dom = raw_dom.to_lowercase();
                        if !is_safe_acme_dns_identifier(&dom) {
                            return Err(format!("invalid DNS SAN '{}'", raw_dom));
                        }
                        let (valid_ids, used_pairs) = self
                            .collect_valid_dacme_attestations_preverified(
                                dacme,
                                &staged.maps.used_dacme,
                                &dom,
                                &spki_sha256,
                                tx.sender,
                                new_height,
                                &caa_evidence,
                                dacme_pv.and_then(|p| p.valid_dacme_digests.as_ref()),
                                witness_free_replay,
                            );
                        if valid_ids.len() < quorum {
                            return Err(format!(
                                "DACME_QUORUM_REQUIRED: domain '{}' has only {}/{} fresh account-bound attestations from distinct dACME attestors",
                                dom,
                                valid_ids.len(),
                                quorum
                            ));
                        }
                        let mut selected = used_pairs.clone();
                        selected.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                        x509_valid_through = x509_valid_through.min(
                            selected
                                .get(quorum.saturating_sub(1))
                                .ok_or("DACME_QUORUM_REQUIRED")?
                                .1,
                        );
                        if staged.accounting.signed_genesis {
                            let cutoffs: BTreeMap<_, _> = caa_evidence
                                .iter()
                                .map(|a| {
                                    (a.digest(), a.caa_valid_through(timestamp_unix_ms / 1000))
                                })
                                .collect();
                            for (digest, _) in selected.iter().take(quorum) {
                                caa_valid_through_secs = caa_valid_through_secs.min(
                                    cutoffs
                                        .get(digest)
                                        .copied()
                                        .flatten()
                                        .ok_or("CAA_EXPIRED")?,
                                );
                            }
                        }
                        consumed_for_tx.extend(used_pairs);
                    }
                    crate::orders::subject_common_name(common_name, &dns, &uris)?;
                    for (d, exp) in consumed_for_tx {
                        staged.maps.used_dacme.insert(d, exp);
                        tx_dirty.dacme_attestations.insert(d);
                    }
                    // The ICA committee signs, chosen independently of which attestors answered
                    // (as for CRLs and MTC certificates). This is the PREFERRED quorum: at
                    // execution `p2p_threshold_sign` swaps unreachable members for live replicas.
                    x509_signer_quorum = (1..=self.ica_transcript.threshold as u32).collect();
                }
                SystemPrimitivePayload::TransferQtn { to, .. } => {
                    if to.is_system_reserved() {
                        return Err(
                            "ACCOUNT_ID_SYSTEM_RESERVED: cannot transfer QTN to ZERO or a system reserved account"
                                .into(),
                        );
                    }
                    if !staged.maps.accounts.contains_key(to) {
                        return Err(
                            "recipient account must be registered with a Passkey credential first"
                                .into(),
                        );
                    }
                }
                SystemPrimitivePayload::RegisterMtcCert {
                    root_track,
                    identity_uri,
                    spki_sha256,
                    dacme_attestations,
                    spki_der,
                    ..
                } => {
                    if let Some(ref raw_spki) = spki_der {
                        let (_alg_tlv, actual_sha256, _ski) =
                            crate::mtc_plants::validate_and_extract_leaf_spki_der(raw_spki)?;
                        if actual_sha256 != **spki_sha256 {
                            return Err(
                                "MTC_SPKI_SHA256_MISMATCH: SHA-256(spki_der) != spki_sha256".into(),
                            );
                        }
                    }
                    if dacme_attestations.len() > MAX_DACME_ATTESTATIONS_PER_TX {
                        return Err(format!(
                            "DACME_REJECTED: at most {} attestations per transaction",
                            MAX_DACME_ATTESTATIONS_PER_TX
                        ));
                    }
                    self.enforce_active_dacme_signatures_valid(
                        dacme,
                        dacme_attestations,
                        dacme_pv,
                        witness_free_replay,
                    )?;
                    let quorum = bft_quorum(dacme.len());
                    let mut consumed_for_tx: Vec<(Hash256, u64)> = Vec::new();
                    let fresh: Vec<_> = dacme_attestations
                        .iter()
                        .filter(|a| {
                            !staged.accounting.signed_genesis
                                || a.caa_valid_through(timestamp_unix_ms / 1000).is_some()
                        })
                        .cloned()
                        .collect();
                    let authority = authorize_identity_claim(
                        &staged.maps.identities,
                        identity_uri,
                        tx.sender,
                        |host| {
                            let (ids, used_pairs) = self
                                .collect_valid_dacme_attestations_preverified(
                                dacme,
                                    &staged.maps.used_dacme,
                                    host,
                                    spki_sha256,
                                    tx.sender,
                                    new_height,
                                    &fresh,
                                    dacme_pv.and_then(|p| p.valid_dacme_digests.as_ref()),
                                    witness_free_replay,
                                );
                            if ids.len() >= quorum {
                                consumed_for_tx.extend(used_pairs);
                                Ok(())
                            } else {
                                Err(format!(
                                    "DACME_QUORUM_REQUIRED: {}/{} fresh account-bound attestations from distinct dACME attestors",
                                    ids.len(),
                                    quorum
                                ))
                            }
                        },
                    )?;
                    if *root_track == RootTrack::PublicCqrpCompliant
                        && !matches!(authority, crate::identity::IdentityAuthority::Dns(_))
                    {
                        return Err(
                            "MTC_TRACK_A_DNS_REQUIRED: Track A Public WebPKI log accepts only DNS-authority identities"
                                .into(),
                        );
                    }
                    for (d, exp) in consumed_for_tx {
                        staged.maps.used_dacme.insert(d, exp);
                        tx_dirty.dacme_attestations.insert(d);
                    }
                }
                SystemPrimitivePayload::RegisterL2Signer {
                    auth_pk,
                    kem_ek,
                    endpoint_hint,
                } => {
                    let acct = &staged.maps.accounts[&tx.sender];
                    if acct.signer_bond() < MIN_L2_SIGNER_BOND_UQTN {
                        return Err(format!(
                            "L2_SIGNER_BOND_REQUIRED: need >= {} uQTN signer bond, have {}",
                            MIN_L2_SIGNER_BOND_UQTN, acct.signer_bond()
                        ));
                    }
                    if let Some(existing) = staged.maps.l2_signers.get(&tx.sender) {
                        if !existing.active {
                            return Err(
                                "L2_SIGNER_JAILED_AFTER_SLASH: slashed L2 signer cannot self-reactivate"
                                    .into(),
                            );
                        }
                        // Complaint replay re-encapsulates to the registered `kem_ek`, and signed
                        // shares / disputes / delayed fraud proofs verify under `auth_pk`: both
                        // stay fixed while serving, joining a reshare, participating in an open
                        // signing dispute, or within the 28-day post-departure / unbonding window.
                        let keys_changed =
                            existing.auth_pk != *auth_pk || existing.kem_ek != *kem_ek;
                        let serving_or_disputed = staged.maps.committee_epochs.values().any(|st| {
                            st.members.values().any(|a| *a == tx.sender)
                                || st.pending_reshare.as_ref().is_some_and(|s| {
                                    s.target_members.values().any(|a| *a == tx.sender)
                                })
                                || st.active_signing_disputes.values().any(|d| {
                                    d.signer_accounts.values().any(|a| *a == tx.sender)
                                })
                        });
                        let (cooling, deadline_h, deadline_ms) = acct.signer_cooldown();
                        let unbond_still_locked = if self.genesis_unix_ms > 0 {
                            timestamp_unix_ms < deadline_ms
                        } else {
                            new_height < deadline_h
                        };
                        let cooldown_locked = new_height < existing.key_lock_until_height
                            || (cooling > 0 && unbond_still_locked);
                        let handover_locked = staged.maps.masters
                            .values()
                            .any(|m| Self::master_requires_authority(m, tx.sender))
                            && (acct.signer_bond() >= MIN_L2_SIGNER_BOND_UQTN
                                || Self::handover_reserve(
                                    acct,
                                    true,
                                    self.genesis_unix_ms > 0,
                                    timestamp_unix_ms,
                                    new_height,
                                ) > 0);
                        if keys_changed && (serving_or_disputed || cooldown_locked || handover_locked)
                        {
                            return Err(
                                "L2_SIGNER_KEYS_LOCKED: auth_pk / kem_ek cannot change while serving, pending handover, in an active dispute, or during the post-exit cooldown"
                                    .into(),
                            );
                        }
                    }
                    ml_dsa_65::PublicKey::try_from_bytes(**auth_pk)
                        .map_err(|_| "INVALID_L2_AUTH_PK: malformed ML-DSA-65 public key")?;
                    validate_ml_kem_768_ek(kem_ek)?;
                    validate_endpoint_hint(endpoint_hint)?;
                }
                SystemPrimitivePayload::ProposeCommitteeRotation {
                    consent,
                    key_slot,
                    target_members,
                    new_threshold,
                } => {
                    let state = staged.maps.committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                    staged.accounting.require_active(Some(state), *key_slot)?;
                    if state.pending_reshare.is_some() {
                        return Err("RESHARE_ALREADY_IN_PROGRESS".into());
                    }
                    if !state.members.values().any(|&a| a == tx.sender)
                        || !staged.maps.l2_signers.get(&tx.sender).is_some_and(|r| r.active)
                        || staged.maps.accounts
                            .get(&tx.sender)
                            .is_none_or(|a| a.signer_bond() < MIN_L2_SIGNER_BOND_UQTN)
                    {
                        return Err(
                            "UNAUTHORIZED_ROTATION: caller is not an active member of this committee"
                                .into(),
                        );
                    }
                    state
                        .epoch
                        .checked_add(1)
                        .ok_or("committee epoch overflow")?;
                    validate_committee_membership_for_slot(*key_slot, target_members, *new_threshold)?;
                    if let Some(c) = consent {
                        let seq = staged.accounting
                            .rotation_seq
                            .get(key_slot)
                            .copied()
                            .unwrap_or(0)
                            .checked_add(1)
                            .ok_or("rotation sequence overflow")?;
                        let eligible = stake_checked_members(
                            state.members.values().chain(target_members.values()),
                            &staged.maps.l2_signers,
                            &staged.maps.accounts,
                        );
                        let r = crate::threshold::Roster {
                            state,
                            registrations: &eligible,
                        };
                        rotation_id = Some(c.verify(
                            &self.chain_id,
                            seq,
                            &r,
                            target_members,
                            *new_threshold,
                        )?);
                    } else if staged.accounting.signed_genesis
                        || staged.qvsp.and_then(|q| q.g2_at(new_height)).is_some()
                        || (*key_slot == ThresholdKeySlot::VetKd
                            && (simplex || !state.pairwise_seed_commitments.is_empty()))
                    {
                        return Err("rotation quorum and joining votes required".into());
                    } else {
                        let seq = staged.accounting
                            .rotation_seq
                            .get(key_slot)
                            .copied()
                            .unwrap_or(0)
                            .checked_add(1)
                            .ok_or("rotation sequence overflow")?;
                        rotation_id = Some(state.simulation_rotation_id(
                            &self.chain_id,
                            seq,
                            target_members,
                            *new_threshold,
                        )?);
                    }
                    for &member_acct in target_members.values() {
                        let reg = staged.maps.l2_signers.get(&member_acct).ok_or_else(|| {
                            format!("TARGET_NOT_L2_SIGNER: {} is not registered", member_acct)
                        })?;
                        if !reg.active {
                            return Err(format!(
                                "TARGET_L2_SIGNER_INACTIVE: {} was ejected/slashed",
                                member_acct
                            ));
                        }
                        let acct = staged.maps.accounts
                            .get(&member_acct)
                            .ok_or("target L2 signer account missing")?;
                        if acct.signer_bond() < MIN_L2_SIGNER_BOND_UQTN {
                            return Err(format!(
                                "TARGET_L2_BOND_TOO_LOW: {} has {} < {} uQTN",
                                member_acct, acct.signer_bond(), MIN_L2_SIGNER_BOND_UQTN
                            ));
                        }
                    }
                }
                SystemPrimitivePayload::SubmitReshareDealing {
                    rotation_id: rid,
                    key_slot,
                    target_epoch,
                    dealer_id,
                    subshare_commitments,
                    ciphertext_digests,
                    deal_proof,
                } => {
                    let state = staged.maps.committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                    let session = state
                        .pending_reshare
                        .as_ref()
                        .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                    if session.rotation_id != Some(*rid) {
                        return Err("RESHARE_ROTATION_MISMATCH".into());
                    }
                    if session.target_epoch != *target_epoch {
                        return Err("RESHARE_EPOCH_MISMATCH".into());
                    }
                    let CommitteeEpochPhase::Dealing { deadline_height } = session.phase else {
                        return Err("RESHARE_WRONG_PHASE: expected Dealing".into());
                    };
                    if new_height > deadline_height {
                        return Err("RESHARE_DEALING_DEADLINE_EXPIRED".into());
                    }
                    let expected_acct = state
                        .members
                        .get(dealer_id)
                        .ok_or("UNKNOWN_RESHARE_DEALER")?;
                    if *expected_acct != tx.sender
                        || !staged.maps.l2_signers.get(&tx.sender).is_some_and(|r| r.active)
                        || staged.maps.accounts
                            .get(&tx.sender)
                            .is_none_or(|a| a.signer_bond() < MIN_L2_SIGNER_BOND_UQTN)
                    {
                        return Err("UNAUTHORIZED_DEALER: sender does not own dealer_id".into());
                    }
                    if session.dealings.contains_key(dealer_id) {
                        return Err("DUPLICATE_RESHARE_DEALING".into());
                    }
                    let old_comm = state
                        .share_commitments
                        .get(dealer_id)
                        .ok_or("MISSING_OLD_SHARE_COMMITMENT")?;
                    let digest = verifier.verify_deal_proof(
                        rid,
                        *key_slot,
                        state.epoch,
                        session.target_epoch,
                        *dealer_id,
                        old_comm,
                        session.target_threshold,
                        &session.target_members,
                        subshare_commitments,
                        ciphertext_digests,
                        &state.public_key_bytes,
                        deal_proof,
                    )?;
                    verified_deal_proof_digest = Some(digest);
                }
                SystemPrimitivePayload::FileReshareComplaint {
                    rotation_id: rid,
                    key_slot,
                    target_epoch,
                    dealer_id,
                    receiver_id,
                } => {
                    let state = staged.maps.committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                    let session = state
                        .pending_reshare
                        .as_ref()
                        .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                    if session.rotation_id != Some(*rid) {
                        return Err("RESHARE_ROTATION_MISMATCH".into());
                    }
                    if session.target_epoch != *target_epoch {
                        return Err("RESHARE_EPOCH_MISMATCH".into());
                    }
                    let CommitteeEpochPhase::ComplaintWindow { deadline_height } = session.phase
                    else {
                        return Err("RESHARE_WRONG_PHASE: expected ComplaintWindow".into());
                    };
                    if new_height > deadline_height {
                        return Err("RESHARE_COMPLAINT_WINDOW_EXPIRED".into());
                    }
                    let expected_receiver = session
                        .target_members
                        .get(receiver_id)
                        .ok_or("UNKNOWN_RESHARE_RECEIVER")?;
                    if staged.maps.l2_signers.get(&tx.sender).is_none_or(|r| !r.active)
                        || staged.maps.accounts.get(&tx.sender).is_none_or(|a| {
                            !a.is_l2_signer || a.signer_bond() < MIN_L2_SIGNER_BOND_UQTN
                        })
                    {
                        return Err("ineligible reshare receiver".into());
                    }
                    if *expected_receiver != tx.sender {
                        return Err("UNAUTHORIZED_COMPLAINANT: sender does not own receiver_id".into());
                    }
                    if !session.qualified_dealers.contains(dealer_id) {
                        return Err("DEALER_NOT_QUALIFIED".into());
                    }
                    if session
                        .complaints
                        .iter()
                        .any(|c| c.dealer_id == *dealer_id && c.receiver_id == *receiver_id)
                    {
                        return Err("DUPLICATE_RESHARE_COMPLAINT".into());
                    }
                }
                SystemPrimitivePayload::RespondReshareComplaint {
                    rotation_id: rid,
                    key_slot,
                    target_epoch,
                    receiver_id,
                    kem_seed_m,
                    ciphertext_bytes,
                } => {
                    let state = staged.maps.committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                    let session = state
                        .pending_reshare
                        .as_ref()
                        .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                    if session.rotation_id != Some(*rid) {
                        return Err("RESHARE_ROTATION_MISMATCH".into());
                    }
                    if session.target_epoch != *target_epoch {
                        return Err("RESHARE_EPOCH_MISMATCH".into());
                    }
                    if !matches!(session.phase, CommitteeEpochPhase::ComplaintWindow { .. }) {
                        return Err("RESHARE_WRONG_PHASE: expected ComplaintWindow".into());
                    }
                    let dealer_id = state
                        .members
                        .iter()
                        .find_map(|(&id, &acct)| (acct == tx.sender).then_some(id))
                        .ok_or("UNAUTHORIZED_DEALER_RESPONSE: sender not in old committee")?;
                    let complaint = session
                        .complaints
                        .iter()
                        .find(|c| {
                            c.dealer_id == dealer_id
                                && c.receiver_id == *receiver_id
                                && !c.resolved
                        })
                        .ok_or("NO_OPEN_COMPLAINT_FOR_DEALER_AND_RECEIVER")?;
                    if new_height > complaint.response_deadline_height {
                        return Err("COMPLAINT_RESPONSE_DEADLINE_EXPIRED".into());
                    }
                    let dealing = session
                        .dealings
                        .get(&dealer_id)
                        .ok_or("DEALING_MISSING_FOR_COMPLAINT")?;
                    let committed_d = dealing
                        .subshare_commitments
                        .get(receiver_id)
                        .ok_or("MISSING_SUBSHARE_COMMITMENT")?;
                    let committed_ct = dealing
                        .ciphertext_digests
                        .get(receiver_id)
                        .ok_or("MISSING_CIPHERTEXT_DIGEST")?;
                    let receiver_acct = session
                        .target_members
                        .get(receiver_id)
                        .ok_or("MISSING_RECEIVER_ACCOUNT")?;
                    let receiver_reg = staged.maps.l2_signers
                        .get(receiver_acct)
                        .ok_or("RECEIVER_L2_REGISTRATION_MISSING")?;
                    // Deterministically replay FIPS 203 ML-KEM-768.Encaps_internal + AEAD + Poseidon2.
                    let replay_valid = verifier.replay_kem_complaint(
                        rid,
                        *key_slot,
                        session.target_epoch,
                        dealer_id,
                        *receiver_id,
                        committed_d,
                        committed_ct,
                        session
                            .transport_keys
                            .get(receiver_id)
                            .unwrap_or(&receiver_reg.kem_ek),
                        kem_seed_m,
                        ciphertext_bytes,
                    )?;
                    verified_complaint_replay = Some(replay_valid);
                }
                SystemPrimitivePayload::AdvanceResharePhase {
                    rotation_id: rid,
                    key_slot,
                } => {
                    let state = staged.maps.committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                    let session = state
                        .pending_reshare
                        .as_ref()
                        .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                    if session.rotation_id != Some(*rid) {
                        return Err("RESHARE_ROTATION_MISMATCH".into());
                    }
                    let transition_due = match session.phase {
                        CommitteeEpochPhase::Dealing { deadline_height }
                        | CommitteeEpochPhase::Accumulating { deadline_height }
                        | CommitteeEpochPhase::SelfTest { deadline_height } => {
                            new_height > deadline_height
                        }
                        CommitteeEpochPhase::ComplaintWindow { deadline_height } => {
                            let overdue_complaint = session.complaints.iter().any(|c| {
                                !c.resolved && new_height > c.response_deadline_height
                            });
                            let window_closed_clean = new_height > deadline_height
                                && session.complaints.iter().all(|c| c.resolved);
                            overdue_complaint || window_closed_clean
                        }
                    };
                    if !transition_due {
                        return Err("RESHARE_PHASE_NOT_DUE: deadline has not elapsed yet".into());
                    }
                }
                SystemPrimitivePayload::CommitResharedEpoch {
                    rotation_id: rid,
                    key_slot,
                    target_epoch,
                    receiver_id,
                    new_share_commitment,
                    acc_proof,
                } => {
                    let state = staged.maps.committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                    let session = state
                        .pending_reshare
                        .as_ref()
                        .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                    if session.rotation_id != Some(*rid) {
                        return Err("RESHARE_ROTATION_MISMATCH".into());
                    }
                    if session.target_epoch != *target_epoch {
                        return Err("RESHARE_EPOCH_MISMATCH".into());
                    }
                    let CommitteeEpochPhase::Accumulating { deadline_height } = session.phase
                    else {
                        return Err("RESHARE_WRONG_PHASE: expected Accumulating".into());
                    };
                    if new_height > deadline_height {
                        return Err("RESHARE_ACCUMULATE_DEADLINE_EXPIRED".into());
                    }
                    let expected_receiver = session
                        .target_members
                        .get(receiver_id)
                        .ok_or("UNKNOWN_RESHARE_RECEIVER")?;
                    if staged.maps.l2_signers.get(&tx.sender).is_none_or(|r| !r.active)
                        || staged.maps.accounts.get(&tx.sender).is_none_or(|a| {
                            !a.is_l2_signer || a.signer_bond() < MIN_L2_SIGNER_BOND_UQTN
                        })
                    {
                        return Err("ineligible reshare receiver".into());
                    }
                    if *expected_receiver != tx.sender {
                        return Err("UNAUTHORIZED_ACCUMULATOR: sender does not own receiver_id".into());
                    }
                    if session.new_share_commitments.contains_key(receiver_id) {
                        return Err("DUPLICATE_RESHARE_COMMITMENT".into());
                    }
                    let mut qualified_d = BTreeMap::new();
                    for &d_id in &session.qualified_dealers {
                        let d_rec = session
                            .dealings
                            .get(&d_id)
                            .ok_or("MISSING_QUALIFIED_DEALING")?;
                        let d_val = d_rec
                            .subshare_commitments
                            .get(receiver_id)
                            .ok_or("MISSING_QUALIFIED_SUBSHARE")?;
                        qualified_d.insert(d_id, **d_val);
                    }
                    let target_regs = member_registrations_raw(
                        session.target_members.values(),
                        &staged.maps.l2_signers,
                    );
                    verifier.verify_accumulate_proof(
                        rid,
                        *key_slot,
                        session.target_epoch,
                        session.target_threshold,
                        &session.target_members,
                        &target_regs,
                        *receiver_id,
                        &qualified_d,
                        new_share_commitment,
                        &state.public_key_bytes,
                        acc_proof,
                    )?;
                }
                SystemPrimitivePayload::ActivateResharedEpoch {
                    rotation_id: rid,
                    key_slot,
                    target_epoch,
                    test_msg_sig,
                } => {
                    let state = staged.maps.committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                    if *key_slot == ThresholdKeySlot::VetKd && staged.maps.masters.values().any(|m|
                        !matches!(m.status,crate::pq_vetkd::lifecycle::MasterLifecycleStatus::Retired { .. })
                            && m.activated_epoch != state.epoch) {
                        return Err("VETKD_PREVIOUS_HANDOVER_INCOMPLETE".into());
                    }
                    let session = state
                        .pending_reshare
                        .as_ref()
                        .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                    if session.rotation_id != Some(*rid) {
                        return Err("RESHARE_ROTATION_MISMATCH".into());
                    }
                    if session.target_epoch != *target_epoch {
                        return Err("RESHARE_EPOCH_MISMATCH".into());
                    }
                    let CommitteeEpochPhase::SelfTest { deadline_height } = session.phase else {
                        return Err("RESHARE_WRONG_PHASE: expected SelfTest".into());
                    };
                    if new_height > deadline_height {
                        return Err("RESHARE_SELFTEST_DEADLINE_EXPIRED".into());
                    }
                    for account in session.target_members.values() {
                        if staged.maps.l2_signers.get(account).is_none_or(|r| !r.active)
                            || staged.maps.accounts
                                .get(account)
                                .is_none_or(|a| a.signer_bond() < MIN_L2_SIGNER_BOND_UQTN)
                        {
                            return Err("candidate ineligible at activation".into());
                        }
                    }
                    if *key_slot == ThresholdKeySlot::VetKd
                        && (simplex || !state.pairwise_seed_commitments.is_empty())
                    {
                        let next =
                            crate::threshold::candidate(state, session.rotation_id, new_height)?;
                        crate::threshold::pair_version_root(&next)?;
                    }
                    let committee_regs = member_registrations_raw(
                        state.members.values().chain(session.target_members.values()),
                        &staged.maps.l2_signers,
                    );
                    if staged.accounting.signed_genesis {
                        crate::threshold::TestTarget::check_pass(
                            &self.chain_id,
                            &staged.accounting,
                            state,
                            &committee_regs,
                            new_height,
                            test_msg_sig,
                        )?;
                    } else {
                        verifier.verify_selftest_signature(
                            *key_slot,
                            session.target_epoch,
                            session.target_threshold,
                            &session.target_members,
                            &committee_regs,
                            &state.public_key_bytes,
                            &session.test_message_digest,
                            test_msg_sig,
                        )?;
                    }
                }
                SystemPrimitivePayload::SubmitSigningFraudProof {
                    key_slot,
                    bundle_id,
                    slot_idx,
                    culprit_account,
                    evidence,
                } => {
                    if culprit_account.is_system_reserved() {
                        return Err(
                            "ACCOUNT_ID_SYSTEM_RESERVED: cannot slash a system pool account".into(),
                        );
                    }
                    let key = fraud_proof_replay_key(
                        *key_slot,
                        *bundle_id,
                        *slot_idx,
                        *culprit_account,
                        evidence,
                    )?;
                    if staged.maps.processed_fraud_proofs.contains(&key) {
                        return Err("DUPLICATE_FRAUD_PROOF: already processed".into());
                    }
                    verified_fraud_proof_key = Some(key);
                    let acct = staged.maps.accounts
                        .get(culprit_account)
                        .ok_or("culprit account missing")?;
                    if staged.maps.rewards.g0.is_some() {
                        let proof: crate::committee::SigningFraudEvidence =
                            cbor2::from_slice(evidence).map_err(|_| "invalid fraud evidence")?;
                        is_l1_equivocation = matches!(
                            proof,
                            crate::committee::SigningFraudEvidence::L1ConsensusEquivocation { .. }
                        );
                    }
                    let (_, slashable) = acct.slashable(!is_l1_equivocation)?;
                    if slashable == 0 {
                        return Err("NO_SLASHABLE_STAKE: culprit has zero bonded/unbonding stake".into());
                    }
                    let committee_state = staged.maps.committee_epochs.get(key_slot);
                    let lookup_fn = |a: &AccountId| staged.maps.l2_signers.get(a);
                    if let Some(reg) = staged.maps.l2_signers.get(culprit_account) {
                        verify_signing_fraud_evidence_full(
                            *key_slot,
                            *bundle_id,
                            *slot_idx,
                            Some(*culprit_account),
                            &reg.auth_pk,
                            committee_state,
                            Some(&lookup_fn),
                            evidence,
                        )?;
                    } else {
                        // L1-only validators without an L2 signer registration can still be
                        // slashed for attributable ML-DSA-65 evidence under any active ML-DSA-65
                        // credential bound to `culprit_account`.
                        let mut verified_any = false;
                        let mut last_err = "UNKNOWN_L2_SIGNER: culprit is not registered".to_string();
                        for cred in acct.credentials.values() {
                            if cred.alg == CosePasskeyAlg::MlDsa65PostQuantum {
                                if let Ok(pk_arr) =
                                    <[u8; PK_BYTES]>::try_from(cred.public_key_bytes.as_ref())
                                {
                                    match verify_signing_fraud_evidence_full(
                                        *key_slot,
                                        *bundle_id,
                                        *slot_idx,
                                        Some(*culprit_account),
                                        &pk_arr,
                                        committee_state,
                                        Some(&lookup_fn),
                                        evidence,
                                    ) {
                                        Ok(()) => {
                                            verified_any = true;
                                            break;
                                        }
                                        Err(e) => last_err = e,
                                    }
                                }
                            }
                        }
                        if !verified_any {
                            return Err(last_err);
                        }
                    }
                }
                SystemPrimitivePayload::OpenSigningDispute {
                    key_slot,
                    bundle_id,
                    slot_idx,
                    signer_set,
                    tbs_der,
                    w1_encoded,
                    nonce_commitments,
                    signed_bundles,
                } => {
                    if matches!(key_slot, ThresholdKeySlot::VetKd) {
                        return Err(
                            "SIGNING_DISPUTE_REJECTED: SignDisputeAir applies only to ML-DSA-65 slots"
                                .into(),
                        );
                    }
                    let state = staged.maps.committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_NOT_INITIALIZED: unknown key_slot")?;
                    if state
                        .active_signing_disputes
                        .contains_key(&(*bundle_id, *slot_idx))
                    {
                        return Err("SIGNING_DISPUTE_EXISTS: dispute already open for slot".into());
                    }
                    validate_signer_set(signer_set, state.threshold)?;
                    if nonce_commitments.len() != signer_set.len()
                        || signed_bundles.len() != signer_set.len()
                    {
                        return Err(
                            "SIGNING_DISPUTE_REJECTED: nonce_commitments/signed_bundles size mismatch"
                                .into(),
                        );
                    }
                    let pk_arr: [u8; PK_BYTES] = state
                        .public_key_bytes
                        .as_ref()
                        .try_into()
                        .map_err(|_| "INVALID_COMMITTEE_PK: expected 1,952 B ML-DSA-65 PK")?;
                    let w1_arr: [u8; W1_BYTES] = w1_encoded
                        .as_ref()
                        .try_into()
                        .map_err(|_| "SIGNING_DISPUTE_REJECTED: w1_encoded must be 768 bytes")?;
                    let signed_w1_digest = slot_w1_digest(&w1_arr);
                    let expected_manifest_digest = slot_nonce_manifest_digest(
                        *bundle_id,
                        *slot_idx,
                        &w1_arr,
                        nonce_commitments,
                    );
                    let expected_signers: BTreeSet<NodeId> = signer_set.iter().copied().collect();
                    let mut seen = BTreeSet::new();
                    let mut z_sum = [Poly::ZERO; L];
                    let mut submitted_masked_z: BTreeMap<NodeId, [WirePoly; L]> = BTreeMap::new();
                    let mut snap_share_comms: BTreeMap<NodeId, ByteArray<32>> = BTreeMap::new();
                    let mut snap_signer_accounts: BTreeMap<NodeId, AccountId> = BTreeMap::new();
                    let mut snap_signer_auth_pks: BTreeMap<NodeId, ByteArray<PK_BYTES>> =
                        BTreeMap::new();
                    for &id in signer_set {
                        let Some(acct) = state.members.get(&id) else {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: NodeId {} not in active committee",
                                id
                            ));
                        };
                        let Some(reg) = staged.maps.l2_signers.get(acct) else {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: NodeId {} missing L2 registration",
                                id
                            ));
                        };
                        if !reg.active {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: NodeId {} is already inactive/slashed",
                                id
                            ));
                        }
                        let Some(&sh_com) = state.share_commitments.get(&id) else {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: missing share commitment for NodeId {}",
                                id
                            ));
                        };
                        if !nonce_commitments.contains_key(&id) {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: missing nonce commitment for NodeId {}",
                                id
                            ));
                        }
                        snap_share_comms.insert(id, sh_com);
                        snap_signer_accounts.insert(id, *acct);
                        snap_signer_auth_pks.insert(id, reg.auth_pk);
                    }
                    for wb in signed_bundles {
                        if !expected_signers.contains(&wb.node_id) || !seen.insert(wb.node_id) {
                            return Err(
                                "SIGNING_DISPUTE_REJECTED: unexpected or duplicate signed bundle"
                                    .into(),
                            );
                        }
                        let acct = state.members[&wb.node_id];
                        let reg = &staged.maps.l2_signers[&acct];
                        wb.verify_signature(
                            wb.node_id,
                            *bundle_id,
                            signer_set,
                            tbs_der,
                            &reg.auth_pk,
                        )?;
                        let sidx = *slot_idx as usize;
                        if sidx >= wb.masked_z_shares.len() {
                            return Err("SIGNING_DISPUTE_REJECTED: slot_idx out of bounds".into());
                        }
                        // Every signer in the quorum must agree on `w1`, its own `Y_i^(b,s)`, AND
                        // the full offline nonce-commitment manifest digest (locking every peer's
                        // `Y_j^(b,s)` to the offline preprocessing transcript so neither an accuser
                        // can frame an honest signer nor a malicious signer can forge `Y_i*` online).
                        if wb.slots_w1_digest.get(sidx).map(|d| **d) != Some(signed_w1_digest) {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: w1_encoded is not the commitment signed by NodeId {}",
                                wb.node_id
                            ));
                        }
                        if wb.slots_nonce_commitment.get(sidx) != nonce_commitments.get(&wb.node_id)
                        {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: nonce commitment for NodeId {} is not the one it signed",
                                wb.node_id
                            ));
                        }
                        if wb.slots_nonce_manifest_digest.get(sidx).map(|d| **d)
                            != Some(expected_manifest_digest)
                        {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: offline nonce manifest for NodeId {} does not match quorum commitments",
                                wb.node_id
                            ));
                        }
                        let slot_wire = &wb.masked_z_shares[sidx];
                        for j in 0..L {
                            let p = slot_wire[j].try_to_poly()?;
                            z_sum[j] = z_sum[j].add(&p);
                        }
                        submitted_masked_z.insert(wb.node_id, slot_wire.clone());
                    }
                    // The reference protocol uses public-key agreement as a dispute
                    // filter. It provides no evidence against an individual signer.
                    let (rho, t1) = pk_decode(&pk_arr);
                    let a_hat = expand_a(&rho);
                    let tr = compute_tr(&pk_arr);
                    let mu = compute_mu(&tr, tbs_der, b"");
                    let c_tilde = compute_c_tilde(&mu, &w1_arr);
                    let c_poly = sample_in_ball(&c_tilde);
                    let az = mat_vec_mul(&a_hat, &z_sum);
                    let t1_shifted: [Poly; K] = core::array::from_fn(|k| {
                        Poly(core::array::from_fn(|n| {
                            mod_q((t1[k].0[n] as i64) << MLDSA_D)
                        }))
                    });
                    let w_prime: [Poly; K] = core::array::from_fn(|k| {
                        let ct = poly_mul(&c_poly, &t1_shifted[k]);
                        az[k].sub(&ct)
                    });
                    let r1 = high_bits_vec(&w_prime);
                    let expected_w1 = w1_decode(&w1_arr);
                    let adjacent = high_bits_adjacent_count(&r1, &expected_w1);
                    if adjacent >= HIGH_BITS_ADJACENT_MIN_COEFFS {
                        return Err(format!(
                            "SIGNING_DISPUTE_REJECTED: HighBits adjacent matches {}/1536 within honest envelope",
                            adjacent
                        ));
                    }
                    let c_tilde_arr: [u8; CTILDE_BYTES] = c_tilde;
                    verified_open_dispute = Some(SigningDisputeSession {
                        bundle_id: *bundle_id,
                        slot_idx: *slot_idx,
                        epoch: state.epoch,
                        signer_set: signer_set.clone(),
                        opened_height: new_height,
                        deadline_height: new_height.saturating_add(SIGNING_DISPUTE_WINDOW_BLOCKS),
                        challenge_c_tilde: ByteArray::new(c_tilde_arr),
                        share_commitments: snap_share_comms,
                        nonce_commitments: nonce_commitments.clone(),
                        submitted_masked_z,
                        exonerated: BTreeSet::new(),
                        submitted_openings: BTreeMap::new(),
                        signer_accounts: snap_signer_accounts,
                        signer_auth_pks: snap_signer_auth_pks,
                    });
                }
                SystemPrimitivePayload::RespondSigningDispute {
                    key_slot,
                    bundle_id,
                    slot_idx,
                    node_id,
                    pairwise_opening,
                    sign_dispute_proof,
                } => {
                    let state = staged.maps.committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_NOT_INITIALIZED: unknown key_slot")?;
                    let dispute = state
                        .active_signing_disputes
                        .get(&(*bundle_id, *slot_idx))
                        .ok_or("NO_ACTIVE_SIGNING_DISPUTE")?;
                    if new_height > dispute.deadline_height {
                        return Err("SIGNING_DISPUTE_DEADLINE_PASSED".into());
                    }
                    if !dispute.signer_set.contains(node_id) {
                        return Err("NOT_A_DISPUTE_SIGNER".into());
                    }
                    if dispute.exonerated.contains(node_id) {
                        return Err("ALREADY_EXONERATED".into());
                    }
                    // The account that held `node_id` when the dispute opened (the committee may
                    // have rotated since).
                    let expected_acct = dispute
                        .signer_account(*node_id, &state.members)
                        .ok_or("SIGNER_NOT_IN_COMMITTEE")?;
                    if expected_acct != tx.sender {
                        return Err("SENDER_NOT_SIGNER_ACCOUNT".into());
                    }
                    let auth_pk = dispute
                        .signer_auth_pk(*node_id, staged.maps.l2_signers.get(&expected_acct))
                        .ok_or("UNKNOWN_L2_SIGNER")?;
                    pairwise_opening.verify_signature(
                        *node_id,
                        *bundle_id,
                        *slot_idx,
                        &dispute.signer_set,
                        &auth_pk,
                    )?;
                    let mask_z = pairwise_opening.sum_mask_z()?;
                    let wire_mz = dispute
                        .submitted_masked_z
                        .get(node_id)
                        .ok_or("MISSING_SUBMITTED_MASKED_Z")?;
                    let mut masked_z = [Poly::ZERO; L];
                    for j in 0..L {
                        masked_z[j] = wire_mz[j].try_to_poly()?;
                    }
                    let lambdas = lagrange_coefficients(&dispute.signer_set);
                    let inv_lam = inv_mod_q(lambdas[node_id]);
                    let v_pub: [Poly; L] = core::array::from_fn(|j| {
                        masked_z[j].sub(&mask_z[j]).scale(inv_lam)
                    });
                    let c_poly = sample_in_ball(&dispute.challenge_c_tilde);
                    let share_com = dispute
                        .share_commitments
                        .get(node_id)
                        .ok_or("MISSING_SHARE_COMMITMENT")?;
                    let nonce_com = dispute
                        .nonce_commitments
                        .get(node_id)
                        .ok_or("MISSING_NONCE_COMMITMENT")?;
                    verify_sign_dispute_proof(
                        *key_slot,
                        dispute.epoch,
                        *bundle_id,
                        *node_id,
                        *slot_idx,
                        &c_poly,
                        &v_pub,
                        share_com,
                        nonce_com,
                        sign_dispute_proof,
                    )?;
                }
                SystemPrimitivePayload::FinalizeSigningDispute {
                    key_slot,
                    bundle_id,
                    slot_idx,
                } => {
                    let state = staged.maps.committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_NOT_INITIALIZED: unknown key_slot")?;
                    let dispute = state
                        .active_signing_disputes
                        .get(&(*bundle_id, *slot_idx))
                        .ok_or("NO_ACTIVE_SIGNING_DISPUTE")?;
                    // Responses are accepted up to and including `deadline_height`, so the
                    // dispute can only be finalized strictly after it (or once all are exonerated).
                    if new_height <= dispute.deadline_height
                        && dispute.exonerated.len() < dispute.signer_set.len()
                    {
                        return Err("SIGNING_DISPUTE_STILL_OPEN".into());
                    }
                }
                SystemPrimitivePayload::SubmitBeaconSeed {
                    beacon_round,
                    ciphertext,
                } => {
                    let round_count = staged.maps.beacon_buffer
                        .iter()
                        .filter(|((r, _), _)| *r == *beacon_round)
                        .count();
                    self.validate_beacon_seed_commitment_on(
                        &staged.maps.accounts,
                        staged.next_beacon.as_deref().unwrap_or(&self.beacon_l1_validators),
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
                    if staged.maps.beacon_entries.contains_key(&tsa_key) {
                        return Err("TSA_DIGEST_ALREADY_ANCHORED".into());
                    }
                }
                SystemPrimitivePayload::ReplenishVetKdPerturbationPool {
                    epoch,
                    new_capacity,
                    new_share_commitments,
                    votes,
                } => {
                    let state = staged.maps.committee_epochs
                        .get(&ThresholdKeySlot::VetKd)
                        .ok_or("VETKD_COMMITTEE_NOT_INITIALIZED")?;
                    if *epoch == 0 || *epoch != state.epoch {
                        return Err(format!(
                            "VETKD_POOL_REPLENISH_EPOCH_MISMATCH: got {}, active {}",
                            epoch, state.epoch
                        ));
                    }
                    let cur_cap = staged.accounting.vetkd_epoch_pool_capacity(*epoch);
                    if *new_capacity <= cur_cap || *new_capacity > crate::threshold::MASTER_LIMIT {
                        return Err(format!(
                            "VETKD_POOL_REPLENISH_INVALID_CAPACITY: new={} current={}",
                            new_capacity, cur_cap
                        ));
                    }
                    if !new_share_commitments.keys().eq(state.members.keys())
                        || new_share_commitments
                            .values()
                            .any(|c| qtn_zk::poseidon::bytes_to_digest(c).is_err())
                    {
                        return Err("VETKD_POOL_REPLENISH_INVALID_COMMITMENTS".into());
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
                    let msg = qtn_zk::threshold::hash(
                        "ReplenishVetKdPool",
                        &(&self.chain_id, *epoch, *new_capacity, new_share_commitments),
                    )?;
                    r.check("ReplenishVetKdPool", msg, votes, None, false)?;
                }
                SystemPrimitivePayload::ChallengeDeliveredVetKd { delivery_anchor } => {
                    let rec = staged.history
                        .get(delivery_anchor)
                        .filter(|r| new_height <= r.until)
                        .ok_or("UNKNOWN_OR_EXPIRED_VETKD_DELIVERY_ANCHOR")?;
                    let EvidenceRecord::VetKdDelivery {
                        requester,
                        debited_account,
                        public_tpk_verified,
                        challenge_until_height,
                        response_deadline_height,
                        resolved,
                        ..
                    } = &rec.body
                    else {
                        return Err("INVALID_VETKD_DELIVERY_ANCHOR_TYPE".into());
                    };
                    if *public_tpk_verified {
                        return Err("VETKD_DELIVERY_ALREADY_VERIFIED_ON_CHAIN".into());
                    }
                    if *resolved || *response_deadline_height > 0 {
                        return Err("VETKD_DELIVERY_CHALLENGE_ALREADY_OPEN_OR_RESOLVED".into());
                    }
                    if new_height > *challenge_until_height {
                        return Err("VETKD_DELIVERY_CHALLENGE_WINDOW_CLOSED".into());
                    }
                    let payer_acct = debited_account.unwrap_or(*requester);
                    if tx.sender != *requester && tx.sender != payer_acct {
                        return Err("VETKD_DELIVERY_CHALLENGE_ONLY_REQUESTER".into());
                    }
                }
                SystemPrimitivePayload::SubmitVetKdDisputeProof {
                    delivery_anchor,
                    share_input,
                    contribution,
                } => {
                    let rec = staged.history
                        .get(delivery_anchor)
                        .filter(|r| new_height <= r.until)
                        .ok_or("UNKNOWN_OR_EXPIRED_VETKD_DELIVERY_ANCHOR")?;
                    let EvidenceRecord::VetKdDelivery {
                        derivation_anchor,
                        output_digests,
                        response_deadline_height,
                        proven_signers,
                        resolved,
                        ..
                    } = &rec.body
                    else {
                        return Err("INVALID_VETKD_DELIVERY_ANCHOR_TYPE".into());
                    };
                    if *resolved || *response_deadline_height == 0 {
                        return Err("VETKD_DELIVERY_CHALLENGE_NOT_OPEN".into());
                    }
                    if new_height > *response_deadline_height {
                        return Err("VETKD_DELIVERY_RESPONSE_WINDOW_EXPIRED".into());
                    }
                    if proven_signers.contains(&contribution.node) {
                        return Err("VETKD_SIGNER_ALREADY_PROVEN".into());
                    }
                    verified_vetkd_challenge_verdict =
                        crate::threshold_history::evaluate_vetkd_challenge_proof(
                            &self.chain_id,
                            new_height,
                            &staged.history,
                            *derivation_anchor,
                            output_digests.get(&contribution.node),
                            share_input,
                            contribution,
                        )?;
                }
                SystemPrimitivePayload::FinalizeVetKdChallenge {
                    delivery_anchor,
                    refund_proof,
                } => {
                    let rec = staged.history
                        .get(delivery_anchor)
                        .filter(|r| new_height <= r.until)
                        .ok_or("UNKNOWN_OR_EXPIRED_VETKD_DELIVERY_ANCHOR")?;
                    let EvidenceRecord::VetKdDelivery {
                        derivation_anchor,
                        aggregate_digest,
                        response_deadline_height,
                        resolved,
                        ..
                    } = &rec.body
                    else {
                        return Err("INVALID_VETKD_DELIVERY_ANCHOR_TYPE".into());
                    };
                    if *resolved || *response_deadline_height == 0 {
                        return Err("VETKD_DELIVERY_CHALLENGE_NOT_OPEN".into());
                    }
                    if new_height <= *response_deadline_height {
                        return Err("VETKD_DELIVERY_RESPONSE_WINDOW_STILL_OPEN".into());
                    }
                    if let Some(rp) = refund_proof {
                        crate::threshold_history::verify_vetkd_invalid_delivery_refund_proof(
                            &self.chain_id,
                            new_height,
                            &staged.history,
                            *derivation_anchor,
                            *aggregate_digest,
                            &self.vetkd_mpk,
                            &rp.share_input,
                            &rp.delivered_aggregate,
                            &rp.tsk_cbor,
                        )?;
                        verified_vetkd_refund_due = true;
                    }
                }
            }

            // Preserve the per-domain quorum errors above, then check the entire list,
            // including any surplus attestations, before committing the transaction.
            if let SystemPrimitivePayload::DeriveVetKdIdentityKey { dacme_attestations, .. }
            | SystemPrimitivePayload::RequestThresholdX509Cert { dacme_attestations, .. }
            | SystemPrimitivePayload::RegisterMtcCert { dacme_attestations, .. } = &tx.payload
            {
                Self::validate_dacme_witnesses(dacme, dacme_attestations)?;
            }

            // Pure BME one-hop `Gas` debit (`received_gas` is always spent before `minted_gas`;
            // `BurnQtnForGas` auto-mints its 1 Gas tx fee inline if `sender.total_gas() == 0`
            // so funded `QTN` accounts can never soft-lock).
            if let SystemPrimitivePayload::BurnQtnForGas {
                recipient,
                gas_amount,
                max_burn_uqtn,
            } = &tx.payload
            {
                let sender_total_gas = staged.maps.accounts[&tx.sender].total_gas();
                let sender_liquid = staged.maps.accounts[&tx.sender].liquid_uqtn;
                let fee_auto_mint = if sender_total_gas >= gas_cost { 0 } else { gas_cost };
                let total_minted = gas_amount
                    .checked_add(fee_auto_mint)
                    .ok_or("gas mint amount overflow")?;
                let new_win_minted = staged.gas_rate
                    .window_gas_minted
                    .checked_add(total_minted)
                    .ok_or("window gas mint overflow")?;
                if new_win_minted > staged.gas_rate.max_mint_per_window() {
                    return Err(format!(
                        "GAS_WINDOW_MINT_CAP_EXCEEDED: requested {} Gas (incl. {} auto-fee), remaining window capacity {} Gas",
                        total_minted,
                        fee_auto_mint,
                        staged.gas_rate.remaining_mint_capacity()
                    ));
                }
                let burn_uqtn = staged.gas_rate.quote_burn_uqtn(total_minted)?;
                if burn_uqtn > *max_burn_uqtn {
                    return Err(format!(
                        "GAS_SLIPPAGE_EXCEEDED: required {} uQTN > max_burn_uqtn {} uQTN (rate {} uQTN/Gas)",
                        burn_uqtn, max_burn_uqtn, active_rate
                    ));
                }
                if sender_liquid < burn_uqtn {
                    return Err(format!(
                        "INSUFFICIENT_LIQUID_QTN: need {} uQTN to mint {} Gas (rate {} uQTN/Gas), have {}",
                        burn_uqtn, total_minted, active_rate, sender_liquid
                    ));
                }
                let new_win_consumed = staged.gas_rate
                    .window_gas_consumed
                    .checked_add(gas_cost)
                    .ok_or("window gas consumed overflow")?;
                let new_total_gas = staged.total_gas_supply
                    .checked_add(total_minted)
                    .and_then(|s| s.checked_sub(gas_cost))
                    .ok_or("total gas supply arithmetic error")?;
                let new_block_minted = staged.amounts.gas_minted
                    .checked_add(total_minted)
                    .ok_or("block gas minted overflow")?;
                let new_block_burn = staged.amounts.gas_mint_burned_uqtn
                    .checked_add(burn_uqtn)
                    .ok_or("block gas burn overflow")?;

                let sender_acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                sender_acct.liquid_uqtn -= burn_uqtn;
                if fee_auto_mint == 0 {
                    sender_acct.consume_gas(gas_cost)?;
                }
                sender_acct.tx_nonce += 1;
                let recip_acct = staged.maps.accounts.get_mut(recipient).unwrap();
                let new_recip_minted = recip_acct
                    .minted_gas
                    .checked_add(*gas_amount)
                    .ok_or("recipient minted_gas overflow")?;
                new_recip_minted
                    .checked_add(recip_acct.received_gas)
                    .ok_or("recipient total gas overflow")?;
                recip_acct.minted_gas = new_recip_minted;

                staged.gas_rate.window_gas_minted = new_win_minted;
                staged.gas_rate.window_gas_consumed = new_win_consumed;
                staged.total_gas_supply = new_total_gas;
                staged.amounts.gas_minted = new_block_minted;
                staged.amounts.gas_consumed = next_block_gas;
                staged.amounts.gas_mint_burned_uqtn = new_block_burn;
            } else {
                let acct = staged.maps.accounts.get_mut(&payer).unwrap();
                let extra_qtn_debit = match &tx.payload {
                    SystemPrimitivePayload::TransferQtn { amount_uqtn, .. }
                    | SystemPrimitivePayload::BondL2SignerStake { amount_uqtn }
                    | SystemPrimitivePayload::BondStake { amount_uqtn }
                    | SystemPrimitivePayload::DelegateStake { amount_uqtn, .. } => *amount_uqtn,
                    SystemPrimitivePayload::RegisterAccount {
                        initial_bond_uqtn,
                        initial_liquid_uqtn,
                        ..
                    } => initial_bond_uqtn
                        .checked_add(*initial_liquid_uqtn)
                        .ok_or("funding overflow")?,
                    _ => 0,
                };
                if acct.total_gas() < gas_cost {
                    return Err(format!(
                        "INSUFFICIENT_GAS: need {} Gas, have {} Gas (burn QTN via BurnQtnForGas first; current rate {} uQTN/Gas)",
                        gas_cost, acct.total_gas(), active_rate
                    ));
                }
                if acct.liquid_uqtn < extra_qtn_debit {
                    return Err(format!(
                        "INSUFFICIENT_LIQUID_QTN: need {} uQTN, have {}",
                        extra_qtn_debit, acct.liquid_uqtn
                    ));
                }
                staged.gas_rate.window_gas_consumed = staged.gas_rate
                    .window_gas_consumed
                    .checked_add(gas_cost)
                    .ok_or("window gas consumed overflow")?;
                staged.total_gas_supply = staged.total_gas_supply
                    .checked_sub(gas_cost)
                    .ok_or("total gas supply underflow")?;
                acct.consume_gas(gas_cost)?;
                staged.amounts.gas_consumed = next_block_gas;
                acct.tx_nonce += 1;
                if payer != tx.sender {
                    tx_dirty.accounts.insert(payer);
                    staged.maps.accounts.get_mut(&tx.sender).unwrap().tx_nonce += 1;
                }
            }

            // Accounts whose credentials must satisfy the invariants after this transaction.
            let touched_accounts = match &tx.payload {
                SystemPrimitivePayload::ExecuteAccountRecovery { recovery_target, .. } => {
                    vec![tx.sender, *recovery_target]
                }
                SystemPrimitivePayload::RegisterAccount { new_account_id, .. } => {
                    vec![tx.sender, *new_account_id]
                }
                _ => vec![tx.sender],
            };

            tx_dirty.accounts.insert(tx.sender);
            // Apply state transition onto staged snapshot
            match tx.payload {
                SystemPrimitivePayload::Qvsp { .. } => {
                    let mut plan = qvsp_plan.ok_or("missing QVSP plan")?;
                    let changes = plan.take_protocol();
                    if let Some(target) = changes.target_gas {
                        staged.gas_rate.target_gas_per_window = target;
                    }
                    if let Some(d) = changes.dacme {
                        staged.next_dacme = Some(Arc::new(d));
                    }
                    if let Some(v) = changes.beacon {
                        staged.next_beacon = Some(Arc::new(v));
                    }
                    if let Some(n) = changes.window {
                        staged.next_window = n;
                    }
                    // A NoWithVeto forfeiture spends previously escrowed Gas,
                    // never a second charge to the person closing the proposal.
                    let burned = plan.burned();
                    if burned != 0 {
                        staged.amounts.gas_consumed = staged.amounts.gas_consumed
                            .checked_add(burned)
                            .filter(|n| *n <= MAX_BLOCK_GAS)
                            .ok_or("BLOCK_GAS_LIMIT_EXCEEDED: forfeiture")?;
                        staged.total_gas_supply = staged.total_gas_supply
                            .checked_sub(burned)
                            .ok_or("governance burn underflow")?;
                        staged.gas_rate.window_gas_consumed = staged.gas_rate
                            .window_gas_consumed
                            .checked_add(burned)
                            .ok_or("window gas overflow")?;
                    }
                    plan.settle(
                        &mut staged.maps.accounts,
                        &mut tx_dirty.accounts,
                        &mut staged.maps.apps,
                        &mut staged.qvsp,
                    )?;
                }
                SystemPrimitivePayload::DeriveVetKdByKey { .. } => return Err("unresolved vetKD input".into()),
                SystemPrimitivePayload::ReportThresholdFraud { .. } => {
                    let v = verified_verdict.ok_or("unverified evidence")?;
                    let event = Record::new(new_height, EvidenceRecord::Slash { event: v.id })?;
                    Self::slash_account_on_staged(
                        staged.maps.rewards.g0.as_deref_mut(),
                        &mut staged.maps.stake,
                        stake_time,
                        true,
                        &mut staged.maps.accounts,
                        &mut staged.maps.l2_signers,
                        self.insurance_pool_account,
                        v.culprit,
                        v.bps,
                        &mut staged.amounts.slashed_uqtn,
                        &mut staged.amounts.slash_burned_uqtn,
                    )?;
                    tx_dirty
                        .accounts
                        .extend([v.culprit, self.insurance_pool_account]);
                    tx_dirty.l2_signers.insert(v.culprit);
                    tx_dirty.threshold_history.insert(event.id);
                    staged.history.put(event);
                }
                SystemPrimitivePayload::AuthorizeThresholdFee { .. } => {
                    return Err("detached payer authorization".into())
                }
                SystemPrimitivePayload::RotateOrAddPasskey {
                    new_cred,
                    enable_pq_lock,
                } => {
                    let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                    // Pre-validated by `validate_credential_addition`: never an overwrite.
                    acct.credentials.insert(new_cred.cred_id.clone(), new_cred);
                    if enable_pq_lock {
                        acct.pq_lock = true;
                    }
                    acct.bump_credential_epoch()?;
                }
                SystemPrimitivePayload::RevokePasskey { cred_id } => {
                    let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                    acct.credentials.remove(&cred_id);
                    acct.bump_credential_epoch()?;
                }
                SystemPrimitivePayload::SetGuardianRecovery {
                    guardian_account,
                    guardian_policy_ref,
                } => {
                    let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                    acct.guardian_account = guardian_account;
                    acct.guardian_policy_ref = guardian_policy_ref;
                    if q4.is_some() {
                        acct.recovery_frozen_until_unix_ms = 0;
                        acct.bump_credential_epoch()?;
                    }
                }
                SystemPrimitivePayload::StageAccountRecovery { recovery } => {
                    tx_dirty.accounts.insert(recovery.target);
                    let target = staged.maps.accounts
                        .get_mut(&recovery.target)
                        .ok_or("unknown recovery target")?;
                    target.pending_recovery = Some(pending_recovery.ok_or("missing recovery plan")?);
                    target.recovery_frozen_until_unix_ms = 0;
                }
                SystemPrimitivePayload::VetoAccountRecovery { .. } => {
                    let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                    acct.pending_recovery = None;
                    acct.recovery_frozen_until_unix_ms = timestamp_unix_ms
                        .checked_add(crate::qvsp::RECOVERY_FREEZE_MS)
                        .ok_or("recovery freeze overflow")?;
                }
                SystemPrimitivePayload::ExecuteAccountRecovery {
                    recovery_target, ..
                } => {
                    tx_dirty.accounts.insert(recovery_target);
                    let target = staged.maps.accounts
                        .get_mut(&recovery_target)
                        .ok_or("unknown recovery target")?;
                    let pending = target.pending_recovery.take().ok_or("missing recovery")?;
                    target.credentials = pending
                        .proposed_credentials
                        .into_iter()
                        .map(|c| (c.cred_id.clone(), c))
                        .collect();
                    target.pq_lock |= pending.enable_pq_lock;
                    target.bump_credential_epoch()?;
                }
                SystemPrimitivePayload::RegisterAccount {
                    new_account_id,
                    initial_cred,
                    pq_lock,
                    initial_bond_uqtn,
                    initial_liquid_uqtn,
                    ..
                } => {
                    tx_dirty.accounts.insert(new_account_id);
                    let total_fund = initial_bond_uqtn + initial_liquid_uqtn;
                    staged.maps.accounts.get_mut(&tx.sender).unwrap().liquid_uqtn -= total_fund;
                    let mut credentials = BTreeMap::new();
                    credentials.insert(initial_cred.cred_id.clone(), initial_cred);
                    staged.maps.accounts.insert(
                        new_account_id,
                        PasskeyAccountState {
                            account_id: new_account_id,
                            credentials,
                            pq_lock,
                            key_epoch: 1,
                            tx_nonce: 0,
                            locked_bond_uqtn: if staged.maps.rewards.g0.is_some() { 0 } else { initial_bond_uqtn },
                            delegated_uqtn: 0,
                            unbonding_uqtn: 0,
                            unbond_unlock_height: 0,
                            liquid_uqtn: initial_liquid_uqtn,
                            minted_gas: 0,
                            received_gas: 0,
                            guardian_account: None,
                            guardian_policy_ref: None,
                            pending_recovery: None,
                            recovery_frozen_until_unix_ms: 0,
                            is_l2_signer: false,
                            randao_nonce: 0,
                            randao_commit: ByteArray::new([0u8; 32]),
                            unbond_unlock_unix_ms: 0,
                            stake_sheet: None,
                            locked_governance_gas: 0,
                            locked_storage_gas: 0,
                        },
                    );
                    if let Some(h) = staged.maps.rewards.g0.as_mut() {
                        let a = staged.maps.accounts.get_mut(&new_account_id).unwrap();
                        a.stake_sheet = Some(Box::default());
                        if initial_bond_uqtn != 0 {
                            h.bond(&mut staged.maps.stake, a, initial_bond_uqtn, false, stake_time)?;
                        }
                    }
                }
                SystemPrimitivePayload::TransferQtn { to, amount_uqtn } => {
                    tx_dirty.accounts.insert(to);
                    staged.maps.accounts.get_mut(&tx.sender).unwrap().liquid_uqtn -= amount_uqtn;
                    let dst = staged.maps.accounts.get_mut(&to).unwrap();
                    dst.liquid_uqtn = dst
                        .liquid_uqtn
                        .checked_add(amount_uqtn)
                        .ok_or("recipient balance overflow")?;
                }
                ref action if action.stake_action() && staged.maps.rewards.g0.is_some() => {
                    staged.maps.rewards.g0.as_mut().unwrap().apply(
                        &mut staged.maps.stake,
                        &mut staged.maps.accounts,
                        &mut tx_dirty,
                        stake_time,
                        tx.sender,
                        action,
                        unbond_reserve,
                    )?;
                }
                SystemPrimitivePayload::BondL2SignerStake { .. }
                | SystemPrimitivePayload::InitiateL2Unbond { .. }
                | SystemPrimitivePayload::RedelegateStake { .. } => return Err("G0 inactive".into()),
                SystemPrimitivePayload::BondStake { amount_uqtn } => {
                    let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                    acct.liquid_uqtn -= amount_uqtn;
                    acct.locked_bond_uqtn = acct
                        .locked_bond_uqtn
                        .checked_add(amount_uqtn)
                        .ok_or("bond overflow")?;
                }
                SystemPrimitivePayload::BurnQtnForGas { recipient, .. } => {
                    // Already applied atomically in the pure-BME Gas accounting phase above.
                    tx_dirty.accounts.insert(recipient);
                }
                SystemPrimitivePayload::TransferGas { to, amount } => {
                    tx_dirty.accounts.insert(to);
                    // Tx fee (1 Gas) was already consumed above (`received_gas` first).
                    // Strictly debit transferable `minted_gas` and credit non-transferable `received_gas`!
                    let sender_acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                    if sender_acct.minted_gas < amount {
                        return Err(format!(
                            "INSUFFICIENT_MINTED_GAS: need {} transferable minted_gas (after {} Gas tx fee), have {} (received_gas={} cannot be re-transferred)",
                            amount, gas_cost, sender_acct.minted_gas, sender_acct.received_gas
                        ));
                    }
                    sender_acct.minted_gas -= amount;
                    let dst = staged.maps.accounts.get_mut(&to).unwrap();
                    let new_recv = dst
                        .received_gas
                        .checked_add(amount)
                        .ok_or("recipient received_gas overflow")?;
                    new_recv
                        .checked_add(dst.minted_gas)
                        .ok_or("recipient total gas overflow")?;
                    dst.received_gas = new_recv;
                }
                SystemPrimitivePayload::SetReserveGasRateVote { reserve_rate_uqtn } => {
                    staged.maps.reserve_votes.insert(tx.sender, reserve_rate_uqtn);
                    tx_dirty.reserve_rate_votes.insert(tx.sender);
                }
                SystemPrimitivePayload::DelegateStake {
                    validator_account,
                    amount_uqtn,
                } => {
                    tx_dirty.delegations.insert((tx.sender, validator_account));
                    let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                    acct.liquid_uqtn -= amount_uqtn;
                    acct.delegated_uqtn = acct
                        .delegated_uqtn
                        .checked_add(amount_uqtn)
                        .ok_or("delegated overflow")?;
                    let entry = staged.maps.delegations.entry_or_default((tx.sender, validator_account));
                    *entry = entry
                        .checked_add(amount_uqtn)
                        .ok_or("validator delegation overflow")?;
                }
                SystemPrimitivePayload::UndelegateStake {
                    validator_account,
                    amount_uqtn,
                } => {
                    tx_dirty.delegations.insert((tx.sender, validator_account));
                    let entry = staged.maps.delegations
                        .get_mut(&(tx.sender, validator_account))
                        .unwrap();
                    *entry -= amount_uqtn;
                    if *entry == 0 {
                        staged.maps.delegations.remove(&(tx.sender, validator_account));
                    }
                    let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                    acct.delegated_uqtn -= amount_uqtn;
                    acct.unbonding_uqtn = acct
                        .unbonding_uqtn
                        .checked_add(amount_uqtn)
                        .ok_or("unbonding overflow")?;
                    let unlock = new_height
                        .checked_add(UNBOND_COOLDOWN_BLOCKS)
                        .ok_or("cooldown overflow")?;
                    let unlock_ms = timestamp_unix_ms
                        .checked_add(UNBOND_COOLDOWN_MS)
                        .ok_or("cooldown ms overflow")?;
                    acct.unbond_unlock_height = acct.unbond_unlock_height.max(unlock);
                    acct.unbond_unlock_unix_ms = acct.unbond_unlock_unix_ms.max(unlock_ms);
                }
                SystemPrimitivePayload::InitiateUnbond { amount_uqtn } => {
                    let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                    acct.locked_bond_uqtn -= amount_uqtn;
                    acct.unbonding_uqtn = acct
                        .unbonding_uqtn
                        .checked_add(amount_uqtn)
                        .ok_or("unbonding overflow")?;
                    let (cooldown, cooldown_ms) = if acct.is_l2_signer {
                        (L2_SIGNER_UNBOND_COOLDOWN_BLOCKS, L2_SIGNER_UNBOND_COOLDOWN_MS)
                    } else {
                        (UNBOND_COOLDOWN_BLOCKS, UNBOND_COOLDOWN_MS)
                    };
                    let unlock = new_height
                        .checked_add(cooldown)
                        .ok_or("cooldown overflow")?;
                    let unlock_ms = timestamp_unix_ms
                        .checked_add(cooldown_ms)
                        .ok_or("cooldown ms overflow")?;
                    acct.unbond_unlock_height = acct.unbond_unlock_height.max(unlock);
                    acct.unbond_unlock_unix_ms = acct.unbond_unlock_unix_ms.max(unlock_ms);
                }
                SystemPrimitivePayload::ClaimStakingRewards => {
                    tx_dirty.staking_rewards.insert(tx.sender);
                    tx_dirty.accounts.insert(self.validator_pool_account);
                    tx_dirty.accounts.insert(self.signer_pool_account);
                    let mut bal = staged.maps.rewards.pending.remove(&tx.sender).unwrap_or_default();
                    if let Some(h) = staged.maps.rewards.g0.as_mut() {
                        bal = h.claim(staged.maps.accounts.get_mut(&tx.sender).unwrap(), bal)?;
                    }
                    let total = bal.total().ok_or("reward total overflow")?;
                    for (pool, amt) in [
                        (self.validator_pool_account, bal.validator_uqtn),
                        (self.signer_pool_account, bal.signer_uqtn),
                    ] {
                        let p = staged.maps.accounts.get_mut(&pool).ok_or("reward pool missing")?;
                        p.liquid_uqtn = p
                            .liquid_uqtn
                            .checked_sub(amt)
                            .ok_or("REWARD_POOL_INSOLVENT: pool balance below pending rewards")?;
                    }
                    let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                    acct.liquid_uqtn = acct
                        .liquid_uqtn
                        .checked_add(total)
                        .ok_or("liquid overflow")?;
                }
                SystemPrimitivePayload::ClaimUnbonded => {
                    let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                    let amt = acct.unbonding_uqtn.checked_sub(unbond_reserve)
                        .ok_or("invalid handover reserve")?;
                    acct.unbonding_uqtn = unbond_reserve;
                    if unbond_reserve == 0 {
                        acct.unbond_unlock_height = 0;
                        acct.unbond_unlock_unix_ms = 0;
                    }
                    acct.liquid_uqtn = acct
                        .liquid_uqtn
                        .checked_add(amt)
                        .ok_or("liquid overflow")?;
                }
                SystemPrimitivePayload::CallAppVaultDerive {
                    identity_suffix,
                    ciphertext,
                    tpk,
                } => {
                    let call_id = allocate_call_id(&mut staged.next_call_id)?;
                    tx_dirty.syscalls.insert(call_id);
                    let enforced_scope = compute_kernel_vetkd_scope("dmsg-vault");
                    let bound_id = format!("{}:{}", tx.sender, identity_suffix);
                    staged.queued.push(QueuedThresholdSyscall::VetKdDerive {
                        app_guard_deps: Vec::new(),
                        call_id,
                        enqueued_height: new_height,
                        caller_account: tx.sender,
                        enforced_scope,
                        identity: bound_id,
                        ciphertext: Some(ciphertext),
                        tpk,
                        paid_gas: gas_cost,
                        execution: None,
                    });
                }
                SystemPrimitivePayload::CallTimelockDerive {
                    unlock_height,
                    ciphertext,
                    tpk,
                } => {
                    let call_id = allocate_call_id(&mut staged.next_call_id)?;
                    tx_dirty.syscalls.insert(call_id);
                    let enforced_scope = compute_kernel_vetkd_scope("timelock-seal");
                    let bound_id = format!("unlock_height:{}", unlock_height);
                    staged.queued.push(QueuedThresholdSyscall::VetKdDerive {
                        app_guard_deps: Vec::new(),
                        call_id,
                        enqueued_height: new_height,
                        caller_account: tx.sender,
                        enforced_scope,
                        identity: bound_id,
                        ciphertext: Some(ciphertext),
                        tpk,
                        paid_gas: gas_cost,
                        execution: None,
                    });
                }
                SystemPrimitivePayload::DeriveVetKdIdentityKey {
                    app_read_deps,
                    scope,
                    sub_identity,
                    tpk,
                    ..
                } => {
                    let call_id = allocate_call_id(&mut staged.next_call_id)?;
                    tx_dirty.syscalls.insert(call_id);
                    let enforced_scope = scope.canonical_scope_for_chain(&self.chain_id);
                    let normalized_identity =
                        crate::pq_vetkd::normalize_vetkd_sub_identity(&scope, &sub_identity)
                            .to_string();
                    staged.queued.push(QueuedThresholdSyscall::VetKdDerive {
                        app_guard_deps: app_read_deps,
                        call_id,
                        enqueued_height: new_height,
                        caller_account: tx.sender,
                        enforced_scope,
                        identity: normalized_identity,
                        ciphertext: None,
                        tpk,
                        paid_gas: gas_cost,
                        execution: None,
                    });
                }
                SystemPrimitivePayload::RegisterMtcCert {
                    root_track,
                    identity_uri,
                    spki_sha256,
                    shortlived,
                    spki_der,
                    ..
                } => {
                    let mtc_track = match root_track {
                        RootTrack::PublicCqrpCompliant => MtcCaTrack::TrackAPublicWebPki,
                        RootTrack::SovereignNative => MtcCaTrack::TrackBSovereignAgent,
                    };
                    let validity_days: u64 = if shortlived {
                        7
                    } else if mtc_track == MtcCaTrack::TrackAPublicWebPki {
                        45
                    } else {
                        90
                    };
                    let validity_blocks = (validity_days * 86_400) / 2;
                    let nb_unix = (timestamp_unix_ms / 1_000).max(1);
                    let na_unix = nb_unix
                        .checked_add(validity_days * 86_400 - 1)
                        .ok_or("MTC certificate validity overflow")?;
                    let (common_name, dns_sans, uri_sans) = match mtc_track {
                        MtcCaTrack::TrackAPublicWebPki => {
                            let crate::identity::IdentityAuthority::Dns(host) =
                                crate::identity::classify_identity_uri(&identity_uri)?
                            else {
                                return Err(
                                    "MTC_TRACK_A_DNS_REQUIRED: Track A accepts only DNS identities"
                                        .into(),
                                );
                            };
                            (host.clone(), vec![host], Vec::new())
                        }
                        MtcCaTrack::TrackBSovereignAgent => {
                            (String::new(), Vec::new(), vec![identity_uri.clone()])
                        }
                    };
                    let (spki_alg_tlv, subject_key_id) = match spki_der {
                        Some(ref raw_spki) => {
                            let (alg_tlv, actual_sha256, ski) =
                                crate::mtc_plants::validate_and_extract_leaf_spki_der(raw_spki)?;
                            if actual_sha256 != *spki_sha256 {
                                return Err(
                                    "MTC_SPKI_SHA256_MISMATCH: SHA-256(spki_der) != spki_sha256"
                                        .into(),
                                );
                            }
                            (alg_tlv, Some(ski))
                        }
                        None => (DER_ALG_ID_ML_DSA_65.to_vec(), None),
                    };
                    let issuer_ca_id = mtc_track.ca_id(QTN_DEFAULT_PEN);
                    let tbs_entry = TbsCertLogEntryParams {
                        issuer_ca_id: issuer_ca_id.clone(),
                        track: mtc_track,
                        not_before_unix: nb_unix,
                        not_after_unix: na_unix,
                        common_name,
                        dns_sans,
                        ip_sans: Vec::new(),
                        uri_sans,
                        email_sans: Vec::new(),
                        spki_alg_tlv,
                        spki_sha256: *spki_sha256,
                        subject_key_id,
                        authority_key_id: None,
                        aia_ca_issuers_url: None,
                    }
                    .encode_entry()?;
                    let mtc_entry = MtcLogEntry::new_tbs_cert(tbs_entry);
                    let (_log_no, _idx, serial_u64) =
                        staged.maps.smt.append_mtc_entry(mtc_track, mtc_entry, new_height)?;
                    let serial_be = serial_u64.to_be_bytes().to_vec();
                    let smt_key = cert_smt_key(
                        &crate::mtc_plants::mtc_issuer_ski_20(&issuer_ca_id),
                        &serial_be,
                    );
                    if staged.maps.smt.records.contains_key(&smt_key)
                        || staged.maps.cert_owners.contains_key(&serial_be)
                    {
                        return Err("SERIAL_ALREADY_REGISTERED".into());
                    }
                    // Re-binding an identity (owner rotation or DNS-proven transfer) supersedes
                    // its previous record so stale proofs stop verifying.
                    if let Some(old_key) = supersede_identity_record_key(
                        &mut staged.maps.smt,
                        &staged.maps.identities,
                        &identity_uri,
                        &block_time_utc,
                        new_height,
                    )? {
                        tx_dirty.certs.insert(old_key);
                        if let Some(old_rec) = staged.maps.smt.records.get(&old_key) {
                            tx_dirty.ct_events.push(old_rec.clone());
                        }
                    }
                    bind_identity(
                        &mut staged.maps.identities,
                        &identity_uri,
                        tx.sender,
                        smt_key,
                        new_height,
                    );
                    tx_dirty.identities.insert(identity_uri.clone());
                    let expires_at_height = new_height
                        .checked_add(validity_blocks)
                        .ok_or("certificate expiry height overflow")?;
                    let new_rec = CtCertRecord {
                        serial_bytes: ByteBuf::from(serial_be.clone()),
                        subject_dn: identity_uri,
                        spki_sha256,
                        logged_at_height: new_height,
                        updated_at_height: new_height,
                        expires_at_height,
                        status: CertLifecycleStatus::Active,
                        expires_at_unix_secs: na_unix,
                    };
                    staged.maps.smt
                        .try_upsert_record(smt_key, new_rec.clone(), new_height)
                        .map_err(String::from)?;
                    staged.maps.cert_owners.insert(serial_be, tx.sender);
                    tx_dirty.certs.insert(smt_key);
                    tx_dirty.ct_events.push(new_rec);
                }
                SystemPrimitivePayload::RevokeCert {
                    serial_be,
                    reason_code,
                    revocation_utc,
                } => {
                    let _ = revocation_utc; // informational only (validated above)
                    let smt_key = crate::mtc_plants::leaf_or_mtc_cert_smt_key(
                        &self.ica_ski,
                        QTN_DEFAULT_PEN,
                        &serial_be,
                    );
                    staged.maps.smt
                        .revoke_certificate_at(&smt_key, reason_code, &block_time_utc, new_height)
                        .map_err(|e| e.to_string())?;
                    tx_dirty.certs.insert(smt_key);
                    if let Some(rec) = staged.maps.smt.records.get(&smt_key) {
                        tx_dirty.ct_events.push(rec.clone());
                    }
                }
                SystemPrimitivePayload::RequestThresholdX509Cert {
                    org_claim_ref,
                    validity_days_override,
                    profile,
                    uri_sans,
                    email_sans,
                    common_name,
                    dns_sans,
                    subject_pk,
                    shortlived,
                    dacme_attestations,
                } => {
                    let validity_days = crate::qvsp::certificate_days(
                        shortlived, validity_days_override, org_claim_ref.as_ref(), profile,
                    )?;
                    let issued = timestamp_unix_ms / 1000;
                    let (validity_blocks, expires_at_unix_secs) = if let Some(org) = &verified_org {
                        let (_, end, _, _) = crate::time_util::leaf_validity_window_clamped(
                            issued, validity_days as i64, Some(org.claim_expires_at_unix_ms / 1000),
                        )?;
                        ((end - issued + 1).div_ceil(2), end)
                    } else {
                        let blocks = if shortlived {
                            CHROME_CQRP_SHORTLIVED_BLOCKS
                        } else {
                            DEFAULT_LEAF_VALIDITY_BLOCKS
                        };
                        (blocks, issued.saturating_add(validity_days * 86_400 - 1))
                    };
                    let call_id = allocate_call_id(&mut staged.next_call_id)?;
                    tx_dirty.syscalls.insert(call_id);
                    let issuer = qtn_zk::threshold::hash(
                        "IssuerKey",
                        &serde_bytes::Bytes::new(&self.ica_transcript.pk_bytes),
                    )?;
                    let serial_be = crate::orders::derive_x509_serial(
                        &self.chain_id,
                        &issuer,
                        &block_entropy,
                        call_id,
                    )?;
                    let spki_sha256: Hash256 =
                        <Sha256 as sha2::Digest>::digest(encode_spki_ml_dsa_65(&subject_pk)).into();
                    let smt_key = cert_smt_key(&self.ica_ski, &serial_be);
                    if staged.maps.smt.records.contains_key(&smt_key)
                        || staged.maps.cert_owners.contains_key(&serial_be)
                    {
                        return Err("SERIAL_ALREADY_REGISTERED".into());
                    }
                    let mut norm_sans = dns_sans;
                    let mut uri_sans = uri_sans;
                    let mut email_sans = email_sans;
                    crate::orders::canonical_sans(&mut norm_sans, &mut email_sans, &mut uri_sans)?;
                    let subj_dn = crate::orders::leaf_subject(
                        crate::orders::subject_common_name(&common_name, &norm_sans, &uri_sans)?,
                        verified_org.as_ref(),
                    );
                    let expires_at_height = new_height
                        .checked_add(validity_blocks)
                        .ok_or("certificate expiry height overflow")?;
                    let new_rec = CtCertRecord {
                        serial_bytes: ByteBuf::from(serial_be.clone()),
                        subject_dn: subj_dn.display_dn(),
                        spki_sha256: ByteArray::new(spki_sha256),
                        logged_at_height: new_height,
                        updated_at_height: new_height,
                        expires_at_height,
                        status: CertLifecycleStatus::PendingIssuance { call_id },
                        expires_at_unix_secs,
                    };
                    staged.maps.smt
                        .try_upsert_record(smt_key, new_rec.clone(), new_height)
                        .map_err(String::from)?;
                    staged.maps.cert_owners.insert(serial_be.clone(), tx.sender);
                    tx_dirty.certs.insert(smt_key);
                    tx_dirty.ct_events.push(new_rec.clone());
                    let mut spec = crate::orders::AuthorizedOrderSpec {
                        issuer_country: self.ica_dn.country.clone(),
                        issuer_org: self.ica_dn.organization.clone(),
                        issuer_cn: self.ica_dn.common_name.clone(),
                        issuer_ski: ByteArray::new(self.ica_ski),
                        entropy: ByteArray::new(block_entropy),
                        issued_secs: timestamp_unix_ms / 1000,
                        validity_days,
                        org_claim_ref: verified_org,
                        subject_pk,
                        common_name: subj_dn.common_name,
                        dns_sans: norm_sans,
                        previous_identities: uri_sans
                            .iter()
                            .map(|u| staged.maps.identities.get(u).cloned())
                            .collect(),
                        profile,
                        uri_sans,
                        email_sans,
                        registration: new_rec,
                        tx_index: tx_index as u64,
                        cdp: DEFAULT_PUBLIC_CRL_URL.into(),
                        aia: DEFAULT_PUBLIC_ICA_URL.into(),
                        authorization_digest: ByteArray::new(
                            crate::pki_chain::compute_dacme_evidence_digest(&dacme_attestations)?,
                        ),
                        tbs_sha256: ByteArray::new([0; 32]),
                        caa_valid_through_secs,
                    };
                    let tbs_der = spec.render(&self.chain_id, &issuer, call_id, new_height)?;
                    spec.tbs_sha256 =
                        ByteArray::new(<Sha256 as sha2::Digest>::digest(&tbs_der).into());
                    staged.specs.insert(call_id, (spec, x509_valid_through));
                    staged.queued.push(QueuedThresholdSyscall::ThresholdX509Sign {
                        call_id,
                        enqueued_height: new_height,
                        caller_account: tx.sender,
                        signer_quorum: x509_signer_quorum,
                        serial_be: ByteBuf::from(serial_be),
                        tbs_der: ByteBuf::from(tbs_der),
                        paid_gas: gas_cost,
                        execution: None,
                    });
                }
                SystemPrimitivePayload::RegisterL2Signer {
                    auth_pk,
                    kem_ek,
                    endpoint_hint,
                } => {
                    tx_dirty.l2_signers.insert(tx.sender);
                    let (registered_height, key_lock_until_height) = staged.maps.l2_signers
                        .get(&tx.sender)
                        .map(|r| (r.registered_height, r.key_lock_until_height))
                        .unwrap_or((new_height, 0));
                    staged.maps.l2_signers.insert(
                        tx.sender,
                        L2SignerRegistration {
                            account: tx.sender,
                            auth_pk,
                            kem_ek,
                            endpoint_hint,
                            registered_height,
                            active: true,
                            key_lock_until_height,
                        },
                    );
                    if let Some(acct) = staged.maps.accounts.get_mut(&tx.sender) {
                        if let Some(h)=&staged.maps.rewards.g0 {
                            acct.settle_stake_before_role_change(h)?;
                        }
                        acct.is_l2_signer = true;
                    }
                }
                SystemPrimitivePayload::ProposeCommitteeRotation {
                    consent,
                    key_slot,
                    target_members,
                    new_threshold,
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged.maps.committee_epochs.get_mut(&key_slot).unwrap();
                    if let Some(g) = staged.qvsp.and_then(|q| q.g2_at(new_height)) {
                        crate::qvsp::transition_mandate(
                            g,
                            &mut staged.maps.apps,
                            crate::qvsp::Position {
                                height: new_height,
                                ordinal: tx_index.try_into().map_err(|_| "ordinal overflow")?,
                                timestamp_ms: timestamp_unix_ms,
                            },
                            key_slot,
                            state.epoch,
                            &target_members,
                            new_threshold,
                            rotation_id.ok_or("rotation consent required")?,
                            false,
                        )?;
                    }
                    let target_epoch = state.epoch + 1;
                    let deadline_height = new_height
                        .checked_add(RESHARE_DEALING_WINDOW_BLOCKS)
                        .ok_or("reshare deadline overflow")?;
                    let seq = staged.accounting.rotation_seq.entry(key_slot).or_default();
                    *seq = seq.checked_add(1).ok_or("rotation sequence overflow")?;
                    state.pending_reshare = Some(ReshareSession {
                        rotation_id,
                        transport_keys: consent
                            .as_ref()
                            .map(|c| c.transport.clone())
                            .unwrap_or_default(),
                        target_pair_versions: consent
                            .as_ref()
                            .map(|c| c.pair_versions.clone())
                            .unwrap_or_default(),
                        target_pairs: consent.map(|c| c.pairs).unwrap_or_default(),
                        target_epoch,
                        attempt: u32::try_from(*seq).map_err(|_| "rotation sequence exhausted")?,
                        target_threshold: new_threshold,
                        target_members,
                        phase: CommitteeEpochPhase::Dealing { deadline_height },
                        dealings: BTreeMap::new(),
                        qualified_dealers: Vec::new(),
                        complaints: Vec::new(),
                        new_share_commitments: BTreeMap::new(),
                        test_message_digest: ByteArray::new([0u8; 32]),
                    });
                }
                SystemPrimitivePayload::SubmitReshareDealing {
                    key_slot,
                    dealer_id,
                    subshare_commitments,
                    ciphertext_digests,
                    ..
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged.maps.committee_epochs.get_mut(&key_slot).unwrap();
                    let old_threshold = state.threshold;
                    let session = state.pending_reshare.as_mut().unwrap();
                    let deal_proof_digest = verified_deal_proof_digest
                        .expect("SubmitReshareDealing proof verified in pre-validation pass");
                    session.dealings.insert(
                        dealer_id,
                        ReshareDealingRecord {
                            dealer_id,
                            dealer_account: tx.sender,
                            subshare_commitments,
                            ciphertext_digests,
                            deal_proof_digest: ByteArray::new(deal_proof_digest),
                            submitted_height: new_height,
                        },
                    );
                    if session.dealings.len() >= old_threshold {
                        session.qualified_dealers = session.dealings.keys().copied().collect();
                        let deadline_height = new_height
                            .checked_add(RESHARE_COMPLAINT_WINDOW_BLOCKS)
                            .ok_or("complaint window overflow")?;
                        session.phase = CommitteeEpochPhase::ComplaintWindow { deadline_height };
                    }
                }
                SystemPrimitivePayload::FileReshareComplaint {
                    key_slot,
                    dealer_id,
                    receiver_id,
                    ..
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged.maps.committee_epochs.get_mut(&key_slot).unwrap();
                    let session = state.pending_reshare.as_mut().unwrap();
                    let response_deadline_height = new_height
                        .checked_add(RESHARE_COMPLAINT_RESPONSE_BLOCKS)
                        .ok_or("complaint response deadline overflow")?;
                    session.complaints.push(ReshareComplaintRecord {
                        dealer_id,
                        receiver_id,
                        complainant_account: tx.sender,
                        filed_height: new_height,
                        response_deadline_height,
                        resolved: false,
                    });
                }
                SystemPrimitivePayload::RespondReshareComplaint {
                    key_slot,
                    ..
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged.maps.committee_epochs.get_mut(&key_slot).unwrap();
                    // A valid later opening cannot establish earlier delivery.
                    // Retire the exposed polynomial in either case, without
                    // penalizing a receiver for a missing delivery.
                    if !verified_complaint_replay.ok_or("missing complaint verdict")? {
                        let culprit_acct = tx.sender;
                        Self::slash_account_on_staged(
                            staged.maps.rewards.g0.as_deref_mut(),
                            &mut staged.maps.stake,
                            stake_time,
                            true,
                            &mut staged.maps.accounts,
                            &mut staged.maps.l2_signers,
                            self.insurance_pool_account,
                            culprit_acct,
                            SLASH_BPS_COMPLAINT_FAULT,
                            &mut staged.amounts.slashed_uqtn,
                            &mut staged.amounts.slash_burned_uqtn,
                        )?;
                        tx_dirty.accounts.insert(culprit_acct);
                        tx_dirty.accounts.insert(self.insurance_pool_account);
                        if staged.maps.l2_signers.contains_key(&culprit_acct) {
                            tx_dirty.l2_signers.insert(culprit_acct);
                        }
                    }
                    // Abort the compromised resharing attempt so fresh polynomials are used after
                    // ejecting the slashed party (preserving zero-leakage mobile-adversary secrecy).
                    if let Some(c) = staged.accounting.ceremonies.get_mut(&key_slot) {
                        c.passed_rotation = None;
                    }
                    state.pending_reshare = None;
                }
                SystemPrimitivePayload::AdvanceResharePhase { key_slot, .. } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged.maps.committee_epochs.get_mut(&key_slot).unwrap();
                    let session = state.pending_reshare.as_mut().unwrap();
                    // A deadline proves neither delivery nor intent. Only a cleanly
                    // completed complaint window advances to accumulation.
                    if matches!(session.phase, CommitteeEpochPhase::ComplaintWindow { .. })
                        && session.complaints.iter().all(|c| c.resolved)
                    {
                        session.phase = CommitteeEpochPhase::Accumulating {
                            deadline_height: new_height
                                .checked_add(RESHARE_ACCUMULATE_WINDOW_BLOCKS)
                                .ok_or("accumulate window overflow")?,
                        };
                    } else {
                        if let Some(c) = staged.accounting.ceremonies.get_mut(&key_slot) {
                            c.passed_rotation = None;
                        }
                        state.pending_reshare = None;
                    }
                }
                SystemPrimitivePayload::CommitResharedEpoch {
                    key_slot,
                    receiver_id,
                    new_share_commitment,
                    ..
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged.maps.committee_epochs.get_mut(&key_slot).unwrap();
                    let session = state.pending_reshare.as_mut().unwrap();
                    session
                        .new_share_commitments
                        .insert(receiver_id, new_share_commitment);
                    if session.new_share_commitments.len() == session.target_members.len() {
                        session.test_message_digest = ByteArray::new(
                            compute_reshare_selftest_digest(
                                &self.chain_id,
                                key_slot,
                                session.target_epoch,
                                session.attempt,
                                &block_entropy,
                                &staged_latest_strong_beacon,
                            ),
                        );
                        if let Some(rotation) = session.rotation_id {
                            session.test_message_digest = ByteArray::new(qtn_zk::threshold::hash(
                                "RotationSelfTest",
                                &(
                                    rotation,
                                    session.test_message_digest,
                                    &session.new_share_commitments,
                                    &session.target_pairs,
                                ),
                            )?);
                        }
                        let deadline_height = new_height
                            .checked_add(RESHARE_SELFTEST_WINDOW_BLOCKS)
                            .ok_or("selftest window overflow")?;
                        session.phase = CommitteeEpochPhase::SelfTest { deadline_height };
                    }
                }
                SystemPrimitivePayload::ActivateResharedEpoch { key_slot, .. } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged.maps.committee_epochs.get_mut(&key_slot).unwrap();
                    let archived = Record::committee(new_height, state, &staged.maps.l2_signers)?;
                    tx_dirty.threshold_history.insert(archived.id);
                    staged.history.put(archived);
                    let session = state.pending_reshare.take().unwrap();
                    if let Some(g) = staged.qvsp.and_then(|q| q.g2_at(new_height)) {
                        crate::qvsp::transition_mandate(
                            g,
                            &mut staged.maps.apps,
                            crate::qvsp::Position {
                                height: new_height,
                                ordinal: tx_index.try_into().map_err(|_| "ordinal overflow")?,
                                timestamp_ms: timestamp_unix_ms,
                            },
                            key_slot,
                            state.epoch,
                            &session.target_members,
                            session.target_threshold,
                            session.rotation_id.ok_or("missing mandate rotation")?,
                            true,
                        )?;
                    }
                    let next_members: BTreeSet<AccountId> =
                        session.target_members.values().copied().collect();
                    let lock_until = new_height.saturating_add(L2_SIGNER_UNBOND_COOLDOWN_BLOCKS);
                    for old_acct in state.members.values() {
                        if !next_members.contains(old_acct) {
                            if let Some(reg) = staged.maps.l2_signers.get_mut(old_acct) {
                                reg.key_lock_until_height =
                                    reg.key_lock_until_height.max(lock_until);
                                tx_dirty.l2_signers.insert(*old_acct);
                            }
                        }
                    }
                    state.transport_keys = session.transport_keys;
                    state.pairwise_seed_commitments = session.target_pairs;
                    state.pair_versions = session.target_pair_versions;
                    if staged.accounting.signed_genesis {
                        let test = staged.accounting
                            .ceremonies
                            .get_mut(&key_slot)
                            .ok_or("missing rotation test")?;
                        test.active_epoch = session.target_epoch;
                        test.passed_rotation = None;
                    }
                    state.epoch = session.target_epoch;
                    state.threshold = session.target_threshold;
                    state.members = session.target_members;
                    state.share_commitments = session.new_share_commitments;
                }
                SystemPrimitivePayload::SubmitSigningFraudProof {
                    culprit_account, ..
                } => {
                    let fkey = verified_fraud_proof_key
                        .expect("SubmitSigningFraudProof key derived in pre-validation pass");
                    if staged.maps.processed_fraud_proofs.insert(fkey) {
                        tx_dirty.new_fraud_slashes.insert(fkey);
                    }
                    let l2 = !is_l1_equivocation;
                    Self::slash_account_on_staged(
                        staged.maps.rewards.g0.as_deref_mut(),
                        &mut staged.maps.stake,
                        stake_time,
                        l2,
                        &mut staged.maps.accounts,
                        &mut staged.maps.l2_signers,
                        self.insurance_pool_account,
                        culprit_account,
                        SLASH_BPS_SIGNING_FRAUD,
                        &mut staged.amounts.slashed_uqtn,
                        &mut staged.amounts.slash_burned_uqtn,
                    )?;
                    tx_dirty.accounts.insert(culprit_account);
                    tx_dirty.accounts.insert(self.insurance_pool_account);
                    if staged.maps.l2_signers.contains_key(&culprit_account) {
                        tx_dirty.l2_signers.insert(culprit_account);
                    }
                }
                SystemPrimitivePayload::OpenSigningDispute {
                    key_slot,
                    bundle_id,
                    slot_idx,
                    ..
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged.maps.committee_epochs.get_mut(&key_slot).unwrap();
                    let session = verified_open_dispute
                        .take()
                        .expect("verified signing dispute session");
                    state
                        .active_signing_disputes
                        .insert((bundle_id, slot_idx), session);
                }
                SystemPrimitivePayload::RespondSigningDispute {
                    key_slot,
                    bundle_id,
                    slot_idx,
                    node_id,
                    pairwise_opening,
                    ..
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged.maps.committee_epochs.get_mut(&key_slot).unwrap();
                    let dispute = state
                        .active_signing_disputes
                        .get_mut(&(bundle_id, slot_idx))
                        .unwrap();
                    dispute.exonerated.insert(node_id);
                    dispute.submitted_openings.insert(node_id, pairwise_opening);
                }
                SystemPrimitivePayload::FinalizeSigningDispute {
                    key_slot,
                    bundle_id,
                    slot_idx,
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged.maps.committee_epochs.get_mut(&key_slot).unwrap();
                    // No authenticated contradiction can be inferred from silence.
                    state.active_signing_disputes.remove(&(bundle_id, slot_idx));
                }
                SystemPrimitivePayload::SubmitBeaconSeed {
                    beacon_round,
                    ciphertext,
                } => {
                    let key = (beacon_round, tx.sender);
                    staged.maps.beacon_buffer.insert(
                        key,
                        BeaconSeedCommitmentRecord::new(beacon_round, tx.sender, new_height, ciphertext),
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
                                    ordinal: u32::try_from(applied_txs.len()).map_err(|_| "TSA_TX_ORDINAL_OVERFLOW")?,
                                }),
                                submitter: tx.sender,
                                fast_beacon: ByteArray::new(next_fast_beacon),
                                latest_strong_beacon: ByteArray::new(staged_latest_strong_beacon),
                            },
                        },
                    );
                    tx_dirty.beacon_entries.insert(tsa_key);
                }
                SystemPrimitivePayload::ReplenishVetKdPerturbationPool {
                    epoch,
                    new_capacity,
                    new_share_commitments,
                    ..
                } => {
                    tx_dirty.committee_epochs.insert(ThresholdKeySlot::VetKd);
                    let state = staged.maps.committee_epochs
                        .get_mut(&ThresholdKeySlot::VetKd)
                        .unwrap();
                    state.share_commitments = new_share_commitments;
                    staged.accounting.vetkd_epoch_capacity.insert(epoch, new_capacity);
                }
                SystemPrimitivePayload::ChallengeDeliveredVetKd { delivery_anchor } => {
                    let mut rec = staged.history.get(&delivery_anchor).unwrap().clone();
                    if let EvidenceRecord::VetKdDelivery {
                        response_deadline_height,
                        ..
                    } = &mut rec.body
                    {
                        *response_deadline_height = new_height.saturating_add(
                            crate::threshold_history::VETKD_DISPUTE_RESPONSE_WINDOW_BLOCKS,
                        );
                    }
                    tx_dirty.threshold_history.insert(rec.id);
                    staged.history.put(rec);
                }
                SystemPrimitivePayload::SubmitVetKdDisputeProof {
                    delivery_anchor,
                    contribution,
                    ..
                } => {
                    let mut rec = staged.history.get(&delivery_anchor).unwrap().clone();
                    let (derivation_anchor_id, call_id, requester_acct, refund_acct, paid_gas_amt, enqueued_h) =
                        match &rec.body {
                            EvidenceRecord::VetKdDelivery {
                                derivation_anchor,
                                call_id,
                                requester,
                                debited_account,
                                paid_gas,
                                enqueued_height,
                                ..
                            } => (
                                *derivation_anchor,
                                *call_id,
                                *requester,
                                debited_account.unwrap_or(*requester),
                                *paid_gas,
                                *enqueued_height,
                            ),
                            _ => unreachable!(),
                        };
                    if let Some(v) = verified_vetkd_challenge_verdict.take() {
                        let event =
                            Record::new(new_height, EvidenceRecord::Slash { event: v.id })?;
                        Self::slash_account_on_staged(
                            staged.maps.rewards.g0.as_deref_mut(),
                            &mut staged.maps.stake,
                            stake_time,
                            true,
                            &mut staged.maps.accounts,
                            &mut staged.maps.l2_signers,
                            self.insurance_pool_account,
                            v.culprit,
                            v.bps,
                            &mut staged.amounts.slashed_uqtn,
                            &mut staged.amounts.slash_burned_uqtn,
                        )?;
                        tx_dirty
                            .accounts
                            .extend([v.culprit, self.insurance_pool_account]);
                        tx_dirty.l2_signers.insert(v.culprit);
                        tx_dirty.threshold_history.insert(event.id);
                        staged.history.put(event);
                        if paid_gas_amt > 0 {
                            Self::credit_vetkd_challenge_refund_received_gas(
                                self.genesis_unix_ms,
                                new_height,
                                call_id,
                                requester_acct,
                                "VETKD_CHALLENGE_SLASHED",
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
                        if let EvidenceRecord::VetKdDelivery { resolved, .. } = &mut rec.body {
                            *resolved = true;
                        }
                    } else {
                        let total_signers = staged.history
                            .get(&derivation_anchor_id)
                            .and_then(|r| match &r.body {
                                EvidenceRecord::Derivation { derivation, .. } => {
                                    Some(derivation.signers.len())
                                }
                                _ => None,
                            })
                            .unwrap_or(0);
                        if let EvidenceRecord::VetKdDelivery {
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
                }
                SystemPrimitivePayload::FinalizeVetKdChallenge {
                    delivery_anchor, ..
                } => {
                    let mut rec = staged.history.get(&delivery_anchor).unwrap().clone();
                    let (call_id, requester_acct, refund_acct, paid_gas_amt, enqueued_h) =
                        match &rec.body {
                            EvidenceRecord::VetKdDelivery {
                                call_id,
                                requester,
                                debited_account,
                                paid_gas,
                                enqueued_height,
                                ..
                            } => (
                                *call_id,
                                *requester,
                                debited_account.unwrap_or(*requester),
                                *paid_gas,
                                *enqueued_height,
                            ),
                            _ => unreachable!(),
                        };
                    // Protocol 21 silence rule (`FinalizeSigningDispute`): no authenticated
                    // contradiction can be inferred from silence, so signer bonds are never
                    // slashed on timeout; `paid_gas` is refunded as 0-hop `received_gas` iff
                    // `verified_vetkd_refund_due` proved the delivered aggregate invalid.
                    if verified_vetkd_refund_due && paid_gas_amt > 0 {
                        Self::credit_vetkd_challenge_refund_received_gas(
                            self.genesis_unix_ms,
                            new_height,
                            call_id,
                            requester_acct,
                            "VETKD_CHALLENGE_INVALID_DELIVERY",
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
                    if let EvidenceRecord::VetKdDelivery { resolved, .. } = &mut rec.body {
                        *resolved = true;
                    }
                    tx_dirty.threshold_history.insert(rec.id);
                    staged.history.put(rec);
                }
            }
            for id in &touched_accounts {
                let acct = staged.maps.accounts
                    .get(id)
                    .ok_or("internal: touched account missing")?;
                check_credential_invariants(acct)?;
            }
            if is_filtering {
                let mut added_refund = 0u64;
                if let Some(last_call) = staged.queued.get(prev_newly_queued_len..) {
                    for c in last_call {
                        if c.paid_gas() > 0 {
                            let r = c.refundable_gas()?;
                            added_refund = added_refund
                                .checked_add(r)
                                .ok_or("insufficient refund headroom")?;
                        }
                    }
                }
                let next_refund_total = filter_pending_refund_total
                    .checked_add(added_refund)
                    .ok_or("insufficient refund headroom")?;
                staged.total_gas_supply
                    .checked_add(next_refund_total)
                    .ok_or("gas supply overflow")?;
                if added_refund > 0 {
                    let cur_payer_bal = staged.maps.accounts
                        .get(&payer)
                        .map(|a| a.total_gas())
                        .ok_or("missing refund payer")?;
                    let cur_reserved = filter_pending_refunds_by_payer
                        .get(&payer)
                        .copied()
                        .unwrap_or(0)
                        .checked_add(added_refund)
                        .ok_or("insufficient refund headroom")?;
                    cur_payer_bal
                        .checked_add(cur_reserved)
                        .ok_or("insufficient refund headroom")?;
                }
                for (reserved_payer, &reserved_amt) in &filter_pending_refunds_by_payer {
                    if reserved_amt > 0 {
                        let bal = staged.maps.accounts
                            .get(reserved_payer)
                            .map(|a| a.total_gas())
                            .ok_or("missing refund payer")?;
                        let extra = if *reserved_payer == payer {
                            added_refund
                        } else {
                            0
                        };
                        bal.checked_add(reserved_amt)
                            .and_then(|v| v.checked_add(extra))
                            .ok_or("insufficient refund headroom")?;
                    }
                }
            }
            // Reservations and order IDs share the transaction savepoint.
            if let (Some(key), Some(hold)) = (registered_key, registered_hold) {
                let call = staged.queued.last().ok_or("missing registered order")?;
                let master = staged.maps.masters.get_mut(&key).ok_or("UNKNOWN_VETKD_MASTER")?;
                if let Err(err) = hold.hold(&mut master.budget) {
                    // Probe the actual release destinations, including this block's prior holds.
                    if is_filtering && master.budget.pending > 0 {
                        let mut released = master.budget.clone();
                        for e in self.pending_syscalls.iter().filter_map(QueuedThresholdSyscall::execution)
                            .filter(|e| e.registered_hold.is_some() && *e.context.key_id == key
                                && new_height <= e.context.expires_at_height)
                        {
                            e.registered_hold.unwrap().probe_release(&mut released, master.status, e.remaining()?, hold)?;
                        }
                        for &(k, prior) in staged.keyed_orders.values() {
                            if k == key {
                                prior.probe_release(&mut released, master.status, crate::pq_vetkd::lifecycle::ATTEMPTS, hold)?;
                            }
                        }
                        if hold.hold(&mut released).is_ok() {
                            return Err("VETKD_MASTER_CAPACITY_BUSY".into());
                        }
                    }
                    return Err(err);
                }
                staged.keyed_orders.insert(call.call_id(), (key, hold));
                tx_dirty.vetkd_masters.insert(key);
            } else if simplex && syscall_kind == Some(true) {
                if let Err(err) = staged.accounting.hold_vetkd(new_height, false) {
                    if is_filtering && err == "NO_UNRESERVED_CAPACITY"
                        && staged.accounting.legacy_capacity_busy(new_height, &self.pending_syscalls, stage1_new_vetkd_count)?
                    {
                        return Err("VETKD_MASTER_CAPACITY_BUSY".into());
                    }
                    return Err(err);
                }
            }
            Ok((tx_dirty, payer, gas_cost))
            });

            match step_res {
                Ok((item_dirty, payer_id, paid_gas_cost)) => {
                    block_dirty.extend(item_dirty);
                    if let Some(ids) = cred_mutated_accounts {
                        for id in ids.into_iter().flatten() {
                            mutated_cred_accounts.insert(id);
                        }
                    }
                    if let Some(is_vetkd) = syscall_kind {
                        if is_filtering && simplex {
                            filter_active_user_syscalls += 1;
                            if is_vetkd {
                                stage1_new_vetkd_count += u64::from(registered_key.is_none());
                                filter_active_vetkd_callers.insert(tx_sender);
                            }
                            if paid_gas_cost > 0 {
                                if let Some(last_call) = staged.queued.last() {
                                    if let Ok(r) = last_call.refundable_gas() {
                                        if r > 0 {
                                            *filter_pending_refunds_by_payer
                                                .entry(payer_id)
                                                .or_insert(0) += r;
                                            filter_pending_refund_total += r;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    background_count += usize::from(background);
                    reveal_count += usize::from(reveal);
                    accepted_ordinal += 1;
                    if let Some(accepted_user_tx) = tx_for_record {
                        applied_txs.push(accepted_user_tx);
                    } else if is_filtering {
                        let order_idx = input_idx - user_count;
                        self.pending_system_ops.push(SystemOp::EnqueueGatewayOrder {
                            order: candidate_orders_for_filter[order_idx].clone(),
                        });
                    }
                }
                Err(err) => {
                    if !is_filtering {
                        return Err(err);
                    }
                    if let Some(ref mut fc) = filter_ctx {
                        if is_user_tx {
                            fc.rejected_txs.push((
                                tx_digest_cached,
                                tx_sender,
                                tx_nonce,
                                expected_nonce_at_attempt,
                                err,
                            ));
                        } else {
                            fc.rejected_order_digests.push((tx_digest_cached, err));
                        }
                    }
                }
            }
        }
        let mut accounting = staged.accounting;
        let mut tx_dirty = block_dirty;

        // =========================================================================
        // STAGE 2. Simplex executes only proposal-supplied commands. The isolated
        // single-host simulator may use its own local threshold cluster.
        let mut outcomes = BTreeMap::new();
        let mut ready_syscalls = Vec::new();
        if simplex {
            use crate::threshold::*;
            let mut commands: BTreeMap<(u64, u8), crate::threshold::Command> = BTreeMap::new();
            let mut accepted_threshold_cmds: Vec<crate::threshold::Command> = Vec::new();
            if let Some(ref mut fc) = filter_ctx {
                for cmd in std::mem::take(&mut fc.candidate_threshold_cmds) {
                    let key = cmd.pool_key();
                    if (cmd.call_id == 0)
                        != matches!(cmd.action, Action::AuthorizeCommitteeSelfTest { .. })
                    {
                        fc.stale_threshold_keys.push(key);
                        continue;
                    }
                    match commands.get(&key) {
                        Some(existing) if existing.priority() >= cmd.priority() => {}
                        _ => {
                            commands.insert(key, cmd);
                        }
                    }
                }
            } else {
                for op in &self.pending_system_ops {
                    if let SystemOp::Threshold { command } = op {
                        if commands
                            .insert(command.pool_key(), command.clone())
                            .is_some()
                        {
                            return Err("duplicate threshold command".into());
                        }
                    }
                }
            }
            let mut pending = self.pending_syscalls.clone();
            pending.sort_by_key(QueuedThresholdSyscall::call_id);
            let mut projected_master_committees: BTreeMap<
                (Hash256, Option<u64>),
                Option<CommitteeEpochState>,
            > = BTreeMap::new();
            for mut call in pending {
                if call
                    .execution()
                    .is_some_and(|e| new_height > e.context.expires_at_height)
                {
                    continue;
                }
                let id = call.call_id();
                let mut e = call.execution().ok_or("missing execution")?.clone();
                let initial_attempt = e.next_attempt;
                let registered_key = e.registered_hold.map(|_| *e.context.key_id);
                let record = registered_key
                    .map(|key| staged.maps.masters.get(&key).ok_or("UNKNOWN_VETKD_MASTER"))
                    .transpose()?;
                let order_mpk = record.map_or(&self.vetkd_mpk, |rec| &rec.mpk);
                let mut projected = record.map(|rec| rec.order_accounting(&accounting));
                let accounting = projected.as_mut().unwrap_or(&mut accounting);
                call.validate_pending(&self.chain_id, accounting, &self.ica_transcript.pk_bytes)?;
                let mut cmd_obj = commands.remove(&(id, 0));
                let until = e.context.expires_at_height;
                let slot = e.context.key_slot;
                let current = staged.maps.committee_epochs.get(&slot);
                let current = if let Some(rec) = record {
                    let gen_cutoff = rec.anchor_generation_cutoff_for_call(&call);
                    let cache_key = (*rec.master_key_id, gen_cutoff);
                    if !projected_master_committees.contains_key(&cache_key) {
                        let built = current.and_then(|st| {
                            rec.order_committee_for_generation(st, gen_cutoff).ok()
                        });
                        projected_master_committees.insert(cache_key, built);
                    }
                    projected_master_committees
                        .get(&cache_key)
                        .and_then(Option::as_ref)
                } else {
                    current
                };
                let candidate = e.self_test.as_ref().and_then(|test| {
                    current.and_then(|state| {
                        let proposed =
                            crate::threshold::candidate(state, test.rotation, new_height).ok()?;
                        let regs = stake_checked_members(
                            proposed.members.values(),
                            &staged.maps.l2_signers,
                            &staged.maps.accounts,
                        );
                        test.resolve(&self.chain_id, &accounting, state, &regs, new_height)
                            .ok()
                    })
                });
                let committee = if e.self_test.is_some() {
                    candidate.as_ref()
                } else {
                    current
                };
                let mut crl_tbs = None;
                let invalid = new_height > e.valid_through
                    || e.spec.as_ref().is_some_and(|s| {
                        timestamp_unix_ms / 1000 > s.caa_valid_through_secs
                            || !s.identities_valid(call.caller_account(), &staged.maps.identities)
                            || s.recheck_org(
                                call.caller_account(),
                                new_height,
                                timestamp_unix_ms,
                                |key| {
                                    staged.maps.apps
                                        .get(key)
                                        .cloned()
                                        .ok_or_else(|| "missing organization evidence".into())
                                },
                            )
                            .is_err()
                    })
                    || if e.self_test.is_some() {
                        committee.is_none()
                            || (slot == ThresholdKeySlot::VetKd && accounting.master.retired)
                    } else if let Some(crl) = &e.crl {
                        crl_tbs = staged.maps.smt.frozen_crl_tbs(crl, e.context.enqueued_height)?;
                        crl_tbs.is_none()
                            || committee.is_none_or(|c| {
                                qtn_zk::threshold::hash("IssuerKey", &c.public_key_bytes).ok()
                                    != Some(*e.context.key_id)
                            })
                            || timestamp_unix_ms / 1000
                                >= crl
                                    .this_update
                                    .saturating_add(crate::orders::CRL_LIFETIME / 2)
                    } else {
                        match &call {
                            QueuedThresholdSyscall::ThresholdX509Sign { serial_be, .. } => {
                                let key = cert_smt_key(&self.ica_ski, serial_be);
                                staged.maps.smt.records.get(&key).is_none_or(|r| {
                                    r.status
                                        != (CertLifecycleStatus::PendingIssuance { call_id: id })
                                })
                            }
                            QueuedThresholdSyscall::VetKdDerive { .. } => {
                                // Only genuine master retirement (or missing master) invalidates an
                                // in-flight order; during the 1-block epoch gap between
                                // `ActivateResharedEpoch` and `CompleteVetKdBatchHandover`,
                                // `committee` is temporarily `None` so any open attempt closes
                                // below while preserving the order and its reserved hold.
                                accounting.master.retired
                                    || registered_key.is_some_and(|_| record.is_none())
                            }
                        }
                    };
                if let Some(ref mut fc) = filter_ctx {
                    if (new_height > until || invalid) && cmd_obj.is_some() {
                        if let Some(dropped) = cmd_obj.take() {
                            fc.stale_threshold_keys.push(dropped.pool_key());
                        }
                    }
                }
                let mut result = None;
                if new_height > until {
                    result = Some(Err("ORDER_EXPIRED".to_string()));
                } else if invalid {
                    result = Some(Err("ORDER_AUTHORIZATION_LOST".to_string()));
                } else {
                    if e.current().is_some_and(|a| {
                        committee.is_none_or(|s| s.epoch != a.exec_epoch)
                            || new_height > e.attempt_deadline
                    }) {
                        if cmd_obj.is_some() {
                            if let Some(ref mut fc) = filter_ctx {
                                if let Some(dropped) = cmd_obj.take() {
                                    fc.stale_threshold_keys.push(dropped.pool_key());
                                }
                            } else {
                                return Err("stale attempt must close before reassignment".into());
                            }
                        }
                        e.close()?;
                    }
                    if let Some(full_cmd) = cmd_obj.as_ref() {
                        let action = &full_cmd.action;
                        let is_filtering_cmd = filter_ctx.is_some();
                        let saved_cmd_state = is_filtering_cmd.then(|| {
                            staged.maps.smt.begin_savepoint();
                            staged.maps.identities.begin_savepoint();
                            (e.clone(), accounting.clone(), staged.history.clone())
                        });
                        let mut cmd_dirty = DirtyStateTracker::default();
                        let cmd_res: Result<Option<Result<ThresholdSyscallReceipt, String>>, String> = (|| {
                            let state = match committee {
                                Some(st) => st,
                                None if is_filtering_cmd && registered_key.is_some() => {
                                    return Err("DEFER:VETKD_MASTER_COMMITTEE_NOT_READY".into());
                                }
                                None => return Err("committee not active".into()),
                            };
                            let eligible = stake_checked_members(
                                state.members.values(),
                                &staged.maps.l2_signers,
                                &staged.maps.accounts,
                            );
                            let roster = Roster {
                                state,
                                registrations: &eligible,
                            };
                            if eligible.values().filter(|r| r.active).count() < state.threshold {
                                return Err("insufficient eligible signers".into());
                            }
                            // A new release requires the live overlay. Receipt settlement
                            // attests to a previously authorized, durably bound output.
                            if matches!(
                                action,
                                crate::threshold::Action::AuthorizeVetKdAttempt { .. }
                            ) {
                                if staged.qvsp.is_some_and(|q| q.derivations_paused(new_height)) {
                                    return Err("G2_DERIVATIONS_PAUSED".into());
                                }
                                if let Some(app) = call.app_derivation(&self.chain_id)? {
                                    app.check_route(
                                        staged.qvsp,
                                        new_height,
                                        record,
                                        accounting.vetkd_active(),
                                    )?;
                                    app.check_overlay(
                                        staged.qvsp,
                                        record.is_some(),
                                        new_height,
                                        timestamp_unix_ms,
                                        &staged.maps.apps,
                                        &staged.maps.identities,
                                        &staged.maps.smt.records,
                                    )?;
                                }
                            }
                            let mut cmd_result = None;
                            if let Some(rec) = e.advance_with_mode(
                                new_height,
                                &call,
                                &roster,
                                accounting,
                                action,
                                crl_tbs.as_deref(),
                                witness_free_replay,
                            )? {
                                if is_filtering_cmd
                                    && registered_key.is_none()
                                    && stage1_new_vetkd_count > 0
                                    && (accounting.master.retired
                                        || accounting
                                            .master
                                            .used
                                            .saturating_add(stage1_new_vetkd_count)
                                            > accounting.master.limit)
                                {
                                    return Err("DEFER:MASTER_HEADROOM_RESERVED".into());
                                }
                                if let Some(spec) = &e.spec {
                                    let key =
                                        cert_smt_key(&self.ica_ski, &spec.registration.serial_bytes);
                                    for uri in &spec.uri_sans {
                                        if let Some(old) = supersede_identity_record_key(
                                            &mut staged.maps.smt,
                                            &staged.maps.identities,
                                            uri,
                                            &block_time_utc,
                                            new_height,
                                        )? {
                                            cmd_dirty.certs.insert(old);
                                            cmd_dirty.ct_events.push(staged.maps.smt.records[&old].clone());
                                        }
                                        bind_identity(
                                            &mut staged.maps.identities,
                                            uri,
                                            call.caller_account(),
                                            key,
                                            new_height,
                                        );
                                        cmd_dirty.identities.insert(uri.clone());
                                    }
                                }
                                if let (
                                    Action::DeliverVetKdReceipt { derivation: x },
                                    Some(d),
                                    None,
                                ) = (action, e.derivation.as_ref(), &e.self_test)
                                {
                                    let members = Record::committee(
                                        new_height,
                                        roster.state,
                                        &staged.maps.l2_signers,
                                    )?;
                                    let input =
                                        crate::pq_vetkd::protocol::ShareInput::from_call(&call, d)?;
                                    let input_digest = input.digest()?;
                                    let deriv_rec = Record::new(
                                        new_height,
                                        EvidenceRecord::Derivation {
                                            derivation: d.clone(),
                                            input_digest,
                                            roster: members.id,
                                        },
                                    )?;
                                    let is_public_tpk = e.beacon_round.is_some()
                                        || parse_chain_timelock_utc_scope(&self.chain_id, &input.scope)
                                            .is_some_and(|_| {
                                                (input.identity.is_empty()
                                                    || input.identity
                                                        == crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY)
                                                    && input.tpk
                                                        == crate::pq_vetkd::derive_public_transport_keypair(
                                                            &self.chain_id,
                                                            &input.scope,
                                                            &input.identity,
                                                        )
                                                        .0
                                            });
                                    let aggregate_digest = crate::threshold::Id::new(
                                        qtn_zk::threshold::hash("VetKdAggregate", &x.aggregate)?,
                                    );
                                    let delivery_rec = Record::new(
                                        new_height,
                                        EvidenceRecord::VetKdDelivery {
                                            derivation_anchor: deriv_rec.id,
                                            call_id: id,
                                            contributions_root: x.contributions_root,
                                            requester: call.caller_account(),
                                            paid_gas: call.paid_gas(),
                                            delivered_height: new_height,
                                            challenge_until_height: new_height.saturating_add(
                                                crate::threshold_history::VETKD_DISPUTE_CHALLENGE_WINDOW_BLOCKS,
                                            ),
                                            response_deadline_height: 0,
                                            proven_signers: Vec::new(),
                                            resolved: false,
                                            debited_account: Some(e.debited_account),
                                            output_digests: x.output_digests.clone(),
                                            aggregate_digest,
                                            public_tpk_verified: is_public_tpk,
                                            enqueued_height: call.enqueued_height(),
                                        },
                                    )?;
                                    for entry in [members, deriv_rec, delivery_rec] {
                                        cmd_dirty.threshold_history.insert(entry.id);
                                        staged.history.put(entry);
                                    }
                                }
                                let rec = if let Some(t) = &e.self_test {
                                    let master = if slot == ThresholdKeySlot::VetKd {
                                        self.vetkd_mpk.for_epoch(state)?
                                    } else {
                                        std::borrow::Cow::Borrowed(&self.vetkd_mpk)
                                    };
                                    call.finish_test(t, accounting, &master, new_height, action)?
                                } else {
                                    rec
                                };
                                if is_filtering_cmd {
                                    if let (
                                        QueuedThresholdSyscall::VetKdDerive {
                                            enforced_scope,
                                            identity,
                                            tpk,
                                            ..
                                        },
                                        ThresholdSyscallReceipt::VetKdDerived {
                                            aggregated_share, ..
                                        },
                                    ) = (&call, &rec)
                                    {
                                        let master = order_mpk.for_epoch(
                                            staged.maps.committee_epochs
                                                .get(&ThresholdKeySlot::VetKd)
                                                .ok_or("missing vetKD epoch")?,
                                        )?;
                                        let b_round = e.beacon_round.or_else(|| {
                                            (identity
                                                == crate::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY)
                                                .then(|| {
                                                    parse_chain_beacon_round_scope(
                                                        &self.chain_id,
                                                        enforced_scope,
                                                    )
                                                })
                                                .flatten()
                                        });
                                        if let Some(round) = b_round {
                                            if staged.submitted_rounds.contains(&round) {
                                                return Err("DEFER:BEACON_SEED_IN_DELIVERY_BLOCK".into());
                                            }
                                            let (expected_tpk, pub_tsk) =
                                                crate::pq_vetkd::derive_public_transport_keypair(
                                                    &self.chain_id,
                                                    enforced_scope,
                                                    identity,
                                                );
                                            if *tpk != expected_tpk {
                                                return Err("STRONG_BEACON_TPK_MISMATCH".into());
                                            }
                                            crate::pq_vetkd::client_recover_and_verify_identity_key(
                                                &master,
                                                &pub_tsk,
                                                enforced_scope,
                                                identity,
                                                aggregated_share,
                                            )?;
                                        } else if parse_chain_timelock_utc_scope(
                                            &self.chain_id,
                                            enforced_scope,
                                        )
                                        .is_some()
                                            && (identity.is_empty()
                                                || identity
                                                    == crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY)
                                        {
                                            let (pub_tpk, pub_tsk) =
                                                crate::pq_vetkd::derive_public_transport_keypair(
                                                    &self.chain_id,
                                                    enforced_scope,
                                                    identity,
                                                );
                                            if *tpk == pub_tpk {
                                                let sk_tl = crate::pq_vetkd::client_recover_and_verify_identity_key(
                                                    &master,
                                                    &pub_tsk,
                                                    enforced_scope,
                                                    identity,
                                                    aggregated_share,
                                                )?;
                                                sk_tl.to_compact_cbor_bytes()?;
                                            }
                                        }
                                    }
                                }
                                cmd_result = Some(Ok(rec));
                            } else {
                                if is_filtering_cmd
                                    && registered_key.is_none()
                                    && stage1_new_vetkd_count > 0
                                    && (accounting.master.retired
                                        || accounting
                                            .master
                                            .used
                                            .saturating_add(stage1_new_vetkd_count)
                                            > accounting.master.limit)
                                {
                                    return Err("DEFER:MASTER_HEADROOM_RESERVED".into());
                                }
                                // Retain the finalized participant lock as the only valid
                                // anchor for signed MPC broadcast conflicts.
                                if e.current().is_some() {
                                    let members = Record::committee(
                                        new_height,
                                        roster.state,
                                        &staged.maps.l2_signers,
                                    )?;
                                    let roster = members.id;
                                    let body = if let Some(s) = &e.signing {
                                        let QueuedThresholdSyscall::ThresholdX509Sign {
                                            tbs_der, ..
                                        } = &call
                                        else {
                                            return Err("wrong batch type".into());
                                        };
                                        let tbs = crl_tbs.as_deref().unwrap_or(tbs_der.as_slice());
                                        let pk: &[u8; PK_BYTES] = committee
                                            .ok_or("missing committee")?
                                            .public_key_bytes
                                            .as_slice()
                                            .try_into()
                                            .map_err(|_| "bad signing key")?;
                                        let mu = ByteArray::new(compute_mu(
                                            &compute_tr(pk),
                                            tbs,
                                            call.signing_context(),
                                        ));
                                        EvidenceRecord::Batch {
                                            signing: s.clone(),
                                            roster,
                                            mu,
                                        }
                                    } else {
                                        let derivation =
                                            e.derivation.clone().ok_or("missing decision")?;
                                        let input_digest =
                                            crate::pq_vetkd::protocol::ShareInput::from_call(
                                                &call,
                                                &derivation,
                                            )?
                                            .digest()?;
                                        EvidenceRecord::Derivation {
                                            derivation,
                                            input_digest,
                                            roster,
                                        }
                                    };
                                    for entry in [members, Record::new(new_height, body)?] {
                                        cmd_dirty.threshold_history.insert(entry.id);
                                        staged.history.put(entry);
                                    }
                                }
                            }
                            Ok(cmd_result)
                        })();
                        match cmd_res {
                            Ok(r_opt) => {
                                if is_filtering_cmd {
                                    staged.maps.smt.commit_savepoint();
                                    staged.maps.identities.commit_savepoint();
                                    accepted_threshold_cmds.push(cmd_obj.take().unwrap());
                                }
                                tx_dirty.extend(cmd_dirty);
                                result = r_opt;
                            }
                            Err(err) => {
                                if let Some((prev_e, prev_acc, prev_hist)) = saved_cmd_state {
                                    staged.maps.smt.rollback_savepoint();
                                    staged.maps.identities.rollback_savepoint();
                                    e = prev_e;
                                    *accounting = prev_acc;
                                    staged.history = prev_hist;
                                    let dropped = cmd_obj.take().unwrap();
                                    if let Some(ref mut fc) = filter_ctx {
                                        if err.starts_with("DEFER:") {
                                            fc.deferred_threshold_keys.push(dropped.pool_key());
                                        } else {
                                            fc.stale_threshold_keys.push(dropped.pool_key());
                                        }
                                    }
                                } else {
                                    return Err(err);
                                }
                            }
                        }
                    }
                    if e.current().is_some() && new_height >= e.attempt_deadline && result.is_none()
                    {
                        e.close()?;
                    }
                    if result.is_none() && new_height == until {
                        result = Some(Err("ORDER_EXPIRED".to_string()));
                    } else if result.is_none()
                        && slot == ThresholdKeySlot::VetKd
                        && e.derivation.is_none()
                        && accounting.master.used >= accounting.master.limit
                    {
                        result = Some(Err("MASTER_EXHAUSTED".to_string()));
                    }
                }
                if invalid && cmd_obj.is_some() || new_height > until && cmd_obj.is_some() {
                    return Err("command for stale or revoked order".into());
                }
                if let Some(key) = registered_key {
                    if e.next_attempt != initial_attempt || result.is_some() {
                        let master = staged.maps.masters.get_mut(&key).ok_or("UNKNOWN_VETKD_MASTER")?;
                        if e.next_attempt != initial_attempt {
                            master.record_attempt(&e)?;
                        }
                        if result.is_some() {
                            master.settle_order(&e)?;
                        }
                        if result.as_ref().is_some_and(Result::is_err) {
                            if let Some(marker) = spent_scheduled_pulse(&call, &e) {
                                let key = marker.state_key();
                                staged.maps.beacon_entries.insert(key, marker);
                                tx_dirty.beacon_entries.insert(key);
                            }
                        }
                        tx_dirty.vetkd_masters.insert(key);
                    }
                }
                if let Some(rec) = result {
                    if registered_key.is_none() {
                        accounting.settle_vetkd(&e)?;
                    }
                    tx_dirty.syscalls.insert(id);
                    outcomes.insert(id, rec);
                    *call.execution_mut() = Some(e);
                    ready_syscalls.push(call);
                } else {
                    if call.execution() != Some(&e) {
                        tx_dirty.syscalls.insert(id);
                    }
                    *call.execution_mut() = Some(e);
                    staged.queued.push(call);
                }
            }
            for tag in 1..=3 {
                let Some(full_cmd) = commands.remove(&(0, tag)) else {
                    continue;
                };
                let is_filtering_cmd = filter_ctx.is_some();
                let prev_grant_state = is_filtering_cmd.then(|| {
                    (
                        staged.next_call_id,
                        accounting.clone(),
                        staged.queued.len(),
                    )
                });
                let grant_res: Result<u64, String> = (|| {
                    let Action::AuthorizeCommitteeSelfTest { grant } = &full_cmd.action else {
                        return Err("invalid self-test command".into());
                    };
                    let slot = grant.target.slot;
                    if self.pending_syscalls.iter().any(|q| {
                        q.execution()
                            .filter(|e| new_height <= e.context.expires_at_height)
                            .and_then(|e| e.self_test.as_ref())
                            .is_some_and(|t| t.slot == slot)
                    }) {
                        return Err("test already pending".into());
                    }
                    let state = staged.maps.committee_epochs
                        .get(&slot)
                        .ok_or("missing self-test slot")?;
                    if self.committee_epochs.get(&slot) != Some(state) {
                        return Err("test target must be finalized".into());
                    }
                    let target =
                        crate::threshold::candidate(state, grant.target.rotation, new_height)?;
                    if target.members.values().any(|a| {
                        staged.maps.accounts
                            .get(a)
                            .is_none_or(|x| x.signer_bond() < MIN_L2_SIGNER_BOND_UQTN)
                    }) {
                        return Err("ineligible self-test committee".into());
                    }
                    let test_regs = member_registrations_raw(
                        state.members.values().chain(target.members.values()),
                        &staged.maps.l2_signers,
                    );
                    grant.verify_with_mode(
                        &self.chain_id,
                        new_height,
                        &accounting,
                        state,
                        &test_regs,
                        &self.vetkd_mpk,
                        witness_free_replay,
                    )?;
                    let id = allocate_call_id(&mut staged.next_call_id)?;
                    staged.queued.push(grant.enqueue(
                        &self.chain_id,
                        new_height,
                        id,
                        &mut accounting,
                    )?);
                    if is_filtering_cmd
                        && stage1_new_vetkd_count > 0
                        && (accounting.master.retired
                            || accounting
                                .master
                                .used
                                .saturating_add(stage1_new_vetkd_count)
                                > accounting.master.limit)
                    {
                        return Err("DEFER:MASTER_HEADROOM_RESERVED".into());
                    }
                    Ok(id)
                })();
                match grant_res {
                    Ok(id) => {
                        tx_dirty.syscalls.insert(id);
                        if is_filtering_cmd {
                            accepted_threshold_cmds.push(full_cmd);
                        }
                    }
                    Err(err) => {
                        if let Some((prev_id, prev_acc, prev_len)) = prev_grant_state {
                            staged.next_call_id = prev_id;
                            accounting = prev_acc;
                            staged.queued.truncate(prev_len);
                            if let Some(ref mut fc) = filter_ctx {
                                if err.starts_with("DEFER:") {
                                    fc.deferred_threshold_keys.push(full_cmd.pool_key());
                                } else {
                                    fc.stale_threshold_keys.push(full_cmd.pool_key());
                                }
                            }
                        } else {
                            return Err(err);
                        }
                    }
                }
            }
            accounting.spent_bundles.retain(|(tag, _, epoch), _| {
                staged.maps.committee_epochs
                    .values()
                    .any(|s| s.key_slot.tag_byte() == *tag && *epoch >= s.epoch)
            });
            if !commands.is_empty() {
                if let Some(ref mut fc) = filter_ctx {
                    for (k, _) in commands {
                        fc.stale_threshold_keys.push(k);
                    }
                } else {
                    return Err("unknown, terminal or unfinalized order".into());
                }
            }
            if filter_ctx.is_some() {
                for command in accepted_threshold_cmds {
                    self.pending_system_ops.push(SystemOp::Threshold { command });
                }
            }
            if staged.queued
                .iter()
                .filter(|q| {
                    q.execution().is_none_or(|e| {
                        e.crl.is_none() && e.self_test.is_none() && e.beacon_round.is_none()
                    })
                })
                .count()
                > MAX_PENDING
            {
                return Err("threshold backlog full".into());
            }
            for call in &mut staged.queued {
                if call.enqueued_height() != new_height || call.execution().is_some() {
                    continue;
                }
                let (spec, valid) = match staged.specs.remove(&call.call_id()) {
                    Some((spec, valid)) => (Some(spec), valid),
                    None => (None, u64::MAX),
                };
                let fee = staged.payers.remove(&call.call_id()).ok_or("missing order fee")?;
                let keyed = staged.keyed_orders.remove(&call.call_id());
                let scoped = keyed.map(|(key, _)| {
                    staged.maps.masters
                        .get(&key)
                        .unwrap()
                        .order_accounting(&accounting)
                });
                call.enqueue(
                    &self.chain_id,
                    scoped.as_ref().unwrap_or(&accounting),
                    &self.ica_transcript.pk_bytes,
                    spec,
                    valid,
                    fee,
                )?;
                call.execution_mut().as_mut().unwrap().registered_hold =
                    keyed.map(|(_, hold)| hold);
            }
            // A caller can keep only one derivation order in flight, including
            // paid-by-another-account requests and the gaps between attempts.
            let mut callers = BTreeSet::new();
            for call in &staged.queued {
                if matches!(call, QueuedThresholdSyscall::VetKdDerive { .. })
                    && call
                        .execution()
                        .is_none_or(|e| e.self_test.is_none() && e.beacon_round.is_none())
                    && !callers.insert(call.caller_account())
                {
                    return Err("vetKD order already pending for caller".into());
                }
            }
        } else {
            if self
                .pending_syscalls
                .iter()
                .any(|c| c.execution().is_some())
            {
                return Err("Simplex orders cannot use direct signing".into());
            }
            ready_syscalls.clone_from(&self.pending_syscalls);
            tx_dirty
                .syscalls
                .extend(ready_syscalls.iter().map(QueuedThresholdSyscall::call_id));
        }

        // Replay: the threshold network is not re-queried; the recorded receipts (committed in
        // `receipts_root`) must match any deterministic Stage-1 challenge refund receipts plus
        // exactly the queued Stage-2 calls, in order.
        let stage1_receipts_len = staged.delivered.len();
        let recorded_receipts = replay.filter(|_| !simplex).map(|b| &b.delivered_receipts);
        if let Some(rec) = recorded_receipts {
            let expected_len = stage1_receipts_len + ready_syscalls.len();
            if rec.len() != expected_len || rec[..stage1_receipts_len] != staged.delivered[..] {
                return Err(format!(
                    "REPLAY_DIVERGED: block #{} receipt count {} != expected {}",
                    new_height,
                    rec.len(),
                    expected_len
                ));
            }
            let mut bad_call_id = None;
            for (r, c) in rec[stage1_receipts_len..].iter().zip(&ready_syscalls) {
                let valid_match = r.call_id() == c.call_id()
                    && r.completed_height() == new_height
                    && match (r, c) {
                        (
                            ThresholdSyscallReceipt::SyscallFailed { caller_account, .. },
                            call,
                        ) => *caller_account == call.caller_account(),
                        (
                            ThresholdSyscallReceipt::VetKdDerived {
                                enforced_scope: rs,
                                identity: ri,
                                aggregated_share,
                                delivery_epoch: None,
                                ..
                            },
                            QueuedThresholdSyscall::VetKdDerive {
                                enforced_scope: cs,
                                identity: ci,
                                ..
                            },
                        ) => {
                            let expected_t = staged.maps.committee_epochs
                                .get(&ThresholdKeySlot::VetKd)
                                .map(|s| s.threshold)
                                .unwrap_or(self.vetkd_mpk.threshold);
                            rs == cs
                                && ri == ci
                                && aggregated_share.validate_for_threshold(expected_t).is_ok()
                        }
                        (
                            ThresholdSyscallReceipt::X509CertificateIssued {
                                serial_hex,
                                cert_der,
                                ..
                            },
                            QueuedThresholdSyscall::ThresholdX509Sign {
                                serial_be, tbs_der, ..
                            },
                        ) => {
                            *serial_hex == hex::encode(serial_be)
                                && cert_der.len() > SIG_BYTES
                                && cert_der.as_slice()
                                    == assemble_x509_certificate_der(
                                        tbs_der,
                                        cert_der[cert_der.len() - SIG_BYTES..].try_into().unwrap(),
                                    )
                                && verify_and_extract_x509_cert_serial_and_pk(
                                    cert_der,
                                    &self.ica_transcript.pk_bytes,
                                )
                                .is_ok_and(|(extracted_serial, _)| {
                                    extracted_serial == serial_be.as_slice()
                                })
                        }
                        _ => false,
                    };
                if !valid_match {
                    bad_call_id = Some(c.call_id());
                    break;
                }
            }
            if let Some(cid) = bad_call_id {
                return Err(format!(
                    "REPLAY_DIVERGED: block #{} receipt for call_id={} does not match queued syscall or fails signature verification",
                    new_height, cid
                ));
            }
        }

        for (call_index, call) in ready_syscalls.iter().enumerate() {
            let pending_key = match call {
                QueuedThresholdSyscall::ThresholdX509Sign { serial_be, .. }
                    if !serial_be.is_empty() =>
                {
                    Some(cert_smt_key(&self.ica_ski, serial_be))
                }
                _ => None,
            };
            let revoked = pending_key.is_some_and(|key| {
                staged.maps.smt.records.get(&key).is_none_or(|r| {
                    r.status
                        != (CertLifecycleStatus::PendingIssuance {
                            call_id: call.call_id(),
                        })
                })
            });
            let res: Result<ThresholdSyscallReceipt, String> = if simplex {
                outcomes
                    .remove(&call.call_id())
                    .ok_or("missing order result")?
            } else if revoked {
                Err("ORDER_REVOKED".into())
            } else {
                match recorded_receipts {
                    Some(rec) => match &rec[stage1_receipts_len + call_index] {
                        ThresholdSyscallReceipt::SyscallFailed { error, .. } => Err(error.clone()),
                        ok => Ok(ok.clone()),
                    },
                    None => match call {
                        QueuedThresholdSyscall::VetKdDerive {
                            call_id,
                            enforced_scope,
                            identity,
                            ciphertext,
                            tpk,
                            ..
                        } => {
                            let (pub_tpk, pub_tsk) =
                                crate::pq_vetkd::derive_public_transport_keypair(
                                    &self.chain_id,
                                    enforced_scope,
                                    identity,
                                );
                            let verify_tsk = if *tpk == pub_tpk {
                                Some(&pub_tsk)
                            } else {
                                None
                            };
                            self.p2p_cluster
                                .derive_vetkd_with_live_quorum_optional_ct_verified(
                                    *call_id,
                                    enforced_scope,
                                    identity,
                                    staged.maps.committee_epochs
                                        .get(&ThresholdKeySlot::VetKd)
                                        .map(|s| s.threshold)
                                        .unwrap_or(self.vetkd_mpk.threshold),
                                    ciphertext.as_ref(),
                                    tpk,
                                    verify_tsk,
                                )
                                .map(|agg| ThresholdSyscallReceipt::VetKdDerived {
                                    call_id: *call_id,
                                    completed_height: new_height,
                                    enforced_scope: enforced_scope.clone(),
                                    identity: identity.clone(),
                                    aggregated_share: agg,
                                    delivery_epoch: None,
                                })
                        }
                        QueuedThresholdSyscall::ThresholdX509Sign {
                            call_id,
                            signer_quorum,
                            serial_be,
                            tbs_der,
                            ..
                        } => (PresigCoordinator {
                            p2p_cluster: &self.p2p_cluster,
                            ica_transcript: &self.ica_transcript,
                            public_bundle_queue: &mut self.public_bundle_queue,
                            presig_holders: &mut self.presig_holders,
                            next_bundle_id: &mut self.next_bundle_id,
                            presig_bundles_generated: &mut self.presig_bundles_generated,
                        })
                        .threshold_sign(signer_quorum, tbs_der)
                        .map(|(sig, win_slot)| ThresholdSyscallReceipt::X509CertificateIssued {
                            call_id: *call_id,
                            completed_height: new_height,
                            serial_hex: hex::encode(serial_be),
                            cert_der: ByteBuf::from(assemble_x509_certificate_der(tbs_der, &sig)),
                            winning_slot: win_slot,
                        }),
                    },
                }
            };

            match res {
                Ok(rec) => {
                    if let Some(key) = pending_key {
                        if revoked {
                            return Err("order already revoked".into());
                        }
                        let mut record = staged.maps.smt.records[&key].clone();
                        record.status = CertLifecycleStatus::Active;
                        record.updated_at_height = new_height;
                        staged.maps.smt.try_upsert_record(key, record.clone(), new_height)?;
                        tx_dirty.certs.insert(key);
                        tx_dirty.ct_events.push(record);
                    }
                    if let (
                        QueuedThresholdSyscall::VetKdDerive {
                            enforced_scope,
                            identity,
                            tpk,
                            execution,
                            ..
                        },
                        ThresholdSyscallReceipt::VetKdDerived {
                            aggregated_share, ..
                        },
                    ) = (call, &rec)
                    {
                        let registered_key = execution
                            .as_ref()
                            .and_then(|e| e.registered_hold.map(|_| e.context.key_id));
                        let order_mpk = if let Some(key) = registered_key {
                            &staged.maps.masters.get(&*key).ok_or("UNKNOWN_VETKD_MASTER")?.mpk
                        } else {
                            &self.vetkd_mpk
                        };
                        let master = if simplex {
                            order_mpk.for_epoch(
                                staged.maps.committee_epochs
                                    .get(&ThresholdKeySlot::VetKd)
                                    .ok_or("missing vetKD epoch")?,
                            )?
                        } else {
                            std::borrow::Cow::Borrowed(&self.vetkd_mpk)
                        };
                        let beacon_round = execution
                            .as_ref()
                            .and_then(|e| e.beacon_round)
                            .or_else(|| {
                                (identity == crate::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY)
                                    .then(|| {
                                        parse_chain_beacon_round_scope(
                                            &self.chain_id,
                                            enforced_scope,
                                        )
                                    })
                                    .flatten()
                            });
                        if let Some(round) = beacon_round {
                            // `R2-TB-01`: Forbid any `SubmitBeaconSeed` for `round` in the same
                            // block that delivers `round`'s threshold key (prevents Byzantine
                            // delivery-block proposer from decrypting `sk_r` and grinding a seed).
                            if staged.submitted_rounds.contains(&round) {
                                return Err(format!(
                                    "BEACON_SEED_IN_DELIVERY_BLOCK_FORBIDDEN: block #{} cannot both submit a seed for round {} and settle it",
                                    new_height, round
                                ));
                            }
                            let (expected_tpk, pub_tsk) =
                                crate::pq_vetkd::derive_public_transport_keypair(
                                    &self.chain_id,
                                    enforced_scope,
                                    identity,
                                );
                            if *tpk != expected_tpk {
                                return Err(
                                    "STRONG_BEACON_TPK_MISMATCH: beacon call did not use canonical tpk_pub"
                                        .into(),
                                );
                            }
                            let sk_beacon =
                                match crate::pq_vetkd::client_recover_and_verify_identity_key(
                                    &master,
                                    &pub_tsk,
                                    enforced_scope,
                                    identity,
                                    aggregated_share,
                                ) {
                                    Ok(sk) => sk,
                                    Err(e) if !simplex => {
                                        // `R2-VK-02` & `R2-TB-01`: Single-host fallback degrades cleanly
                                        // to `SyscallFailed` while retiring `round` (`weak = true`) and
                                        // purging `NS_BEACON_BUF` so seed collection never re-opens on `round`.
                                        self.retire_failed_strong_beacon_round(
                                            accounting.active_vetkd_master(),
                                            round,
                                            call.enqueued_height(),
                                            execution.as_ref().and_then(|ex| ex.beacon_seed_set_root),
                                            new_height,
                                            timestamp_unix_ms,
                                            effective_slot,
                                            &staged.maps.accounts,
                                            &mut staged.maps.beacon_buffer,
                                            &mut staged.maps.beacon_entries,
                                            &mut tx_dirty,
                                            staged_latest_strong_beacon,
                                            &mut staged_latest_strong_beacon_round,
                                            &mut staged_active_round_start_height,
                                            &mut staged_active_round_start_slot,
                                        );
                                        staged.delivered.push(
                                            ThresholdSyscallReceipt::SyscallFailed {
                                                debited_account: call.caller_account(),
                                                call_id: call.call_id(),
                                                completed_height: new_height,
                                                caller_account: call.caller_account(),
                                                error: truncate_error(&format!(
                                                    "STRONG_BEACON_KEY_RECOVERY_FAILED: {e}"
                                                )),
                                                refunded_gas: 0,
                                            },
                                        );
                                        continue;
                                    }
                                    Err(e) => return Err(e),
                                };
                            let sk_digest = sk_beacon.canonical_sk_digest()?;
                            let enqueued_h = call.enqueued_height();
                            let round_commits: Vec<BeaconSeedCommitmentRecord> =
                                staged.maps.beacon_buffer
                                    .iter()
                                    .filter(|((r, _), _)| *r == round)
                                    .map(|(_, rec)| rec.clone())
                                    .collect();
                            // `R2-TB-01` & `V07`: Defense-in-depth verification that every settled
                            // seed was committed strictly BEFORE derivation enqueue AND matches
                            // the frozen `seed_set_root` committed at enqueue!
                            if round_commits.iter().any(|rec| rec.committed_height >= enqueued_h) {
                                return Err(format!(
                                    "BEACON_SEED_AFTER_TRIGGER_FORBIDDEN: round {} buffer contains seed with committed_height >= enqueued_height {}",
                                    round, enqueued_h
                                ));
                            }
                            let commit_refs: Vec<(&AccountId, &BeaconSeedCommitmentRecord)> =
                                round_commits.iter().map(|r| (&r.contributor, r)).collect();
                            let actual_seed_set_root =
                                compute_beacon_seed_set_root(round, &commit_refs);
                            if let Some(expected_root) =
                                execution.as_ref().and_then(|e| e.beacon_seed_set_root)
                            {
                                if *expected_root != actual_seed_set_root {
                                    return Err(format!(
                                        "BEACON_SEED_SET_ROOT_MISMATCH: round {} frozen root {} != settled root {}",
                                        round,
                                        hex::encode(*expected_root),
                                        hex::encode(actual_seed_set_root)
                                    ));
                                }
                            }
                            let total_distinct_committers = round_commits.len() as u32;
                            // Only a landmark-authenticated historical header can substitute for
                            // pruned ciphertexts. Live validators always run the full FO check.
                            let pruned = round_commits.iter().any(|r| r.ciphertext.is_none());
                            let archived = if pruned {
                                let a = replay_settlement
                                    .filter(|_| witness_free_replay)
                                    .ok_or("BEACON_SEED_WITNESS_MISSING")?;
                                if a.round != round
                                    || a.master_key_id
                                        != registered_key
                                            .or_else(|| accounting.active_vetkd_master())
                                    || a.target_height != enqueued_h
                                    || a.resolved_height != new_height
                                    || a.resolved_timestamp_unix_ms != timestamp_unix_ms
                                    || *a.sk_digest != sk_digest
                                    || *a.seed_set_root != actual_seed_set_root
                                    || !a.slashed_contributors.windows(2).all(|w| w[0] < w[1])
                                    || a.slashed_contributors
                                        .iter()
                                        .any(|id| !staged.maps.beacon_buffer.contains_key(&(round, *id)))
                                {
                                    return Err("BEACON_REPLAY_SETTLEMENT_MISMATCH".into());
                                }
                                Some(a)
                            } else {
                                None
                            };
                            let decrypt = |rec: &BeaconSeedCommitmentRecord| {
                                let pt = zeroize::Zeroizing::new(
                                    crate::pq_vetkd::vetkd_ibe_decrypt(
                                        &master,
                                        &sk_beacon,
                                        rec.ciphertext.as_deref()?,
                                    )
                                    .ok()?,
                                );
                                <[u8; 32]>::try_from(pt.as_slice())
                                    .ok()
                                    .map(zeroize::Zeroizing::new)
                            };
                            // Indexed parallel iteration preserves the overlay's AccountId order.
                            let decoded: Vec<_> = if pruned {
                                Vec::new()
                            } else if round_commits.len() >= 4 {
                                round_commits.par_iter().map(decrypt).collect()
                            } else {
                                round_commits.iter().map(decrypt).collect()
                            };
                            let mut slashed_contributors = Vec::new();
                            for (i, rec) in round_commits.iter().enumerate() {
                                let key = (round, rec.contributor);
                                staged.maps.beacon_buffer.remove(&key);
                                tx_dirty.beacon_buffer.insert(key);
                                let invalid = match archived {
                                    Some(a) => a
                                        .slashed_contributors
                                        .binary_search(&rec.contributor)
                                        .is_ok(),
                                    None => decoded[i].is_none(),
                                };
                                if invalid {
                                    Self::slash_validator_stake_on_staged(
                                        staged.maps.rewards.g0.as_deref_mut(),
                                        &mut staged.maps.stake,
                                        stake_time,
                                        false,
                                        &mut staged.maps.accounts,
                                        self.insurance_pool_account,
                                        rec.contributor,
                                        SLASH_BPS_BEACON_GARBAGE,
                                        &mut staged.amounts.slashed_uqtn,
                                        &mut staged.amounts.slash_burned_uqtn,
                                    )?;
                                    tx_dirty.accounts.insert(rec.contributor);
                                    tx_dirty.accounts.insert(self.insurance_pool_account);
                                    slashed_contributors.push(rec.contributor);
                                }
                            }
                            let contributor_count =
                                total_distinct_committers - slashed_contributors.len() as u32;
                            let min_contributors =
                                self.max_beacon_seed_contributors_on(&staged.maps.accounts) as u32;
                            let weak = contributor_count == 0
                                || total_distinct_committers < min_contributors;
                            let beacon_output: Hash256 = if let Some(a) = archived {
                                if a.weak != weak
                                    || a.min_contributors != min_contributors
                                    || a.contributor_count != contributor_count
                                {
                                    return Err("BEACON_REPLAY_CONTRIBUTOR_MISMATCH".into());
                                }
                                *a.beacon_output
                            } else {
                                use sha3::Digest;
                                let mut bh = Sha3_256::new();
                                bh.update(b"QTN-STRONG-BEACON-V1|");
                                bh.update((self.chain_id.len() as u32).to_be_bytes());
                                bh.update(self.chain_id.as_bytes());
                                bh.update(round.to_be_bytes());
                                bh.update(staged_latest_strong_beacon);
                                bh.update(contributor_count.to_be_bytes());
                                for (rec, seed) in round_commits.iter().zip(decoded) {
                                    if let Some(seed) = seed {
                                        bh.update(rec.contributor.as_bytes());
                                        bh.update(seed.as_slice());
                                    }
                                }
                                bh.finalize().into()
                            };
                            let target_height = enqueued_h;
                            let bkey = beacon_round_state_key(round);
                            if staged.maps.beacon_entries.contains_key(&bkey) {
                                return Err("BEACON_ROUND_ALREADY_SETTLED".into());
                            }
                            staged.maps.beacon_entries.insert(
                                bkey,
                                BeaconNamespaceEntry::StrongBeacon {
                                    strong_beacon: StrongBeaconRecord {
                                        round,
                                        target_height,
                                        resolved_height: new_height,
                                        resolved_timestamp_unix_ms: timestamp_unix_ms,
                                        contributor_count,
                                        beacon_output: ByteArray::new(beacon_output),
                                        sk_digest: ByteArray::new(sk_digest),
                                        slashed_contributors,
                                        weak,
                                        min_contributors,
                                        seed_set_root: ByteArray::new(actual_seed_set_root),
                                        master_key_id: registered_key
                                            .or_else(|| accounting.active_vetkd_master()),
                                    },
                                },
                            );
                            tx_dirty.beacon_entries.insert(bkey);
                            if round > staged_latest_strong_beacon_round {
                                staged_latest_strong_beacon_round = round;
                                if !weak {
                                    staged_latest_strong_beacon = beacon_output;
                                }
                                // `B04` & `R2-TB-03`: Always start the next round's collection
                                // window fresh from this settlement height/slot so downtime never
                                // produces zero-seed backlog catch-up rounds!
                                staged_active_round_start_height = new_height;
                                staged_active_round_start_slot = effective_slot;
                            }
                        } else if let Some(unlock_unix_secs) =
                            parse_chain_timelock_utc_scope(&self.chain_id, enforced_scope)
                        {
                            if identity.is_empty()
                                || identity == crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY
                            {
                                let (pub_tpk, pub_tsk) =
                                    crate::pq_vetkd::derive_public_transport_keypair(
                                        &self.chain_id,
                                        enforced_scope,
                                        identity,
                                    );
                                if *tpk == pub_tpk {
                                    let tl_key = registered_key.map_or_else(
                                        || timelock_utc_state_key(unlock_unix_secs),
                                        |key| {
                                            timelock_utc_key_scoped_state_key(
                                                &key,
                                                unlock_unix_secs,
                                            )
                                        },
                                    );
                                    if !staged.maps.beacon_entries.contains_key(&tl_key) {
                                        let sk_tl = match crate::pq_vetkd::client_recover_and_verify_identity_key(
                                            &master,
                                            &pub_tsk,
                                            enforced_scope,
                                            identity,
                                            aggregated_share,
                                        ) {
                                            Ok(sk) => sk,
                                            Err(e) if !simplex => {
                                                staged.delivered.push(
                                                    ThresholdSyscallReceipt::SyscallFailed {
                                                        debited_account: call.caller_account(),
                                                        call_id: call.call_id(),
                                                        completed_height: new_height,
                                                        caller_account: call.caller_account(),
                                                        error: truncate_error(&format!(
                                                            "TIMELOCK_KEY_RECOVERY_FAILED: {e}"
                                                        )),
                                                        refunded_gas: 0,
                                                    },
                                                );
                                                continue;
                                            }
                                            Err(e) => return Err(e),
                                        };
                                        if let Some(key) = registered_key {
                                            let marker = crate::state_delta::spent_pulse_state_key(
                                                &key,
                                                unlock_unix_secs,
                                            );
                                            if staged.maps.beacon_entries.remove(&marker).is_some() {
                                                tx_dirty.beacon_entries.insert(marker);
                                            }
                                        }
                                        let packed_cbor = sk_tl.to_compact_cbor_bytes()?;
                                        staged.maps.beacon_entries.insert(
                                            tl_key,
                                            BeaconNamespaceEntry::PublicTimelockKey {
                                                timelock_key: PublicTimelockKeyRecord {
                                                    unlock_unix_secs,
                                                    resolved_height: new_height,
                                                    resolved_timestamp_unix_ms: timestamp_unix_ms,
                                                    mpk_digest: ByteArray::new(sk_tl.mpk_digest),
                                                    packed_sk_cbor: ByteBuf::from(packed_cbor),
                                                    master_key_id: registered_key,
                                                },
                                            },
                                        );
                                        tx_dirty.beacon_entries.insert(tl_key);
                                    }
                                }
                            }
                        }
                    }
                    staged.delivered.push(rec)
                }
                Err(e) => {
                    let caller = call.caller_account();
                    let payer = call.execution().map_or(caller, |e| e.debited_account);
                    let refunded = call.refundable_gas()?;
                    if refunded > 0 {
                        let acct = staged.maps.accounts
                            .get_mut(&payer)
                            .ok_or("refund payer missing")?;
                        acct.received_gas = acct
                            .received_gas
                            .checked_add(refunded)
                            .ok_or("refund overflow")?;
                        acct.received_gas
                            .checked_add(acct.minted_gas)
                            .ok_or("payer gas overflow")?;
                        staged.total_gas_supply = staged.total_gas_supply
                            .checked_add(refunded)
                            .ok_or("gas supply overflow")?;
                        staged.amounts.gas_refunded = staged.amounts.gas_refunded
                            .checked_add(refunded)
                            .ok_or("block refund overflow")?;
                        tx_dirty.accounts.insert(payer);
                        let open_h = staged.gas_rate.window_open_height.max(
                            if self.genesis_unix_ms == 0 {
                                staged.gas_rate.window_index * GAS_RATE_WINDOW_BLOCKS
                            } else {
                                0
                            },
                        );
                        if call.enqueued_height() >= open_h {
                            staged.gas_rate.window_gas_consumed = staged.gas_rate
                                .window_gas_consumed
                                .checked_sub(refunded)
                                .ok_or("refund exceeds window consumption")?;
                        }
                    }
                    // Keep the serial reserved. Never publish unissued serials
                    // on the CRL or replace an explicit cancellation reason.
                    if let (
                        Some(smt_key),
                        QueuedThresholdSyscall::ThresholdX509Sign { serial_be, .. },
                    ) = (pending_key, call)
                    {
                        staged.maps.cert_owners.remove(serial_be.as_slice());
                        tx_dirty.certs.insert(smt_key);
                        if !revoked {
                            staged.maps.smt.revoke_certificate_at(
                                &smt_key,
                                5,
                                &block_time_utc,
                                new_height,
                            )?;
                            tx_dirty
                                .ct_events
                                .push(staged.maps.smt.records[&smt_key].clone());
                        }
                    }
                    if let Some((round, frozen_root)) = call
                        .execution()
                        .and_then(|ex| ex.beacon_round.map(|r| (r, ex.beacon_seed_set_root)))
                    {
                        self.retire_failed_strong_beacon_round(
                            call.execution()
                                .and_then(|ex| ex.registered_hold.map(|_| ex.context.key_id))
                                .or_else(|| accounting.active_vetkd_master()),
                            round,
                            call.enqueued_height(),
                            frozen_root,
                            new_height,
                            timestamp_unix_ms,
                            effective_slot,
                            &staged.maps.accounts,
                            &mut staged.maps.beacon_buffer,
                            &mut staged.maps.beacon_entries,
                            &mut tx_dirty,
                            staged_latest_strong_beacon,
                            &mut staged_latest_strong_beacon_round,
                            &mut staged_active_round_start_height,
                            &mut staged_active_round_start_slot,
                        );
                    }
                    if simplex && e == "ORDER_EXPIRED" {
                        staged.delivered.push(ThresholdSyscallReceipt::Expired {
                            call_id: call.call_id(),
                            completed_height: new_height,
                            caller_account: caller,
                            debited_account: payer,
                            refunded_gas: refunded,
                        });
                        continue;
                    }
                    staged.delivered.push(ThresholdSyscallReceipt::SyscallFailed {
                        call_id: call.call_id(),
                        completed_height: new_height,
                        caller_account: caller,
                        debited_account: payer,
                        error: truncate_error(&e),
                        refunded_gas: refunded,
                    });
                }
            }
        }

        // =========================================================================

        if simplex {
            use crate::threshold::*;
            // CRL refresh is independent of the user queue and never consumes
            // user Gas. Queue at most one current version per issuer.
            if accounting.signed_genesis {
                for slot in [ThresholdKeySlot::Ica, ThresholdKeySlot::Root] {
                    let Some(issuer) = staged.maps.committee_epochs.get(&slot) else {
                        continue;
                    };
                    if !accounting.active(slot, issuer.epoch) {
                        continue;
                    }
                    if staged.queued.iter().any(|q| {
                        q.execution()
                            .is_some_and(|e| e.crl.is_some() && e.context.key_slot == slot)
                    }) {
                        continue;
                    }
                    let Ok(pk) = issuer.public_key_bytes.as_slice().try_into() else {
                        continue;
                    };
                    let ski = crate::x509::compute_ski_20(pk);
                    let now = timestamp_unix_ms / 1000;
                    let old = accounting.crls.get(&slot);
                    let recent = old
                        .filter(|v| now.saturating_sub(v.issued) < crate::orders::CRL_LIFETIME / 2);
                    let Some(entries) =
                        staged.maps.smt.crl_entries_if_changed(&ski, recent.map(|v| v.revocations))?
                    else {
                        continue;
                    };
                    let Some(number) = old.map_or(0, |v| v.number).checked_add(1) else {
                        continue;
                    };
                    if staged.next_call_id >= VETKD_BASE_SESSION_LIMIT
                        || new_height.checked_add(TTL).is_none()
                    {
                        continue;
                    }
                    let dn = if slot == ThresholdKeySlot::Root {
                        crate::csr::root_crl_issuer(&self.root_cert_der, pk)?
                    } else {
                        self.ica_dn.clone()
                    };
                    let order = crate::orders::CrlOrder::prepare(&dn, ski, now, number, &entries)?;
                    let id = allocate_call_id(&mut staged.next_call_id)?;
                    staged.queued.push(QueuedThresholdSyscall::enqueue_crl(
                        &self.chain_id,
                        id,
                        new_height,
                        slot,
                        &issuer.public_key_bytes,
                        order,
                    )?);
                    tx_dirty.syscalls.insert(id);
                }
            }
        }
        if (self.genesis_unix_ms > 0 && staged.next_window > 0) || self.beacon_window_blocks > 0 {
            if staged_latest_strong_beacon != self.latest_strong_beacon {
                for k in &tx_dirty.beacon_entries {
                    if let Some(BeaconNamespaceEntry::TimestampAnchor { timestamp_anchor }) =
                        staged.maps.beacon_entries.get_mut(k)
                    {
                        timestamp_anchor.latest_strong_beacon = ByteArray::new(staged_latest_strong_beacon);
                    }
                }
            }
            let next_round = staged_latest_strong_beacon_round.saturating_add(1);
            let ephemeral_batch_covers_next =
                self.active_beacon_batch_covers(&staged.maps.beacon_entries, next_round);
            let beacon_key = if simplex && !ephemeral_batch_covers_next {
                self.beacon_master_for_round(next_round)
                    .map(|rec| rec.master_key_id)
            } else {
                None
            };
            let round_master = if ephemeral_batch_covers_next {
                None
            } else {
                beacon_key.or_else(|| accounting.active_vetkd_master())
            };
            let budget_ready = if beacon_key.is_some() {
                true
            } else if accounting.vetkd_due(new_height) {
                accounting
                    .vetkd_budget()?
                    .map(|b| b.free())
                    .transpose()?
                    .is_some_and(|f| f >= crate::pq_vetkd::lifecycle::ATTEMPTS)
            } else {
                true
            };
            let vetkd_ready = budget_ready
                && staged.maps.committee_epochs
                    .get(&ThresholdKeySlot::VetKd)
                    .is_some_and(|st| {
                        (!accounting.signed_genesis
                            || accounting.active(ThresholdKeySlot::VetKd, st.epoch))
                            && match beacon_key {
                                Some(key) => staged.maps.masters
                                    .get(&*key)
                                    .is_some_and(|rec| rec.beacon_ready(next_round, st)),
                                None => {
                                    !accounting.master.retired
                                        && accounting.master.used < accounting.master.limit
                                        && accounting.vetkd_epoch_remaining_slots(st.epoch) > 0
                                }
                            }
                    });
            let already_pending = staged.queued.iter().any(|q| {
                q.execution().is_some_and(|e| e.beacon_round.is_some())
                    || matches!(
                        q,
                        QueuedThresholdSyscall::VetKdDerive {
                            enforced_scope,
                            identity,
                            ..
                        } if identity == crate::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY
                            && parse_chain_beacon_round_scope(&self.chain_id, enforced_scope)
                                .is_some()
                    )
            });
            // `B04` & `R2-TB-03`: While `vetkd_ready` is false (e.g. L2 offline or perturbation
            // pool exhausted) and no seeds are buffered yet, keep sliding the collection window
            // origin forward so the moment L2 recovers, `next_round` gets a full fresh window.
            let buffered_for_next: Vec<(&AccountId, &BeaconSeedCommitmentRecord)> =
                staged.maps.beacon_buffer
                    .iter()
                    .filter(|((r, _), _)| *r == next_round)
                    .map(|((_, acct), rec)| (acct, rec))
                    .collect();
            let empty_fast_path =
                (beacon_key.is_some() || accounting.vetkd_active()) && buffered_for_next.is_empty();
            if !empty_fast_path
                && !vetkd_ready
                && !ephemeral_batch_covers_next
                && !already_pending
                && buffered_for_next.is_empty()
            {
                staged_active_round_start_height = new_height;
                staged_active_round_start_slot = effective_slot;
            }
            let (use_slots, target) = self.beacon_target(
                next_round,
                staged_active_round_start_height,
                staged_active_round_start_slot,
                staged.next_window,
            );
            let window_reached = if use_slots {
                effective_slot >= target
            } else {
                new_height >= target
            };
            let (elapsed, window) = if use_slots {
                (
                    effective_slot.saturating_sub(staged_active_round_start_slot),
                    staged.next_window,
                )
            } else {
                (
                    new_height.saturating_sub(staged_active_round_start_height),
                    self.beacon_window_blocks,
                )
            };
            // A round which never entered the queue has no syscall TTL to release its bonds.
            // Only an actually empty frozen set may bypass extraction (MP12) or ephemeral
            // settlement: either way it could only resolve weak, so retire it at the window
            // instead of waiting `max(4W, TTL)`. Frozen rounds accept no further seeds.
            if (empty_fast_path || ephemeral_batch_covers_next && buffered_for_next.is_empty())
                && !already_pending
                && window_reached
            {
                // The legacy weak-round path also commits its canonical empty root.
                self.retire_failed_strong_beacon_round(
                    round_master,
                    next_round,
                    new_height,
                    None,
                    new_height,
                    timestamp_unix_ms,
                    effective_slot,
                    &staged.maps.accounts,
                    &mut staged.maps.beacon_buffer,
                    &mut staged.maps.beacon_entries,
                    &mut tx_dirty,
                    staged_latest_strong_beacon,
                    &mut staged_latest_strong_beacon_round,
                    &mut staged_active_round_start_height,
                    &mut staged_active_round_start_slot,
                );
            } else if (!vetkd_ready && !buffered_for_next.is_empty() || ephemeral_batch_covers_next)
                && !already_pending
                && elapsed >= window.saturating_mul(4).max(crate::threshold::TTL)
            {
                self.retire_failed_strong_beacon_round(
                    round_master,
                    next_round,
                    new_height,
                    None,
                    new_height,
                    timestamp_unix_ms,
                    effective_slot,
                    &staged.maps.accounts,
                    &mut staged.maps.beacon_buffer,
                    &mut staged.maps.beacon_entries,
                    &mut tx_dirty,
                    staged_latest_strong_beacon,
                    &mut staged_latest_strong_beacon_round,
                    &mut staged_active_round_start_height,
                    &mut staged_active_round_start_slot,
                );
            } else if !ephemeral_batch_covers_next
                && vetkd_ready
                && !already_pending
                && window_reached
                && staged.next_call_id < VETKD_BASE_SESSION_LIMIT
                && new_height.checked_add(crate::threshold::TTL).is_some()
            {
                let seed_set_root = compute_beacon_seed_set_root(next_round, &buffered_for_next);
                let id = allocate_call_id(&mut staged.next_call_id)?;
                let queued = if let Some(key) = beacon_key {
                    let master = staged.maps.masters
                        .get_mut(&*key)
                        .ok_or("UNKNOWN_VETKD_MASTER")?;
                    let hold = crate::threshold::RegisteredHold::Scheduled;
                    hold.hold(&mut master.budget)?;
                    let mut call = QueuedThresholdSyscall::enqueue_strong_beacon(
                        &self.chain_id,
                        id,
                        new_height,
                        next_round,
                        seed_set_root,
                        &master.order_accounting(&accounting),
                    )?;
                    call.execution_mut()
                        .as_mut()
                        .ok_or("missing beacon execution")?
                        .registered_hold = Some(hold);
                    tx_dirty.vetkd_masters.insert(*key);
                    call
                } else if simplex {
                    accounting.hold_vetkd(new_height, false)?;
                    QueuedThresholdSyscall::enqueue_strong_beacon(
                        &self.chain_id,
                        id,
                        new_height,
                        next_round,
                        seed_set_root,
                        &accounting,
                    )?
                } else {
                    let enforced_scope = VetKdIdentityScope::BeaconRound { round: next_round }
                        .canonical_scope_for_chain(&self.chain_id);
                    let identity = crate::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY.to_string();
                    let (tpk, _) = crate::pq_vetkd::derive_public_transport_keypair(
                        &self.chain_id,
                        &enforced_scope,
                        &identity,
                    );
                    QueuedThresholdSyscall::VetKdDerive {
                        app_guard_deps: vec![],
                        call_id: id,
                        enqueued_height: new_height,
                        caller_account: AccountId::GATEWAY_PROPOSER,
                        paid_gas: 0,
                        enforced_scope,
                        identity,
                        ciphertext: None,
                        tpk,
                        execution: None,
                    }
                };
                staged.queued.push(queued);
                tx_dirty.syscalls.insert(id);
            }
        }
        if simplex {
            accounting.verify_vetkd_queue(new_height, &staged.queued)?;
            let mut keys = tx_dirty.vetkd_masters.clone();
            if let Some(pre) = dirty_out.as_deref() {
                keys.extend(pre.vetkd_masters.iter().copied());
            }
            keys.extend(
                staged.queued
                    .iter()
                    .filter_map(QueuedThresholdSyscall::execution)
                    .filter(|e| e.registered_hold.is_some())
                    .map(|e| *e.context.key_id),
            );
            crate::threshold::verify_registered_queue(
                keys.iter().filter_map(|key| staged.maps.masters.get(key)),
                &staged.queued,
            )?;
            staged.queued.sort_by_key(QueuedThresholdSyscall::call_id);
            staged.delivered.sort_by_key(ThresholdSyscallReceipt::call_id);
        }
        if let Some(block) = replay {
            // Pre-context receipts have a distinct committed encoding. Preserve that
            // encoding only when replaying an existing block. Live delivery always
            // records the execution roster, and a present context must match exactly.
            for (recorded, actual) in block.delivered_receipts.iter().zip(&mut staged.delivered) {
                if let (
                    ThresholdSyscallReceipt::VetKdDerived {
                        delivery_epoch: None,
                        ..
                    },
                    ThresholdSyscallReceipt::VetKdDerived { delivery_epoch, .. },
                ) = (recorded, actual)
                {
                    *delivery_epoch = None;
                }
            }
            if block.delivered_receipts != staged.delivered {
                return Err("REPLAY_DIVERGED: inconsistent threshold receipts".into());
            }
        }
        check_refund_headroom(
            &staged.queued,
            staged.total_gas_supply,
            |id| staged.maps.accounts.get(&id).map(|a| a.total_gas()),
            None,
        )?;

        // =========================================================================
        // STAGE 3: E-RoT 5-Pool PoS Split (35/40/15/7/3) + 30d EMA Burn Recycling + staking rewards
        // =========================================================================
        let settlement = match self.settle_five_pools_on(
            &mut staged.maps.accounts,
            &mut staged_ema,
            &mut staged.maps.rewards,
            Some(&mut tx_dirty.staking_rewards),
            effective_slot,
            emission_slots,
            staged.amounts.gas_mint_burned_uqtn,
            staged.amounts.slash_burned_uqtn,
        ) {
            Ok(v) => v,
            Err(e) => {
                return Err(e);
            }
        };
        if let Some(h) = staged.maps.rewards.g0.as_mut() {
            h.finish_block(self, &mut staged.maps.accounts, &tx_dirty.accounts)?;
        }
        let new_cum_slashed = match self.cumulative_slashed_uqtn.checked_add(staged.amounts.slashed_uqtn) {
            Some(v) => v,
            None => {
                return Err("cumulative slash overflow".into());
            }
        };
        let cum = (
            self.cumulative_gas_minted.checked_add(staged.amounts.gas_minted),
            self.cumulative_gas_consumed.checked_add(staged.amounts.gas_consumed),
            self.cumulative_gas_refunded.checked_add(staged.amounts.gas_refunded),
        );
        let (Some(new_cum_gas_minted), Some(new_cum_gas_consumed), Some(new_cum_gas_refunded)) = cum
        else {
            return Err("cumulative gas accounting overflow".into());
        };

        self.stage_dacme_checkpoints(
            staged.next_dacme.as_deref().unwrap_or(&self.dacme_attestor_pks),
            &mut staged.maps.beacon_entries,
            new_height,
            next_fast_beacon,
            staged_latest_strong_beacon,
        );

        // Detach all staged overlays BEFORE taking `&mut self.*` to satisfy disjoint field borrows
        let ExecutionOverlay {
            maps, amounts, history, next_call_id, gas_rate, total_gas_supply, qvsp,
            next_dacme, next_beacon, next_window, queued, delivered, ..
        } = staged;
        let smt_delta = maps.smt.detach();
        let accounts_delta = maps.accounts.detach();
        let delegations_delta = maps.delegations.detach();
        let cert_owners_delta = maps.cert_owners.detach();
        let identities_delta = maps.identities.detach();
        let used_dacme_delta = maps.used_dacme.detach();
        let l2_signers_delta = maps.l2_signers.detach();
        let masters_delta = maps.masters.detach();
        let stake_delta = maps.stake.detach();
        tx_dirty
            .stake_rows
            .extend(stake_delta.changes().map(|(k, _)| *k));
        let apps_delta = maps.apps.detach();
        tx_dirty.app_rows.extend(apps_delta.changes().map(|(k, _)| *k));
        let committee_epochs_delta = maps.committee_epochs.detach();
        let processed_fraud_delta = maps.processed_fraud_proofs.detach();
        let reserve_votes_delta = maps.reserve_votes.detach();
        let rewards_delta = maps.rewards.detach();
        let beacon_buffer_delta = maps.beacon_buffer.detach();
        let beacon_entries_delta = maps.beacon_entries.detach();
        tx_dirty
            .beacon_entries
            .extend(beacon_entries_delta.changes().map(|(k, _)| *k));

        // Commit staged overlays atomically in O(|BlockMutations| log N)
        if let Some(undo_slot) = stage4_undo_out.as_deref_mut() {
            let (pending_mtc, smt_undo) = smt_delta.apply_reversible(&mut self.cert_registry)?;
            tx_dirty.mtc_entries.extend(pending_mtc);
            let accounts_undo = self.accounts.apply_reversible(accounts_delta);
            let delegations_undo = delegations_delta.apply_reversible(&mut self.delegations);
            let cert_owners_undo = cert_owners_delta.apply_reversible(&mut self.cert_owners);
            let identities_undo = identities_delta.apply_reversible(&mut self.identity_registry);
            let used_dacme_undo = used_dacme_delta.apply_reversible(&mut self.used_dacme_attestations);
            let l2_signers_undo = l2_signers_delta.apply_reversible(&mut self.l2_signers);
            let prev_history = std::mem::replace(&mut self.threshold_history, history);
            let committee_epochs_undo =
                committee_epochs_delta.apply_reversible(&mut self.committee_epochs);
            let processed_fraud_undo =
                processed_fraud_delta.apply_reversible(&mut self.processed_fraud_proofs);
            let prev_next_call_id = std::mem::replace(&mut self.next_call_id, next_call_id);
            let prev_accounting = std::mem::replace(&mut self.threshold_accounting, accounting);
            let prev_gas_rate = std::mem::replace(&mut self.gas_rate, gas_rate);
            let prev_ema = std::mem::replace(&mut self.emission_ema, staged_ema);
            let reserve_votes_undo =
                reserve_votes_delta.apply_reversible(&mut self.reserve_rate_votes);
            let prev_total_gas = std::mem::replace(&mut self.total_gas_supply, total_gas_supply);
            let prev_cum_minted = std::mem::replace(&mut self.cumulative_gas_minted, new_cum_gas_minted);
            let prev_cum_consumed =
                std::mem::replace(&mut self.cumulative_gas_consumed, new_cum_gas_consumed);
            let prev_cum_refunded =
                std::mem::replace(&mut self.cumulative_gas_refunded, new_cum_gas_refunded);
            let prev_cum_slashed = std::mem::replace(&mut self.cumulative_slashed_uqtn, new_cum_slashed);
            let prev_syscalls = std::mem::replace(&mut self.pending_syscalls, queued);
            let prev_supply = std::mem::replace(
                &mut self.total_liquid_and_locked_supply_uqtn,
                settlement.new_total_supply,
            );
            let prev_cum_burned =
                std::mem::replace(&mut self.cumulative_burned_uqtn, settlement.new_cum_burned);
            let rewards_undo = rewards_delta.apply_reversible(&mut self.staking_rewards);
            let beacon_buffer_undo = beacon_buffer_delta.apply_reversible(&mut self.beacon_buffer);
            let beacon_entries_undo =
                beacon_entries_delta.apply_reversible(&mut self.beacon_entries);
            let prev_fast_beacon = std::mem::replace(&mut self.fast_beacon, next_fast_beacon);
            let prev_latest_strong_beacon = std::mem::replace(
                &mut self.latest_strong_beacon,
                staged_latest_strong_beacon,
            );
            let prev_latest_strong_beacon_round = std::mem::replace(
                &mut self.latest_strong_beacon_round,
                staged_latest_strong_beacon_round,
            );
            let prev_active_round_start_height = std::mem::replace(
                &mut self.active_beacon_round_start_height,
                staged_active_round_start_height,
            );
            let prev_active_round_start_slot = std::mem::replace(
                &mut self.active_beacon_round_start_slot,
                staged_active_round_start_slot,
            );
            let mut prev_receipts = BTreeMap::new();
            for rec in &delivered {
                tx_dirty.receipts.insert(rec.call_id());
                let old = self.completed_receipts.insert(rec.call_id(), rec.clone());
                prev_receipts.entry(rec.call_id()).or_insert(old);
            }
            while self.completed_receipts.len() > MAX_COMPLETED_RECEIPTS {
                let Some(evicted_id) = self.completed_receipts.keys().copied().find(|id| {
                    !self
                        .threshold_accounting
                        .crls
                        .values()
                        .any(|v| v.call_id == *id)
                }) else {
                    break;
                };
                let old = self.completed_receipts.remove(&evicted_id);
                prev_receipts.entry(evicted_id).or_insert(old);
                tx_dirty.receipts.insert(evicted_id);
            }
            *undo_slot = Some(Stage4OverlayUndo {
                stake_undo: stake_delta.apply_reversible(&mut self.stake_rows),
                apps_undo: apps_delta.apply_reversible(&mut self.app_rows),
                prev_dacme_roster: next_dacme
                    .map(|k| self.install_dacme_roster(Arc::unwrap_or_clone(k))),
                prev_beacon_roster: next_beacon
                    .map(|v| std::mem::replace(&mut self.beacon_l1_validators, Arc::unwrap_or_clone(v))),
                prev_window: std::mem::replace(&mut self.beacon_window_slots, next_window),
                prev_qvsp: std::mem::replace(&mut self.qvsp, qvsp),
                masters_undo: masters_delta.apply_reversible(&mut self.vetkd_masters),
                smt_undo,
                accounts_undo,
                delegations_undo,
                cert_owners_undo,
                identities_undo,
                used_dacme_undo,
                l2_signers_undo,
                prev_history,
                committee_epochs_undo,
                processed_fraud_undo,
                prev_next_call_id,
                prev_accounting,
                prev_gas_rate,
                prev_ema,
                reserve_votes_undo,
                prev_total_gas,
                prev_cum_minted,
                prev_cum_consumed,
                prev_cum_refunded,
                prev_cum_slashed,
                prev_syscalls,
                prev_supply,
                prev_cum_burned,
                rewards_undo,
                beacon_buffer_undo,
                beacon_entries_undo,
                prev_fast_beacon,
                prev_latest_strong_beacon,
                prev_latest_strong_beacon_round,
                prev_active_round_start_height,
                prev_active_round_start_slot,
                prev_receipts,
            });
        } else {
            let pending_mtc = smt_delta.apply(&mut self.cert_registry)?;
            tx_dirty.mtc_entries.extend(pending_mtc);
            self.accounts.apply(accounts_delta);
            delegations_delta.apply(&mut self.delegations);
            cert_owners_delta.apply(&mut self.cert_owners);
            identities_delta.apply(&mut self.identity_registry);
            used_dacme_delta.apply(&mut self.used_dacme_attestations);
            l2_signers_delta.apply(&mut self.l2_signers);
            self.threshold_history = history;
            stake_delta.apply(&mut self.stake_rows);
            apps_delta.apply(&mut self.app_rows);
            self.qvsp = qvsp;
            if let Some(k) = next_dacme {
                self.install_dacme_roster(Arc::unwrap_or_clone(k));
            }
            if let Some(v) = next_beacon {
                self.beacon_l1_validators = Arc::unwrap_or_clone(v);
            }
            self.beacon_window_slots = next_window;
            masters_delta.apply(&mut self.vetkd_masters);
            committee_epochs_delta.apply(&mut self.committee_epochs);
            processed_fraud_delta.apply(&mut self.processed_fraud_proofs);
            self.next_call_id = next_call_id;
            self.threshold_accounting = accounting;
            self.gas_rate = gas_rate;
            self.emission_ema = staged_ema;
            reserve_votes_delta.apply(&mut self.reserve_rate_votes);
            self.total_gas_supply = total_gas_supply;
            self.cumulative_gas_minted = new_cum_gas_minted;
            self.cumulative_gas_consumed = new_cum_gas_consumed;
            self.cumulative_gas_refunded = new_cum_gas_refunded;
            self.cumulative_slashed_uqtn = new_cum_slashed;
            self.pending_syscalls = queued;
            self.total_liquid_and_locked_supply_uqtn = settlement.new_total_supply;
            self.cumulative_burned_uqtn = settlement.new_cum_burned;
            rewards_delta.apply(&mut self.staking_rewards);
            beacon_buffer_delta.apply(&mut self.beacon_buffer);
            beacon_entries_delta.apply(&mut self.beacon_entries);
            self.fast_beacon = next_fast_beacon;
            self.latest_strong_beacon = staged_latest_strong_beacon;
            self.latest_strong_beacon_round = staged_latest_strong_beacon_round;
            self.active_beacon_round_start_height = staged_active_round_start_height;
            self.active_beacon_round_start_slot = staged_active_round_start_slot;
            for rec in &delivered {
                tx_dirty.receipts.insert(rec.call_id());
                self.completed_receipts.insert(rec.call_id(), rec.clone());
            }
            while self.completed_receipts.len() > MAX_COMPLETED_RECEIPTS {
                let Some(evicted_id) = self.completed_receipts.keys().copied().find(|id| {
                    !self
                        .threshold_accounting
                        .crls
                        .values()
                        .any(|v| v.call_id == *id)
                }) else {
                    break;
                };
                self.completed_receipts.remove(&evicted_id);
                tx_dirty.receipts.insert(evicted_id);
            }
        }
        for pool in [
            self.validator_pool_account,
            self.signer_pool_account,
            self.archive_pool_account,
            self.treasury_pool_account,
            self.insurance_pool_account,
        ] {
            tx_dirty.accounts.insert(pool);
        }
        if let Some(out) = dirty_out.as_deref_mut() {
            out.extend(tx_dirty);
        }

        let _ = simplex_slot;
        let _ = replay;
        let economic_epoch = effective_slot / EPOCH_BLOCKS;
        let note = format!("passkey-txs:{}", applied_txs.len());
        Ok(BlockSealInputs {
            canonical_header_digest: None,
            proposer_account,
            new_height,
            economic_epoch,
            timestamp_unix_ms,
            prev_block_hash,
            txs: applied_txs,
            gateway_fee: None,
            block_entropy,
            delivered_receipts: delivered,
            gas_minted: amounts.gas_minted,
            gas_consumed: amounts.gas_consumed,
            gas_refunded: amounts.gas_refunded,
            gas_mint_burned_uqtn: amounts.gas_mint_burned_uqtn,
            gas_mint_rate_uqtn: active_rate,
            reserve_rate_uqtn: active_reserve,
            emission_slots,
            settlement,
            randao_reveal,
            next_randao_commit,
            note,
        })
    }
}
