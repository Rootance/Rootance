//! Apply one completion or refund, including deterministic replay of the recorded result.
use super::*;

pub(super) struct CompletedCall<'a> {
    pub(super) call: &'a QueuedThresholdSyscall,
    pub(super) pending_key: Option<Hash256>,
    pub(super) revoked: bool,
    pub(super) result: Result<ThresholdSyscallReceipt, String>,
}

impl Chain {
    pub(super) fn settle_receipt(
        &self,
        block: &BlockContext<'_>,
        beacon: &mut BeaconProgress,
        staged: &mut ExecutionOverlay<'_>,
        tx_dirty: &mut DirtyStateTracker,
        replay_settlement: Option<&StrongBeaconRecord>,
        completed: CompletedCall<'_>,
    ) -> Result<(), String> {
        let BlockContext {
            stake_time,
            new_height,
            timestamp_unix_ms,
            effective_slot,
            block_time_utc,
            simplex,
            witness_free_replay,
            ..
        } = *block;
        let CompletedCall {
            call,
            pending_key,
            revoked,
            result: res,
        } = completed;
        match res {
            Ok(rec) => {
                if let Some(key) = pending_key {
                    if revoked {
                        return Err("order already revoked".into());
                    }
                    let mut record = staged.maps.smt.records[&key].clone();
                    record.status = CertLifecycleStatus::Active;
                    record.updated_at_height = new_height;
                    staged
                        .maps
                        .smt
                        .try_upsert_record(key, record.clone(), new_height)?;
                    tx_dirty.certs.insert(key);
                    tx_dirty.ct_events.push(record);
                }
                if let (
                    QueuedThresholdSyscall::TkdDerive {
                        enforced_scope,
                        identity,
                        tpk,
                        execution,
                        ..
                    },
                    ThresholdSyscallReceipt::TkdDerived {
                        aggregated_share, ..
                    },
                ) = (call, &rec)
                {
                    let registered_key = execution
                        .as_ref()
                        .and_then(|e| e.registered_hold.map(|_| e.context.key_id));
                    let order_mpk = if let Some(key) = registered_key {
                        &staged
                            .maps
                            .masters
                            .get(&*key)
                            .ok_or("UNKNOWN_TKD_MASTER")?
                            .mpk
                    } else {
                        &self.tkd_mpk
                    };
                    let master = if simplex {
                        order_mpk.for_epoch(
                            staged
                                .maps
                                .committee_epochs
                                .get(&ThresholdKeySlot::Tkd)
                                .ok_or("missing TKD epoch")?,
                        )?
                    } else {
                        std::borrow::Cow::Borrowed(&self.tkd_mpk)
                    };
                    let beacon_round =
                        execution.as_ref().and_then(|e| e.beacon_round).or_else(|| {
                            (identity == crate::pq_tkd::DEFAULT_STRONG_BEACON_IDENTITY)
                                .then(|| {
                                    parse_chain_beacon_round_scope(&self.chain_id, enforced_scope)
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
                            crate::pq_tkd::derive_public_transport_keypair(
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
                            match crate::pq_tkd::client_recover_and_verify_identity_key(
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
                                        staged.accounting.active_tkd_master(),
                                        round,
                                        call.enqueued_height(),
                                        execution.as_ref().and_then(|ex| ex.beacon_seed_set_root),
                                        new_height,
                                        timestamp_unix_ms,
                                        effective_slot,
                                        &staged.maps.accounts,
                                        &mut staged.maps.beacon_buffer,
                                        &mut staged.maps.beacon_entries,
                                        tx_dirty,
                                        beacon.latest,
                                        &mut beacon.round,
                                        &mut beacon.start_height,
                                        &mut beacon.start_slot,
                                    );
                                    staged
                                        .delivered
                                        .push(ThresholdSyscallReceipt::SyscallFailed {
                                            debited_account: call.caller_account(),
                                            call_id: call.call_id(),
                                            completed_height: new_height,
                                            caller_account: call.caller_account(),
                                            error: truncate_error(&format!(
                                                "STRONG_BEACON_KEY_RECOVERY_FAILED: {e}"
                                            )),
                                            refunded_gas: 0,
                                        });
                                    return Ok(());
                                }
                                Err(e) => return Err(e),
                            };
                        let sk_digest = sk_beacon.canonical_sk_digest()?;
                        let enqueued_h = call.enqueued_height();
                        let round_commits: Vec<BeaconSeedCommitmentRecord> = staged
                            .maps
                            .beacon_buffer
                            .iter()
                            .filter(|((r, _), _)| *r == round)
                            .map(|(_, rec)| rec.clone())
                            .collect();
                        // `R2-TB-01` & `V07`: Defense-in-depth verification that every settled
                        // seed was committed strictly BEFORE derivation enqueue AND matches
                        // the frozen `seed_set_root` committed at enqueue!
                        if round_commits
                            .iter()
                            .any(|rec| rec.committed_height >= enqueued_h)
                        {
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
                                        .or_else(|| staged.accounting.active_tkd_master())
                                || a.target_height != enqueued_h
                                || a.resolved_height != new_height
                                || a.resolved_timestamp_unix_ms != timestamp_unix_ms
                                || *a.sk_digest != sk_digest
                                || *a.seed_set_root != actual_seed_set_root
                                || !a.slashed_contributors.windows(2).all(|w| w[0] < w[1])
                                || a.slashed_contributors.iter().any(|id| {
                                    !staged.maps.beacon_buffer.contains_key(&(round, *id))
                                })
                            {
                                return Err("BEACON_REPLAY_SETTLEMENT_MISMATCH".into());
                            }
                            Some(a)
                        } else {
                            None
                        };
                        let decrypt = |rec: &BeaconSeedCommitmentRecord| {
                            let pt = zeroize::Zeroizing::new(
                                crate::pq_tkd::tkd_ibe_decrypt(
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
                                let active_roster = staged
                                    .next_beacon
                                    .as_deref()
                                    .unwrap_or(&self.beacon_l1_validators);
                                Self::slash_validator_stake_on_staged(
                                    &mut staged.maps.rewards.header,
                                    &mut staged.maps.stake,
                                    stake_time,
                                    false,
                                    &mut staged.maps.accounts,
                                    self.insurance_pool_account,
                                    rec.contributor,
                                    SLASH_BPS_BEACON_GARBAGE,
                                    &mut staged.amounts.slashed_urta,
                                    &mut staged.amounts.slash_burned_urta,
                                    active_roster,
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
                        let weak =
                            contributor_count == 0 || total_distinct_committers < min_contributors;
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
                            bh.update(b"RTA-STRONG-BEACON-V1|");
                            bh.update((self.chain_id.len() as u32).to_be_bytes());
                            bh.update(self.chain_id.as_bytes());
                            bh.update(round.to_be_bytes());
                            bh.update(beacon.latest);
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
                                        .or_else(|| staged.accounting.active_tkd_master()),
                                },
                            },
                        );
                        tx_dirty.beacon_entries.insert(bkey);
                        if round > beacon.round {
                            beacon.round = round;
                            if !weak {
                                beacon.latest = beacon_output;
                            }
                            // `B04` & `R2-TB-03`: Always start the next round's collection
                            // window fresh from this settlement height/slot so downtime never
                            // produces zero-seed backlog catch-up rounds!
                            beacon.start_height = new_height;
                            beacon.start_slot = effective_slot;
                        }
                    } else if let Some(unlock_unix_secs) =
                        parse_chain_timelock_utc_scope(&self.chain_id, enforced_scope)
                    {
                        if identity.is_empty()
                            || identity == crate::pq_tkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY
                        {
                            let (pub_tpk, pub_tsk) =
                                crate::pq_tkd::derive_public_transport_keypair(
                                    &self.chain_id,
                                    enforced_scope,
                                    identity,
                                );
                            if *tpk == pub_tpk {
                                let tl_key = registered_key.map_or_else(
                                    || timelock_utc_state_key(unlock_unix_secs),
                                    |key| timelock_utc_key_scoped_state_key(&key, unlock_unix_secs),
                                );
                                if !staged
                                    .maps
                                    .beacon_entries
                                    .contains_audited_paged_key_strict(&tl_key)?
                                {
                                    let sk_tl = match crate::pq_tkd::client_recover_and_verify_identity_key(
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
                                            return Ok(());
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
                    let acct = staged
                        .maps
                        .accounts
                        .get_mut(&payer)
                        .ok_or("refund payer missing")?;
                    acct.received_gas = acct
                        .received_gas
                        .checked_add(refunded)
                        .ok_or("refund overflow")?;
                    acct.received_gas
                        .checked_add(acct.minted_gas)
                        .ok_or("payer gas overflow")?;
                    staged.total_gas_supply = staged
                        .total_gas_supply
                        .checked_add(refunded)
                        .ok_or("gas supply overflow")?;
                    staged.amounts.gas_refunded = staged
                        .amounts
                        .gas_refunded
                        .checked_add(refunded)
                        .ok_or("block refund overflow")?;
                    tx_dirty.accounts.insert(payer);
                    let open_h =
                        staged
                            .gas_rate
                            .window_open_height
                            .max(if self.genesis_unix_ms == 0 {
                                staged.gas_rate.window_index * GAS_RATE_WINDOW_BLOCKS
                            } else {
                                0
                            });
                    if call.enqueued_height() >= open_h
                        && matches!(call, QueuedThresholdSyscall::ThresholdX509Sign { .. })
                    {
                        staged.gas_rate.window_x509_gas_consumed = staged
                            .gas_rate
                            .window_x509_gas_consumed
                            .saturating_sub(refunded);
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
                            block_time_utc,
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
                            .or_else(|| staged.accounting.active_tkd_master()),
                        round,
                        call.enqueued_height(),
                        frozen_root,
                        new_height,
                        timestamp_unix_ms,
                        effective_slot,
                        &staged.maps.accounts,
                        &mut staged.maps.beacon_buffer,
                        &mut staged.maps.beacon_entries,
                        tx_dirty,
                        beacon.latest,
                        &mut beacon.round,
                        &mut beacon.start_height,
                        &mut beacon.start_slot,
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
                    return Ok(());
                }
                staged
                    .delivered
                    .push(ThresholdSyscallReceipt::SyscallFailed {
                        call_id: call.call_id(),
                        completed_height: new_height,
                        caller_account: caller,
                        debited_account: payer,
                        error: truncate_error(&e),
                        refunded_gas: refunded,
                    });
            }
        }

        Ok(())
    }
}
