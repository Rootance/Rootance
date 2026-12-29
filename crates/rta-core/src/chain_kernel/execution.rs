//! Ordered block execution shared by proposal filtering, strict verification and replay.
use super::*;
use crate::threshold_history::{EvidenceRecord, Record};
mod fees;
mod overlay;
use overlay::{BlockAmounts, ExecutionOverlay, LedgerMaps};

mod beacon;
mod certificates;
mod credentials;
mod derivation;
mod disputes;
mod rotation;
mod staking;
mod transfers;

mod commands;
mod inputs;
mod receipts;
mod settlement;
/// Immutable facts for the authenticated action, including its position among accepted inputs.
/// The user ordinal excludes gateway orders and is used by timestamp receipts.
struct TxContext<'a> {
    block: &'a BlockContext<'a>,
    beacon: &'a BeaconProgress,
    q4: Option<crate::records::Q4Schedule>,
    pv: Option<&'a PreverifiedStage1Input>,
    sender_alg: CosePasskeyAlg,
    tx_index: usize,
    user_ordinal: usize,
    registered_key: Option<Hash256>,
    gas_cost: u64,
}

#[derive(Clone, Copy)]
struct BlockContext<'a> {
    proposer_account: AccountId,
    stake_time: StakeTime,
    new_height: u64,
    timestamp_unix_ms: u64,
    effective_slot: u64,
    block_entropy: Hash256,
    block_time_utc: &'a str,
    next_fast_beacon: Hash256,
    simplex: bool,
    witness_free_replay: bool,
    active_rate: u64,
    active_tkd_shards: usize,
}

struct BeaconProgress {
    latest: Hash256,
    round: u64,
    start_height: u64,
    start_slot: u64,
}

impl Chain {
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn execute_tx_block_stage123_inner(
        &mut self,
        proposer_account: AccountId,
        candidate_txs: Vec<SignedPasskeyTx>,
        replay: Option<&FinalizedPublicBlock>,
        simplex_slot: Option<(u64, u64, Hash256, u64)>,
        simplex_randao: Option<(Hash256, Hash256)>,
        dirty_out: Option<&mut DirtyStateTracker>,
        stage4_undo_out: Option<&mut Option<Stage4OverlayUndo>>,
        filter_ctx: Option<&mut Stage12FilterContext>,
        witness_free_replay: bool,
        replay_settlement: Option<&StrongBeaconRecord>,
    ) -> Result<BlockSealInputs, String> {
        self.execute_tx_block_stage123_with_hints(
            proposer_account,
            candidate_txs,
            None,
            replay,
            simplex_slot,
            simplex_randao,
            dirty_out,
            stage4_undo_out,
            filter_ctx,
            witness_free_replay,
            replay_settlement,
        )
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn execute_tx_block_stage123_with_hints(
        &mut self,
        proposer_account: AccountId,
        candidate_txs: Vec<SignedPasskeyTx>,
        tx_auth_hints: Option<&[Option<PreverifiedTxAuth>]>,
        replay: Option<&FinalizedPublicBlock>,
        simplex_slot: Option<(u64, u64, Hash256, u64)>,
        simplex_randao: Option<(Hash256, Hash256)>,
        dirty_out: Option<&mut DirtyStateTracker>,
        stage4_undo_out: Option<&mut Option<Stage4OverlayUndo>>,
        filter_ctx: Option<&mut Stage12FilterContext>,
        witness_free_replay: bool,
        replay_settlement: Option<&StrongBeaconRecord>,
    ) -> Result<BlockSealInputs, String> {
        self.execute_tx_block_stage123_with_hints_and_prefetch(
            proposer_account,
            candidate_txs,
            tx_auth_hints,
            None,
            replay,
            simplex_slot,
            simplex_randao,
            dirty_out,
            stage4_undo_out,
            filter_ctx,
            witness_free_replay,
            replay_settlement,
        )
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn execute_tx_block_stage123_with_hints_and_prefetch(
        &mut self,
        proposer_account: AccountId,
        candidate_txs: Vec<SignedPasskeyTx>,
        tx_auth_hints: Option<&[Option<PreverifiedTxAuth>]>,
        prefetch: Option<&paged_cache::BlockPrefetchContext>,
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
        if self.paged_cache.is_some() && prefetch.is_none() {
            // `app_rows` and `stake_rows` are empty in this mode.
            return Err("PAGED_PREFETCH_MISSING".into());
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
                accounts: match prefetch {
                    Some(pf) => OverlayMap::with_resident_and_prefetched(&self.accounts, &pf.accounts),
                    None => OverlayMap::new(&self.accounts),
                },
                smt: CertRegistryOverlay::new(&self.cert_registry),
                cert_owners: OverlayMap::new(&self.cert_owners),
                identities: OverlayMap::new(&self.identity_registry),
                beacon_buffer: OverlayMap::new(&self.beacon_buffer),
                beacon_entries: OverlayMap::new(&self.beacon_entries),
                tpk_expiries: OverlaySet::new(&self.tpk_expiries),
                account_tpks: OverlaySet::new(&self.account_tpks),
                tkd_slot_expiries: OverlaySet::new(&self.tkd_slot_expiries),
                tkd_master_reservations: OverlaySet::new(&self.tkd_master_reservations),
                used_dacme: OverlayMap::new(&self.used_dacme_attestations),
                l2_signers: OverlayMap::new(&self.l2_signers),
                committee_epochs: OverlayMap::new(&self.committee_epochs),
                processed_fraud_proofs: OverlaySet::new(&self.processed_fraud_proofs),
                rewards: RewardLedgerOverlay::new(&self.staking_rewards),
                masters: OverlayMap::new(&self.tkd_masters),
                stake: match prefetch {
                    Some(pf) => OverlayMap::with_prefetched(&pf.stake),
                    None => OverlayMap::new(&self.stake_rows),
                },
                apps: match prefetch {
                    Some(pf) => OverlayMap::with_prefetched(&pf.apps),
                    None => OverlayMap::new(&self.app_rows),
                },
                reserve_votes: OverlayMap::new(&self.reserve_rate_votes),
            },
            amounts: BlockAmounts::default(),
            history: self.threshold_history.clone(),
            next_call_id: self.next_call_id,
            accounting: self.threshold_accounting.clone(),
            gas_rate: self.gas_rate,
            total_gas_supply: self.total_gas_supply,
            records: self.records,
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
        let staged_latest_strong_beacon = self.latest_strong_beacon;
        let mut staged_latest_strong_beacon_round = self.latest_strong_beacon_round;
        let mut staged_active_round_start_height = self.active_beacon_round_start_height;
        let mut staged_active_round_start_slot = self.active_beacon_round_start_slot;
        let mut tx_dirty = DirtyStateTracker::default();
        let expired_dacme: Vec<Hash256> = staged
            .maps
            .used_dacme
            .iter()
            .filter(|(_, &exp)| exp < new_height)
            .map(|(&d, _)| d)
            .collect();
        for d in expired_dacme {
            staged.maps.used_dacme.remove(&d);
            tx_dirty.dacme_attestations.insert(d);
        }
        staged
            .history
            .expire(new_height, &mut tx_dirty.threshold_history);
        let (now_limit_coord, _) = crate::pq_tkd::lifecycle::tkd_limit_coordinate(
            self.genesis_unix_ms != 0,
            new_height,
            timestamp_unix_ms,
        );
        staged
            .maps
            .expire_tkd_limits_at_block_start(now_limit_coord, &mut tx_dirty)?;
        crate::records::advance_protocol(&mut staged.records, new_height, timestamp_unix_ms)?;
        let simplex = dirty_out.is_some();
        if self.threshold_accounting.signed_genesis && !simplex {
            return Err("signed genesis requires Simplex".into());
        }
        if !simplex && staged.accounting.tkd_policy.is_some() {
            return Err("TKD reservation policy requires Simplex".into());
        }
        let provided_randao = simplex_randao.or_else(|| {
            replay.and_then(|b| {
                let r = *b.pos_seal.randao_reveal;
                let c = *b.pos_seal.next_randao_commit;
                (r != [0u8; 32] || c != [0u8; 32]).then_some((r, c))
            })
        });
        let (randao_reveal, next_randao_commit, next_fast_beacon) = self
            .verify_or_derive_randao_on_staged(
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
        self.stage_system_stake(
            &mut staged.maps.rewards.header,
            &mut staged.maps.accounts,
            &mut tx_dirty.accounts,
            timestamp_unix_ms,
        )?;
        if let Some(pf) = prefetch {
            staged.maps.rewards.header.cleanup_prefetched(
                &pf.expired_checkpoints,
                &mut staged.maps.stake,
                timestamp_unix_ms,
            )?;
        } else {
            staged.maps.rewards.header.cleanup(
                &self.stake_rows,
                &mut staged.maps.stake,
                timestamp_unix_ms,
            )?;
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
                    {
                        let rec = staged
                            .maps
                            .masters
                            .get(&key)
                            .ok_or("UNKNOWN_TKD_MASTER")?;
                        call.validate_pending(
                            &self.chain_id,
                            &rec.order_accounting(&staged.accounting),
                            &self.ica_transcript.pk_bytes,
                        )?;
                    }
                    let slot_expired = staged.maps.settle_reservation_slot_for_order(
                        call,
                        e,
                        now_limit_coord,
                        &mut tx_dirty.beacon_entries,
                    );
                    let rec = staged
                        .maps
                        .masters
                        .get_mut(&key)
                        .ok_or("UNKNOWN_TKD_MASTER")?;
                    rec.settle_order(e, slot_expired)?;
                    if let Some(marker) = spent_scheduled_pulse(call, e) {
                        let key = marker.state_key();
                        staged.maps.beacon_entries.insert(key, marker);
                        tx_dirty.beacon_entries.insert(key);
                    }
                    tx_dirty.tkd_masters.insert(key);
                } else {
                    call.validate_pending(
                        &self.chain_id,
                        &staged.accounting,
                        &self.ica_transcript.pk_bytes,
                    )?;
                    staged.accounting.settle_tkd(e)?;
                }
                let payer = e.debited_account;
                let refund = call.refundable_gas()?;
                if refund != 0 {
                    let account = staged
                        .maps
                        .accounts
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
                    staged.total_gas_supply = staged
                        .total_gas_supply
                        .checked_add(refund)
                        .ok_or("gas supply overflow")?;
                    staged.amounts.gas_refunded = staged
                        .amounts
                        .gas_refunded
                        .checked_add(refund)
                        .ok_or("refund overflow")?;
                    let open_h =
                        staged
                            .gas_rate
                            .window_open_height
                            .max(if self.genesis_unix_ms == 0 {
                                staged.gas_rate.window_index * GAS_RATE_WINDOW_BLOCKS
                            } else {
                                0
                            });
                    if e.context.enqueued_height >= open_h {
                        staged.gas_rate.window_gas_consumed = staged
                            .gas_rate
                            .window_gas_consumed
                            .checked_sub(refund)
                            .ok_or("refund exceeds window consumption")?;
                        if matches!(call, QueuedThresholdSyscall::ThresholdX509Sign { .. }) {
                            staged.gas_rate.window_x509_gas_consumed = staged
                                .gas_rate
                                .window_x509_gas_consumed
                                .saturating_sub(refund);
                        }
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
                            tx_dirty
                                .ct_events
                                .push(staged.maps.smt.records[&key].clone());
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
            staged
                .accounting
                .begin_tkd_block(new_height, &self.pending_syscalls)?;
            for (round, enqueued_height, seed_set_root, key) in expired_beacons {
                self.retire_failed_strong_beacon_round(
                    key.or_else(|| staged.accounting.active_tkd_master()),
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
        let vote_median = self.current_reserve_vote_median_urta();
        let active_tkd_shards = self.active_tkd_shard_count();
        staged
            .gas_rate
            .advance_to_slot_at_height_with_reserve_for_shards(
                effective_slot,
                new_height,
                crate::records::liquid_gas_supply(staged.total_gas_supply, self.records),
                vote_median,
                active_tkd_shards,
            );
        let active_rate = staged.gas_rate.mint_rate_urta;
        let active_reserve = staged.gas_rate.reserve_rate_urta;

        let block = BlockContext {
            proposer_account,
            stake_time,
            new_height,
            timestamp_unix_ms,
            effective_slot,
            block_entropy,
            block_time_utc: &block_time_utc,
            next_fast_beacon,
            simplex,
            witness_free_replay,
            active_rate,
            active_tkd_shards,
        };
        let mut beacon = BeaconProgress {
            latest: staged_latest_strong_beacon,
            round: staged_latest_strong_beacon_round,
            start_height: staged_active_round_start_height,
            start_slot: staged_active_round_start_slot,
        };
        // Append accepted orders and commands directly to the same journal. Restore
        // it before propagating either error so the caller can undo the whole block.
        let mut system_ops = std::mem::take(&mut self.pending_system_ops);
        let stages = (|| -> Result<(), String> {
            for op in &system_ops {
                if let SystemOp::SubmitTkdDisputeProof {
                    delivery_anchor,
                    share_input,
                    contribution,
                } = op
                {
                    if !simplex {
                        return Err("TKD dispute system ops require a Simplex block".into());
                    }
                    self.settle_tkd_dispute_proof_on_staged(
                        stake_time,
                        new_height,
                        &mut staged,
                        &mut tx_dirty,
                        *delivery_anchor,
                        share_input,
                        contribution,
                        None,
                    )?;
                }
            }
            Ok(())
        })()
        .and_then(|()| {
            self.execute_candidates(
                &block,
                &beacon,
                &mut staged,
                &mut tx_dirty,
                candidate_txs,
                tx_auth_hints,
                filter_ctx.as_deref_mut(),
                &mut system_ops,
            )
        })
        .and_then(|(txs, stage1_new_tkd_count)| {
            let ready = self.advance_commands(
                &block,
                &mut staged,
                &mut tx_dirty,
                stage1_new_tkd_count,
                filter_ctx,
                &mut system_ops,
            )?;
            Ok((txs, ready))
        });
        self.pending_system_ops = system_ops;
        let (applied_txs, ready) = stages?;
        let commands::ReadyCalls {
            calls: ready_syscalls,
            mut outcomes,
        } = ready;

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
                        (ThresholdSyscallReceipt::SyscallFailed { caller_account, .. }, call) => {
                            *caller_account == call.caller_account()
                        }
                        (
                            ThresholdSyscallReceipt::TkdDerived {
                                enforced_scope: rs,
                                identity: ri,
                                aggregated_share,
                                delivery_epoch: None,
                                ..
                            },
                            QueuedThresholdSyscall::TkdDerive {
                                enforced_scope: cs,
                                identity: ci,
                                ..
                            },
                        ) => {
                            let expected_t = staged
                                .maps
                                .committee_epochs
                                .get(&ThresholdKeySlot::Tkd)
                                .map(|s| s.threshold)
                                .unwrap_or(self.tkd_mpk.threshold);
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
                                .is_ok_and(
                                    |(extracted_serial, _)| {
                                        extracted_serial == serial_be.as_slice()
                                    },
                                )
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
                        QueuedThresholdSyscall::TkdDerive {
                            call_id,
                            enforced_scope,
                            identity,
                            ciphertext,
                            tpk,
                            ..
                        } => {
                            let (pub_tpk, pub_tsk) =
                                crate::pq_tkd::derive_public_transport_keypair(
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
                                .derive_tkd_with_live_quorum_optional_ct_verified(
                                    *call_id,
                                    enforced_scope,
                                    identity,
                                    staged
                                        .maps
                                        .committee_epochs
                                        .get(&ThresholdKeySlot::Tkd)
                                        .map(|s| s.threshold)
                                        .unwrap_or(self.tkd_mpk.threshold),
                                    ciphertext.as_ref(),
                                    tpk,
                                    verify_tsk,
                                )
                                .map(|agg| ThresholdSyscallReceipt::TkdDerived {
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
                        .map(|(sig, win_slot)| {
                            ThresholdSyscallReceipt::X509CertificateIssued {
                                call_id: *call_id,
                                completed_height: new_height,
                                serial_hex: hex::encode(serial_be),
                                cert_der: ByteBuf::from(assemble_x509_certificate_der(
                                    tbs_der, &sig,
                                )),
                                winning_slot: win_slot,
                            }
                        }),
                    },
                }
            };

            self.settle_receipt(
                &block,
                &mut beacon,
                &mut staged,
                &mut tx_dirty,
                replay_settlement,
                receipts::CompletedCall {
                    call,
                    pending_key,
                    revoked,
                    result: res,
                },
            )?;
        }

        self.finish_orders(
            &block,
            &mut beacon,
            &mut staged,
            &mut tx_dirty,
            dirty_out.as_deref(),
            replay,
        )?;
        let BeaconProgress {
            latest: staged_latest_strong_beacon,
            round: staged_latest_strong_beacon_round,
            start_height: staged_active_round_start_height,
            start_slot: staged_active_round_start_slot,
        } = beacon;
        let accounting = staged.accounting;

        // =========================================================================
        // STAGE 3: E-RoT 5-Pool PoS Split (35/40/15/7/3) + 30d EMA Burn Recycling + staking rewards
        // =========================================================================
        let settlement = match self.settle_five_pools_on(
            &mut staged.maps.accounts,
            &mut staged_ema,
            &mut staged.maps.rewards,
            staged.records,
            proposer_account,
            staged.amounts.gas_consumed,
            Some(&mut tx_dirty.accounts),
            effective_slot,
            emission_slots,
            staged.amounts.gas_mint_burned_urta,
            staged.amounts.slash_burned_urta,
        ) {
            Ok(v) => v,
            Err(e) => {
                return Err(e);
            }
        };
        {
            let RewardLedgerOverlay {
                ref mut header,
                ref mut validator_carry_urta,
                ref mut signer_carry_urta,
                ..
            } = staged.maps.rewards;
            header.finish_block(
                self,
                &mut staged.maps.accounts,
                &tx_dirty.accounts,
                validator_carry_urta,
                signer_carry_urta,
            )?;
        }
        if let Some(pf) = prefetch {
            let acct_misses = pf.accounts.missed_count();
            let app_misses = pf.apps.missed_count();
            let stake_misses = pf.stake.missed_count();
            if acct_misses > 0 || app_misses > 0 || stake_misses > 0 {
                return Err(format!(
                    "PAGED_PREFETCH_KEY_MISS: missed {acct_misses} account keys, {app_misses} app keys and {stake_misses} stake keys"
                ));
            }
        }
        let new_cum_slashed = match self
            .cumulative_slashed_urta
            .checked_add(staged.amounts.slashed_urta)
        {
            Some(v) => v,
            None => {
                return Err("cumulative slash overflow".into());
            }
        };
        let cum = (
            self.cumulative_gas_minted
                .checked_add(staged.amounts.gas_minted),
            self.cumulative_gas_consumed
                .checked_add(staged.amounts.gas_consumed),
            self.cumulative_gas_refunded
                .checked_add(staged.amounts.gas_refunded),
        );
        let (Some(new_cum_gas_minted), Some(new_cum_gas_consumed), Some(new_cum_gas_refunded)) =
            cum
        else {
            return Err("cumulative gas accounting overflow".into());
        };

        self.stage_dacme_checkpoints(
            staged
                .next_dacme
                .as_deref()
                .unwrap_or(&self.dacme_attestor_pks),
            &mut staged.maps.beacon_entries,
            new_height,
            next_fast_beacon,
            staged_latest_strong_beacon,
        );

        // Detach all staged overlays BEFORE taking `&mut self.*` to satisfy disjoint field borrows
        let ExecutionOverlay {
            maps,
            amounts,
            history,
            next_call_id,
            gas_rate,
            total_gas_supply,
            records,
            next_dacme,
            next_beacon,
            next_window,
            queued,
            delivered,
            ..
        } = staged;
        let smt_delta = maps.smt.detach();
        let accounts_delta = maps.accounts.detach();
        let cert_owners_delta = maps.cert_owners.detach();
        let identities_delta = maps.identities.detach();
        let used_dacme_delta = maps.used_dacme.detach();
        let l2_signers_delta = maps.l2_signers.detach();
        let masters_delta = maps.masters.detach();
        let masters_touched = masters_delta.changes().next().is_some();
        let stake_delta = maps.stake.detach();
        tx_dirty
            .stake_rows
            .extend(stake_delta.changes().map(|(k, _)| *k));
        let apps_delta = maps.apps.detach();
        tx_dirty
            .app_rows
            .extend(apps_delta.changes().map(|(k, _)| *k));
        let committee_epochs_delta = maps.committee_epochs.detach();
        let processed_fraud_delta = maps.processed_fraud_proofs.detach();
        let reserve_votes_delta = maps.reserve_votes.detach();
        let rewards_delta = maps.rewards.detach();
        let beacon_buffer_delta = maps.beacon_buffer.detach();
        let beacon_entries_delta = maps.beacon_entries.detach();
        let tpk_expiries_delta = maps.tpk_expiries.detach();
        let account_tpks_delta = maps.account_tpks.detach();
        let tkd_slot_expiries_delta = maps.tkd_slot_expiries.detach();
        let tkd_master_reservations_delta = maps.tkd_master_reservations.detach();
        tx_dirty
            .beacon_entries
            .extend(beacon_entries_delta.changes().map(|(k, _)| *k));

        tx_dirty.governed_dacme_dirty |= next_dacme.is_some();

        // Commit staged overlays atomically in O(|BlockMutations| log N)
        if let Some(undo_slot) = stage4_undo_out.as_deref_mut() {
            let (pending_mtc, smt_undo) = smt_delta.apply_reversible(&mut self.cert_registry)?;
            tx_dirty.mtc_entries.extend(pending_mtc);
            let accounts_undo = self.accounts.apply_reversible(accounts_delta);
            let cert_owners_undo = cert_owners_delta.apply_reversible(&mut self.cert_owners);
            let identities_undo = identities_delta.apply_reversible(&mut self.identity_registry);
            let used_dacme_undo =
                used_dacme_delta.apply_reversible(&mut self.used_dacme_attestations);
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
            let prev_cum_minted =
                std::mem::replace(&mut self.cumulative_gas_minted, new_cum_gas_minted);
            let prev_cum_consumed =
                std::mem::replace(&mut self.cumulative_gas_consumed, new_cum_gas_consumed);
            let prev_cum_refunded =
                std::mem::replace(&mut self.cumulative_gas_refunded, new_cum_gas_refunded);
            let prev_cum_slashed =
                std::mem::replace(&mut self.cumulative_slashed_urta, new_cum_slashed);
            let prev_syscalls = std::mem::replace(&mut self.pending_syscalls, queued);
            let prev_supply = std::mem::replace(
                &mut self.total_liquid_and_locked_supply_urta,
                settlement.new_total_supply,
            );
            let prev_cum_burned =
                std::mem::replace(&mut self.cumulative_burned_urta, settlement.new_cum_burned);
            let rewards_undo = rewards_delta.apply_reversible(&mut self.staking_rewards);
            let beacon_buffer_undo = beacon_buffer_delta.apply_reversible(&mut self.beacon_buffer);
            let beacon_entries_undo =
                beacon_entries_delta.apply_reversible(&mut self.beacon_entries);
            let tpk_expiries_undo = tpk_expiries_delta.apply_reversible(&mut self.tpk_expiries);
            let account_tpks_undo = account_tpks_delta.apply_reversible(&mut self.account_tpks);
            let tkd_slot_expiries_undo =
                tkd_slot_expiries_delta.apply_reversible(&mut self.tkd_slot_expiries);
            let tkd_master_reservations_undo = tkd_master_reservations_delta
                .apply_reversible(&mut self.tkd_master_reservations);
            let prev_fast_beacon = std::mem::replace(&mut self.fast_beacon, next_fast_beacon);
            let prev_latest_strong_beacon =
                std::mem::replace(&mut self.latest_strong_beacon, staged_latest_strong_beacon);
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
                prev_beacon_roster: next_beacon.map(|v| {
                    std::mem::replace(&mut self.beacon_l1_validators, Arc::unwrap_or_clone(v))
                }),
                prev_window: std::mem::replace(&mut self.beacon_window_slots, next_window),
                prev_records: std::mem::replace(&mut self.records, records),
                prev_tkd_directory: self.tkd_directory.clone(),
                masters_undo: masters_delta.apply_reversible(&mut self.tkd_masters),
                smt_undo,
                accounts_undo,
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
                tpk_expiries_undo,
                account_tpks_undo,
                tkd_slot_expiries_undo,
                tkd_master_reservations_undo,
                prev_fast_beacon,
                prev_latest_strong_beacon,
                prev_latest_strong_beacon_round,
                prev_active_round_start_height,
                prev_active_round_start_slot,
                prev_receipts,
            });
            if masters_touched {
                self.sync_auto_planned_identity_in_directory(&mut tx_dirty);
            }
        } else {
            let pending_mtc = smt_delta.apply(&mut self.cert_registry)?;
            tx_dirty.mtc_entries.extend(pending_mtc);
            self.accounts.apply(accounts_delta);
            cert_owners_delta.apply(&mut self.cert_owners);
            identities_delta.apply(&mut self.identity_registry);
            used_dacme_delta.apply(&mut self.used_dacme_attestations);
            l2_signers_delta.apply(&mut self.l2_signers);
            self.threshold_history = history;
            stake_delta.apply(&mut self.stake_rows);
            apps_delta.apply(&mut self.app_rows);
            self.records = records;
            if let Some(k) = next_dacme {
                self.install_dacme_roster(Arc::unwrap_or_clone(k));
            }
            if let Some(v) = next_beacon {
                self.beacon_l1_validators = Arc::unwrap_or_clone(v);
            }
            self.beacon_window_slots = next_window;
            masters_delta.apply(&mut self.tkd_masters);
            if masters_touched {
                self.sync_auto_planned_identity_in_directory(&mut tx_dirty);
            }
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
            self.cumulative_slashed_urta = new_cum_slashed;
            self.pending_syscalls = queued;
            self.total_liquid_and_locked_supply_urta = settlement.new_total_supply;
            self.cumulative_burned_urta = settlement.new_cum_burned;
            rewards_delta.apply(&mut self.staking_rewards);
            beacon_buffer_delta.apply(&mut self.beacon_buffer);
            beacon_entries_delta.apply(&mut self.beacon_entries);
            tpk_expiries_delta.apply(&mut self.tpk_expiries);
            account_tpks_delta.apply(&mut self.account_tpks);
            tkd_slot_expiries_delta.apply(&mut self.tkd_slot_expiries);
            tkd_master_reservations_delta.apply(&mut self.tkd_master_reservations);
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
            gateway_fees: Vec::new(),
            block_entropy,
            delivered_receipts: delivered,
            gas_minted: amounts.gas_minted,
            gas_consumed: amounts.gas_consumed,
            gas_refunded: amounts.gas_refunded,
            gas_mint_burned_urta: amounts.gas_mint_burned_urta,
            gas_mint_rate_urta: active_rate,
            reserve_rate_urta: active_reserve,
            emission_slots,
            settlement,
            randao_reveal,
            next_randao_commit,
            note,
        })
    }
}
