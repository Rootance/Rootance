//! Enqueue system work and reconcile the remaining orders, receipts and refund headroom.
use super::*;

impl QuantumTrustChain {
    pub(super) fn finish_orders(
        &self,
        block: &BlockContext<'_>,
        beacon: &mut BeaconProgress,
        staged: &mut ExecutionOverlay<'_>,
        tx_dirty: &mut DirtyStateTracker,
        dirty_out: Option<&DirtyStateTracker>,
        replay: Option<&FinalizedPublicBlock>,
    ) -> Result<(), String> {
        let BlockContext {
            new_height,
            timestamp_unix_ms,
            effective_slot,
            simplex,
            ..
        } = *block;
        if simplex {
            use crate::threshold::*;
            // CRL refresh is independent of the user queue and never consumes
            // user Gas. Queue at most one current version per issuer.
            if staged.accounting.signed_genesis {
                for slot in [ThresholdKeySlot::Ica, ThresholdKeySlot::Root] {
                    let Some(issuer) = staged.maps.committee_epochs.get(&slot) else {
                        continue;
                    };
                    if !staged.accounting.active(slot, issuer.epoch) {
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
                    let old = staged.accounting.crls.get(&slot);
                    let recent = old
                        .filter(|v| now.saturating_sub(v.issued) < crate::orders::CRL_LIFETIME / 2);
                    let Some(entries) = staged
                        .maps
                        .smt
                        .crl_entries_if_changed(&ski, recent.map(|v| v.revocations))?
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
            if beacon.latest != self.latest_strong_beacon {
                for k in &tx_dirty.beacon_entries {
                    if let Some(BeaconNamespaceEntry::TimestampAnchor { timestamp_anchor }) =
                        staged.maps.beacon_entries.get_mut(k)
                    {
                        timestamp_anchor.latest_strong_beacon = ByteArray::new(beacon.latest);
                    }
                }
            }
            let next_round = beacon.round.saturating_add(1);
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
                beacon_key.or_else(|| staged.accounting.active_vetkd_master())
            };
            let budget_ready = if beacon_key.is_some() {
                true
            } else if staged.accounting.vetkd_due(new_height) {
                staged
                    .accounting
                    .vetkd_budget()?
                    .map(|b| b.free())
                    .transpose()?
                    .is_some_and(|f| f >= crate::pq_vetkd::lifecycle::ATTEMPTS)
            } else {
                true
            };
            let vetkd_ready = budget_ready
                && staged
                    .maps
                    .committee_epochs
                    .get(&ThresholdKeySlot::VetKd)
                    .is_some_and(|st| {
                        (!staged.accounting.signed_genesis
                            || staged.accounting.active(ThresholdKeySlot::VetKd, st.epoch))
                            && match beacon_key {
                                Some(key) => staged
                                    .maps
                                    .masters
                                    .get(&*key)
                                    .is_some_and(|rec| rec.beacon_ready(next_round, st)),
                                None => {
                                    !staged.accounting.master.retired
                                        && staged.accounting.master.used
                                            < staged.accounting.master.limit
                                        && staged.accounting.vetkd_epoch_remaining_slots(st.epoch)
                                            > 0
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
            let buffered_for_next: Vec<(&AccountId, &BeaconSeedCommitmentRecord)> = staged
                .maps
                .beacon_buffer
                .iter()
                .filter(|((r, _), _)| *r == next_round)
                .map(|((_, acct), rec)| (acct, rec))
                .collect();
            let empty_fast_path = (beacon_key.is_some() || staged.accounting.vetkd_active())
                && buffered_for_next.is_empty();
            if !empty_fast_path
                && !vetkd_ready
                && !ephemeral_batch_covers_next
                && !already_pending
                && buffered_for_next.is_empty()
            {
                beacon.start_height = new_height;
                beacon.start_slot = effective_slot;
            }
            let (use_slots, target) = self.beacon_target(
                next_round,
                beacon.start_height,
                beacon.start_slot,
                staged.next_window,
            );
            let window_reached = if use_slots {
                effective_slot >= target
            } else {
                new_height >= target
            };
            let (elapsed, window) = if use_slots {
                (
                    effective_slot.saturating_sub(beacon.start_slot),
                    staged.next_window,
                )
            } else {
                (
                    new_height.saturating_sub(beacon.start_height),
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
                    tx_dirty,
                    beacon.latest,
                    &mut beacon.round,
                    &mut beacon.start_height,
                    &mut beacon.start_slot,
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
                    tx_dirty,
                    beacon.latest,
                    &mut beacon.round,
                    &mut beacon.start_height,
                    &mut beacon.start_slot,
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
                    let master = staged
                        .maps
                        .masters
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
                        &master.order_accounting(&staged.accounting),
                    )?;
                    call.execution_mut()
                        .as_mut()
                        .ok_or("missing beacon execution")?
                        .registered_hold = Some(hold);
                    tx_dirty.vetkd_masters.insert(*key);
                    call
                } else if simplex {
                    staged.accounting.hold_vetkd(new_height, false)?;
                    QueuedThresholdSyscall::enqueue_strong_beacon(
                        &self.chain_id,
                        id,
                        new_height,
                        next_round,
                        seed_set_root,
                        &staged.accounting,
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
            staged
                .accounting
                .verify_vetkd_queue(new_height, &staged.queued)?;
            let mut keys = tx_dirty.vetkd_masters.clone();
            if let Some(pre) = dirty_out {
                keys.extend(pre.vetkd_masters.iter().copied());
            }
            keys.extend(
                staged
                    .queued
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
            staged
                .delivered
                .sort_by_key(ThresholdSyscallReceipt::call_id);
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

        Ok(())
    }
}
