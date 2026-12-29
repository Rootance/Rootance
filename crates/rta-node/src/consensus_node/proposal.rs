use super::*;
use crate::genesis::CheckEpochStart as _;

impl ConsensusState {
    #[cfg(test)]
    pub(crate) fn prepare_proposal(
        &mut self,
        context: &SimplexContext<Sha256Digest, MlDsa65PublicKey>,
    ) -> Option<PendingProposal> {
        self.prepare_proposal_with_timestamp(context, None, true)
    }

    #[cfg(test)]
    pub(crate) fn prepare_proposal_with_timestamp(
        &mut self,
        context: &SimplexContext<Sha256Digest, MlDsa65PublicKey>,
        explicit_ts_ms: Option<u64>,
        mutate_pools: bool,
    ) -> Option<PendingProposal> {
        self.prepare_proposal_with_timestamp_and_prefetch(context, explicit_ts_ms, mutate_pools, None)
    }

    pub(crate) fn prepare_proposal_with_timestamp_and_prefetch(
        &mut self,
        context: &SimplexContext<Sha256Digest, MlDsa65PublicKey>,
        explicit_ts_ms: Option<u64>,
        mutate_pools: bool,
        prefetch: Option<&rta_core::chain_kernel::paged_cache::BlockPrefetchContext>,
    ) -> Option<PendingProposal> {
        let parent_digest = context.parent.1;
        let parent_meta = *self.snapshots.get(&parent_digest)?;
        let proposer_account = self.proposer_account_for(&context.leader);
        let next_height = parent_meta.height.saturating_add(1);
        let min_ts = parent_meta
            .last_block_timestamp_ms
            .saturating_add(MIN_BLOCK_TIMESTAMP_STEP_MS);
        let next_ts = match explicit_ts_ms {
            Some(ts) => ts.max(min_ts),
            None => self.next_proposal_timestamp_ms(parent_meta.last_block_timestamp_ms),
        };
        let view_round = context.round.view().get();
        let need_standalone_v8 = !self.require_external_commitments;
        let fallback_entropy = self.fallback_proposal_entropy(
            context.round.epoch().get(),
            view_round,
            &parent_digest,
        );
        let local_randao_seed = Zeroizing::new(*self.randao_master_seed);

        let beacon_mpk = self.beacon_mpk.clone();
        let mut seed_cache = self.cached_local_beacon_seed.clone();
        let pool_ops: Vec<Arc<SystemOp>> =
            self.beacon_op_pool.iter().map(|(_, op)| op.clone()).collect();
        // Only deduct up to `MAX_PROPOSAL_BEACON_OP_BYTES` (the hard ceiling enforced by
        // `beacon_pool_ops_for`), so queued/waiting ops can never starve user transaction budget.
        let pool_bytes: usize = pool_ops
            .iter()
            .map(|op| cbor2::serialized_size(op.as_ref()).unwrap_or(0) as usize)
            .sum::<usize>()
            .min(MAX_PROPOSAL_BEACON_OP_BYTES);
        let mut budget = (MAX_BACKFILL_MSG_BYTES
            - PROPOSAL_WIRE_RESERVE_BYTES
            - BEACON_SEED_WIRE_RESERVE_BYTES)
            .saturating_sub(pool_bytes);
        // Reserve complete nonce prefixes before truncating the ordinary queue.
        let mut next = BTreeMap::new();
        for entry in self.mempool.iter() {
            if entry.tx.payload.is_emergency() || entry.tx.payload.is_governance_reveal() {
                next.insert(entry.tx.sender, 0);
            }
        }
        if !next.is_empty() {
            let ancestors = self.unfinalized_ancestor_deltas(parent_digest)?;
            let auth_snap = self.auth_snapshot.read().unwrap().clone();
            let inflight = &self.inflight_paged_commits;
            let pc_opt = self.canonical_chain.paged_cache_ref();
            let mut unresolved = Vec::new();
            for (&id, nonce) in &mut next {
                if let Some(opt) = ancestors.iter().find_map(|d| d.accounts.get(&id)) {
                    *nonce = opt.as_ref().map_or(0, |a| a.tx_nonce.saturating_add(1));
                } else if let Some(a) = self.canonical_chain.accounts.get(&id) {
                    *nonce = a.tx_nonce.saturating_add(1);
                } else if let Some(opt) = inflight
                    .iter()
                    .rev()
                    .find_map(|(_, accts, _, _, _)| accts.get(&id))
                {
                    *nonce = opt.as_ref().map_or(0, |a| a.tx_nonce.saturating_add(1));
                } else if let Some(opt) = pc_opt.and_then(|pc| pc.account_cache.peek(&id)) {
                    *nonce = opt.as_ref().map_or(0, |a| a.tx_nonce.saturating_add(1));
                } else if let Some(opt) = prefetch.and_then(|pf| pf.accounts.get_borrowed(&id)) {
                    *nonce = opt.tx_nonce.saturating_add(1);
                } else if let Some(a) = auth_snap.get_account_arc(&id) {
                    *nonce = a.tx_nonce.saturating_add(1);
                } else {
                    unresolved.push(id);
                }
            }
            if !unresolved.is_empty() {
                self.with_parent_chain(parent_digest, |chain| {
                    for id in &unresolved {
                        if let Some(a) = chain.accounts.get(id) {
                            next.insert(*id, a.tx_nonce.saturating_add(1));
                        }
                    }
                    Ok(())
                })
                .ok()?;
            }
        }
        let q1 = self.canonical_chain.records_economics().is_some_and(|q| q.q1_active(next_height));
        let selected_entries = {
            let batches = self.batch_store.lock().unwrap();
            let batch_of = |tx_id: &[u8; 32]| batches.batch_of(tx_id);
            scheduling::select_entries(
                &self.mempool,
                &mut budget,
                next,
                q1,
                |p| self.canonical_chain.threshold_admission_bucket(p),
                batch_of,
            )
        };
        let mut candidate_batch = Vec::with_capacity(selected_entries.len());
        let mut candidate_hints = Vec::with_capacity(selected_entries.len());
        for (tx, pv) in selected_entries {
            candidate_batch.push(tx);
            candidate_hints.push(pv);
        }

        let mut commands: Vec<_> = self.threshold_pool.values().cloned().collect();
        commands.sort_by_key(|cmd| std::cmp::Reverse(cmd.priority()));
        let mut selected_cmds = Vec::new();
        for cmd in commands.into_iter().take(MAX_PROPOSAL_THRESHOLD_CMDS) {
            let Some(size) = cbor2::serialized_size(&cmd)
                .ok()
                .and_then(|n| usize::try_from(n).ok())
            else {
                continue;
            };
            if size + 8 <= budget {
                budget -= size + 8;
                selected_cmds.push(cmd);
            }
        }
        let mut selected_orders = Vec::new();
        for order in self
            .order_pool
            .values()
            .take(MAX_PROPOSAL_GATEWAY_ORDERS)
        {
            let Some(size) = cbor2::serialized_size(order)
                .ok()
                .and_then(|n| usize::try_from(n).ok())
            else {
                continue;
            };
            if size + 8 <= budget {
                budget -= size + 8;
                selected_orders.push(order.clone());
            }
        }
        let on_finalized_tip = parent_digest == self.tip_digest;

        let (
            prepared,
            accepted_txs,
            permanently_rejected,
            deferred_digests,
            stale_threshold_keys,
            stale_order_digests,
            stale_beacon_op_keys,
        ) = self
            .with_parent_chain(parent_digest, |chain| {
                let randao_pair = chain.accounts.get(&proposer_account).map(|acct| {
                    rta_core::chain_kernel::derive_randao_step(
                        &local_randao_seed,
                        &chain.chain_id,
                        proposer_account,
                        acct.randao_nonce(),
                    )
                });
                let mut beacon_seed_ops =
                    Self::beacon_pool_ops_for(chain, &pool_ops, next_height, next_ts);
                let active_round = chain.latest_strong_beacon_round.saturating_add(1);
                let has_settlement = beacon_seed_ops.iter().any(|op| {
                    matches!(op, SystemOp::SettleEphemeralBeaconRound { round, .. } if *round == active_round)
                });
                let round_has_buffered = chain
                    .beacon_buffer
                    .range((active_round, AccountId::MIN)..=(active_round, AccountId::MAX))
                    .next()
                    .is_some();
                let pending_batch_switch = if !has_settlement && !round_has_buffered {
                    beacon_seed_ops.iter().find_map(|op| match op {
                        SystemOp::RegisterBeaconPkBatch { batch } => Some(batch.clone()),
                        _ => None,
                    })
                } else {
                    None
                };
                // Wait for the new route to finalize before encrypting for it.
                let changing_route = beacon_seed_ops.iter().any(|op| match op {
                    SystemOp::RegisterTkdMaster { master_record, .. } => master_record.purpose
                        .check_scope(&rta_core::pq_tkd::TkdIdentityScope::BeaconRound { round: active_round })
                        .is_ok(),
                    SystemOp::TransitionTkdMasterStatus { target_master_key_id, .. } => chain
                        .beacon_master_for_round(active_round).is_some_and(|r| r.master_key_id == *target_master_key_id),
                    _ => false,
                });
                if !changing_route {
                    beacon_seed_ops.extend(
                        Self::maybe_build_beacon_seed_sysop_with_batch(
                        &local_randao_seed,
                        beacon_mpk.as_deref(),
                        &mut seed_cache,
                        chain,
                        pending_batch_switch.as_ref(),
                        proposer_account,
                        next_height,
                        next_ts,
                    )
                        .map(|op| (*op).clone()),
                    );
                }

                let outcome = chain.prepare_simplex_block_filtered_with_randao_hints_and_prefetch(
                    proposer_account,
                    next_height,
                    next_ts,
                    view_round,
                    fallback_entropy,
                    randao_pair,
                    beacon_seed_ops,
                    selected_cmds,
                    selected_orders,
                    candidate_batch,
                    Some(&candidate_hints),
                    prefetch,
                    need_standalone_v8,
                )?;

                let mut permanently_rejected = BTreeSet::new();
                let mut deferred_digests = BTreeSet::new();
                for (d, _sender, tx_nonce, expected_nonce, err) in outcome.rejected_txs {
                    let is_future_nonce = tx_nonce > expected_nonce;
                    let is_transient_limit = transient_proposal_error(&err);
                    if on_finalized_tip && !is_future_nonce && !is_transient_limit {
                        permanently_rejected.insert(d);
                    } else {
                        deferred_digests.insert(d);
                    }
                }
                let stale_cmds = if on_finalized_tip {
                    outcome.stale_threshold_keys
                } else {
                    Vec::new()
                };
                let stale_orders = if on_finalized_tip {
                    outcome
                        .rejected_order_digests
                        .into_iter()
                        .filter(|(_, err)| !transient_proposal_error(err))
                        .map(|(d, _)| d)
                        .collect()
                } else {
                    Vec::new()
                };
                let stale_beacon_ops = if on_finalized_tip {
                    outcome
                        .rejected_pre_sys_op_errors
                        .into_iter()
                        .filter(|(op, err)| {
                            beacon_op_rank(op).is_some() && !transient_beacon_op_error(err)
                        })
                        .filter_map(|(op, _)| beacon_op_key(&op).ok())
                        .collect()
                } else {
                    Vec::new()
                };

                Ok((
                    outcome.prepared,
                    outcome.accepted_txs,
                    permanently_rejected,
                    deferred_digests,
                    stale_cmds,
                    stale_orders,
                    stale_beacon_ops,
                ))
            })
            .ok()?;
        self.cached_local_beacon_seed = seed_cache;

        let mut cleanup = ProposalPoolCleanup {
            permanently_rejected,
            deferred_digests,
            stale_threshold_keys,
            stale_order_digests,
            stale_beacon_op_keys,
        };
        if mutate_pools {
            self.apply_proposal_pool_cleanup(std::mem::take(&mut cleanup));
        }
        Some(PendingProposal {
            parent_digest,
            proposer_account,
            accepted_txs,
            prepared,
            cleanup,
        })
    }

    pub(crate) fn apply_proposal_pool_cleanup(&mut self, cleanup: ProposalPoolCleanup) {
        if !cleanup.permanently_rejected.is_empty() {
            let tip_h = self.canonical_chain.height;
            self.mempool
                .zero_gas_cooldown_until
                .retain(|_, &mut until| until > tip_h);
            let until = tip_h.saturating_add(pools::ZERO_GAS_REJECT_COOLDOWN_BLOCKS);
            let mut offenders = Vec::new();
            for e in self.mempool.iter() {
                if cleanup.permanently_rejected.contains(&e.digest)
                    && pools::cools_down(&e.tx.payload)
                {
                    offenders.push(e.tx.sender);
                }
            }
            for sender in offenders {
                if self.mempool.zero_gas_cooldown_until.len()
                    >= pools::MAX_ZERO_GAS_COOLDOWN_ACCOUNTS
                    && !self.mempool.zero_gas_cooldown_until.contains_key(&sender)
                {
                    if let Some(first) = self
                        .mempool
                        .zero_gas_cooldown_until
                        .keys()
                        .next()
                        .copied()
                    {
                        self.mempool.zero_gas_cooldown_until.remove(&first);
                    }
                }
                self.mempool.zero_gas_cooldown_until.insert(sender, until);
            }
            self.mempool
                .retain(|e| !cleanup.permanently_rejected.contains(&e.digest));
            for d in &cleanup.permanently_rejected {
                self.mempool_seen.remove(d);
            }
        }
        if !cleanup.deferred_digests.is_empty() {
            self.mempool.defer(&cleanup.deferred_digests);
        }
        for key in cleanup.stale_threshold_keys {
            self.threshold_pool.remove(&key);
        }
        for order_digest in cleanup.stale_order_digests {
            self.order_pool.remove(&order_digest);
        }
        if !cleanup.stale_beacon_op_keys.is_empty() {
            self.beacon_op_pool.retain(|(_, op)| {
                beacon_op_key(op).is_ok_and(|k| !cleanup.stale_beacon_op_keys.contains(&k))
            });
        }
    }

    pub(crate) fn finish_proposal(
        &mut self,
        context: &SimplexContext<Sha256Digest, MlDsa65PublicKey>,
        pending: PendingProposal,
        external_commitments: Option<ExternalBlockCommitments>,
    ) -> Option<(Sha256Digest, SimplexBlock, [u8; 32])> {
        let (ledger_block, state_delta) = pending
            .prepared
            .seal_standalone(&self.template.chain_id, external_commitments)
            .ok()?;
        verify_block_body_and_invariants(&ledger_block, None).ok()?;

        let header_hash = ledger_block.header_hash();
        let parent_arr: [u8; 32] = pending.parent_digest.as_ref().try_into().ok()?;
        let settled_strong_beacon = state_delta
            .beacon_entries
            .values()
            .filter_map(|opt| match opt {
                Some(rta_core::state_delta::BeaconNamespaceEntry::StrongBeacon {
                    strong_beacon,
                }) => Some(strong_beacon),
                _ => None,
            })
            .max_by_key(|record| record.round)
            .cloned();
        let proposer_validator_idx = self
            .scheme
            .participants()
            .iter()
            .position(|v| v == &context.leader)
            .and_then(|i| u16::try_from(i).ok())?;
        let (canonical_sys_ops, canonical_txs, witnesses) = ledger_block.split_canonical_body();
        let header = SimplexHeader {
            version: SIMPLEX_HEADER_VERSION,
            chain_id: self.template.chain_id.clone(),
            epoch: context.round.epoch().get(),
            view: context.round.view().get(),
            parent_view: context.parent.0.get(),
            parent_digest: ByteArray::new(parent_arr),
            proposer_validator_idx,
            proposer_account: pending.proposer_account,
            height: ledger_block.height,
            timestamp_unix_ms: ledger_block.timestamp_unix_ms,
            block_state_root: ByteArray::new(ledger_block.block_state_root),
            header_hash: ByteArray::new(header_hash),
            state_root: ByteArray::new(ledger_block.state_root),
            parent_header_log_root: ByteArray::new(ledger_block.block_mmb_root),
            ct_mmb_root: ByteArray::new(ledger_block.ct_mmb_root),
            tx_subtree_root: ByteArray::new(ledger_block.tx_merkle_root),
            system_ops_subtree_root: ByteArray::new(ledger_block.system_ops_root),
            receipts_subtree_root: ByteArray::new(ledger_block.receipts_root),
            witness_subtree_root: ByteArray::new(witnesses.subtree_root()),
            tx_count: ledger_block.tx_count as u32,
            system_op_count: ledger_block.system_ops.len() as u32,
            block_entropy: ByteArray::new(ledger_block.block_entropy),
            randao_reveal: ledger_block.pos_seal.randao_reveal,
            next_randao_commit: ledger_block.pos_seal.next_randao_commit,
            latest_strong_beacon: state_delta.global_economics.latest_strong_beacon,
            latest_strong_beacon_round: state_delta.global_economics.latest_strong_beacon_round,
            settled_strong_beacon: settled_strong_beacon.clone(),
        };
        let _ = pending.accepted_txs;
        let simplex_block = SimplexBlock {
            epoch: context.round.epoch().get(),
            view: context.round.view().get(),
            parent_view: context.parent.0.get(),
            parent_digest: ByteArray::new(parent_arr),
            proposer_pk: ByteArray::new(*context.leader.as_array()),
            proposer_account: pending.proposer_account,
            height: ledger_block.height,
            timestamp_unix_ms: ledger_block.timestamp_unix_ms,
            block_entropy: ByteArray::new(ledger_block.block_entropy),
            system_ops: Vec::new(),
            txs: Vec::new(),
            expected_block_state_root: ByteArray::new(ledger_block.block_state_root),
            expected_header_hash: ByteArray::new(header_hash),
            randao_reveal: ledger_block.pos_seal.randao_reveal,
            next_randao_commit: ledger_block.pos_seal.next_randao_commit,
            latest_strong_beacon: state_delta.global_economics.latest_strong_beacon,
            latest_strong_beacon_round: state_delta.global_economics.latest_strong_beacon_round,
            settled_strong_beacon,
            chain_id: self.template.chain_id.clone(),
            header: Some(header),
            canonical_sys_ops,
            canonical_txs,
            detached_witnesses: Some(witnesses),
        };
        let digest = simplex_block.digest();
        self.snapshots.insert(
            digest,
            BlockAnchorMeta {
                height: ledger_block.height,
                last_block_timestamp_ms: ledger_block.timestamp_unix_ms,
            },
        );
        self.parent_received_instant
            .entry(digest)
            .or_insert_with(std::time::Instant::now);
        self.verified_blocks.insert(
            digest,
            CachedBlock {
                simplex_block: simplex_block.clone(),
                ledger_block,
                state_delta,
            },
        );
        Some((digest, simplex_block, header_hash))
    }

    #[cfg(test)]
    pub(super) fn build_proposal(
        &mut self,
        context: &SimplexContext<Sha256Digest, MlDsa65PublicKey>,
    ) -> Option<(Sha256Digest, SimplexBlock)> {
        let pending = self.prepare_proposal(context)?;
        let (digest, block, _) = self.finish_proposal(context, pending, None)?;
        Some((digest, block))
    }

    pub(super) fn prepare_standalone_verification_inner(
        &mut self,
        block: &SimplexBlock,
        need_standalone_v8: bool,
        witness_free_replay: bool,
        subtrees_preverified: bool,
    ) -> Result<Option<PreparedSimplexBlock>, String> {
        self.prepare_standalone_verification_with_prefetch(
            block,
            need_standalone_v8,
            witness_free_replay,
            subtrees_preverified,
            None,
        )
    }

    pub(super) fn prepare_standalone_verification_with_prefetch(
        &mut self,
        block: &SimplexBlock,
        need_standalone_v8: bool,
        witness_free_replay: bool,
        subtrees_preverified: bool,
        prefetch: Option<&rta_core::chain_kernel::paged_cache::BlockPrefetchContext>,
    ) -> Result<Option<PreparedSimplexBlock>, String> {
        block.verify_envelope_inner(
            &self.scheme,
            &self.template.chain_id,
            witness_free_replay,
            subtrees_preverified,
        )?;
        if let Some(start) = self.template.trust.as_ref().and_then(|t| t.epoch_start) {
            start.check_block(block)?;
        }
        let (reconstructed_sys_ops, reconstructed_txs) = if witness_free_replay {
            (
                block.reconstruct_witness_free_system_ops()?,
                block.reconstruct_witness_free_txs()?,
            )
        } else {
            (block.reconstruct_system_ops()?, block.reconstruct_txs()?)
        };
        if reconstructed_sys_ops.iter().any(|op| {
            !matches!(
                op,
                SystemOp::Threshold { .. }
                    | SystemOp::EnqueueGatewayOrder { .. }
                    | SystemOp::SubmitBeaconSeed { .. }
                    | SystemOp::SubmitEphemeralBeaconSeed { .. }
                    | SystemOp::RegisterBeaconPkBatch { .. }
                    | SystemOp::SettleEphemeralBeaconRound { .. }
                    | SystemOp::RegisterTkdMaster { .. }
                    | SystemOp::TransitionTkdMasterStatus { .. }
                    | SystemOp::CompleteTkdBatchHandover { .. }
                    | SystemOp::ReplenishTkdMasterPool { .. }
                    | SystemOp::PlanTkdMaster { .. }
                    | SystemOp::ReplenishLegacyTkdPool { .. }
                    | SystemOp::SubmitTkdDisputeProof { .. }
            )
        }) {
            return Err("unauthorized standalone operation in Simplex proposal".into());
        }
        if !subtrees_preverified
            && cbor2::serialized_size(block).map_err(|e| e.to_string())?
                > (MAX_BACKFILL_MSG_BYTES - 256 * 1024) as u64
        {
            return Err("oversized Simplex proposal".into());
        }
        let digest = block.digest();
        if self.verified_blocks.contains_key(&digest) {
            return Ok(None);
        }
        let parent_digest = Sha256Digest::from(*block.parent_digest);
        let parent_meta = *self
            .snapshots
            .get(&parent_digest)
            .ok_or("MISSING_PARENT_SNAPSHOT")?;
        if block.height != parent_meta.height.saturating_add(1) {
            return Err("SIMPLEX_VERIFY: non-contiguous block height".into());
        }
        if block.timestamp_unix_ms <= parent_meta.last_block_timestamp_ms {
            return Err(
                "SIMPLEX_VERIFY: block timestamp must strictly exceed parent timestamp".into(),
            );
        }
        let randao_pair =
            if *block.randao_reveal != [0u8; 32] || *block.next_randao_commit != [0u8; 32] {
                Some((*block.randao_reveal, *block.next_randao_commit))
            } else {
                None
            };
        let tx_hints = if !witness_free_replay && !block.canonical_txs.is_empty() {
            let v = self
                .batch_store
                .lock()
                .unwrap()
                .lookup_preverified_auths(&block.canonical_txs);
            (!v.is_empty()).then_some(v)
        } else {
            None
        };
        let prepared = self.with_parent_chain(parent_digest, |chain| {
            chain.prepare_simplex_block_speculative_with_randao_mode_hints_and_prefetch(
                block.proposer_account,
                block.height,
                block.timestamp_unix_ms,
                block.view,
                *block.block_entropy,
                randao_pair,
                reconstructed_sys_ops,
                reconstructed_txs,
                tx_hints.as_deref(),
                prefetch,
                need_standalone_v8,
                witness_free_replay,
                block
                    .header
                    .as_ref()
                    .and_then(|h| h.settled_strong_beacon.as_ref()),
            )
        })?;
        Ok(Some(prepared))
    }

    pub(super) fn finish_standalone_verification(
        &mut self,
        block: &SimplexBlock,
        prepared: PreparedSimplexBlock,
        external_commitments: Option<ExternalBlockCommitments>,
    ) -> Result<Sha256Digest, String> {
        let digest = block.digest();
        if self.verified_blocks.contains_key(&digest) {
            return Ok(digest);
        }
        let (recomputed, state_delta) =
            prepared.seal_standalone(&self.template.chain_id, external_commitments)?;
        verify_block_body_and_invariants(&recomputed, None)?;
        let expected_settled_sb = state_delta
            .beacon_entries
            .values()
            .filter_map(|opt| match opt {
                Some(rta_core::state_delta::BeaconNamespaceEntry::StrongBeacon {
                    strong_beacon,
                }) => Some(strong_beacon),
                _ => None,
            })
            .max_by_key(|record| record.round)
            .cloned();
        if (!block.chain_id.is_empty() && block.chain_id != self.template.chain_id)
            || recomputed.block_entropy != *block.block_entropy
            || recomputed.pos_seal.randao_reveal != block.randao_reveal
            || recomputed.pos_seal.next_randao_commit != block.next_randao_commit
            || block.latest_strong_beacon != state_delta.global_economics.latest_strong_beacon
            || block.latest_strong_beacon_round
                != state_delta.global_economics.latest_strong_beacon_round
            || block.settled_strong_beacon != expected_settled_sb
        {
            return Err(
                "SIMPLEX_VERIFY: recomputed RANDAO / StrongBeacon header fields mismatch".into(),
            );
        }
        if recomputed.block_state_root != *block.expected_block_state_root {
            return Err("SIMPLEX_VERIFY: recomputed V8 block_state_root mismatch".into());
        }
        if recomputed.header_hash() != *block.expected_header_hash {
            return Err("SIMPLEX_VERIFY: recomputed header_hash mismatch".into());
        }
        if !block.matches_ledger_roots(&recomputed) {
            return Err(
                "SIMPLEX_VERIFY: recomputed SimplexHeader subtree/state roots mismatch".into(),
            );
        }
        self.snapshots.insert(
            digest,
            BlockAnchorMeta {
                height: recomputed.height,
                last_block_timestamp_ms: recomputed.timestamp_unix_ms,
            },
        );
        self.parent_received_instant
            .entry(digest)
            .or_insert_with(std::time::Instant::now);
        self.verified_blocks.insert(
            digest,
            CachedBlock {
                simplex_block: block.clone(),
                ledger_block: recomputed,
                state_delta,
            },
        );
        Ok(digest)
    }

    pub(super) fn verify_standalone_block(&mut self, block: &SimplexBlock) -> Result<Sha256Digest, String> {
        self.verify_standalone_block_with_mode(block, false)
    }

    pub(super) fn verify_standalone_block_with_mode(
        &mut self,
        block: &SimplexBlock,
        witness_free_replay: bool,
    ) -> Result<Sha256Digest, String> {
        self.verify_standalone_block_inner(block, witness_free_replay, false)
    }

    pub(super) fn verify_standalone_block_inner(
        &mut self,
        block: &SimplexBlock,
        witness_free_replay: bool,
        subtrees_preverified: bool,
    ) -> Result<Sha256Digest, String> {
        let digest = block.digest();
        if let Some(cached) = self.verified_blocks.get(&digest) {
            // Only the header is hashed. A different envelope needs its own checks.
            if cached.simplex_block != *block {
                block.verify_envelope(
                    &self.scheme,
                    &self.template.chain_id,
                    witness_free_replay,
                )?;
            }
            return Ok(digest);
        }
        if self.require_external_commitments {
            return Err(
                "SIMPLEX_VERIFY: external storage commitments required (block not preverified)"
                    .into(),
            );
        }
        let Some(prepared) = self.prepare_standalone_verification_inner(
            block,
            true,
            witness_free_replay,
            subtrees_preverified,
        )?
        else {
            return Ok(digest);
        };
        self.finish_standalone_verification(block, prepared, None)
    }

    /// Snapshots the candidate inputs needed to prefetch QMDB keys outside `Mutex<ConsensusState>`
    /// when `self.canonical_chain.is_paged_mode()` is active (`Task 5.2`).
    #[allow(clippy::type_complexity)]
    pub(super) fn snapshot_proposal_prefetch_inputs(
        &mut self,
        context: &SimplexContext<Sha256Digest, MlDsa65PublicKey>,
        explicit_ts_ms: Option<u64>,
    ) -> Option<(
        AccountId,
        u64,
        Vec<SignedPasskeyTx>,
        Vec<rta_core::threshold::GatewayOrder>,
    )> {
        if !self.canonical_chain.is_paged_mode() {
            return None;
        }
        let parent_digest = context.parent.1;
        let parent_meta = *self.snapshots.get(&parent_digest)?;
        let proposer_account = self.proposer_account_for(&context.leader);
        let min_ts = parent_meta
            .last_block_timestamp_ms
            .saturating_add(MIN_BLOCK_TIMESTAMP_STEP_MS);
        let next_ts = match explicit_ts_ms {
            Some(ts) => ts.max(min_ts),
            None => self.next_proposal_timestamp_ms(parent_meta.last_block_timestamp_ms),
        };
        let txs: Vec<SignedPasskeyTx> = self.mempool.iter().map(|e| e.tx.clone()).collect();
        let orders: Vec<rta_core::threshold::GatewayOrder> =
            self.order_pool.values().cloned().collect();
        Some((proposer_account, next_ts, txs, orders))
    }

    /// Collects unfinalized verified ancestor deltas from `parent_digest` back to `self.tip_digest`
    /// in **newest-ancestor-first** order so unfinalized writes override `tip_digest` cache & QMDB
    /// even when evicted from `BoundedRowCache`.
    fn unfinalized_ancestor_deltas(&self, parent_digest: Sha256Digest) -> Option<Vec<StateDelta>> {
        let mut out = Vec::new();
        let mut cursor = parent_digest;
        while cursor != self.tip_digest {
            let cached = self.verified_blocks.get(&cursor)?;
            let p_next = Sha256Digest::from(*cached.simplex_block.parent_digest);
            out.push(cached.state_delta.clone());
            cursor = p_next;
        }
        Some(out)
    }

    /// Builds a Round-1 prefetch plan + hits from unfinalized ancestor `StateDelta`s, in-flight
    /// finalized commits, and `PagedChainCache`, returning cold `StateDb` keys to fetch outside the mutex.
    #[allow(clippy::type_complexity)]
    pub(super) fn plan_paged_prefetch_round1(
        &mut self,
        parent_digest: Sha256Digest,
        proposer_account: AccountId,
        timestamp_unix_ms: u64,
        candidate_txs: &[SignedPasskeyTx],
        candidate_orders: &[rta_core::threshold::GatewayOrder],
        extra_sys_ops: &[SystemOp],
    ) -> Option<(
        u64,
        rta_core::chain_kernel::paged_cache::Round1PrefetchPlan,
        BTreeMap<AccountId, Option<PasskeyAccountState>>,
        BTreeMap<[u8; 32], Option<rta_core::records::AppValue>>,
        BTreeMap<rta_core::stake::StakeKey, Option<rta_core::stake::StakeRow>>,
        BTreeMap<[u8; 32], Option<rta_core::state_delta::BeaconNamespaceEntry>>,
        Vec<(AccountId, [u8; 32])>,
        Vec<[u8; 32]>,
        Vec<(rta_core::stake::StakeKey, [u8; 32])>,
        Vec<[u8; 32]>,
        usize,
        usize,
        usize,
        usize,
        bool,
        bool,
    )> {
        if !self.canonical_chain.is_paged_mode() {
            return None;
        }
        let ancestors = self.unfinalized_ancestor_deltas(parent_digest)?;
        let (
            strict,
            panic_miss,
            tot_accts,
            tot_apps,
            tot_stakes,
            tot_beacons,
            plan,
            resident_hit_ids,
            resident_beacon_hits,
        ) = self
            .with_parent_chain(parent_digest, |chain| {
                let pc_ref = chain.paged_cache_ref().ok_or("missing paged cache")?;
                let mut plan = rta_core::chain_kernel::paged_cache::collect_block_prefetch_round1(
                    proposer_account,
                    timestamp_unix_ms,
                    Some(&chain.staking_rewards.header),
                    Some(&pc_ref.checkpoint_keys),
                    None,
                    candidate_txs,
                    candidate_orders,
                );
                chain.collect_ambient_prefetch_accounts(extra_sys_ops, &mut plan.account_ids);
                chain.collect_ambient_prefetch_beacon_keys(
                    extra_sys_ops,
                    candidate_txs,
                    candidate_orders,
                    &mut plan.beacon_keys,
                );
                let (res_rec_apps, res_rec_accts) =
                    rta_core::chain_kernel::paged_cache::collect_recovery_execution_round2_keys(
                        chain.accounts.iter(),
                        candidate_txs,
                        &plan.app_keys,
                        &plan.account_ids,
                    );
                plan.app_keys.extend(res_rec_apps);
                plan.account_ids.extend(res_rec_accts);
                let resident_hits: BTreeSet<AccountId> = plan
                    .account_ids
                    .iter()
                    .copied()
                    .filter(|id| chain.accounts.contains_key(id))
                    .collect();
                let resident_b_hits: BTreeSet<[u8; 32]> = plan
                    .beacon_keys
                    .iter()
                    .copied()
                    .filter(|k| chain.beacon_entries.contains_key(k))
                    .collect();
                Ok((
                    pc_ref.strict_audit,
                    pc_ref.panic_on_miss,
                    pc_ref.total_paged_accounts,
                    pc_ref.total_app_rows,
                    pc_ref.total_stake_rows,
                    pc_ref.total_paged_beacon_entries,
                    plan,
                    resident_hits,
                    resident_b_hits,
                ))
            })
            .ok()?;

        let tip_height = self.canonical_chain.height;
        let inflight = &self.inflight_paged_commits;
        let pc = self.canonical_chain.paged_cache_mut()?;
        let mut acct_map = BTreeMap::new();
        let mut missing_accts = Vec::new();
        for &id in &plan.account_ids {
            if resident_hit_ids.contains(&id) {
                continue;
            }
            if let Some(opt) = ancestors.iter().find_map(|d| d.accounts.get(&id)) {
                acct_map.insert(id, opt.clone());
            } else if let Some(opt) = inflight
                .iter()
                .rev()
                .find_map(|(_, accts, _, _, _)| accts.get(&id))
            {
                acct_map.insert(id, opt.clone());
            } else if let Some(cached_opt) = pc.account_cache.get(&id).cloned() {
                acct_map.insert(id, cached_opt);
            } else {
                missing_accts.push((id, rta_core::state_delta::acct_state_key(&id)));
            }
        }
        let mut app_map = BTreeMap::new();
        let mut missing_apps = Vec::new();
        for &k in &plan.app_keys {
            if let Some(opt) = ancestors.iter().find_map(|d| d.app_rows.get(&k)) {
                app_map.insert(k, opt.clone());
            } else if let Some(opt) = inflight
                .iter()
                .rev()
                .find_map(|(_, _, apps, _, _)| apps.get(&k))
            {
                app_map.insert(k, opt.clone());
            } else if let Some(cached_opt) = pc.app_cache.get(&k).cloned() {
                app_map.insert(k, cached_opt);
            } else {
                missing_apps.push(k);
            }
        }
        let mut stake_map = BTreeMap::new();
        let mut missing_stakes = Vec::new();
        for &sk in &plan.stake_keys {
            if let Some(opt) = ancestors.iter().find_map(|d| d.stake_rows.get(&sk)) {
                stake_map.insert(sk, opt.clone());
            } else if let Some(opt) = inflight
                .iter()
                .rev()
                .find_map(|(_, _, _, stakes, _)| stakes.get(&sk))
            {
                stake_map.insert(sk, opt.clone());
            } else if let Some(cached_opt) = pc.stake_cache.get(&sk).cloned() {
                stake_map.insert(sk, cached_opt);
            } else {
                missing_stakes.push((sk, sk.state_key()));
            }
        }
        let mut beacon_map = BTreeMap::new();
        let mut missing_beacons = Vec::new();
        for &bk in &plan.beacon_keys {
            if resident_beacon_hits.contains(&bk) {
                continue;
            }
            if let Some(opt) = ancestors.iter().find_map(|d| d.beacon_entries.get(&bk)) {
                beacon_map.insert(bk, opt.clone());
            } else if let Some(opt) = inflight
                .iter()
                .rev()
                .find_map(|(_, _, _, _, beacons)| beacons.get(&bk))
            {
                beacon_map.insert(bk, opt.clone());
            } else if let Some(cached_opt) = pc.beacon_cache.get(&bk).cloned() {
                beacon_map.insert(bk, cached_opt);
            } else {
                missing_beacons.push(bk);
            }
        }
        Some((
            tip_height,
            plan,
            acct_map,
            app_map,
            stake_map,
            beacon_map,
            missing_accts,
            missing_apps,
            missing_stakes,
            missing_beacons,
            tot_accts,
            tot_apps,
            tot_stakes,
            tot_beacons,
            strict,
            panic_miss,
        ))
    }

    #[allow(clippy::type_complexity)]
    pub(super) fn resolve_paged_prefetch_round2_keys(
        &mut self,
        parent_digest: Sha256Digest,
        extra_app_keys: &BTreeSet<[u8; 32]>,
        extra_account_ids: &BTreeSet<AccountId>,
    ) -> Option<(
        BTreeMap<[u8; 32], Option<rta_core::records::AppValue>>,
        Vec<[u8; 32]>,
        BTreeMap<AccountId, Option<PasskeyAccountState>>,
        Vec<(AccountId, [u8; 32])>,
    )> {
        let ancestors = self.unfinalized_ancestor_deltas(parent_digest)?;
        let resident_hits: BTreeSet<AccountId> = self
            .with_parent_chain(parent_digest, |chain| {
                Ok(extra_account_ids
                    .iter()
                    .copied()
                    .filter(|id| chain.accounts.contains_key(id))
                    .collect())
            })
            .ok()?;
        let inflight = &self.inflight_paged_commits;
        let pc = self.canonical_chain.paged_cache_mut()?;
        let mut hits = BTreeMap::new();
        let mut misses = Vec::new();
        for &k in extra_app_keys {
            if let Some(opt) = ancestors.iter().find_map(|d| d.app_rows.get(&k)) {
                hits.insert(k, opt.clone());
            } else if let Some(opt) = inflight
                .iter()
                .rev()
                .find_map(|(_, _, apps, _, _)| apps.get(&k))
            {
                hits.insert(k, opt.clone());
            } else if let Some(cached_opt) = pc.app_cache.get(&k).cloned() {
                hits.insert(k, cached_opt);
            } else {
                misses.push(k);
            }
        }
        let mut acct_hits = BTreeMap::new();
        let mut acct_misses = Vec::new();
        for &id in extra_account_ids {
            if resident_hits.contains(&id) {
                continue;
            }
            if let Some(opt) = ancestors.iter().find_map(|d| d.accounts.get(&id)) {
                acct_hits.insert(id, opt.clone());
            } else if let Some(opt) = inflight
                .iter()
                .rev()
                .find_map(|(_, accts, _, _, _)| accts.get(&id))
            {
                acct_hits.insert(id, opt.clone());
            } else if let Some(cached_opt) = pc.account_cache.get(&id).cloned() {
                acct_hits.insert(id, cached_opt);
            } else {
                acct_misses.push((id, rta_core::state_delta::acct_state_key(&id)));
            }
        }
        Some((hits, misses, acct_hits, acct_misses))
    }

    pub(super) fn warm_paged_cache_from_prefetched(
        &mut self,
        tip_height_at_plan: u64,
        fetched_accts: &[(AccountId, Option<PasskeyAccountState>)],
        fetched_apps: &[([u8; 32], Option<rta_core::records::AppValue>)],
        fetched_stakes: &[(rta_core::stake::StakeKey, Option<rta_core::stake::StakeRow>)],
        fetched_beacons: &[(
            [u8; 32],
            Option<rta_core::state_delta::BeaconNamespaceEntry>,
        )],
    ) {
        if self.canonical_chain.height != tip_height_at_plan {
            return;
        }
        let resident_ids: BTreeSet<AccountId> = fetched_accts
            .iter()
            .map(|(id, _)| *id)
            .filter(|id| self.canonical_chain.accounts.contains_key(id))
            .collect();
        let resident_beacons: BTreeSet<[u8; 32]> = fetched_beacons
            .iter()
            .map(|(k, _)| *k)
            .filter(|k| self.canonical_chain.beacon_entries.contains_key(k))
            .collect();
        let Some(pc) = self.canonical_chain.paged_cache_mut() else {
            return;
        };
        for (id, opt) in fetched_accts {
            if !resident_ids.contains(id) && pc.account_cache.peek(id).is_none() {
                let wlen = opt
                    .as_ref()
                    .map(rta_core::chain_kernel::paged_cache::account_cache_row_bytes)
                    .unwrap_or(0);
                pc.account_cache.put(*id, wlen, opt.clone());
            }
        }
        for (k, opt) in fetched_apps {
            if pc.app_cache.peek(k).is_none() {
                let wlen = opt
                    .as_ref()
                    .and_then(|v| v.wire_len().ok())
                    .unwrap_or(0);
                pc.app_cache.put(*k, wlen, opt.clone());
            }
        }
        for (sk, opt) in fetched_stakes {
            if pc.stake_cache.peek(sk).is_none() {
                let wlen = opt
                    .as_ref()
                    .and_then(|r| r.wire_len().ok())
                    .unwrap_or(0);
                pc.stake_cache.put(*sk, wlen, opt.clone());
            }
        }
        for (bk, opt) in fetched_beacons {
            if !resident_beacons.contains(bk) && pc.beacon_cache.peek(bk).is_none() {
                let wlen = opt
                    .as_ref()
                    .map(rta_core::chain_kernel::paged_cache::beacon_entry_wire_bytes)
                    .unwrap_or(0);
                pc.beacon_cache.put(*bk, wlen, opt.clone());
            }
        }
    }
}
