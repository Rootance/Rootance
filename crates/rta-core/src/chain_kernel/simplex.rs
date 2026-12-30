//! Simplex preparation, reversible state deltas, finalization and replay.

use super::*;

struct CanonicalReplayUndo {
    tx: Option<Stage4OverlayUndo>,
    fees: Option<Box<gateway::FeeBlockUndo>>,
    ops: Option<LedgerUndo>,
    height: u64,
    timestamp_ms: u64,
    header_hash: Hash256,
    pending_ops: Vec<SystemOp>,
}

impl CanonicalReplayUndo {
    fn rollback(self, chain: &mut Chain) -> Result<(), String> {
        let result = self.tx.map_or(Ok(()), |undo| undo.rollback(chain));
        if let Some(undo) = self.fees {
            undo.rollback(chain);
        }
        if let Some(undo) = self.ops {
            undo.restore(chain);
        }
        chain.height = self.height;
        chain.last_block_timestamp_ms = self.timestamp_ms;
        chain.last_block_header_hash = self.header_hash;
        chain.pending_system_ops = self.pending_ops;
        result
    }
}

impl Chain {
    fn apply_prefetched_simplex_op(
        &mut self,
        op: SystemOp,
        dirty: &mut DirtyStateTracker,
        witness_free_replay: bool,
        prefetch: Option<&paged_cache::BlockPrefetchContext>,
    ) -> Result<(), String> {
        // These legacy operations mutate the base account map before the transaction overlay.
        // The caller's LedgerUndo already covers both the loaded row and the operation.
        if let Some(pf) = prefetch.filter(|_| self.is_paged_mode()) {
            let mut load = |id: &AccountId| -> Result<(), String> {
                if !self.accounts.contains_key(id) {
                    if let Some(acct) = pf
                        .accounts
                        .fetched_value(id)
                        .ok_or("PAGED_PREFETCH_KEY_MISS: system operation account")?
                    {
                        self.accounts.insert(*id, acct.clone());
                    }
                }
                Ok(())
            };
            match &op {
                SystemOp::FaucetCredit { account, .. }
                | SystemOp::RegisterAccount { account, .. }
                | SystemOp::SeedSponsorAccount { account, .. }
                | SystemOp::RotateCredential { account, .. }
                | SystemOp::SlashValidator { account, .. } => load(account)?,
                SystemOp::MintGasByBurn {
                    payer, recipient, ..
                } => {
                    load(payer)?;
                    load(recipient)?;
                }
                SystemOp::AnchorTimestampDigest { digest, .. } => {
                    let tsa_k = crate::state_delta::tsa_digest_state_key(&**digest);
                    if !self.beacon_entries.contains_key(&tsa_k) {
                        if let Some(entry) = pf
                            .beacon
                            .fetched_value(&tsa_k)
                            .ok_or("PAGED_PREFETCH_KEY_MISS: AnchorTimestampDigest beacon entry")?
                        {
                            self.beacon_entries.insert(tsa_k, entry.clone());
                        }
                    }
                }
                SystemOp::ArchivePublicTimelockKey {
                    unlock_unix_secs,
                    master_key_id,
                    ..
                } => {
                    let tl_k = match master_key_id {
                        Some(kid) => crate::state_delta::timelock_utc_key_scoped_state_key(
                            kid.as_ref(),
                            *unlock_unix_secs,
                        ),
                        None => crate::state_delta::timelock_utc_state_key(*unlock_unix_secs),
                    };
                    if !self.beacon_entries.contains_key(&tl_k) {
                        if let Some(entry) = pf
                            .beacon
                            .fetched_value(&tl_k)
                            .ok_or("PAGED_PREFETCH_KEY_MISS: ArchivePublicTimelockKey beacon entry")?
                        {
                            self.beacon_entries.insert(tl_k, entry.clone());
                        }
                    }
                }
                _ => {}
            }
        }
        self.apply_system_op_tracked(op, Some(dirty), witness_free_replay)
    }

    /// Proposal and replay must share the same rollback boundary. Threshold
    /// commands and orders only append to the journal before stage 1.
    fn with_simplex_ops<T>(
        &mut self,
        ops: Vec<SystemOp>,
        dirty: &mut DirtyStateTracker,
        witness_free_replay: bool,
        prefetch: Option<&paged_cache::BlockPrefetchContext>,
        execute: impl FnOnce(&mut Self, &mut DirtyStateTracker) -> Result<T, String>,
    ) -> Result<T, String> {
        if self.threshold_accounting.signed_genesis
            && self.pending_system_ops.iter().chain(&ops).any(|op| {
                !matches!(
                    op,
                    SystemOp::Threshold { .. }
                        | SystemOp::EnqueueGatewayOrder { .. }
                        | SystemOp::SubmitBeaconSeed { .. }
                        | SystemOp::RegisterBeaconPkBatch { .. }
                        | SystemOp::SubmitEphemeralBeaconSeed { .. }
                        | SystemOp::SettleEphemeralBeaconRound { .. }
                        | SystemOp::RegisterTkdMaster { .. }
                        | SystemOp::TransitionTkdMasterStatus { .. }
                        | SystemOp::CompleteTkdBatchHandover { .. }
                        | SystemOp::ReplenishTkdMasterPool { .. }
                        | SystemOp::PlanTkdMaster { .. }
                        | SystemOp::ReplenishLegacyTkdPool { .. }
                        | SystemOp::SubmitTkdDisputeProof { .. }
                )
            })
        {
            return Err("privileged operation forbidden with signed genesis".into());
        }
        let len = self.pending_system_ops.len();
        let undo = ops
            .iter()
            .any(|op| {
                !matches!(
                    op,
                    SystemOp::Threshold { .. }
                        | SystemOp::EnqueueGatewayOrder { .. }
                        | SystemOp::SubmitTkdDisputeProof { .. }
                )
            })
            .then(|| LedgerUndo::capture(self, &ops));
        let result = ops
            .into_iter()
            .try_for_each(|op| self.apply_prefetched_simplex_op(op, dirty, witness_free_replay, prefetch))
            .and_then(|_| execute(self, dirty));
        if result.is_err() {
            if let Some(undo) = undo {
                undo.restore(self);
            } else {
                self.pending_system_ops.truncate(len);
            }
        }
        result
    }

    /// Phase 1 of Commonware `simplex` block production (`RFC-002 §4.1`):
    /// executes system operations, Stage 1–3 transactions/syscalls/five-pool settlement, advances
    /// `height` & `last_block_timestamp_ms`, drains `pending_system_ops`, and returns a
    /// [`PreparedSimplexBlock`] carrying the exact [`StateDelta`] ready for speculative
    /// `StateDb` & `CtMmb` merkleization.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_simplex_block(
        &mut self,
        proposer_account: AccountId,
        height: u64,
        timestamp_unix_ms: u64,
        view_round: u64,
        block_entropy: Hash256,
        system_ops: Vec<SystemOp>,
        candidate_txs: Vec<SignedPasskeyTx>,
    ) -> Result<PreparedSimplexBlock, String> {
        self.prepare_simplex_block_with_randao(
            proposer_account,
            height,
            timestamp_unix_ms,
            view_round,
            block_entropy,
            None,
            system_ops,
            candidate_txs,
        )
    }

    /// Binds (`!strict_verify`) or strictly verifies (`strict_verify`) that every
    /// `AnchorTimestampDigest` and `ArchivePublicTimelockKey` in `pending_ops` matches the
    /// executing block's `(new_height, timestamp_unix_ms)` and `next_fast_beacon` (`R2-TB-05`, `R2-TB-06`, `B09`).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn reconcile_block_time_system_ops(
        pending_ops: &mut [SystemOp],
        staged_beacon_entries: &mut OverlayMap<'_, Hash256, BeaconNamespaceEntry>,
        mut dirty_beacon_entries: Option<&mut BTreeSet<Hash256>>,
        new_height: u64,
        timestamp_unix_ms: u64,
        next_fast_beacon: Hash256,
        latest_strong_beacon: Hash256,
        genesis_unix_ms: u64,
        active_round_start_height: &mut u64,
        active_round_start_slot: &mut u64,
        strict_verify: bool,
    ) -> Result<(), String> {
        for op in pending_ops.iter_mut() {
            match op {
                SystemOp::AnchorTimestampDigest {
                    digest,
                    height,
                    timestamp_unix_ms: op_ts,
                    ..
                } => {
                    if strict_verify {
                        if *height != new_height || *op_ts != timestamp_unix_ms {
                            return Err(format!(
                                "INVALID_SYSTEM_OP_BLOCK_TIME: AnchorTimestampDigest ({}, {}) != executing block ({}, {})",
                                height, op_ts, new_height, timestamp_unix_ms
                            ));
                        }
                    } else {
                        *height = new_height;
                        *op_ts = timestamp_unix_ms;
                    }
                    let tsa_key = tsa_digest_state_key(&**digest);
                    let _ = staged_beacon_entries.get_audited_paged_value(&tsa_key)?;
                    if let Some(BeaconNamespaceEntry::TimestampAnchor { timestamp_anchor }) =
                        staged_beacon_entries.get_mut(&tsa_key)
                    {
                        timestamp_anchor.anchored_height = new_height;
                        timestamp_anchor.timestamp_unix_ms = timestamp_unix_ms;
                        timestamp_anchor.fast_beacon = ByteArray::new(next_fast_beacon);
                        timestamp_anchor.latest_strong_beacon =
                            ByteArray::new(latest_strong_beacon);
                        if let Some(d) = dirty_beacon_entries.as_deref_mut() {
                            d.insert(tsa_key);
                        }
                    }
                }
                SystemOp::ArchivePublicTimelockKey {
                    unlock_unix_secs,
                    height,
                    timestamp_unix_ms: op_ts,
                    master_key_id,
                    ..
                } => {
                    if timestamp_unix_ms / 1_000 < *unlock_unix_secs {
                        return Err(format!(
                            "TIMELOCK_LOCKED: executing block BFT UTC {} < unlock_unix_secs {}",
                            timestamp_unix_ms / 1_000,
                            unlock_unix_secs
                        ));
                    }
                    if strict_verify {
                        if *height != new_height || *op_ts != timestamp_unix_ms {
                            return Err(format!(
                                "INVALID_SYSTEM_OP_BLOCK_TIME: ArchivePublicTimelockKey ({}, {}) != executing block ({}, {})",
                                height, op_ts, new_height, timestamp_unix_ms
                            ));
                        }
                    } else {
                        *height = new_height;
                        *op_ts = timestamp_unix_ms;
                    }
                    let tl_key = match master_key_id {
                        Some(kid) => {
                            timelock_utc_key_scoped_state_key(kid.as_ref(), *unlock_unix_secs)
                        }
                        None => timelock_utc_state_key(*unlock_unix_secs),
                    };
                    let _ = staged_beacon_entries.get_audited_paged_value(&tl_key)?;
                    if let Some(BeaconNamespaceEntry::PublicTimelockKey { timelock_key }) =
                        staged_beacon_entries.get_mut(&tl_key)
                    {
                        timelock_key.resolved_height = new_height;
                        timelock_key.resolved_timestamp_unix_ms = timestamp_unix_ms;
                        if let Some(d) = dirty_beacon_entries.as_deref_mut() {
                            d.insert(tl_key);
                        }
                    }
                }
                SystemOp::TransitionTkdMasterStatus {
                    height,
                    new_status,
                    ..
                } => {
                    if *height == 0
                        || new_height < *height
                        || new_height
                            > height.saturating_add(TKD_MASTER_OP_HEIGHT_WINDOW_BLOCKS)
                    {
                        return Err("INVALID_TRANSITION_HEIGHT".into());
                    }
                    if let crate::pq_tkd::lifecycle::MasterLifecycleStatus::ExtractOnly {
                        sunset_height,
                    } = new_status
                    {
                        if *sunset_height <= new_height {
                            return Err("INVALID_TKD_SUNSET_HEIGHT".into());
                        }
                    }
                }
                SystemOp::PlanTkdMaster { height, .. } => {
                    if *height == 0
                        || new_height < *height
                        || new_height
                            > height.saturating_add(TKD_MASTER_OP_HEIGHT_WINDOW_BLOCKS)
                    {
                        return Err("INVALID_PLAN_HEIGHT".into());
                    }
                }
                SystemOp::SettleEphemeralBeaconRound {
                    round,
                    height,
                    timestamp_unix_ms: op_ts,
                    ..
                } => {
                    if strict_verify {
                        if *height != new_height || *op_ts != timestamp_unix_ms {
                            return Err(format!(
                                "INVALID_SYSTEM_OP_BLOCK_TIME: SettleEphemeralBeaconRound ({}, {}) != executing block ({}, {})",
                                height, op_ts, new_height, timestamp_unix_ms
                            ));
                        }
                    } else {
                        *height = new_height;
                        *op_ts = timestamp_unix_ms;
                    }
                    let bkey = beacon_round_state_key(*round);
                    if let Some(BeaconNamespaceEntry::StrongBeacon { strong_beacon }) =
                        staged_beacon_entries.get_mut(&bkey)
                    {
                        strong_beacon.target_height = new_height;
                        strong_beacon.resolved_height = new_height;
                        strong_beacon.resolved_timestamp_unix_ms = timestamp_unix_ms;
                        if let Some(d) = dirty_beacon_entries.as_deref_mut() {
                            d.insert(bkey);
                        }
                    }
                    *active_round_start_height = new_height;
                    *active_round_start_slot = if genesis_unix_ms > 0 {
                        wall_slot(genesis_unix_ms, timestamp_unix_ms)
                    } else {
                        new_height
                    };
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Unified Simplex deterministic parent-child linkage check (`B15`):
    /// strictly monotonic timestamp (`ts > parent_ts` when `parent_ts > 0`), and contiguous
    /// height (`height == parent + 1`) on all wall-clock or signed-genesis chains.
    fn check_simplex_parent_child_linkage(
        &self,
        height: u64,
        timestamp_unix_ms: u64,
    ) -> Result<(), String> {
        let bad_height = if self.genesis_unix_ms > 0 || self.threshold_accounting.signed_genesis {
            height != self.height.saturating_add(1)
        } else {
            height <= self.height
        };
        let bad_ts = if self.last_block_timestamp_ms > 0 {
            timestamp_unix_ms <= self.last_block_timestamp_ms
        } else {
            false
        };
        if bad_height || bad_ts {
            return Err(format!(
                "SIMPLEX_LINKAGE: block #{} (ts {}) does not strictly extend #{} (ts {})",
                height, timestamp_unix_ms, self.height, self.last_block_timestamp_ms
            ));
        }
        Ok(())
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_simplex_block_with_randao(
        &mut self,
        proposer_account: AccountId,
        height: u64,
        timestamp_unix_ms: u64,
        view_round: u64,
        block_entropy: Hash256,
        randao_pair: Option<(Hash256, Hash256)>,
        system_ops: Vec<SystemOp>,
        candidate_txs: Vec<SignedPasskeyTx>,
    ) -> Result<PreparedSimplexBlock, String> {
        self.check_simplex_parent_child_linkage(height, timestamp_unix_ms)?;
        self.clock
            .check_height(self.height, height, timestamp_unix_ms)
            .map_err(|e| format!("SIMPLEX_CLOCK: {e}"))?;
        let pre_existing_sysops = self.pending_system_ops.len();
        let mut dirty = DirtyStateTracker::default();
        let seal_inputs =
            self.with_simplex_ops(system_ops, &mut dirty, false, None, |chain, dirty| {
                chain.execute_tx_block_stage123_inner(
                    proposer_account,
                    candidate_txs,
                    None,
                    Some((height, timestamp_unix_ms, block_entropy, view_round)),
                    randao_pair,
                    Some(dirty),
                    None,
                    None,
                    false,
                    None,
                )
            })?;
        let drained_ops = std::mem::take(&mut self.pending_system_ops);
        for idx in 0..pre_existing_sysops {
            dirty.pending_sysop_indices.insert(idx as u64);
        }
        self.height = seal_inputs.new_height;
        self.last_block_timestamp_ms = seal_inputs.timestamp_unix_ms;
        let pending_syscalls_root = hash_digest_list(
            b"RTA-PENDING-SYSCALLS-V3|",
            &self
                .pending_syscalls
                .iter()
                .map(QueuedThresholdSyscall::digest)
                .collect::<Vec<_>>(),
        );
        let total_active_stake_urta = self.total_active_stake_urta();
        let total_gas_supply = self.total_gas_supply;
        let delta = self.build_state_delta_from_dirty(dirty);
        Ok(PreparedSimplexBlock {
            seal_inputs,
            system_ops: drained_ops,
            simplex_view_round: Some(view_round),
            delta,
            pending_syscalls_root,
            total_active_stake_urta,
            total_gas_supply,
            standalone_fallback_commitments: None,
        })
    }

    /// Executes `prepare_simplex_block` in `O(Δ log N)` and immediately rolls back `self` to its
    /// exact pre-block state (`MT-01`), returning a self-contained [`PreparedSimplexBlock`] that can
    /// be sealed without holding a cloned `Chain`.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_simplex_block_speculative(
        &mut self,
        proposer_account: AccountId,
        height: u64,
        timestamp_unix_ms: u64,
        view_round: u64,
        block_entropy: Hash256,
        system_ops: Vec<SystemOp>,
        candidate_txs: Vec<SignedPasskeyTx>,
        precompute_standalone_v8: bool,
    ) -> Result<PreparedSimplexBlock, String> {
        self.prepare_simplex_block_speculative_with_randao(
            proposer_account,
            height,
            timestamp_unix_ms,
            view_round,
            block_entropy,
            None,
            system_ops,
            candidate_txs,
            precompute_standalone_v8,
        )
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_simplex_block_speculative_with_randao(
        &mut self,
        proposer_account: AccountId,
        height: u64,
        timestamp_unix_ms: u64,
        view_round: u64,
        block_entropy: Hash256,
        randao_pair: Option<(Hash256, Hash256)>,
        system_ops: Vec<SystemOp>,
        candidate_txs: Vec<SignedPasskeyTx>,
        precompute_standalone_v8: bool,
    ) -> Result<PreparedSimplexBlock, String> {
        self.prepare_simplex_block_speculative_with_randao_mode(
            proposer_account,
            height,
            timestamp_unix_ms,
            view_round,
            block_entropy,
            randao_pair,
            system_ops,
            candidate_txs,
            precompute_standalone_v8,
            false,
            None,
        )
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_simplex_block_speculative_with_randao_mode(
        &mut self,
        proposer_account: AccountId,
        height: u64,
        timestamp_unix_ms: u64,
        view_round: u64,
        block_entropy: Hash256,
        randao_pair: Option<(Hash256, Hash256)>,
        system_ops: Vec<SystemOp>,
        candidate_txs: Vec<SignedPasskeyTx>,
        precompute_standalone_v8: bool,
        witness_free_replay: bool,
        replay_settlement: Option<&StrongBeaconRecord>,
    ) -> Result<PreparedSimplexBlock, String> {
        self.prepare_simplex_block_speculative_with_randao_mode_and_hints(
            proposer_account,
            height,
            timestamp_unix_ms,
            view_round,
            block_entropy,
            randao_pair,
            system_ops,
            candidate_txs,
            None,
            precompute_standalone_v8,
            witness_free_replay,
            replay_settlement,
        )
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_simplex_block_speculative_with_randao_mode_and_hints(
        &mut self,
        proposer_account: AccountId,
        height: u64,
        timestamp_unix_ms: u64,
        view_round: u64,
        block_entropy: Hash256,
        randao_pair: Option<(Hash256, Hash256)>,
        system_ops: Vec<SystemOp>,
        candidate_txs: Vec<SignedPasskeyTx>,
        tx_auth_hints: Option<&[Option<PreverifiedTxAuth>]>,
        precompute_standalone_v8: bool,
        witness_free_replay: bool,
        replay_settlement: Option<&StrongBeaconRecord>,
    ) -> Result<PreparedSimplexBlock, String> {
        self.prepare_simplex_block_speculative_with_randao_mode_hints_and_prefetch(
            proposer_account,
            height,
            timestamp_unix_ms,
            view_round,
            block_entropy,
            randao_pair,
            system_ops,
            candidate_txs,
            tx_auth_hints,
            None,
            precompute_standalone_v8,
            witness_free_replay,
            replay_settlement,
        )
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_simplex_block_speculative_with_randao_mode_hints_and_prefetch(
        &mut self,
        proposer_account: AccountId,
        height: u64,
        timestamp_unix_ms: u64,
        view_round: u64,
        block_entropy: Hash256,
        randao_pair: Option<(Hash256, Hash256)>,
        system_ops: Vec<SystemOp>,
        candidate_txs: Vec<SignedPasskeyTx>,
        tx_auth_hints: Option<&[Option<PreverifiedTxAuth>]>,
        prefetch: Option<&paged_cache::BlockPrefetchContext>,
        precompute_standalone_v8: bool,
        witness_free_replay: bool,
        replay_settlement: Option<&StrongBeaconRecord>,
    ) -> Result<PreparedSimplexBlock, String> {
        self.check_simplex_parent_child_linkage(height, timestamp_unix_ms)?;
        self.clock
            .check_height(self.height, height, timestamp_unix_ms)
            .map_err(|e| format!("SIMPLEX_CLOCK: {e}"))?;
        let pre_existing_sysops = self.pending_system_ops.clone();
        let pre_sysops_undo = system_ops
            .iter()
            .any(|op| {
                !matches!(
                    op,
                    SystemOp::Threshold { .. }
                        | SystemOp::EnqueueGatewayOrder { .. }
                        | SystemOp::SubmitTkdDisputeProof { .. }
                )
            })
            .then(|| LedgerUndo::capture(self, &system_ops));
        let prev_height = self.height;
        let prev_ts = self.last_block_timestamp_ms;
        let mut dirty = DirtyStateTracker::default();
        let mut stage4_undo: Option<Stage4OverlayUndo> = None;
        let seal_inputs = self.with_simplex_ops(
            system_ops,
            &mut dirty,
            witness_free_replay,
            prefetch,
            |chain, dirty| {
                chain.execute_tx_block_stage123_with_hints_and_prefetch(
                    proposer_account,
                    candidate_txs,
                    tx_auth_hints,
                    prefetch,
                    None,
                    Some((height, timestamp_unix_ms, block_entropy, view_round)),
                    randao_pair,
                    Some(dirty),
                    Some(&mut stage4_undo),
                    None,
                    witness_free_replay,
                    replay_settlement,
                )
            },
        )?;
        let drained_ops = std::mem::take(&mut self.pending_system_ops);
        for idx in 0..pre_existing_sysops.len() {
            dirty.pending_sysop_indices.insert(idx as u64);
        }
        self.height = seal_inputs.new_height;
        self.last_block_timestamp_ms = seal_inputs.timestamp_unix_ms;
        let pending_syscalls_root = hash_digest_list(
            b"RTA-PENDING-SYSCALLS-V3|",
            &self
                .pending_syscalls
                .iter()
                .map(QueuedThresholdSyscall::digest)
                .collect::<Vec<_>>(),
        );
        let total_active_stake_urta = self.total_active_stake_urta();
        let total_gas_supply = self.total_gas_supply;
        let standalone_fallback_commitments = if precompute_standalone_v8 {
            Some(self.standalone_v8_commitments(
                seal_inputs.prev_block_hash,
                seal_inputs.new_height,
            )?)
        } else {
            None
        };
        let mut delta = self.build_state_delta_from_dirty(dirty);

        // Roll `self` right back to its exact pre-call state in `O(Δ)` (`R2-MT-01`):
        if let Some(u) = stage4_undo {
            u.rollback(self)?;
        }
        if let Some(u) = pre_sysops_undo {
            u.restore(self);
        }
        self.height = prev_height;
        self.last_block_timestamp_ms = prev_ts;
        self.pending_system_ops = pre_existing_sysops;
        self.populate_pre_commit_hints(&mut delta, prefetch);

        Ok(PreparedSimplexBlock {
            seal_inputs,
            system_ops: drained_ops,
            simplex_view_round: Some(view_round),
            delta,
            pending_syscalls_root,
            total_active_stake_urta,
            total_gas_supply,
            standalone_fallback_commitments,
        })
    }

    /// Single-pass `O(K)` speculative Simplex block proposal builder (`RFC-004` §5.2).
    ///
    /// Filters pre-Stage-1 `SystemOp`s (`SubmitBeaconSeed`), Stage-1 `candidate_txs` +
    /// `candidate_gateway_orders` (via 3-state `MapSavepoint`s + multi-core `Rayon` signature
    /// pre-verification), and Stage-2 `candidate_threshold_cmds` in one pass, then immediately
    /// rolls `self` back to its pre-block state (`MT-01`).
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_simplex_block_filtered_with_randao(
        &mut self,
        proposer_account: AccountId,
        height: u64,
        timestamp_unix_ms: u64,
        view_round: u64,
        block_entropy: Hash256,
        randao_pair: Option<(Hash256, Hash256)>,
        pre_stage1_sys_ops: Vec<SystemOp>,
        candidate_threshold_cmds: Vec<crate::threshold::Command>,
        candidate_gateway_orders: Vec<crate::threshold::GatewayOrder>,
        candidate_txs: Vec<SignedPasskeyTx>,
        precompute_standalone_v8: bool,
    ) -> Result<SimplexProposalFilterOutcome, String> {
        self.prepare_simplex_block_filtered_with_randao_and_hints(
            proposer_account,
            height,
            timestamp_unix_ms,
            view_round,
            block_entropy,
            randao_pair,
            pre_stage1_sys_ops,
            candidate_threshold_cmds,
            candidate_gateway_orders,
            candidate_txs,
            None,
            precompute_standalone_v8,
        )
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_simplex_block_filtered_with_randao_and_hints(
        &mut self,
        proposer_account: AccountId,
        height: u64,
        timestamp_unix_ms: u64,
        view_round: u64,
        block_entropy: Hash256,
        randao_pair: Option<(Hash256, Hash256)>,
        pre_stage1_sys_ops: Vec<SystemOp>,
        candidate_threshold_cmds: Vec<crate::threshold::Command>,
        candidate_gateway_orders: Vec<crate::threshold::GatewayOrder>,
        candidate_txs: Vec<SignedPasskeyTx>,
        tx_auth_hints: Option<&[Option<PreverifiedTxAuth>]>,
        precompute_standalone_v8: bool,
    ) -> Result<SimplexProposalFilterOutcome, String> {
        self.prepare_simplex_block_filtered_with_randao_hints_and_prefetch(
            proposer_account,
            height,
            timestamp_unix_ms,
            view_round,
            block_entropy,
            randao_pair,
            pre_stage1_sys_ops,
            candidate_threshold_cmds,
            candidate_gateway_orders,
            candidate_txs,
            tx_auth_hints,
            None,
            precompute_standalone_v8,
        )
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_simplex_block_filtered_with_randao_hints_and_prefetch(
        &mut self,
        proposer_account: AccountId,
        height: u64,
        timestamp_unix_ms: u64,
        view_round: u64,
        block_entropy: Hash256,
        randao_pair: Option<(Hash256, Hash256)>,
        pre_stage1_sys_ops: Vec<SystemOp>,
        candidate_threshold_cmds: Vec<crate::threshold::Command>,
        candidate_gateway_orders: Vec<crate::threshold::GatewayOrder>,
        candidate_txs: Vec<SignedPasskeyTx>,
        tx_auth_hints: Option<&[Option<PreverifiedTxAuth>]>,
        prefetch: Option<&paged_cache::BlockPrefetchContext>,
        precompute_standalone_v8: bool,
    ) -> Result<SimplexProposalFilterOutcome, String> {
        self.check_simplex_parent_child_linkage(height, timestamp_unix_ms)?;
        self.clock
            .check_height(self.height, height, timestamp_unix_ms)
            .map_err(|e| format!("SIMPLEX_CLOCK: {e}"))?;
        let pre_existing_sysops = self.pending_system_ops.clone();
        let pre_sysops_undo = (!pre_stage1_sys_ops.is_empty())
            .then(|| LedgerUndo::capture(self, &pre_stage1_sys_ops));
        let prev_height = self.height;
        let prev_ts = self.last_block_timestamp_ms;
        let effective_slot = if self.genesis_unix_ms > 0 {
            wall_slot(self.genesis_unix_ms, timestamp_unix_ms)
        } else {
            height
        };

        let mut dirty = DirtyStateTracker::default();
        let mut rejected_pre_sys_ops = Vec::new();
        let mut rejected_pre_sys_op_errors = Vec::new();
        for op in pre_stage1_sys_ops {
            if matches!(
                op,
                SystemOp::Threshold { .. } | SystemOp::EnqueueGatewayOrder { .. }
            ) {
                rejected_pre_sys_op_errors
                    .push((op.clone(), "UNSUPPORTED_PRE_STAGE1_OP".into()));
                rejected_pre_sys_ops.push(op);
                continue;
            }
            if self.threshold_accounting.signed_genesis
                && !matches!(
                    op,
                    SystemOp::SubmitBeaconSeed { .. }
                        | SystemOp::RegisterBeaconPkBatch { .. }
                        | SystemOp::SubmitEphemeralBeaconSeed { .. }
                        | SystemOp::SettleEphemeralBeaconRound { .. }
                        | SystemOp::RegisterTkdMaster { .. }
                        | SystemOp::TransitionTkdMasterStatus { .. }
                        | SystemOp::CompleteTkdBatchHandover { .. }
                        | SystemOp::ReplenishTkdMasterPool { .. }
                        | SystemOp::PlanTkdMaster { .. }
                        | SystemOp::ReplenishLegacyTkdPool { .. }
                        | SystemOp::SubmitTkdDisputeProof { .. }
                )
            {
                rejected_pre_sys_op_errors
                    .push((op.clone(), "UNAUTHORIZED_SIGNED_GENESIS_PRE_SYSOP".into()));
                rejected_pre_sys_ops.push(op);
                continue;
            }
            if let SystemOp::SubmitBeaconSeed { round, account, .. }
            | SystemOp::SubmitEphemeralBeaconSeed { round, account, .. } = &op
            {
                if *account != proposer_account
                    || self.is_beacon_round_frozen_at(*round, height, effective_slot)
                {
                    rejected_pre_sys_op_errors
                        .push((op.clone(), "BEACON_ROUND_COLLECTION_FROZEN".into()));
                    rejected_pre_sys_ops.push(op);
                    continue;
                }
            }
            let single_undo = LedgerUndo::capture(self, std::slice::from_ref(&op));
            let mut one_dirty = DirtyStateTracker::default();
            match self.apply_prefetched_simplex_op(op.clone(), &mut one_dirty, false, prefetch) {
                Ok(()) => dirty.extend(one_dirty),
                Err(e) => {
                    single_undo.restore(self);
                    rejected_pre_sys_op_errors.push((op.clone(), e));
                    rejected_pre_sys_ops.push(op);
                }
            }
        }

        let mut filter_ctx = Stage12FilterContext {
            candidate_gateway_orders,
            candidate_threshold_cmds,
            rejected_txs: Vec::new(),
            rejected_order_digests: Vec::new(),
            stale_threshold_keys: Vec::new(),
            deferred_threshold_keys: Vec::new(),
        };
        let mut stage4_undo: Option<Stage4OverlayUndo> = None;
        let exec_res = self.execute_tx_block_stage123_with_hints_and_prefetch(
            proposer_account,
            candidate_txs,
            tx_auth_hints,
            prefetch,
            None,
            Some((height, timestamp_unix_ms, block_entropy, view_round)),
            randao_pair,
            Some(&mut dirty),
            Some(&mut stage4_undo),
            Some(&mut filter_ctx),
            false,
            None,
        );
        let seal_inputs = match exec_res {
            Ok(s) => s,
            Err(e) => {
                if let Some(u) = stage4_undo {
                    let _ = u.rollback(self);
                }
                if let Some(u) = pre_sysops_undo {
                    u.restore(self);
                }
                self.height = prev_height;
                self.last_block_timestamp_ms = prev_ts;
                self.pending_system_ops = pre_existing_sysops;
                return Err(e);
            }
        };

        let accepted_txs = seal_inputs.txs.clone();
        let drained_ops = std::mem::take(&mut self.pending_system_ops);
        for idx in 0..pre_existing_sysops.len() {
            dirty.pending_sysop_indices.insert(idx as u64);
        }
        self.height = seal_inputs.new_height;
        self.last_block_timestamp_ms = seal_inputs.timestamp_unix_ms;
        let pending_syscalls_root = hash_digest_list(
            b"RTA-PENDING-SYSCALLS-V3|",
            &self
                .pending_syscalls
                .iter()
                .map(QueuedThresholdSyscall::digest)
                .collect::<Vec<_>>(),
        );
        let total_active_stake_urta = self.total_active_stake_urta();
        let total_gas_supply = self.total_gas_supply;
        let standalone_fallback_commitments = if precompute_standalone_v8 {
            Some(self.standalone_v8_commitments(
                seal_inputs.prev_block_hash,
                seal_inputs.new_height,
            )?)
        } else {
            None
        };
        let mut delta = self.build_state_delta_from_dirty(dirty);

        if let Some(u) = stage4_undo {
            u.rollback(self)?;
        }
        if let Some(u) = pre_sysops_undo {
            u.restore(self);
        }
        self.height = prev_height;
        self.last_block_timestamp_ms = prev_ts;
        self.pending_system_ops = pre_existing_sysops;
        self.populate_pre_commit_hints(&mut delta, prefetch);

        Ok(SimplexProposalFilterOutcome {
            prepared: PreparedSimplexBlock {
                seal_inputs,
                system_ops: drained_ops,
                simplex_view_round: Some(view_round),
                delta,
                pending_syscalls_root,
                total_active_stake_urta,
                total_gas_supply,
                standalone_fallback_commitments,
            },
            accepted_txs,
            rejected_txs: filter_ctx.rejected_txs,
            rejected_order_digests: filter_ctx.rejected_order_digests,
            stale_threshold_keys: filter_ctx.stale_threshold_keys,
            deferred_threshold_keys: filter_ctx.deferred_threshold_keys,
            rejected_pre_sys_ops,
            rejected_pre_sys_op_errors,
        })
    }

    /// Applies an incremental [`StateDelta`] onto `self` in `O(Δ log N)` and returns a reversible
    /// [`SimplexStateUndo`] handle (`MT-01`).
    pub fn apply_state_delta_reversible(
        &mut self,
        delta: &StateDelta,
        new_header_hash: Hash256,
        summary: Option<FinalizedBlockSummary>,
    ) -> Result<SimplexStateUndo, String> {
        let g = &delta.global_economics;
        if let Some(q) = g.records {
            q.validate(g.height, g.total_gas_supply)?;
        }
        if g.records
            .map(crate::records::RecordsEconomics::schedule)
            != self
                .records
                .map(crate::records::RecordsEconomics::schedule)
        {
            return Err("records schedule mismatch".into());
        }
        let old_dacme_digest = self.records.and_then(|q| q.protocol?.dacme_digest);
        let new_dacme_digest = g.records.and_then(|q| q.protocol?.dacme_digest);
        if old_dacme_digest != new_dacme_digest && delta.governed_dacme.is_none() {
            return Err("missing governed dACME roster in StateDelta".into());
        }
        delta.validate_app_keys()?;
        let prev_mtc_logs_full =
            (!delta.mtc_lifecycle_ops.is_empty()).then(|| self.cert_registry.mtc_logs.clone());
        let mut track_a_batch = Vec::new();
        let mut track_b_batch = Vec::new();
        for (track, entry) in &delta.appended_mtc_entries {
            match track {
                MtcCaTrack::TrackAPublicWebPki => track_a_batch.push(entry.clone()),
                MtcCaTrack::TrackBSovereignAgent => track_b_batch.push(entry.clone()),
            }
        }
        let logs = &mut self.cert_registry.mtc_logs;
        let applied = (|| -> Result<_, String> {
            logs.apply_lifecycle_ops(&delta.mtc_lifecycle_ops)?;
            logs.append_dual_track_atomic_reversible(&track_a_batch, &track_b_batch)
        })();
        let (_, _, mtc_undo) = match applied {
            Ok(v) => v,
            Err(e) => {
                if let Some(full) = prev_mtc_logs_full {
                    let _ = self
                        .cert_registry
                        .mtc_logs
                        .restore_full_snapshot_after_undo(full, None);
                }
                return Err(e);
            }
        };

        let prev_scalars = SimplexScalarUndo {
            height: self.height,
            last_block_timestamp_ms: self.last_block_timestamp_ms,
            last_block_header_hash: self.last_block_header_hash,
            header_log_frontier: self.header_log_frontier,
            total_liquid_and_locked_supply_urta: self.total_liquid_and_locked_supply_urta,
            cumulative_burned_urta: self.cumulative_burned_urta,
            cumulative_slashed_urta: self.cumulative_slashed_urta,
            total_gas_supply: self.total_gas_supply,
            cumulative_gas_minted: self.cumulative_gas_minted,
            cumulative_gas_consumed: self.cumulative_gas_consumed,
            cumulative_gas_refunded: self.cumulative_gas_refunded,
            gas_rate: self.gas_rate,
            validator_carry_urta: self.staking_rewards.validator_carry_urta,
            signer_carry_urta: self.staking_rewards.signer_carry_urta,
            next_call_id: self.next_call_id,
            threshold_accounting: self.threshold_accounting.clone(),
            next_bundle_id: self.next_bundle_id,
            cert_block_height: self.cert_registry.block_height,
            cert_active_count: self.cert_registry.active_count(),
            cert_revoked_count: self.cert_registry.revoked_count(),
            genesis_unix_ms: self.genesis_unix_ms,
            fast_beacon: self.fast_beacon,
            latest_strong_beacon: self.latest_strong_beacon,
            latest_strong_beacon_round: self.latest_strong_beacon_round,
            beacon_window_blocks: self.beacon_window_blocks,
            beacon_l1_validators: self.beacon_l1_validators.iter().copied().collect(),
            beacon_window_slots: self.beacon_window_slots,
            active_beacon_round_start_height: self.active_beacon_round_start_height,
            active_beacon_round_start_slot: self.active_beacon_round_start_slot,
            active_beacon_batch_id: self.active_beacon_batch_id,
            tkd_directory: self.tkd_directory.clone(),
        };

        let mut prev_accounts = BTreeMap::new();
        let mut paged_account_delta = BTreeMap::new();
        let mut paged_count_delta: isize = 0;
        if self.paged_cache.is_some() {
            for (id, opt) in &delta.accounts {
                let was_resident = self.accounts.contains_key(id);
                let is_created = delta.newly_created_accounts.contains(id);
                let was_paged = !was_resident && !is_created;
                let now_resident = opt.as_ref().is_some_and(is_resident_core_account);
                let now_paged = opt.is_some() && !now_resident;
                if !was_paged && now_paged {
                    paged_count_delta += 1;
                } else if was_paged && !now_paged {
                    paged_count_delta -= 1;
                }
                match opt {
                    Some(v) if now_resident => {
                        let old = self.accounts.insert(*id, v.clone());
                        if old.is_none() {
                            paged_account_delta.insert(*id, None);
                        }
                        prev_accounts.insert(*id, old);
                    }
                    Some(v) => {
                        let old = self.accounts.remove(id);
                        prev_accounts.insert(*id, old);
                        paged_account_delta.insert(*id, Some(v.clone()));
                    }
                    None => {
                        let old = self.accounts.remove(id);
                        prev_accounts.insert(*id, old);
                        paged_account_delta.insert(*id, None);
                    }
                }
            }
        } else {
            for (id, opt) in &delta.accounts {
                let old = match opt {
                    Some(v) => self.accounts.insert(*id, v.clone()),
                    None => self.accounts.remove(id),
                };
                prev_accounts.insert(*id, old);
            }
        }
        let mut prev_reserve_votes = BTreeMap::new();
        for (v, opt) in &delta.reserve_rate_votes {
            let old = match opt {
                Some(rate) => self.reserve_rate_votes.insert(*v, *rate),
                None => self.reserve_rate_votes.remove(v),
            };
            prev_reserve_votes.insert(*v, old);
        }
        let mut prev_certs = BTreeMap::new();
        let mut prev_cert_owners = BTreeMap::new();
        for (smt_key, pcs) in &delta.cert_states {
            let old_rec = self.cert_registry.records.get(smt_key).cloned();
            let old_rev = self.cert_registry.revocation_dates.get(smt_key).cloned();
            prev_certs.insert(*smt_key, (old_rec, old_rev));
            self.cert_registry
                .upsert_record(*smt_key, pcs.record.clone(), g.height);
            match &pcs.revocation_date {
                Some(dt) => {
                    self.cert_registry
                        .revocation_dates
                        .insert(*smt_key, dt.clone());
                }
                None => {
                    self.cert_registry.revocation_dates.remove(smt_key);
                }
            }
            let serial_vec = pcs.record.serial_bytes.to_vec();
            prev_cert_owners
                .entry(serial_vec.clone())
                .or_insert_with(|| self.cert_owners.get(&serial_vec).copied());
            if let Some(owner) = pcs.owner {
                self.cert_owners.insert(serial_vec, owner);
            }
        }
        self.cert_registry.block_height = g.height;

        let mut prev_identities = BTreeMap::new();
        for (uri, opt) in &delta.identities {
            let old = match opt {
                Some(reg) => self.identity_registry.insert(uri.clone(), reg.clone()),
                None => self.identity_registry.remove(uri),
            };
            prev_identities.insert(uri.clone(), old);
        }
        let mut prev_dacme = BTreeMap::new();
        for (d, opt) in &delta.dacme_attestations {
            let old = match opt {
                Some(exp) => self.used_dacme_attestations.insert(*d, *exp),
                None => self.used_dacme_attestations.remove(d),
            };
            prev_dacme.insert(*d, old);
        }
        let mut prev_l2_signers = BTreeMap::new();
        for (id, opt) in &delta.l2_signers {
            let old = match opt {
                Some(reg) => self.l2_signers.insert(*id, reg.clone()),
                None => self.l2_signers.remove(id),
            };
            prev_l2_signers.insert(*id, old);
        }
        let mut prev_committee_epochs = BTreeMap::new();
        for (slot, st) in &delta.committee_epochs {
            let old = self.committee_epochs.insert(*slot, st.clone());
            prev_committee_epochs.insert(*slot, old);
        }
        let prev_threshold_history = self.threshold_history.clone();
        for (id, opt) in &delta.threshold_history {
            match opt {
                Some(rec) => self.threshold_history.put(rec.clone()),
                None => self.threshold_history.remove(id),
            }
        }
        let mut added_fraud_slashes = Vec::new();
        for item in &delta.new_fraud_slashes {
            if self.processed_fraud_proofs.insert(*item) {
                added_fraud_slashes.push(*item);
            }
        }
        let prev_pending_syscalls = self.pending_syscalls.clone();
        if !delta.pending_syscalls.is_empty() {
            let mut by_id: BTreeMap<u64, QueuedThresholdSyscall> = self
                .pending_syscalls
                .drain(..)
                .map(|c| (c.call_id(), c))
                .collect();
            for (cid, opt) in &delta.pending_syscalls {
                match opt {
                    Some(c) => {
                        by_id.insert(*cid, c.clone());
                    }
                    None => {
                        by_id.remove(cid);
                    }
                }
            }
            self.pending_syscalls = by_id.into_values().collect();
        }
        let mut prev_completed_receipts = BTreeMap::new();
        for (cid, opt) in &delta.completed_receipts {
            let old = match opt {
                Some(rec) => self.completed_receipts.insert(*cid, rec.clone()),
                None => self.completed_receipts.remove(cid),
            };
            prev_completed_receipts.insert(*cid, old);
        }
        let prev_pending_system_ops = std::mem::take(&mut self.pending_system_ops);
        if !delta.pending_system_ops.is_empty() {
            let mut ops_map: BTreeMap<u64, SystemOp> = BTreeMap::new();
            for (idx, opt) in &delta.pending_system_ops {
                if let Some(op) = opt {
                    ops_map.insert(*idx, op.clone());
                }
            }
            self.pending_system_ops = ops_map.into_values().collect();
        }

        let mut prev_beacon_buffer = BTreeMap::new();
        for (k, opt) in &delta.beacon_buffer {
            let old = match opt {
                Some(rec) => self.beacon_buffer.insert(*k, rec.clone()),
                None => self.beacon_buffer.remove(k),
            };
            prev_beacon_buffer.insert(*k, old);
        }
        let mut prev_beacon_entries = BTreeMap::new();
        let mut paged_beacon_delta = BTreeMap::new();
        let mut paged_beacon_count_delta: isize = 0;
        if self.paged_cache.is_some() {
            let next_strong_round = g.latest_strong_beacon_round;
            for (k, opt) in &delta.beacon_entries {
                let was_resident = self.beacon_entries.contains_key(k);
                let cached_some = self
                    .paged_cache
                    .as_ref()
                    .is_some_and(|pc| matches!(pc.beacon_cache.peek(k), Some(Some(_))));
                let cached_none_or_miss = self
                    .paged_cache
                    .as_ref()
                    .is_some_and(|pc| matches!(pc.beacon_cache.peek(k), Some(None) | None));
                let now_resident = opt.as_ref().is_some_and(|e| {
                    paged_cache::is_resident_core_beacon_entry(e, next_strong_round)
                });
                match opt {
                    Some(entry) if now_resident => {
                        let old = self.beacon_entries.insert(*k, entry.clone());
                        if !was_resident && cached_some {
                            paged_beacon_count_delta -= 1;
                            paged_beacon_delta.insert(*k, None);
                        }
                        self.sync_tkd_limit_entry(old.as_ref(), Some(entry));
                        prev_beacon_entries.insert(*k, old);
                    }
                    Some(entry) => {
                        let old = self.beacon_entries.remove(k);
                        self.sync_tkd_limit_entry(old.as_ref(), None);
                        if was_resident || cached_none_or_miss {
                            paged_beacon_count_delta += 1;
                        }
                        paged_beacon_delta.insert(*k, Some(entry.clone()));
                        prev_beacon_entries.insert(*k, old);
                    }
                    None => {
                        let old = self.beacon_entries.remove(k);
                        self.sync_tkd_limit_entry(old.as_ref(), None);
                        if !was_resident && cached_some {
                            paged_beacon_count_delta -= 1;
                        }
                        paged_beacon_delta.insert(*k, None);
                        prev_beacon_entries.insert(*k, old);
                    }
                }
            }
            // Demote any resident StrongBeacon round that aged out of the 64-round resident window
            // (remains permanently queryable in StateDb; occupies 0 B in Chain RAM, `F-01`).
            let demote_keys: Vec<Hash256> = self
                .beacon_entries
                .iter()
                .filter(|(k, e)| {
                    !delta.beacon_entries.contains_key(*k)
                        && !paged_cache::is_resident_core_beacon_entry(e, next_strong_round)
                })
                .map(|(&k, _)| k)
                .collect();
            for dk in demote_keys {
                if let Some(evicted) = self.beacon_entries.remove(&dk) {
                    paged_beacon_count_delta += 1;
                    paged_beacon_delta.insert(dk, Some(evicted.clone()));
                    prev_beacon_entries.insert(dk, Some(evicted));
                }
            }
        } else {
            for (k, opt) in &delta.beacon_entries {
                let old = match opt {
                    Some(entry) => self.beacon_entries.insert(*k, entry.clone()),
                    None => self.beacon_entries.remove(k),
                };
                self.sync_tkd_limit_entry(old.as_ref(), opt.as_ref());
                prev_beacon_entries.insert(*k, old);
            }
        }
        let prev_stake_header =
            std::mem::replace(&mut self.staking_rewards.header, g.stake_header.clone());
        let mut prev_stake_rows = BTreeMap::new();
        let mut prev_app_rows = BTreeMap::new();
        let prev_paged_cache = if let Some(ref mut pc) = self.paged_cache {
            Some(pc.apply_delta_reversible(
                &paged_account_delta,
                paged_count_delta,
                &delta.stake_rows,
                &delta.app_rows,
                &paged_beacon_delta,
                paged_beacon_count_delta,
                delta
                    .pre_commit_hints
                    .as_ref()
                    .map(|h| (h.app_rows_delta, h.stake_rows_delta)),
            ))
        } else {
            for (key, row) in &delta.stake_rows {
                let old = match row {
                    Some(r) => self.stake_rows.insert(*key, r.clone()),
                    None => self.stake_rows.remove(key),
                };
                prev_stake_rows.insert(*key, old);
            }
            for (k, row) in &delta.app_rows {
                let old = match row {
                    Some(v) => self.app_rows.insert(*k, v.clone()),
                    None => self.app_rows.remove(k),
                };
                prev_app_rows.insert(*k, old);
            }
            None
        };
        let prev_dacme_roster = match &delta.governed_dacme {
            Some(Some(d)) => Some(self.install_dacme_roster(crate::records::dacme_map(d))),
            Some(None) | None => None,
        };
        let prev_records = std::mem::replace(&mut self.records, g.records);
        let mut prev_tkd_masters = BTreeMap::new();
        for (k, opt) in &delta.tkd_masters {
            let old = match opt {
                Some(rec) => self.tkd_masters.insert(*k, rec.clone()),
                None => self.tkd_masters.remove(k),
            };
            prev_tkd_masters.insert(*k, old);
        }
        if let Some(dir) = &delta.tkd_directory {
            self.tkd_directory = Some(dir.clone());
        }

        self.height = g.height;
        self.last_block_timestamp_ms = g.last_block_timestamp_ms;
        self.last_block_header_hash = new_header_hash;
        self.total_liquid_and_locked_supply_urta = g.total_liquid_and_locked_supply_urta;
        self.cumulative_burned_urta = g.cumulative_burned_urta;
        self.cumulative_slashed_urta = g.cumulative_slashed_urta;
        self.total_gas_supply = g.total_gas_supply;
        self.cumulative_gas_minted = g.cumulative_gas_minted;
        self.cumulative_gas_consumed = g.cumulative_gas_consumed;
        self.cumulative_gas_refunded = g.cumulative_gas_refunded;
        self.gas_rate = g.gas_rate;
        self.staking_rewards.validator_carry_urta = g.validator_reward_carry_urta;
        self.staking_rewards.signer_carry_urta = g.signer_reward_carry_urta;
        self.next_call_id = g.next_call_id;
        self.threshold_accounting = g.threshold_accounting.clone();
        self.next_bundle_id = self.next_bundle_id.max(g.next_bundle_id);
        if g.genesis_unix_ms != 0 {
            self.genesis_unix_ms = g.genesis_unix_ms;
        }
        self.fast_beacon = *g.fast_beacon;
        self.latest_strong_beacon = *g.latest_strong_beacon;
        self.latest_strong_beacon_round = g.latest_strong_beacon_round;
        if g.beacon_window_blocks != 0 {
            self.beacon_window_blocks = g.beacon_window_blocks;
        }
        if !g.beacon_l1_validators.is_empty() {
            self.beacon_l1_validators = g.beacon_l1_validators.iter().copied().collect();
        }
        if g.beacon_window_slots != 0 {
            self.beacon_window_slots = g.beacon_window_slots;
        }
        self.active_beacon_round_start_height = g.active_beacon_round_start_height;
        self.active_beacon_round_start_slot = g.active_beacon_round_start_slot;
        self.active_beacon_batch_id = g.active_beacon_batch_id;

        let pushed_summary = if let Some(s) = summary {
            self.block_summaries.push(s);
            true
        } else {
            false
        };

        Ok(SimplexStateUndo {
            prev_scalars,
            prev_mtc_logs_full,
            mtc_undo,
            prev_accounts,
            prev_reserve_votes,
            prev_certs,
            prev_cert_owners,
            prev_identities,
            prev_dacme,
            prev_l2_signers,
            prev_committee_epochs,
            prev_threshold_history,
            added_fraud_slashes,
            prev_pending_syscalls,
            prev_completed_receipts,
            prev_pending_system_ops,
            prev_beacon_buffer,
            prev_beacon_entries,
            prev_stake_header,
            prev_stake_rows,
            prev_app_rows,
            prev_paged_cache,
            prev_dacme_roster,
            prev_records,
            prev_tkd_masters,
            pushed_summary,
        })
    }

    /// Permanently commits a finalized block's [`StateDelta`] onto `self` in `O(Δ log N)` and bounds
    /// in-memory `block_summaries` (`MT-01`).
    pub fn commit_finalized_state_delta(
        &mut self,
        delta: &StateDelta,
        new_header_hash: Hash256,
        summary: FinalizedBlockSummary,
    ) -> Result<(), String> {
        let _ = self.apply_state_delta_reversible(delta, new_header_hash, Some(summary))?;
        if !delta.mtc_lifecycle_ops.is_empty() {
            self.cert_registry.mtc_logs.sweep_retired_directories();
        }
        if self.block_summaries.len() > MAX_BLOCK_SUMMARIES + RETENTION_PRUNE_BATCH {
            let excess = self.block_summaries.len() - MAX_BLOCK_SUMMARIES;
            self.block_summaries.drain(..excess);
        }
        Ok(())
    }

    /// Phase 2 of Commonware `simplex` block production (`RFC-002 §4.1`):
    /// seals `prepared` with the authoritative external `(state_root, block_mmb_root, ct_mmb_root)`
    /// roots from `StorageEngine` (or standalone V8 roots when `None`).
    pub fn finalize_prepared_simplex_block(
        &mut self,
        prepared: PreparedSimplexBlock,
        external_commitments: Option<ExternalBlockCommitments>,
    ) -> Result<(FinalizedPublicBlock, StateDelta), String> {
        let blk = self.seal_block_with_commitments(
            prepared.seal_inputs,
            prepared.system_ops,
            None,
            prepared.simplex_view_round,
            external_commitments,
        )?;
        Ok((blk, prepared.delta))
    }

    /// Phase 1 of Commonware `simplex` block verification / replay (`RFC-002 §4.1`):
    /// verifies body invariants and linkage, executes transactions against current parent state,
    /// and returns [`PreparedSimplexBlock`] with [`StateDelta`] so `StorageEngine` can verify
    /// `StateDb::root() == blk.state_root` and cache the speculative `MerkleizedBatch`.
    #[inline(never)]
    pub fn prepare_replay_simplex_block(
        &mut self,
        blk: &FinalizedPublicBlock,
    ) -> Result<PreparedSimplexBlock, String> {
        verify_block_body_and_invariants(blk, None)?;
        if blk.chain_id != self.chain_id {
            return Err("REPLAY_LINKAGE: chain_id mismatch".into());
        }
        if blk.prev_block_hash != self.last_block_header_hash {
            return Err(format!(
                "REPLAY_LINKAGE: block #{} does not link to the current head",
                blk.height
            ));
        }
        self.check_simplex_parent_child_linkage(blk.height, blk.timestamp_unix_ms)?;
        let done = self.pending_system_ops.len();
        if blk.system_ops.len() < done || blk.system_ops[..done] != self.pending_system_ops[..] {
            return Err(
                "REPLAY_DIVERGED: pending system operations are not a prefix of the block's".into(),
            );
        }
        if !blk.gateway_fees.is_empty() {
            return Err(
                "SIMPLEX_REPLAY: Simplex consensus blocks do not carry standalone gateway fees"
                    .into(),
            );
        }
        let mut dirty = DirtyStateTracker::default();
        let seal_inputs = self.with_simplex_ops(
            blk.system_ops[done..].to_vec(),
            &mut dirty,
            false,
            None,
            |chain, dirty| {
                chain.execute_tx_block_stage123(
                    blk.pos_seal.proposer_account,
                    blk.txs.clone(),
                    Some(blk),
                    None,
                    Some(dirty),
                )
            },
        )?;
        let drained_ops = std::mem::take(&mut self.pending_system_ops);
        for idx in 0..done {
            dirty.pending_sysop_indices.insert(idx as u64);
        }
        self.height = seal_inputs.new_height;
        self.last_block_timestamp_ms = seal_inputs.timestamp_unix_ms;
        let pending_syscalls_root = hash_digest_list(
            b"RTA-PENDING-SYSCALLS-V3|",
            &self
                .pending_syscalls
                .iter()
                .map(QueuedThresholdSyscall::digest)
                .collect::<Vec<_>>(),
        );
        let total_active_stake_urta = self.total_active_stake_urta();
        let total_gas_supply = self.total_gas_supply;
        let delta = self.build_state_delta_from_dirty(dirty);
        Ok(PreparedSimplexBlock {
            seal_inputs,
            system_ops: drained_ops,
            simplex_view_round: None,
            delta,
            pending_syscalls_root,
            total_active_stake_urta,
            total_gas_supply,
            standalone_fallback_commitments: None,
        })
    }

    /// Phase 2 of Commonware `simplex` block verification / replay (`RFC-002 §4.1`):
    /// checks all recomputed V8 commitments against `recorded` and finalizes chain head.
    pub fn finalize_replayed_simplex_block(
        &mut self,
        prepared: PreparedSimplexBlock,
        recorded: &FinalizedPublicBlock,
        external_commitments: Option<ExternalBlockCommitments>,
    ) -> Result<StateDelta, String> {
        self.seal_block_with_commitments(
            prepared.seal_inputs,
            prepared.system_ops,
            Some(recorded),
            prepared.simplex_view_round,
            external_commitments,
        )?;
        Ok(prepared.delta)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_simplex_block(
        &mut self,
        proposer_account: AccountId,
        height: u64,
        timestamp_unix_ms: u64,
        view_round: u64,
        block_entropy: Hash256,
        system_ops: Vec<SystemOp>,
        candidate_txs: Vec<SignedPasskeyTx>,
    ) -> Result<FinalizedPublicBlock, String> {
        self.execute_simplex_block_with_randao(
            proposer_account,
            height,
            timestamp_unix_ms,
            view_round,
            block_entropy,
            None,
            system_ops,
            candidate_txs,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_simplex_block_with_randao(
        &mut self,
        proposer_account: AccountId,
        height: u64,
        timestamp_unix_ms: u64,
        view_round: u64,
        block_entropy: Hash256,
        randao_pair: Option<(Hash256, Hash256)>,
        system_ops: Vec<SystemOp>,
        candidate_txs: Vec<SignedPasskeyTx>,
    ) -> Result<FinalizedPublicBlock, String> {
        let prepared = self.prepare_simplex_block_with_randao(
            proposer_account,
            height,
            timestamp_unix_ms,
            view_round,
            block_entropy,
            randao_pair,
            system_ops,
            candidate_txs,
        )?;
        let (blk, _) = self.finalize_prepared_simplex_block(prepared, None)?;
        Ok(blk)
    }

    /// Deterministically replays a witness-pruned [`StoredCanonicalBlock`] (`RFC-004` §3.3),
    /// reproducing `state_root`, `pending_syscalls_root`, `ct_mmb_root`, `block_state_root`, and
    /// `header_hash` bit-for-bit without `DetachedWitnessBundle`.
    pub fn prepare_replay_canonical_block(
        &mut self,
        canonical: &StoredCanonicalBlock,
    ) -> Result<(FinalizedPublicBlock, PreparedSimplexBlock), String> {
        self.prepare_replay_canonical_block_with_prefetch(canonical, None)
    }

    /// Deterministically replays a witness-pruned [`StoredCanonicalBlock`] against an optional
    /// verified [`crate::chain_kernel::paged_cache::BlockPrefetchContext`] (`RFC-005` §4.5 & §9.1
    /// zero-index stateless witness verification).
    pub fn prepare_replay_canonical_block_with_prefetch(
        &mut self,
        canonical: &StoredCanonicalBlock,
        prefetch: Option<&crate::chain_kernel::paged_cache::BlockPrefetchContext>,
    ) -> Result<(FinalizedPublicBlock, PreparedSimplexBlock), String> {
        let (recorded, prepared, _) =
            self.prepare_replay_canonical_block_inner(canonical, prefetch)?;
        Ok((recorded, prepared))
    }

    fn prepare_replay_canonical_block_inner(
        &mut self,
        canonical: &StoredCanonicalBlock,
        prefetch: Option<&paged_cache::BlockPrefetchContext>,
    ) -> Result<
        (
            FinalizedPublicBlock,
            PreparedSimplexBlock,
            CanonicalReplayUndo,
        ),
        String,
    > {
        let recorded = canonical.to_witness_free_ledger_block()?;
        verify_block_body_and_invariants_with_clock(&recorded, None, self.genesis_unix_ms)?;
        if recorded.block_mmb_root != self.header_log_frontier.root_hash() {
            return Err("REPLAY_LINKAGE: parent header log root mismatch".into());
        }
        if recorded.chain_id != self.chain_id {
            return Err("REPLAY_LINKAGE: chain_id mismatch".into());
        }
        if recorded.prev_block_hash != self.last_block_header_hash {
            return Err(format!(
                "REPLAY_LINKAGE: canonical block #{} does not link to current head",
                recorded.height
            ));
        }
        if !recorded.gateway_fees.is_empty() {
            if self.threshold_accounting.signed_genesis {
                return Err("signed genesis forbids standalone fee blocks".into());
            }
            // Standalone gateway heights may skip idle slots. stage_fee_block
            // verifies the recorded height and time via next_block_slot.
        } else {
            self.check_simplex_parent_child_linkage(recorded.height, recorded.timestamp_unix_ms)?;
        }
        let done = self.pending_system_ops.len();
        if recorded.system_ops.len() < done
            || recorded.system_ops[..done] != self.pending_system_ops[..]
        {
            return Err(
                "REPLAY_DIVERGED: pending system operations are not a prefix of canonical block's"
                    .into(),
            );
        }
        let new_ops = recorded.system_ops[done..].to_vec();
        let mut undo = CanonicalReplayUndo {
            tx: None,
            fees: None,
            ops: new_ops
                .iter()
                .any(|op| {
                    !matches!(
                        op,
                        SystemOp::Threshold { .. }
                            | SystemOp::EnqueueGatewayOrder { .. }
                            | SystemOp::SubmitTkdDisputeProof { .. }
                    )
                })
                .then(|| LedgerUndo::capture(self, &new_ops)),
            height: self.height,
            timestamp_ms: self.last_block_timestamp_ms,
            header_hash: self.last_block_header_hash,
            pending_ops: self.pending_system_ops.clone(),
        };
        let mut dirty = DirtyStateTracker::default();
        let mut seal_inputs = self.with_simplex_ops(
            new_ops,
            &mut dirty,
            true,
            prefetch,
            |chain, dirty| {
                if !recorded.gateway_fees.is_empty() {
                    return chain
                        .stage_fee_block(
                            recorded.pos_seal.proposer_account,
                            recorded.gateway_fees.clone(),
                            None,
                            Some(&recorded),
                            Some(dirty),
                            prefetch,
                            Some(&mut undo.fees),
                        )
                        .map(|(inputs, _)| inputs);
                }
                chain.execute_tx_block_stage123_with_hints_and_prefetch(
                    recorded.pos_seal.proposer_account,
                    recorded.txs.clone(),
                    None,
                    prefetch,
                    Some(&recorded),
                    None,
                    None,
                    Some(dirty),
                    Some(&mut undo.tx),
                    None,
                    true,
                    canonical.header.settled_strong_beacon.as_ref(),
                )
            },
        )?;
        if *canonical.header.latest_strong_beacon != self.latest_strong_beacon
            || canonical.header.latest_strong_beacon_round != self.latest_strong_beacon_round
            || canonical.header.settled_strong_beacon.as_ref() != self.beacon_settlement_at(recorded.height)
        {
            undo.rollback(self)?;
            return Err("REPLAY_DIVERGED: canonical beacon header mismatch".into());
        }
        seal_inputs.canonical_header_digest = Some(canonical.header.simplex_digest());
        let drained_ops = std::mem::take(&mut self.pending_system_ops);
        for idx in 0..done {
            dirty.pending_sysop_indices.insert(idx as u64);
        }
        self.height = seal_inputs.new_height;
        self.last_block_timestamp_ms = seal_inputs.timestamp_unix_ms;
        let pending_syscalls_root = hash_digest_list(
            b"RTA-PENDING-SYSCALLS-V3|",
            &self
                .pending_syscalls
                .iter()
                .map(QueuedThresholdSyscall::digest)
                .collect::<Vec<_>>(),
        );
        let total_active_stake_urta = self.total_active_stake_urta();
        let total_gas_supply = self.total_gas_supply;
        let delta = self.build_state_delta_from_dirty(dirty);
        let prepared = PreparedSimplexBlock {
            seal_inputs,
            system_ops: drained_ops,
            simplex_view_round: Some(canonical.pos_seal.view_round),
            delta,
            pending_syscalls_root,
            total_active_stake_urta,
            total_gas_supply,
            standalone_fallback_commitments: None,
        };
        Ok((recorded, prepared, undo))
    }

    /// Two-phase wrapper executing witness-free [`Self::prepare_replay_canonical_block`] followed by
    /// [`Self::finalize_replayed_simplex_block`].
    pub fn replay_canonical_block(
        &mut self,
        canonical: &StoredCanonicalBlock,
        external_commitments: Option<ExternalBlockCommitments>,
    ) -> Result<(FinalizedPublicBlock, StateDelta), String> {
        self.replay_canonical_block_with_prefetch(canonical, None, external_commitments)
    }

    /// Populates `delta.pre_commit_hints` from `self`'s pre-block state and `prefetch` (`F-09`)
    /// so `StorageEngine::commit_entry` and `SpeculativeCommitter` perform zero sequential
    /// pre-commit `StateDb::get()` calls on the critical commit path.
    ///
    /// Must be called while `self` is at the exact pre-block parent state. Leaves
    /// `delta.pre_commit_hints = None` if any paged pre-block existence check was not prefetched
    /// (allowing `StorageEngine` to fall back to `StateDb::get_many`).
    pub(super) fn populate_pre_commit_hints(
        &self,
        delta: &mut StateDelta,
        prefetch: Option<&paged_cache::BlockPrefetchContext>,
    ) {
        let pc_opt = self.paged_cache_ref();
        let mut prior_accounts = BTreeMap::new();
        for id in delta.accounts.keys() {
            if id.is_system_reserved() {
                continue;
            }
            if delta.newly_created_accounts.contains(id) {
                prior_accounts.insert(*id, None);
            } else if let Some(a) = self.accounts.get(id) {
                prior_accounts.insert(*id, Some(a.clone()));
            } else if !self.is_paged_mode()
                || pc_opt.is_some_and(|pc| pc.total_paged_accounts == 0)
            {
                prior_accounts.insert(*id, None);
            } else if let Some(cached) = pc_opt.and_then(|pc| pc.account_cache.peek(id)) {
                prior_accounts.insert(*id, cached.clone());
            } else if let Some(fetched) = prefetch.and_then(|pf| pf.accounts.fetched_value(id)) {
                prior_accounts.insert(*id, fetched.cloned());
            } else {
                delta.pre_commit_hints = None;
                return;
            }
        }

        let mut app_rows_delta = 0i64;
        for (k, opt) in &delta.app_rows {
            // The cache and the prefetch know this exact row; an empty partition is the fallback.
            let existed = if !self.is_paged_mode() {
                self.app_rows.contains_key(k)
            } else if let Some(cached) = pc_opt.and_then(|pc| pc.app_cache.peek(k)) {
                cached.is_some()
            } else if let Some(fetched) = prefetch.and_then(|pf| pf.apps.fetched_value(k)) {
                fetched.is_some()
            } else if pc_opt.is_some_and(|pc| {
                pc.active_sealed_proposals.contains_key(k)
                    || pc.active_sealed_ballots.contains_key(k)
            }) {
                true
            } else if pc_opt.is_some_and(|pc| pc.total_app_rows == 0) {
                false
            } else {
                delta.pre_commit_hints = None;
                return;
            };
            if !existed && opt.is_some() {
                app_rows_delta += 1;
            } else if existed && opt.is_none() {
                app_rows_delta -= 1;
            }
        }

        let mut stake_rows_delta = 0i64;
        for (sk, opt) in &delta.stake_rows {
            let existed = if !self.is_paged_mode() {
                self.stake_rows.contains_key(sk)
            } else if let Some(cached) = pc_opt.and_then(|pc| pc.stake_cache.peek(sk)) {
                cached.is_some()
            } else if let Some(fetched) = prefetch.and_then(|pf| pf.stake.fetched_value(sk)) {
                fetched.is_some()
            } else if pc_opt.is_some_and(|pc| pc.total_stake_rows == 0) {
                false
            } else {
                delta.pre_commit_hints = None;
                return;
            };
            if !existed && opt.is_some() {
                stake_rows_delta += 1;
            } else if existed && opt.is_none() {
                stake_rows_delta -= 1;
            }
        }

        let next_strong_round = delta.global_economics.latest_strong_beacon_round;
        let mut paged_beacon_rows_delta = 0i64;
        for (k, opt) in &delta.beacon_entries {
            let was_resident = if !self.is_paged_mode() {
                self.beacon_entries.get(k).is_some_and(|e| {
                    paged_cache::is_resident_core_beacon_entry(e, self.latest_strong_beacon_round)
                })
            } else {
                self.beacon_entries.contains_key(k)
            };
            let was_paged = if was_resident {
                false
            } else if !self.is_paged_mode() {
                self.beacon_entries.contains_key(k)
            } else if pc_opt.is_some_and(|pc| pc.total_paged_beacon_entries == 0)
                || opt.as_ref().is_some_and(|e| {
                    paged_cache::is_resident_core_beacon_entry(e, self.latest_strong_beacon_round)
                })
            {
                false
            } else if pc_opt.is_some_and(|pc| pc.active_sealed_timelocks.contains_key(k)) {
                true
            } else if let Some(cached) = pc_opt.and_then(|pc| pc.beacon_cache.peek(k)) {
                cached.is_some()
            } else if let Some(fetched) = prefetch.and_then(|pf| pf.beacon.fetched_value(k)) {
                fetched.is_some()
            } else {
                delta.pre_commit_hints = None;
                return;
            };
            let now_resident = opt
                .as_ref()
                .is_some_and(|e| paged_cache::is_resident_core_beacon_entry(e, next_strong_round));
            let now_paged = opt.is_some() && !now_resident;
            if !was_paged && now_paged {
                paged_beacon_rows_delta += 1;
            } else if was_paged && !now_paged {
                paged_beacon_rows_delta -= 1;
            }
        }
        let aged_out_rounds = self
            .beacon_entries
            .iter()
            .filter(|(k, e)| {
                !delta.beacon_entries.contains_key(*k)
                    && paged_cache::is_resident_core_beacon_entry(
                        e,
                        self.latest_strong_beacon_round,
                    )
                    && !paged_cache::is_resident_core_beacon_entry(e, next_strong_round)
            })
            .count() as i64;
        paged_beacon_rows_delta += aged_out_rounds;

        delta.pre_commit_hints = Some(crate::state_delta::PreCommitDeltaHints {
            prior_accounts,
            app_rows_delta,
            stake_rows_delta,
            paged_beacon_rows_delta,
        });
    }

    /// Stateless / paged witness-free canonical replay wrapper (`RFC-005` §4.5 & §9.1).
    pub fn replay_canonical_block_with_prefetch(
        &mut self,
        canonical: &StoredCanonicalBlock,
        prefetch: Option<&crate::chain_kernel::paged_cache::BlockPrefetchContext>,
        external_commitments: Option<ExternalBlockCommitments>,
    ) -> Result<(FinalizedPublicBlock, StateDelta), String> {
        let pre_resident_accounts: Option<BTreeSet<AccountId>> = self
            .paged_cache
            .is_some()
            .then(|| self.accounts.keys().copied().collect());
        let pre_resident_beacons: Option<BTreeSet<Hash256>> = self
            .paged_cache
            .is_some()
            .then(|| self.beacon_entries.keys().copied().collect());
        let (recorded, prepared, undo) =
            self.prepare_replay_canonical_block_inner(canonical, prefetch)?;
        let delta = match self.finalize_replayed_simplex_block(
            prepared,
            &recorded,
            external_commitments,
        ) {
            Ok(delta) => delta,
            Err(e) => {
                undo.rollback(self)?;
                return Err(e);
            }
        };
        if let (Some(pre_res), Some(pre_res_b), Some(mut pc)) = (
            pre_resident_accounts,
            pre_resident_beacons,
            self.paged_cache.take(),
        ) {
            for (id, opt) in &delta.accounts {
                let was_resident = pre_res.contains(id);
                let is_created = delta.newly_created_accounts.contains(id);
                let was_paged = !was_resident && !is_created;
                let now_resident = opt.as_ref().is_some_and(|a| self.keep_account_resident(a));
                let now_paged = opt.is_some() && !now_resident;
                if !was_paged && now_paged {
                    pc.total_paged_accounts = pc.total_paged_accounts.saturating_add(1);
                } else if was_paged && !now_paged {
                    pc.total_paged_accounts = pc.total_paged_accounts.saturating_sub(1);
                }
                match opt {
                    Some(acct) if now_resident => {
                        self.accounts.insert(*id, acct.clone());
                        let _ = pc.account_cache.remove(id);
                    }
                    Some(acct) => {
                        let _ = self.accounts.remove(id);
                        let wlen = paged_cache::account_cache_row_bytes(acct);
                        pc.account_cache.put(*id, wlen, Some(acct.clone()));
                    }
                    None => {
                        let _ = self.accounts.remove(id);
                        pc.account_cache.put(*id, 0, None);
                    }
                }
            }
            self.app_rows = TrackedMap::default();
            for (k, opt) in &delta.app_rows {
                let was_present = match prefetch {
                    Some(pf) => pf.apps.get_borrowed(k).is_some(),
                    None => {
                        pc.active_sealed_proposals.contains_key(k)
                            || pc.active_sealed_ballots.contains_key(k)
                            || matches!(pc.app_cache.peek(k), Some(Some(_)))
                    }
                };
                let now_present = opt.is_some();
                if !was_present && now_present {
                    pc.total_app_rows = pc.total_app_rows.saturating_add(1);
                } else if was_present && !now_present {
                    pc.total_app_rows = pc.total_app_rows.saturating_sub(1);
                }
                pc.update_sealed_proposal(*k, opt.as_ref());
                match opt {
                    Some(val) => {
                        let wlen = val.wire_len().unwrap_or(256);
                        pc.app_cache.put(*k, wlen, Some(val.clone()));
                    }
                    None => pc.app_cache.put(*k, 0, None),
                }
            }
            for (k, opt) in &delta.app_rows {
                pc.remove_active_sealed_ballot(k);
                if let Some(val) = opt.as_ref() {
                    if let Some((p_key, true)) = paged_cache::sealed_ballot_target_proposal(val) {
                        pc.insert_active_sealed_ballot(p_key, *k, (*val).clone());
                    }
                }
            }
            self.stake_rows = TrackedMap::default();
            for (sk, opt) in &delta.stake_rows {
                let was_present = match prefetch {
                    Some(pf) => pf.stake.get_borrowed(sk).is_some(),
                    None => {
                        pc.checkpoint_keys.contains(sk)
                            || matches!(pc.stake_cache.peek(sk), Some(Some(_)))
                    }
                };
                let now_present = opt.is_some();
                if !was_present && now_present {
                    pc.total_stake_rows = pc.total_stake_rows.saturating_add(1);
                } else if was_present && !now_present {
                    pc.total_stake_rows = pc.total_stake_rows.saturating_sub(1);
                }
                if now_present && matches!(sk, StakeKey::Checkpoint(_, _)) {
                    pc.checkpoint_keys.insert(*sk);
                } else if !now_present {
                    pc.checkpoint_keys.remove(sk);
                }
                match opt {
                    Some(row) => {
                        let wlen = row.wire_len().unwrap_or(128);
                        pc.stake_cache.put(*sk, wlen, Some(row.clone()));
                    }
                    None => pc.stake_cache.put(*sk, 0, None),
                }
            }
            let next_strong_round = self.latest_strong_beacon_round;
            for (k, opt) in &delta.beacon_entries {
                let was_resident = pre_res_b.contains(k);
                let was_paged = if was_resident {
                    false
                } else {
                    match prefetch {
                        Some(pf) => pf.beacon.get_borrowed(k).is_some(),
                        None => matches!(pc.beacon_cache.peek(k), Some(Some(_))),
                    }
                };
                let now_resident = opt.as_ref().is_some_and(|e| {
                    paged_cache::is_resident_core_beacon_entry(e, next_strong_round)
                });
                let now_paged = opt.is_some() && !now_resident;
                if !was_paged && now_paged {
                    pc.total_paged_beacon_entries = pc.total_paged_beacon_entries.saturating_add(1);
                } else if was_paged && !now_paged {
                    pc.total_paged_beacon_entries = pc.total_paged_beacon_entries.saturating_sub(1);
                }
                match opt {
                    Some(entry) if now_resident => {
                        self.beacon_entries.insert(*k, entry.clone());
                        let _ = pc.beacon_cache.remove(k);
                    }
                    Some(entry) => {
                        let _ = self.beacon_entries.remove(k);
                        if pc.active_sealed_timelock_keys.contains(k) {
                            pc.active_sealed_timelocks.insert_mut(*k, entry.clone());
                        }
                        let wlen = paged_cache::beacon_entry_wire_bytes(entry);
                        pc.beacon_cache.put(*k, wlen, Some(entry.clone()));
                    }
                    None => {
                        let _ = self.beacon_entries.remove(k);
                        pc.active_sealed_timelocks.remove_mut(k);
                        pc.beacon_cache.put(*k, 0, None);
                    }
                }
            }
            let demote_keys: Vec<Hash256> = self
                .beacon_entries
                .iter()
                .filter(|(k, e)| {
                    !delta.beacon_entries.contains_key(*k)
                        && !paged_cache::is_resident_core_beacon_entry(e, next_strong_round)
                })
                .map(|(&k, _)| k)
                .collect();
            for dk in demote_keys {
                if let Some(evicted) = self.beacon_entries.remove(&dk) {
                    pc.total_paged_beacon_entries = pc.total_paged_beacon_entries.saturating_add(1);
                    let wlen = paged_cache::beacon_entry_wire_bytes(&evicted);
                    pc.beacon_cache.put(dk, wlen, Some(evicted));
                }
            }
            self.paged_cache = Some(pc);
        }
        Ok((recorded, delta))
    }

    /// Deterministically verifies and applies a Simplex-finalized block in standalone single-host mode.
    pub fn replay_simplex_block(&mut self, blk: &FinalizedPublicBlock) -> Result<(), String> {
        if !blk.gateway_fees.is_empty() {
            if self.threshold_accounting.signed_genesis {
                return Err("signed genesis forbids standalone fee blocks".into());
            }
            verify_block_body_and_invariants(blk, None)?;
            if blk.chain_id != self.chain_id {
                return Err("REPLAY_LINKAGE: chain_id mismatch".into());
            }
            if blk.prev_block_hash != self.last_block_header_hash {
                return Err(format!(
                    "REPLAY_LINKAGE: block #{} does not link to the current head",
                    blk.height
                ));
            }
            let done = self.pending_system_ops.len();
            if blk.system_ops.len() < done || blk.system_ops[..done] != self.pending_system_ops[..] {
                return Err(
                    "REPLAY_DIVERGED: pending system operations are not a prefix of the block's"
                        .into(),
                );
            }
            for op in &blk.system_ops[done..] {
                self.apply_system_op(op.clone())?;
            }
            let fees = blk.gateway_fees.clone();
            self.execute_fee_block(blk.pos_seal.proposer_account, fees, None, Some(blk))?;
            return Ok(());
        }
        let prepared = self.prepare_replay_simplex_block(blk)?;
        self.finalize_replayed_simplex_block(prepared, blk, None)?;
        Ok(())
    }
}
