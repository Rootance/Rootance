use super::*;

/// Starts every error that comes from the storage task. Such an error says nothing about the
/// block, so consensus gets no answer instead of a refusal, which it would remember for good.
/// Either storage has failed and the validator is about to stop, or the block is on a branch that
/// lost to a finalized one and no longer matters.
const STORAGE_ERROR: &str = "storage: ";

impl<S: P2pSender<Name = MlDsa65PublicKey>> Drop for SimplexAutomaton<S> {
    fn drop(&mut self) {
        if Arc::strong_count(&self.backfill_sender) == 1 {
            if let Ok(mut st) = self.state.lock() {
                st.archive_sender = None;
            }
        }
    }
}

impl<S: P2pSender<Name = MlDsa65PublicKey>> SimplexAutomaton<S> {
    pub fn new(
        state: Arc<Mutex<ConsensusState>>,
        backfill_sender: S,
        archive: Option<ArchiveSender>,
    ) -> Self {
        let use_storage_commitments = archive.is_some();
        let pace_proposals = {
            let mut st = state.lock().unwrap();
            st.set_require_external_commitments(use_storage_commitments);
            st.archive_sender = archive.clone();
            st.template.trust.is_some()
        };
        Self {
            state,
            backfill_sender: Arc::new(Mutex::new(backfill_sender)),
            archive,
            use_storage_commitments,
            slot_timer: None,
            pace_proposals,
            prebuilt_next: Arc::new(Mutex::new(None)),
            prebuilt_hits: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            prebuild_tx: None,
            background: None,
            announced: Arc::new(Mutex::new(None)),
        }
    }

    /// Runs proposals, verifications, certifications and block fetches as their own tasks.
    ///
    /// Consensus calls the automaton from the loop that also sends votes and handles timeouts,
    /// so a call must return at once and answer through its channel. Without this, calls finish
    /// their work before they return, which only tests without a running engine rely on.
    pub(super) fn with_background(mut self, context: impl Spawner + Clock) -> Self {
        self.background = Some(admission::Background::new(context));
        self
    }

    pub(super) fn with_prebuild_worker(mut self, context: impl Spawner) -> Self {
        // A busy worker can skip a speculative opportunity. Voting never waits
        // for preparation of the next proposal or for its storage reply.
        let (tx, mut rx) = futures::channel::mpsc::channel(1);
        let worker = self.clone();
        context.spawn(move |_| async move {
            while let Some((epoch, view, parent)) = rx.next().await {
                worker
                    .prebuild_next_leader_proposal(epoch, view, parent)
                    .await;
            }
        });
        self.prebuild_tx = Some(Arc::new(Mutex::new(tx)));
        self
    }

    /// Asks the prebuild worker for a proposal on top of `parent`, unless it is busy.
    fn schedule_prebuild(&self, epoch: Epoch, parent_view: View, parent: Sha256Digest) {
        if let Some(worker) = &self.prebuild_tx {
            let request = (epoch.get(), parent_view.get(), parent);
            let _ = worker.lock().unwrap().try_send(request);
        }
    }

    /// Number of cached proposals reused by `Automaton::propose`.
    pub fn prebuilt_proposal_hits(&self) -> u64 {
        self.prebuilt_hits
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Signed networks pace proposals with an async clock (`2,000 ms` idle, `250 ms` when
    /// mempool / threshold / gateway work is queued), and all live networks damp run-ahead skew.
    /// Replay remains deterministic and needs no wall-clock reads.
    pub fn with_slot_timer<C: Clock + Send + Sync + 'static>(mut self, clock: C) -> Self {
        self.slot_timer = Some(Arc::new(move |ms| {
            Box::pin(clock.sleep_until(std::time::UNIX_EPOCH + Duration::from_millis(ms)))
        }));
        self
    }

    /// Configures this validator as a mixed-cluster archive observer (used in large heterogeneous
    /// simulations where only a subset of simulated nodes attach disk storage): finalized blocks
    /// and incremental [`StateDelta`]s still commit across all four [`StorageEngine`] pillars,
    /// while consensus headers remain compatible with diskless simulation peers.
    pub fn with_observer_only_archive(mut self) -> Self {
        self.use_storage_commitments = false;
        self.state
            .lock()
            .unwrap()
            .set_require_external_commitments(false);
        self
    }

    pub(super) fn send_backfill(&self, recipients: Recipients<MlDsa65PublicKey>, msg: &BackfillMessage) {
        if let Ok(bytes) = cbor2::to_canonical_vec(msg) {
            if bytes.len() <= MAX_BACKFILL_MSG_BYTES {
                let mut sender = self.backfill_sender.lock().unwrap();
                let _ = sender.send(recipients, IoBuf::from(bytes), true);
            }
        }
    }

    /// Broadcasts a `CompactProposal` (`~1.35 KB` for 1,000 txs) whenever `CH_MEMPOOL_BATCH` is
    /// active, after the few micro-batches that peers cannot have yet. Broadcasts the whole block
    /// only if a transaction is too large for a micro-batch.
    fn announce_proposal_or_block(&self, block: SimplexBlock) {
        let compact_opt = {
            let bs_arc = self.state.lock().unwrap().batch_store.clone();
            let mut bs = bs_arc.lock().unwrap();
            CompactProposal::with_leftovers(&block, &mut bs).map(|(proposal, leftovers)| {
                if let Some(outbox) = &bs.outbox {
                    for batch in leftovers {
                        let msg = MicroBatchWireMessage::AnnounceMicroBatch {
                            batch,
                            proposal_view: Some(block.view),
                        };
                        let _ = outbox.unbounded_send((Recipients::All, msg));
                    }
                }
                proposal
            })
        };
        if let Some(proposal) = compact_opt {
            self.send_backfill(
                Recipients::All,
                &BackfillMessage::AnnounceCompactProposal { proposal },
            );
        } else {
            self.send_backfill(Recipients::All, &BackfillMessage::AnnounceBlock { block });
        }
    }

    /// Speculatively pre-builds this validator's `view + 1` proposal during the `100–250 ms`
    /// Notarize vote-aggregation RTT window whenever [`BeaconShuffledElector`] schedules us as the
    /// next leader (`RFC-004` §6.3).
    pub async fn prebuild_next_leader_proposal(
        &self,
        parent_epoch: u64,
        parent_view: u64,
        parent_digest: Sha256Digest,
    ) -> bool {
        let next_view = parent_view.saturating_add(1);
        let setup = {
            let mut st = self.state.lock().unwrap();
            let Some(my_pk) = st.is_local_round_robin_leader(parent_epoch, next_view) else {
                return false;
            };
            let Some(&parent_meta) = st.snapshots.get(&parent_digest) else {
                return false;
            };
            let revisions = (
                st.threshold_revision,
                st.mempool_revision,
                st.emergency_mempool_revision,
                st.order_revision,
                st.beacon_op_revision,
            );
            let has_pending_work = st.has_pending_work();
            let expected_pace_ms = if self.pace_proposals {
                if has_pending_work {
                    MIN_BURST_PACE_MS
                } else {
                    TARGET_SIMPLEX_PACE_MS.min(1_500)
                }
            } else {
                0
            };
            let elapsed = st
                .parent_received_instant
                .get(&parent_digest)
                .map_or(0, |t| t.elapsed().as_millis() as u64);
            let predicted_ts_ms = match &st.wall_clock_ms {
                Some(clock) => clock()
                    .saturating_add(expected_pace_ms.saturating_sub(elapsed))
                    .max(parent_meta.last_block_timestamp_ms.saturating_add(MIN_BLOCK_TIMESTAMP_STEP_MS)),
                None => parent_meta.last_block_timestamp_ms.saturating_add(SLOT_MS),
            };
            let next_ctx = SimplexContext {
                round: Round::new(Epoch::new(parent_epoch), View::new(next_view)),
                leader: my_pk,
                parent: (View::new(parent_view), parent_digest),
            };
            let prefetch_inputs =
                st.snapshot_proposal_prefetch_inputs(&next_ctx, Some(predicted_ts_ms));
            Some((next_ctx, predicted_ts_ms, revisions, prefetch_inputs))
        };
        let Some((
            next_ctx,
            predicted_ts_ms,
            (
                threshold_revision,
                mempool_revision,
                emergency_mempool_revision,
                order_revision,
                beacon_op_revision,
            ),
            prefetch_inputs,
        )) = setup
        else {
            return false;
        };
        let prefetched = if let Some((prop_acct, next_ts, cand_txs, cand_orders)) = prefetch_inputs {
            self.build_paged_block_prefetch(
                next_ctx.parent.1,
                prop_acct,
                next_ts,
                &cand_txs,
                &cand_orders,
                &[],
            )
            .await
        } else {
            None
        };
        let Some(mut pending) = ({
            let mut st = self.state.lock().unwrap();
            st.prepare_proposal_with_timestamp_and_prefetch(
                &next_ctx,
                Some(predicted_ts_ms),
                false,
                prefetched.as_ref(),
            )
        }) else {
            return false;
        };
        let cleanup = std::mem::take(&mut pending.cleanup);
        let Ok(opt_spec) = self
            .speculative_prepare_on_store(
                digest_bytes(&pending.parent_digest),
                pending.prepared.height(),
                pending.prepared.state_delta().clone(),
            )
            .await
        else {
            return false;
        };
        let prep_token = opt_spec.map(|(tok, _)| tok);
        let external_commitments = opt_spec.map(|(_, c)| c);
        let finished = {
            let mut st = self.state.lock().unwrap();
            st.finish_proposal(&next_ctx, pending, external_commitments)
        };
        let Some((digest, block, header_hash)) = finished else {
            if let Some(tok) = prep_token {
                self.speculative_discard_on_store(tok);
            }
            return false;
        };
        let prev = self
            .prebuilt_next
            .lock()
            .unwrap()
            .replace(PrebuiltNextProposal {
                epoch: parent_epoch,
                view: next_view,
                parent_view,
                parent_digest,
                predicted_ts_ms,
                threshold_revision,
                mempool_revision,
                emergency_mempool_revision,
                order_revision,
                beacon_op_revision,
                cleanup,
                prep_token,
                digest,
                block,
                header_hash,
            });
        if let Some(old) = prev {
            if let Some(old_tok) = old.prep_token {
                self.speculative_discard_on_store(old_tok);
            }
        }
        true
    }

    pub(super) fn push_commits(&self, _committed: Vec<(FinalizedSimplexEntry, StateDelta)>) {
        // `ConsensusState::try_commit_finalization_inner` already enqueued `ArchiveRequest::Commit`
        // onto `self.archive_sender` strictly before publishing the new `auth_snapshot` height.
    }

    pub(super) fn push_landmarks(&self, landmarks: Vec<L1LandmarkRecord>) {
        if let Some(ref tx) = self.archive {
            for lm in landmarks {
                let _ = tx.unbounded_send(ArchiveRequest::PersistLandmark(Box::new(lm)));
            }
        }
    }

    pub(crate) async fn speculative_prepare_on_store(
        &self,
        parent_digest: [u8; 32],
        height: u64,
        delta: StateDelta,
    ) -> Result<Option<(u64, ExternalBlockCommitments)>, String> {
        if !self.use_storage_commitments {
            return Ok(None);
        }
        let Some(ref archive_tx) = self.archive else {
            return Ok(None);
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        archive_tx
            .unbounded_send(ArchiveRequest::SpeculativePrepare {
                parent_digest,
                height,
                delta: Box::new(delta),
                reply: reply_tx,
            })
            .map_err(|_| format!("{STORAGE_ERROR}stopped"))?;
        reply_rx
            .await
            .map_err(|_| format!("{STORAGE_ERROR}stopped"))?
            .map(Some)
            .map_err(|e| format!("{STORAGE_ERROR}{e}"))
    }

    pub(super) fn speculative_register_on_store(
        &self,
        prep_token: u64,
        simplex_digest: [u8; 32],
        header_hash: [u8; 32],
        height: u64,
        encoded_block: Option<Vec<u8>>,
    ) {
        if self.use_storage_commitments {
            if let Some(ref archive_tx) = self.archive {
                let _ = archive_tx.unbounded_send(ArchiveRequest::SpeculativeRegister {
                    prep_token,
                    simplex_digest,
                    header_hash,
                    height,
                    encoded_block,
                });
            }
        }
    }

    /// Waits until every block registered so far is on disk. No vote may leave before that:
    /// after a restart consensus builds on certified blocks and expects their voters to have them.
    async fn sync_registered_blocks(&self) -> bool {
        let Some(archive_tx) = self
            .archive
            .as_ref()
            .filter(|_| self.use_storage_commitments)
        else {
            return true;
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        if archive_tx
            .unbounded_send(ArchiveRequest::SyncPendingBlocks(reply_tx))
            .is_err()
        {
            return false;
        }
        match reply_rx.await {
            Ok(Ok(())) => true,
            Ok(Err(e)) => {
                eprintln!("[rta-validator] vote withheld: {e}");
                false
            }
            Err(_) => false,
        }
    }

    /// Announces our own proposal and hands it to consensus once it is on disk. Peers get the
    /// block while we wait for the disk, so `Relay::broadcast` does not send it again.
    async fn submit_proposal(
        &self,
        prep_token: Option<u64>,
        digest: Sha256Digest,
        header_hash: [u8; 32],
        block: SimplexBlock,
        proposed: oneshot::Sender<Sha256Digest>,
    ) {
        if let Some(token) = prep_token {
            let Ok(encoded_block) = cbor2::to_canonical_vec(&block) else {
                return;
            };
            self.speculative_register_on_store(
                token,
                digest_bytes(&digest),
                header_hash,
                block.height,
                Some(encoded_block),
            );
        }
        *self.announced.lock().unwrap() = Some(digest);
        self.announce_proposal_or_block(block);
        if self.sync_registered_blocks().await {
            proposed.send_lossy(digest);
        }
    }

    /// Releases positive verification replies from announcements and hot backfill.
    pub(super) async fn release_approvals(&self) {
        let approvals = std::mem::take(&mut self.state.lock().unwrap().unsynced_approvals);
        if approvals.is_empty() || !self.sync_registered_blocks().await {
            return;
        }
        for tx in approvals {
            tx.send_lossy(true);
        }
    }

    /// Loads the blocks this validator had verified before it stopped, parents first. Must finish
    /// before the consensus engine starts, which proposes and votes on top of them.
    pub async fn restore_pending_blocks(&self, blocks: Vec<SimplexBlock>) {
        for block in blocks {
            // Expected for a fork that the committed chain has left behind.
            if let Err(e) = self.preverify_block_with_storage(&block).await {
                eprintln!(
                    "[rta-validator] dropped stored block #{} of view {}: {e}",
                    block.height, block.view
                );
            }
        }
    }

    fn speculative_discard_on_store(&self, prep_token: u64) {
        if self.use_storage_commitments {
            if let Some(ref archive_tx) = self.archive {
                let _ = archive_tx.unbounded_send(ArchiveRequest::SpeculativeDiscard(prep_token));
            }
        }
    }

    /// Verifies `block` against speculative `StorageEngine` commitments (when storage is
    /// attached) and registers its `MerkleizedBatch` so `Reporter::report` commits with zero re-hashing.
    pub(crate) async fn preverify_block_with_storage(
        &self,
        block: &SimplexBlock,
    ) -> Result<Sha256Digest, String> {
        self.preverify_block_with_storage_inner(block, false, false)
            .await
    }

    pub(super) async fn preverify_block_with_storage_mode(
        &self,
        block: &SimplexBlock,
        witness_free_replay: bool,
    ) -> Result<Sha256Digest, String> {
        self.preverify_block_with_storage_inner(block, witness_free_replay, false)
            .await
    }

    /// Lock-free async 2-round QMDB batch prefetch for paged mode (`Task 5.2`).
    pub(crate) async fn build_paged_block_prefetch(
        &self,
        parent_digest: Sha256Digest,
        proposer_account: AccountId,
        timestamp_unix_ms: u64,
        candidate_txs: &[SignedPasskeyTx],
        candidate_orders: &[rta_core::threshold::GatewayOrder],
        extra_sys_ops: &[SystemOp],
    ) -> Option<rta_core::chain_kernel::paged_cache::BlockPrefetchContext> {
        use rta_core::chain_kernel::paged_cache::{
            collect_block_prefetch_round2, collect_recovery_execution_round2_keys,
            BlockPrefetchContext,
        };
        use rta_core::mtc_plants::PrefetchedBacking;
        use rta_core::state_delta::{decode_state_db_entry, DecodedStateEntry};

        let archive_tx = self.archive.as_ref()?;
        let (
            tip_height_at_plan,
            mut plan,
            mut acct_map,
            mut app_map,
            mut stake_map,
            mut beacon_map,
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
        ) = {
            let mut st = self.state.lock().unwrap();
            st.plan_paged_prefetch_round1(
                parent_digest,
                proposer_account,
                timestamp_unix_ms,
                candidate_txs,
                candidate_orders,
                extra_sys_ops,
            )?
        };

        let mut cold_fetched_accts = Vec::new();
        let mut cold_fetched_apps = Vec::new();
        let mut cold_fetched_stakes = Vec::new();
        let mut cold_fetched_beacons = Vec::new();
        let mut r1_fetch_keys = Vec::with_capacity(
            missing_accts.len()
                + missing_apps.len()
                + missing_stakes.len()
                + missing_beacons.len(),
        );
        r1_fetch_keys.extend(missing_accts.iter().map(|(_, k)| *k));
        r1_fetch_keys.extend_from_slice(&missing_apps);
        r1_fetch_keys.extend(missing_stakes.iter().map(|(_, k)| *k));
        r1_fetch_keys.extend_from_slice(&missing_beacons);
        if !r1_fetch_keys.is_empty() {
            let fetched = query_archive(Some(archive_tx), |tx| {
                ArchiveRequest::PrefetchRawStates(r1_fetch_keys, tx)
            })
            .await?;
            let (acct_part, rest) = fetched.split_at(missing_accts.len());
            let (app_part, rest) = rest.split_at(missing_apps.len());
            let (stake_part, beacon_part) = rest.split_at(missing_stakes.len());
            for ((aid, k), (_, raw_opt)) in missing_accts.iter().zip(acct_part) {
                let decoded = match raw_opt {
                    Some(raw) => match decode_state_db_entry(k, raw).ok()? {
                        DecodedStateEntry::Account(a) => Some(a),
                        _ => None,
                    },
                    None => None,
                };
                cold_fetched_accts.push((*aid, decoded.clone()));
                acct_map.insert(*aid, decoded);
            }
            for (k, raw_opt) in app_part {
                let decoded = match raw_opt {
                    Some(raw) => match decode_state_db_entry(k, raw).ok()? {
                        DecodedStateEntry::App(v) => Some(v),
                        _ => None,
                    },
                    None => None,
                };
                cold_fetched_apps.push((*k, decoded.clone()));
                app_map.insert(*k, decoded);
            }
            for ((sk, _), (_, raw_opt)) in missing_stakes.iter().zip(stake_part) {
                let decoded = match raw_opt {
                    Some(raw) => match decode_state_db_entry(&sk.state_key(), raw).ok()? {
                        DecodedStateEntry::Stake(r) => Some(r),
                        _ => None,
                    },
                    None => None,
                };
                cold_fetched_stakes.push((*sk, decoded.clone()));
                stake_map.insert(*sk, decoded);
            }
            for (bk, raw_opt) in beacon_part {
                let decoded = match raw_opt {
                    Some(raw) => match decode_state_db_entry(bk, raw).ok()? {
                        DecodedStateEntry::BeaconEntry(e) => Some(e),
                        _ => None,
                    },
                    None => None,
                };
                cold_fetched_beacons.push((*bk, decoded.clone()));
                beacon_map.insert(*bk, decoded);
            }
        }

        // Up to 2 indirect discovery rounds for governance member tables / proposal target rows / Q2 guards / recovery targets.
        for _ in 0..2 {
            let (mut extra_apps, mut raw_extra_accts) = collect_block_prefetch_round2(
                app_map
                    .iter()
                    .filter_map(|(k, opt)| opt.as_ref().map(|v| (k, v))),
                candidate_txs,
                candidate_orders,
                &plan.app_keys,
            );
            let (rec_apps, rec_accts) = collect_recovery_execution_round2_keys(
                acct_map
                    .iter()
                    .filter_map(|(id, opt)| opt.as_ref().map(|a| (id, a))),
                candidate_txs,
                &plan.app_keys,
                &plan.account_ids,
            );
            extra_apps.extend(rec_apps);
            raw_extra_accts.extend(rec_accts);
            let extra_accts: BTreeSet<AccountId> = raw_extra_accts
                .into_iter()
                .filter(|id| !plan.account_ids.contains(id))
                .collect();
            if extra_apps.is_empty() && extra_accts.is_empty() {
                break;
            }
            for &ek in &extra_apps {
                plan.app_keys.insert(ek);
            }
            for &aid in &extra_accts {
                plan.account_ids.insert(aid);
            }
            let (hits, misses, acct_hits, acct_misses) = {
                let mut st = self.state.lock().unwrap();
                st.resolve_paged_prefetch_round2_keys(parent_digest, &extra_apps, &extra_accts)?
            };
            app_map.extend(hits);
            acct_map.extend(acct_hits);
            if !misses.is_empty() || !acct_misses.is_empty() {
                let mut r2_keys = Vec::with_capacity(misses.len() + acct_misses.len());
                r2_keys.extend_from_slice(&misses);
                r2_keys.extend(acct_misses.iter().map(|(_, k)| *k));
                let fetched = query_archive(Some(archive_tx), |tx| {
                    ArchiveRequest::PrefetchRawStates(r2_keys, tx)
                })
                .await?;
                let (app_r2, acct_r2) = fetched.split_at(misses.len());
                for (k, raw_opt) in app_r2 {
                    let decoded = match raw_opt {
                        Some(raw) => match decode_state_db_entry(k, raw).ok()? {
                            DecodedStateEntry::App(v) => Some(v),
                            _ => None,
                        },
                        None => None,
                    };
                    cold_fetched_apps.push((*k, decoded.clone()));
                    app_map.insert(*k, decoded);
                }
                for ((aid, k), (_, raw_opt)) in acct_misses.iter().zip(acct_r2) {
                    let decoded = match raw_opt {
                        Some(raw) => match decode_state_db_entry(k, raw).ok()? {
                            DecodedStateEntry::Account(a) => Some(a),
                            _ => None,
                        },
                        None => None,
                    };
                    cold_fetched_accts.push((*aid, decoded.clone()));
                    acct_map.insert(*aid, decoded);
                }
            }
        }

        if !cold_fetched_accts.is_empty()
            || !cold_fetched_apps.is_empty()
            || !cold_fetched_stakes.is_empty()
            || !cold_fetched_beacons.is_empty()
        {
            let mut st = self.state.lock().unwrap();
            st.warm_paged_cache_from_prefetched(
                tip_height_at_plan,
                &cold_fetched_accts,
                &cold_fetched_apps,
                &cold_fetched_stakes,
                &cold_fetched_beacons,
            );
        }

        Some(BlockPrefetchContext {
            accounts: PrefetchedBacking::new(acct_map, tot_accts, strict, panic_miss),
            apps: PrefetchedBacking::new(app_map, tot_apps, strict, panic_miss),
            stake: PrefetchedBacking::new(stake_map, tot_stakes, strict, panic_miss),
            beacon: PrefetchedBacking::new_explicit_paged_audit(
                beacon_map,
                tot_beacons,
                strict,
                panic_miss,
            ),
            expired_checkpoints: plan.expired_checkpoints,
        })
    }

    pub(super) async fn preverify_block_with_storage_inner(
        &self,
        block: &SimplexBlock,
        witness_free_replay: bool,
        subtrees_preverified: bool,
    ) -> Result<Sha256Digest, String> {
        if !self.use_storage_commitments || self.archive.is_none() {
            let ok_bytes = !subtrees_preverified
                || cbor2::serialized_size(block)
                    .is_ok_and(|sz| sz <= (MAX_BACKFILL_MSG_BYTES - 256 * 1024) as u64);
            if !ok_bytes {
                return Err("oversized Simplex proposal".into());
            }
            return self.state.lock().unwrap().verify_standalone_block_inner(
                block,
                witness_free_replay,
                subtrees_preverified,
            );
        }
        if subtrees_preverified
            && cbor2::serialized_size(block)
                .map_err(|e| e.to_string())?
                > (MAX_BACKFILL_MSG_BYTES - 256 * 1024) as u64
        {
            return Err("oversized Simplex proposal".into());
        }
        let is_paged = self.state.lock().unwrap().canonical_chain.is_paged_mode();
        let prefetched = if is_paged {
            let (sys_ops, txs) = if witness_free_replay {
                (
                    block.reconstruct_witness_free_system_ops()?,
                    block.reconstruct_witness_free_txs()?,
                )
            } else {
                (block.reconstruct_system_ops()?, block.reconstruct_txs()?)
            };
            let orders: Vec<_> = sys_ops
                .iter()
                .filter_map(|op| match op {
                    SystemOp::EnqueueGatewayOrder { order } => Some(order.clone()),
                    _ => None,
                })
                .collect();
            self.build_paged_block_prefetch(
                Sha256Digest::from(*block.parent_digest),
                block.proposer_account,
                block.timestamp_unix_ms,
                &txs,
                &orders,
                &sys_ops,
            )
            .await
        } else {
            None
        };
        let prep_opt = {
            let mut st = self.state.lock().unwrap();
            st.prepare_standalone_verification_with_prefetch(
                block,
                false,
                witness_free_replay,
                subtrees_preverified,
                prefetched.as_ref(),
            )?
        };
        let Some(prepared) = prep_opt else {
            return Ok(block.digest());
        };
        // Witness-free blocks come from finalized history and are committed right away.
        let encoded_block = if witness_free_replay {
            None
        } else {
            Some(cbor2::to_canonical_vec(block).map_err(|e| e.to_string())?)
        };
        let delta_clone = prepared.state_delta().clone();
        let Some((prep_token, commitments)) = self
            .speculative_prepare_on_store(*block.parent_digest, block.height, delta_clone)
            .await
            .inspect_err(|_| {
                // Storage failure cancels the pending votes without returning a refusal.
                self.state
                    .lock()
                    .unwrap()
                    .take_requests_for(block.digest(), block);
            })?
        else {
            return Err("storage commitments enabled but speculative prepare returned None".into());
        };
        let mut st = self.state.lock().unwrap();
        if st.verified_blocks.contains_key(&block.digest()) {
            // Another task verified and registered the same block in the meantime.
            self.speculative_discard_on_store(prep_token);
            return Ok(block.digest());
        }
        match st.finish_standalone_verification(block, prepared, Some(commitments)) {
            Ok(digest) => {
                // Registered while holding `state`, so nobody can see the block as verified and
                // vote for it before the storage task has it queued.
                self.speculative_register_on_store(
                    prep_token,
                    digest_bytes(&digest),
                    *block.expected_header_hash,
                    block.height,
                    encoded_block,
                );
                Ok(digest)
            }
            Err(e) => {
                self.speculative_discard_on_store(prep_token);
                Err(e)
            }
        }
    }

    /// Pre-verifies any buffered `received_raw` descendants rooted at `parent_digest` using real
    /// `StorageEngine` commitments so subsequent synchronous `cascade` never falls back to
    /// standalone commitments.
    pub(super) async fn preverify_ready_children_of(&self, parent_digest: Sha256Digest) {
        if !self.use_storage_commitments || self.archive.is_none() {
            return;
        }
        let initial_children: Vec<SimplexBlock> = {
            let st = self.state.lock().unwrap();
            st.received_raw
                .iter()
                .filter(|(cd, b)| {
                    !st.verified_blocks.contains_key(*cd)
                        && Sha256Digest::from(*b.parent_digest) == parent_digest
                })
                .map(|(_, b)| b.clone())
                .collect()
        };
        for child in initial_children {
            self.preverify_ready_chain(&child).await;
        }
    }

    /// Pre-verifies any buffered `received_raw` chain starting at `seed` whose parent snapshot is
    /// already known, populating `verified_blocks` with real `StorageEngine` commitments before
    /// synchronous `cascade` / `retry_deferred_finalizations` run.
    pub(super) async fn preverify_ready_chain(&self, seed: &SimplexBlock) {
        self.preverify_ready_chain_with_envelope(seed, false).await;
    }

    pub(super) async fn preverify_ready_chain_with_envelope(
        &self,
        seed: &SimplexBlock,
        seed_subtrees_preverified: bool,
    ) {
        if !self.use_storage_commitments || self.archive.is_none() {
            if seed_subtrees_preverified {
                let mut st = self.state.lock().unwrap();
                if st
                    .snapshots
                    .contains_key(&Sha256Digest::from(*seed.parent_digest))
                {
                    let _ = st.verify_standalone_block_inner(seed, false, true);
                }
            }
            return;
        }
        let mut queue: VecDeque<(SimplexBlock, bool)> =
            VecDeque::from([(seed.clone(), seed_subtrees_preverified)]);
        while let Some((blk, trusted_subtrees)) = queue.pop_front() {
            let parent_known = {
                let st = self.state.lock().unwrap();
                let d = blk.digest();
                if st.verified_blocks.contains_key(&d) {
                    true
                } else {
                    st.snapshots
                        .contains_key(&Sha256Digest::from(*blk.parent_digest))
                }
            };
            if !parent_known {
                continue;
            }
            if let Ok(verified_d) = self
                .preverify_block_with_storage_inner(&blk, false, trusted_subtrees)
                .await
            {
                let children: Vec<(SimplexBlock, bool)> = {
                    let st = self.state.lock().unwrap();
                    st.received_raw
                        .iter()
                        .filter(|(cd, b)| {
                            !st.verified_blocks.contains_key(*cd)
                                && Sha256Digest::from(*b.parent_digest) == verified_d
                        })
                        .map(|(_, b)| (b.clone(), false))
                        .collect()
                };
                queue.extend(children);
            }
        }
    }

    pub(super) fn run_network_actions(
        &self,
        peer: &MlDsa65PublicKey,
        request_blocks: Vec<Sha256Digest>,
        request_finalized: Option<(u64, Vec<MlDsa65PublicKey>)>,
    ) {
        for d in request_blocks {
            self.fetch_block(d, Some(peer.clone()), Duration::ZERO);
        }
        if let Some((from_height, targets)) = request_finalized {
            if !targets.is_empty() {
                self.send_backfill(
                    Recipients::Some(targets),
                    &BackfillMessage::RequestFinalized { from_height },
                );
            }
        }
    }

    pub fn retry_missing_backfills(&self) {
        let missing: Vec<Sha256Digest> = {
            let st = self.state.lock().unwrap();
            let mut set = BTreeSet::new();
            for (_, _, d, _) in &st.deferred_finalizations {
                if !st.verified_blocks.contains_key(d) {
                    set.insert(*d);
                }
            }
            for d in st.waiting_on_parent.keys() {
                if !st.snapshots.contains_key(d) {
                    set.insert(*d);
                }
            }
            for d in st.pending_certifies.keys() {
                if !st.verified_blocks.contains_key(d) {
                    set.insert(*d);
                }
            }
            for d in st.waiting_certifies_on_parent.keys() {
                if !st.snapshots.contains_key(d) {
                    set.insert(*d);
                }
            }
            set.into_iter().collect()
        };
        for d in missing {
            self.send_backfill(
                Recipients::All,
                &BackfillMessage::RequestBlock {
                    digest: ByteArray::new(digest_bytes(&d)),
                },
            );
        }
    }
}

impl<S: P2pSender<Name = MlDsa65PublicKey>> Automaton for SimplexAutomaton<S> {
    type Context = SimplexContext<Sha256Digest, MlDsa65PublicKey>;
    type Digest = Sha256Digest;

    async fn propose(&mut self, context: Self::Context) -> oneshot::Receiver<Self::Digest> {
        let (tx, rx) = oneshot::channel();
        let this = self.clone();
        self.run(async move { this.propose_for(context, tx).await })
            .await;
        rx
    }

    async fn verify(
        &mut self,
        context: Self::Context,
        payload: Self::Digest,
    ) -> oneshot::Receiver<bool> {
        let (tx, rx) = oneshot::channel();
        let this = self.clone();
        self.run(async move { this.verify_for(context, payload, tx).await })
            .await;
        rx
    }
}

impl<S: P2pSender<Name = MlDsa65PublicKey>> SimplexAutomaton<S> {
    /// Runs `work` as its own task when [`Self::with_background`] is set, or to completion.
    async fn run(&self, work: impl Future<Output = ()> + Send + 'static) {
        match &self.background {
            Some(background) => background.spawn(work),
            None => work.await,
        }
    }

    async fn propose_for(
        &self,
        context: SimplexContext<Sha256Digest, MlDsa65PublicKey>,
        tx: oneshot::Sender<Sha256Digest>,
    ) {
        if let Some(timer) = &self.slot_timer {
            // `R2-TB-07`: Anchor proposal pacing to LOCAL monotonic receipt time of the parent
            // block (capped strictly below `leader_timeout / 2`, <= 1,500 ms idle / <= 250 ms
            // burst) so a Byzantine leader pushing `parent_ts` forward by up to +5 s cannot stall
            // the next honest leader into view-change timeouts!
            let mut wake_on_work = None;
            let next = {
                let mut st = self.state.lock().unwrap();
                let now = st
                    .wall_clock_ms
                    .as_ref()
                    .map(|c| c())
                    .unwrap_or_else(rta_core::clock::monotonic_unix_now_ms);
                let elapsed_since_parent_ms = st
                    .parent_received_instant
                    .get(&context.parent.1)
                    .map(|t| t.elapsed().as_millis() as u64)
                    .unwrap_or(TARGET_SIMPLEX_PACE_MS);
                if self.pace_proposals {
                    let has_pending_work = st.has_pending_work();
                    if !has_pending_work
                        && elapsed_since_parent_ms < TARGET_SIMPLEX_PACE_MS.min(1_500)
                    {
                        let (wake, rx) = futures::channel::oneshot::channel();
                        st.idle_wakeup = Some(wake);
                        wake_on_work = Some((
                            rx,
                            now.saturating_add(
                                MIN_BURST_PACE_MS.saturating_sub(elapsed_since_parent_ms),
                            ),
                        ));
                    }
                    let pace = if has_pending_work {
                        MIN_BURST_PACE_MS
                    } else {
                        TARGET_SIMPLEX_PACE_MS.min(1_500)
                    };
                    let remaining = pace.saturating_sub(elapsed_since_parent_ms);
                    (remaining > 0).then(|| now.saturating_add(remaining))
                } else {
                    let parent_ts = st
                        .snapshots
                        .get(&context.parent.1)
                        .map(|s| s.last_block_timestamp_ms);
                    if let Some(ts) = parent_ts {
                        let half_skew = MAX_FUTURE_CLOCK_SKEW_MS / 2;
                        if ts.saturating_add(MIN_BLOCK_TIMESTAMP_STEP_MS)
                            > now.saturating_add(half_skew)
                        {
                            // Bound unpaced dev wait to <= 250 ms so 600 ms leader_timeout is never tripped.
                            Some(now.saturating_add(MIN_BURST_PACE_MS))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
            };
            if let Some(ms) = next {
                if let Some((wake, burst_at)) = wake_on_work {
                    if let futures::future::Either::Right((Ok(()), _)) =
                        futures::future::select(timer(ms), wake).await
                    {
                        self.schedule_prebuild(
                            context.round.epoch(),
                            context.parent.0,
                            context.parent.1,
                        );
                        timer(burst_at).await;
                    }
                } else {
                    timer(ms).await;
                }
            }
        }
        if tx.is_closed() {
            // Consensus left this view while we were pacing.
            return;
        }
        // Check `PrebuiltNextProposal` zero-latency reuse gate (`RFC-004` §6.3):
        let prebuilt = self.prebuilt_next.lock().unwrap().take();
        if let Some(mut pre) = prebuilt {
            let reuse_ok = {
                let mut st = self.state.lock().unwrap();
                let ts_ok = st
                    .wall_clock_ms
                    .as_ref()
                    .is_none_or(|clock| pre.predicted_ts_ms <= clock().saturating_add(500));
                let pre_tx_count = pre.block.canonical_txs.len();
                let mempool_ok = st.mempool_revision == pre.mempool_revision
                    || (pre_tx_count > 0
                        && st.emergency_mempool_revision == pre.emergency_mempool_revision
                        && (pre_tx_count >= MAX_MICRO_BATCH_TXS
                            || st.mempool.len().saturating_sub(pre_tx_count)
                                < MAX_MICRO_BATCH_TXS));
                let ok = pre.epoch == context.round.epoch().get()
                    && pre.view == context.round.view().get()
                    && pre.parent_view == context.parent.0.get()
                    && pre.parent_digest == context.parent.1
                    && ts_ok
                    && st.threshold_revision == pre.threshold_revision
                    && mempool_ok
                    && st.order_revision == pre.order_revision
                    && st.beacon_op_revision == pre.beacon_op_revision;
                if ok {
                    st.apply_proposal_pool_cleanup(std::mem::take(&mut pre.cleanup));
                }
                ok
            };
            if reuse_ok {
                self.prebuilt_hits
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.submit_proposal(pre.prep_token, pre.digest, pre.header_hash, pre.block, tx)
                    .await;
                return;
            } else if let Some(tok) = pre.prep_token {
                self.speculative_discard_on_store(tok);
            }
        }
        let prefetch_inputs = {
            let mut st = self.state.lock().unwrap();
            st.snapshot_proposal_prefetch_inputs(&context, None)
        };
        let prefetched = if let Some((prop_acct, next_ts, cand_txs, cand_orders)) = prefetch_inputs {
            self.build_paged_block_prefetch(
                context.parent.1,
                prop_acct,
                next_ts,
                &cand_txs,
                &cand_orders,
                &[],
            )
            .await
        } else {
            None
        };
        let pending = {
            let mut st = self.state.lock().unwrap();
            st.prepare_proposal_with_timestamp_and_prefetch(&context, None, true, prefetched.as_ref())
        };
        if let Some(pending) = pending {
            let spec = self
                .speculative_prepare_on_store(
                    digest_bytes(&pending.parent_digest),
                    pending.prepared.height(),
                    pending.prepared.state_delta().clone(),
                )
                .await;
            if let Ok(opt_spec) = spec {
                let external_commitments = opt_spec.map(|(_, c)| c);
                let finished = {
                    let mut st = self.state.lock().unwrap();
                    st.finish_proposal(&context, pending, external_commitments)
                };
                if let Some((digest, block, header_hash)) = finished {
                    let prep_token = opt_spec.map(|(token, _)| token);
                    self.submit_proposal(prep_token, digest, header_hash, block, tx)
                        .await;
                } else if let Some((prep_token, _)) = opt_spec {
                    self.speculative_discard_on_store(prep_token);
                }
            }
        }
    }

    async fn verify_for(
        &self,
        context: SimplexContext<Sha256Digest, MlDsa65PublicKey>,
        payload: Sha256Digest,
        tx: oneshot::Sender<bool>,
    ) {
        // One lock for the lookup and the wait: a block that arrived in between would find
        // nobody waiting for it.
        let raw = {
            let mut st = self.state.lock().unwrap();
            st.enter_view(context.round.epoch().get(), context.round.view().get());
            let known = st.get_known_block(&payload);
            match known {
                Some(raw) if st.snapshots.contains_key(&context.parent.1) => Some((raw, tx)),
                Some(raw) if Sha256Digest::from(*raw.parent_digest) != context.parent.1 => {
                    tx.send_lossy(false);
                    return;
                }
                Some(_) => {
                    st.waiting_on_parent
                        .entry(context.parent.1)
                        .or_default()
                        .push((payload, (context.clone(), tx)));
                    None
                }
                None => {
                    st.pending_verifies
                        .entry(payload)
                        .or_default()
                        .push((context.clone(), tx));
                    None
                }
            }
        };
        let Some((raw, tx)) = raw else {
            let parent_leader = {
                let st = self.state.lock().unwrap();
                st.leader_of(context.round.epoch().get(), context.parent.0.get())
            };
            self.fetch_block(context.parent.1, parent_leader, admission::BLOCK_FETCH_GRACE);
            self.fetch_block(payload, Some(context.leader), admission::BLOCK_FETCH_GRACE);
            return;
        };
        // `R2-TB-07` & RFC §2.1: If a live proposal timestamp is moderately ahead
        // (`+SKEW < ts - now <= 2*SKEW`), asynchronously suspend until it enters `+SKEW`
        // instead of immediately rejecting an honest leader with small NTP drift.
        if let Some(timer) = &self.slot_timer {
            let suspend_until = {
                let st = self.state.lock().unwrap();
                st.wall_clock_ms.as_ref().and_then(|clock| {
                    let now = clock();
                    let max_now = now.saturating_add(MAX_FUTURE_CLOCK_SKEW_MS);
                    let max_suspend = now.saturating_add(MAX_FUTURE_CLOCK_SKEW_MS * 2);
                    if raw.timestamp_unix_ms > max_now && raw.timestamp_unix_ms <= max_suspend {
                        Some(raw.timestamp_unix_ms.saturating_sub(MAX_FUTURE_CLOCK_SKEW_MS))
                    } else {
                        None
                    }
                })
            };
            if let Some(target_ms) = suspend_until {
                timer(target_ms).await;
            }
        }
        let verified = self.preverify_block_with_storage(&raw).await;
        if verified.as_ref().is_err_and(|e| e.starts_with(STORAGE_ERROR)) {
            return;
        }
        let ok = verified.is_ok() && {
            let mut st = self.state.lock().unwrap();
            st.verify_block_against_context(&context, payload, &raw).is_ok()
        };
        if ok && !self.sync_registered_blocks().await {
            return;
        }
        tx.send_lossy(ok);
        if ok {
            self.schedule_prebuild(context.round.epoch(), context.round.view(), payload);
        }
    }

    async fn certify_for(&self, round: Round, payload: Sha256Digest, tx: oneshot::Sender<bool>) {
        enum CertifyAction {
            Finalized(bool, oneshot::Sender<bool>),
            Ready(SimplexBlock, oneshot::Sender<bool>),
            Fetch,
        }

        let action = {
            let mut st = self.state.lock().unwrap();
            let is_final = payload == st.tip_digest || st.finalized_digests.contains(&payload);
            let known = st.get_known_block(&payload);
            match known {
                Some(blk) => {
                    let env_ok = is_final
                        || st.verified_blocks.contains_key(&payload)
                        || blk
                            .verify_envelope(&st.scheme, &st.template.chain_id, false)
                            .is_ok();
                    if !env_ok {
                        st.received_raw.remove(&payload);
                        st.pending_certifies
                            .entry(payload)
                            .or_default()
                            .push((round, tx));
                        CertifyAction::Fetch
                    } else if is_final {
                        let round_ok =
                            blk.epoch == round.epoch().get() && blk.view == round.view().get();
                        CertifyAction::Finalized(round_ok, tx)
                    } else {
                        let parent_d = Sha256Digest::from(*blk.parent_digest);
                        if st.snapshots.contains_key(&parent_d) {
                            CertifyAction::Ready(blk, tx)
                        } else {
                            st.waiting_certifies_on_parent
                                .entry(parent_d)
                                .or_default()
                                .push((payload, (round, tx)));
                            CertifyAction::Fetch
                        }
                    }
                }
                None if is_final => CertifyAction::Finalized(true, tx),
                None => {
                    st.pending_certifies
                        .entry(payload)
                        .or_default()
                        .push((round, tx));
                    CertifyAction::Fetch
                }
            }
        };

        match action {
            CertifyAction::Finalized(round_ok, tx) => {
                if round_ok {
                    if self.sync_registered_blocks().await {
                        tx.send_lossy(true);
                    }
                } else {
                    tx.send_lossy(false);
                }
            }
            CertifyAction::Ready(raw, tx) => {
                let pre_res = self.preverify_block_with_storage(&raw).await;
                if pre_res.as_ref().is_err_and(|e| e.starts_with(STORAGE_ERROR)) {
                    return;
                }
                let ok = pre_res.is_ok() && {
                    let mut st = self.state.lock().unwrap();
                    st.verify_block_for_certification_with_mode(round, payload, &raw, false)
                        .is_ok()
                };
                if ok && !self.sync_registered_blocks().await {
                    return;
                }
                tx.send_lossy(ok);
                if ok {
                    self.schedule_prebuild(round.epoch(), round.view(), payload);
                }
            }
            CertifyAction::Fetch => {
                // Block body or parent chain is not verified locally yet: keep `certify` pending
                // (never return `false` on missing data) and fetch what is missing.
                let leader = {
                    let st = self.state.lock().unwrap();
                    st.leader_of(round.epoch().get(), round.view().get())
                };
                self.fetch_block(payload, leader, admission::BLOCK_FETCH_GRACE);
            }
        }
    }
}

impl<S: P2pSender<Name = MlDsa65PublicKey>> CertifiableAutomaton for SimplexAutomaton<S> {
    async fn certify(&mut self, round: Round, payload: Self::Digest) -> oneshot::Receiver<bool> {
        let (tx, rx) = oneshot::channel();
        let this = self.clone();
        self.run(async move { this.certify_for(round, payload, tx).await })
            .await;
        rx
    }
}

impl<S: P2pSender<Name = MlDsa65PublicKey>> Relay for SimplexAutomaton<S> {
    type Digest = Sha256Digest;
    type Name = MlDsa65PublicKey;
    type Plan = Plan<MlDsa65PublicKey>;

    fn broadcast(&mut self, payload: Self::Digest, plan: Self::Plan) -> Feedback {
        if !matches!(plan, Plan::Forward { .. })
            && *self.announced.lock().unwrap() == Some(payload)
        {
            return Feedback::Ok;
        }
        let block = {
            let st = self.state.lock().unwrap();
            st.get_known_block(&payload)
        };
        match (block, plan) {
            (None, _) => {}
            (Some(block), Plan::Forward { recipients, .. }) => {
                self.send_backfill(recipients, &BackfillMessage::AnnounceBlock { block });
            }
            (Some(block), _) => self.announce_proposal_or_block(block),
        }
        Feedback::Ok
    }
}

impl<S: P2pSender<Name = MlDsa65PublicKey>> Reporter for SimplexAutomaton<S> {
    type Activity = Activity<MlDsa65SimplexScheme, Sha256Digest>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        // A certificate for a view lets consensus enter the next one.
        let certified = match &activity {
            Activity::Notarization(n) | Activity::Certification(n) => Some(n.proposal.round),
            Activity::Nullification(n) => Some(n.round),
            Activity::Finalization(f) => Some(f.proposal.round),
            _ => None,
        };
        if let Some(round) = certified {
            let next = round.view().get().saturating_add(1);
            let mut st = self.state.lock().unwrap();
            st.enter_view(round.epoch().get(), next);
        }
        match &activity {
            Activity::Finalization(fin) => {
                let epoch = fin.proposal.round.epoch().get();
                let view = fin.proposal.round.view().get();
                let digest = fin.proposal.payload;
                let cert = fin.certificate.clone();
                let missing = {
                    let mut st = self.state.lock().unwrap();
                    match st.try_commit_finalization(epoch, view, digest, cert.clone()) {
                        Some(items) => {
                            // Enqueue archive commits while holding `state` so no concurrent
                            // archive lookup can race ahead of newly evicted in-memory entries.
                            self.push_commits(items);
                            None
                        }
                        None => {
                            st.defer_finalization(epoch, view, digest, cert);
                            Some(digest)
                        }
                    }
                };
                if let Some(d) = missing {
                    let leader = self.state.lock().unwrap().leader_of(epoch, view);
                    self.fetch_block(d, leader, admission::BLOCK_FETCH_GRACE);
                }
            }
            Activity::ConflictingNotarize(_)
            | Activity::ConflictingFinalize(_)
            | Activity::NullifyFinalize(_) => {
                let mut st = self.state.lock().unwrap();
                if let Some(pair) = activity_to_l1_equivocation(&st.scheme, &activity) {
                    st.equivocations.push(pair);
                }
            }
            _ => {}
        }
        Feedback::Ok
    }
}
