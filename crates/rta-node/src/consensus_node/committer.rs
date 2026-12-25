use super::*;

/// Requests served by the four-pillar storage task ([`spawn_qmdb_committer`]), which owns
/// [`StorageEngine`].
pub enum ArchiveRequest {
    /// Phase 1 of speculative block merkleization (`StateDb` + `CtMmb` + parent `BlockMmb`).
    SpeculativePrepare {
        parent_digest: [u8; 32],
        height: u64,
        delta: Box<StateDelta>,
        reply: oneshot::Sender<Result<(u64, ExternalBlockCommitments), String>>,
    },
    /// Phase 2 of speculative block registration (binds `(simplex_digest, header_hash)` to `prep_token`).
    /// Also stores `encoded_block`, if given, for a restart before its `height` is final.
    SpeculativeRegister {
        prep_token: u64,
        simplex_digest: [u8; 32],
        header_hash: [u8; 32],
        height: u64,
        encoded_block: Option<Vec<u8>>,
    },
    /// Answers once every block registered before this request is on disk.
    SyncPendingBlocks(oneshot::Sender<Result<(), String>>),
    /// Discards an unsealed speculative batch after proposal sealing or verification fails.
    SpeculativeDiscard(u64),
    /// Atomically commits a newly finalized block and its incremental [`StateDelta`] across all 4 pillars.
    Commit(Box<FinalizedSimplexEntry>, Box<StateDelta>),
    /// Single-hop archived finalized block by Simplex digest (`RequestBlock` backfill).
    Block(Sha256Digest, oneshot::Sender<Option<SimplexBlock>>),
    /// Archived finalized blocks from a height (`RequestFinalized` catch-up).
    Range(u64, oneshot::Sender<Option<FinalizedRange>>),
    /// One archived finalized block by height (`/rpc/block/{height}`).
    Info(u64, oneshot::Sender<Option<FinalizedBlockInfo>>),
    /// Atomically anchored verifiable `StateDb` proof (`KeyValueProof` or `ExclusionProof`).
    ProveState([u8; 32], oneshot::Sender<Option<AnchoredStateProof>>),
    /// Multi-key `StateDb` proofs anchored to one atomic commit turn (no intervening commit).
    ProveStateMany(Vec<[u8; 32]>, oneshot::Sender<Option<Vec<AnchoredStateProof>>>),
    /// Point lookup for archive-only proof servers. No QMDB inclusion path is needed.
    ReadBeacon(
        [u8; 32],
        oneshot::Sender<Option<Option<rta_core::state_delta::BeaconNamespaceEntry>>>,
    ),
    /// Both lookups run in one read-queue turn, with no intervening commit.
    OrderStatus(
        u64,
        oneshot::Sender<Option<Option<(&'static str, AnchoredStateProof)>>>,
    ),
    ThresholdProofs(
        rta_core::committee::ThresholdKeySlot,
        u64,
        Option<[u8; 32]>,
        Vec<[u8; 32]>,
        oneshot::Sender<
            Option<(
                u64,
                BTreeMap<[u8; 32], crate::storage_engine::VerifiableStateProof>,
            )>,
        >,
    ),
    /// Atomically anchored verifiable RFC 9162 `L1HeaderTiledLog` inclusion proof.
    ProveBlockMmb(u64, oneshot::Sender<Option<AnchoredMmbProof>>),
    /// Builds an `O(log N)` `< 1.1 KB` [`SimplexAncestryProof`] from `target_height` into `certified_digest`.
    BuildAncestryProof {
        target_height: u64,
        certified_digest: [u8; 32],
        reply: oneshot::Sender<Option<SimplexAncestryProof>>,
    },
    /// Atomically anchored verifiable IETF PLANTS / RFC 9162 `MtcTiledLogStore` subtree inclusion proof.
    ProveMtcLog(
        rta_core::mtc_plants::MtcCaTrack,
        Option<u16>,
        u64,
        oneshot::Sender<Option<AnchoredMtcInclusionProof>>,
    ),
    /// Static `C2SP mtc-tlog@v0.2.0` + `tlog-tiles@v1.0.0` resource (`checkpoint`, `landmarks`, `tile/*`).
    ServeMtcTlog {
        track: rta_core::mtc_plants::MtcCaTrack,
        log_number: u16,
        subpath: String,
        now_unix: u64,
        reply: oneshot::Sender<Option<crate::mtc_tiled_store::TlogReply>>,
    },
    /// Publishes an externally cosigned `MtcCheckpoint` onto `StorageEngine` and optionally
    /// allocates a Landmark strictly up to that cosigned checkpoint boundary (`R2-MT-03`, `S2`).
    PublishMtcCheckpoint {
        track: rta_core::mtc_plants::MtcCaTrack,
        checkpoint: rta_core::mtc_plants::tiled_log::MtcCheckpoint,
        allocate_landmark: bool,
        operator_token: Option<String>,
        landmark_ca_sig: Option<Vec<u8>>,
        now_unix: u64,
        reply: oneshot::Sender<
            Option<Result<Option<rta_core::mtc_plants::tiled_log::MtcLandmarkRecord>, String>>,
        >,
    },
    /// Durably persists a verified [`L1LandmarkRecord`] obtained via cold `LandmarkAnchored` sync.
    PersistLandmark(Box<L1LandmarkRecord>),
    /// Upgrades a persisted [`L1LandmarkRecord`] from `QuorumCert` to a 58-query `FinalityAggregateAir` `Stark`.
    UpgradeLandmarkStark {
        landmark_id: u64,
        statement: rta_zk::FinalityCheckpointStatement,
        stark_proof: Vec<u8>,
        reply: oneshot::Sender<Option<Result<bool, String>>>,
    },
    /// Physically prunes hot `(MlDsa65Certificate, DetachedWitnessBundle)` entries below `cutoff`
    /// (clamped to `max_landmark_covered_height + 1`).
    PruneHotAuthUpTo(u64, oneshot::Sender<Option<Result<u64, String>>>),
    /// Lists all permanently retained [`L1LandmarkRecord`]s.
    GetLandmarks(oneshot::Sender<Option<Vec<L1LandmarkRecord>>>),
    /// Resolves a Landmark proof bundle `(landmark, post_root_inclusion_proof, optional_qc_ancestry_proof)`
    /// for `target_height` (`known_landmark_id` if specified, else earliest covering Landmark).
    ResolveLandmarkAuth {
        target_height: u64,
        known_landmark_id: Option<u64>,
        reply: oneshot::Sender<
            Option<(L1LandmarkRecord, Vec<u8>, Option<SimplexAncestryProof>)>,
        >,
    },
    /// Serves `/rpc/tlog/{checkpoint,landmarks,tile/*}` (`/chain/tlog/*`) from `L1HeaderTiledLog`.
    ServeL1HeaderTlog {
        subpath: String,
        want_cbor: bool,
        reply: oneshot::Sender<Option<crate::mtc_tiled_store::TlogReply>>,
    },
    /// Finds the latest already-committed self-certified hot block above `min_after_height` in `epoch`.
    LatestSelfCertifiedCut {
        min_after_height: u64,
        epoch: u64,
        reply: oneshot::Sender<Option<FinalizedBlockInfo>>,
    },
}

/// Channel to the four-pillar storage engine task.
pub type ArchiveSender = futures::channel::mpsc::UnboundedSender<ArchiveRequest>;

/// Sends `make(reply)` to the storage task and waits for its answer (`None` without storage).
pub(super) async fn query_archive<T>(
    archive: Option<&ArchiveSender>,
    make: impl FnOnce(oneshot::Sender<Option<T>>) -> ArchiveRequest,
) -> Option<T> {
    let (tx, rx) = oneshot::channel();
    archive?.unbounded_send(make(tx)).ok()?;
    rx.await.ok().flatten()
}

/// Blocking variant of `query_archive` for plain threads (the validator RPC server). Must not
/// be called from inside an async runtime.
pub fn query_archive_blocking<T>(
    archive: Option<&ArchiveSender>,
    make: impl FnOnce(oneshot::Sender<Option<T>>) -> ArchiveRequest,
) -> Option<T> {
    let (tx, rx) = oneshot::channel();
    archive?.unbounded_send(make(tx)).ok()?;
    rx.blocking_recv().ok().flatten()
}

/// Reads archived finalized blocks from `from_height` into a `FinalizedBatch` (`RFC-004` §4.3):
/// - Within the hot window (`>= hot_pruned_below_height`), uses per-block `MlDsa65Certificate` cuts.
/// - Within the cold witness-pruned window (`< hot_pruned_below_height`), authenticates up to
///   `MAX_SYNC_BATCH_BLOCKS` consecutive blocks directly against the covering permanent
///   [`L1LandmarkRecord`] + RFC 9162 header inclusion proof (`BatchFinalityAuth::LandmarkAnchored`).
async fn archived_range<E: StorageContext + Spawner + Supervisor, S: Strategy>(
    store: &StorageEngine<E, S>,
    from_height: u64,
) -> Option<FinalizedRange> {
    if from_height >= store.hot_pruned_below_height() {
        let mut batch = BatchBuilder::default();
        let mut height = from_height;
        while let Ok(Some(rec)) = store.get_block_record(height).await {
            let Ok(block) = cbor2::from_slice::<SimplexBlock>(&rec.simplex_block) else {
                break;
            };
            let own_certificate = (rec.certified_digest == rec.simplex_digest)
                .then_some(rec.simplex_finality_cert.as_ref());
            if !batch.push(block, rec.simplex_block.len(), own_certificate) {
                break;
            }
            height += 1;
        }
        if let Some(hot_range) = batch.finish() {
            return Some(hot_range);
        }
    }

    // Cold (>24h pruned) catch-up path anchored to the next permanent `L1LandmarkRecord`:
    let landmark = store.covering_landmark_for_height(from_height)?.clone();
    let mut blocks = Vec::new();
    let mut bytes: usize = 0;
    let mut height = from_height;
    while height <= landmark.tree_size && blocks.len() < MAX_SYNC_BATCH_BLOCKS {
        if from_height < store.hot_pruned_below_height()
            && height >= store.hot_pruned_below_height()
        {
            break;
        }
        let Ok(Some(rec)) = store.get_cold_block_record(height).await else {
            break;
        };
        let next_bytes = bytes.saturating_add(rec.simplex_block.len());
        if !blocks.is_empty() && next_bytes > MAX_SYNC_BATCH_BYTES {
            break;
        }
        if next_bytes > MAX_SYNC_BATCH_FIRST_CUT_BYTES {
            break;
        }
        let Ok(block) = cbor2::from_slice::<SimplexBlock>(&rec.simplex_block) else {
            break;
        };
        bytes = next_bytes;
        blocks.push(block);
        height += 1;
    }
    let last = blocks.last()?;
    let end_proof = store
        .prove_header_inclusion_at_size(landmark.tree_size, last.height - 1)
        .ok()?;
    Some(FinalizedRange {
        blocks,
        certificate: Vec::new(),
        auth: Some(BatchFinalityAuth::LandmarkAnchored {
            landmark: Box::new(landmark),
            end_header_inclusion_proof: ByteBuf::from(end_proof),
        }),
    })
}

/// Reads one archived finalized block for `/rpc/block/{height}` (supports both hot certified and
/// cold >24h pruned blocks).
async fn archived_info<E: StorageContext + Spawner + Supervisor, S: Strategy>(
    store: &StorageEngine<E, S>,
    height: u64,
    participants: usize,
) -> Option<FinalizedBlockInfo> {
    let rec = store.get_block_record(height).await.ok()??;
    let simplex_block = cbor2::from_slice::<SimplexBlock>(&rec.simplex_block).ok()?;
    let certificate_signers = if rec.simplex_finality_cert.is_empty() {
        0
    } else {
        MlDsa65Certificate::decode_cfg(rec.simplex_finality_cert.to_vec(), &participants)
            .ok()?
            .signers
            .count()
    };
    Some(FinalizedBlockInfo {
        digest: Sha256Digest::from(*rec.simplex_digest),
        certified_digest: Sha256Digest::from(*rec.certified_digest),
        simplex_block,
        tx_count: rec.summary.tx_count,
        certificate_signers,
        encoded_certificate: rec.simplex_finality_cert.into_vec(),
    })
}

async fn persist_certified_landmark_from_parts<
    E: StorageContext + Spawner + Supervisor,
    S: Strategy,
>(
    store: &mut StorageEngine<E, S>,
    header: SimplexHeader,
    certified_header: SimplexHeader,
    certified_digest_bytes: [u8; 32],
    certificate: &MlDsa65Certificate,
) -> Result<L1LandmarkRecord, String> {
    let latest = store.latest_landmark();
    let height = header.height;
    let ancestry_proof = if height == certified_header.height {
        None
    } else {
        Some(SimplexAncestryProof {
            certified_header: certified_header.clone(),
            inclusion_proof: store
                .prove_header_inclusion_at_size(certified_header.height - 1, height - 1)?
                .into(),
        })
    };
    let record = L1LandmarkRecord {
        landmark_id: latest.map_or(1, |r| r.landmark_id.saturating_add(1)),
        epoch: header.epoch,
        epoch_landmark_idx: latest
            .filter(|r| r.epoch == header.epoch)
            .map_or(0, |r| r.epoch_landmark_idx.saturating_add(1)),
        tree_size: height,
        post_header_log_root: store.header_log().historical_root(height)?.into(),
        prev_frontier_peaks: store.header_log().active_peaks_at_size(height - 1)?,
        header,
        auth: L1LandmarkAuthProof::QuorumCert {
            certified_epoch: certified_header.epoch,
            certified_view: certified_header.view,
            certified_parent_view: certified_header.parent_view,
            certified_digest: certified_digest_bytes.into(),
            ancestry_proof,
            signatures: extract_cert_signatures(certificate)
                .ok_or("L1_LANDMARK_CERTIFICATE_DECODE_FAILED")?,
        },
    };
    store.persist_l1_landmark(record.clone()).await?;
    Ok(record)
}

async fn persist_certified_landmark<E: StorageContext + Spawner + Supervisor, S: Strategy>(
    store: &mut StorageEngine<E, S>,
    header: SimplexHeader,
    certified: &FinalizedSimplexEntry,
) -> Result<L1LandmarkRecord, String> {
    let mut cert_hdr = certified.simplex_block.effective_simplex_header();
    cert_hdr.epoch = certified.epoch;
    cert_hdr.view = certified.view;
    persist_certified_landmark_from_parts(
        store,
        header,
        cert_hdr,
        digest_bytes(&certified.digest),
        &certified.certificate,
    )
    .await
}

/// Genesis time that selects the landmark boundary rule.
async fn landmark_genesis_ms<E: StorageContext + Spawner + Supervisor, S: Strategy>(
    store: &StorageEngine<E, S>,
) -> Result<u64, String> {
    Ok(store
        .get_global_economics()
        .await?
        .ok_or("L1_LANDMARK_MISSING_GLOBAL_ECONOMICS")?
        .genesis_unix_ms)
}

/// Numbers a `QuorumCert` landmark received from a peer by counting the boundaries committed
/// locally since the latest landmark.
///
/// The certificate authenticates the header only, so `landmark_id` and `epoch_landmark_idx` are
/// whatever the peer wrote. Every later landmark continues from them, and the WOTS actor signs the
/// one-time slot `epoch_landmark_idx` selects.
async fn number_synced_landmark<E: StorageContext + Spawner + Supervisor, S: Strategy>(
    store: &StorageEngine<E, S>,
    lm: &mut L1LandmarkRecord,
) -> Result<(), String> {
    let genesis_ms = landmark_genesis_ms(store).await?;
    let mut last = store
        .latest_landmark()
        .map(|r| (r.tree_size, r.landmark_id, r.epoch, r.epoch_landmark_idx));
    for h in last.map_or(1, |(tree_size, ..)| tree_size + 1)..=lm.tree_size {
        let rec = store
            .get_cold_block_record(h)
            .await?
            .ok_or("L1_LANDMARK_MISSING_BLOCK_RECORD")?;
        if !is_l1_landmark_boundary(
            genesis_ms,
            h,
            rec.summary.timestamp_unix_ms,
            rec.summary.emission_slots,
        ) {
            continue;
        }
        let epoch = cbor2::from_slice::<SimplexBlock>(&rec.simplex_block)
            .map_err(|e| format!("decode landmark boundary block #{h}: {e}"))?
            .epoch;
        last = Some(match last {
            Some((_, id, e, idx)) if e == epoch => {
                (h, id.saturating_add(1), epoch, idx.saturating_add(1))
            }
            Some((_, id, ..)) => (h, id.saturating_add(1), epoch, 0),
            None => (h, 1, epoch, 0),
        });
    }
    match last {
        Some((tree_size, id, _, idx)) if tree_size == lm.tree_size => {
            lm.landmark_id = id;
            lm.epoch_landmark_idx = idx;
            Ok(())
        }
        _ => Err("L1_LANDMARK_NOT_AT_BOUNDARY".into()),
    }
}

/// Reconciles any committed landmark boundaries in `(max_landmark_covered_height + 1)..=committed_height`
/// that were committed to `StateDb` before a crash interrupted `persist_certified_landmark` (or
/// whose certifying descendant had not yet committed), preventing cross-validator `landmark_id` /
/// `epoch_landmark_idx` desynchronization on restart.
async fn reconcile_unpersisted_landmarks_on_open<
    E: StorageContext + Spawner + Supervisor,
    S: Strategy,
>(
    store: &mut StorageEngine<E, S>,
    state: &Arc<Mutex<ConsensusState>>,
    participants: usize,
) -> Vec<SimplexHeader> {
    let mut pending: Vec<SimplexHeader> = Vec::new();
    let committed_top = store.committed_height();
    let start_h = store.max_landmark_covered_height().saturating_add(1);
    if start_h == 0 || start_h > committed_top {
        return pending;
    }
    // Never guess: `0` would select the clockless rule and persist landmarks at other heights.
    let genesis_ms = match landmark_genesis_ms(store).await {
        Ok(ms) => ms,
        Err(e) => {
            eprintln!("[rta-validator] post-crash L1 landmark recovery skipped: {e}");
            return pending;
        }
    };
    for h in start_h..=committed_top {
        let Ok(Some(rec)) = store.get_block_record(h).await else {
            continue;
        };
        let Ok(blk) = cbor2::from_slice::<SimplexBlock>(&rec.simplex_block) else {
            continue;
        };
        if is_l1_landmark_boundary(
            genesis_ms,
            h,
            rec.summary.timestamp_unix_ms,
            rec.summary.emission_slots,
        ) {
            pending.push(blk.effective_simplex_header());
        }
        if !pending.is_empty()
            && rec.certified_digest == rec.simplex_digest
            && !rec.simplex_finality_cert.is_empty()
        {
            if let Ok(cert) =
                MlDsa65Certificate::decode_cfg(rec.simplex_finality_cert.to_vec(), &participants)
            {
                let cert_hdr = blk.effective_simplex_header();
                let cert_digest = *rec.simplex_digest;
                for boundary_hdr in pending.drain(..) {
                    if boundary_hdr.height <= store.max_landmark_covered_height() {
                        continue;
                    }
                    match persist_certified_landmark_from_parts(
                        store,
                        boundary_hdr,
                        cert_hdr.clone(),
                        cert_digest,
                        &cert,
                    )
                    .await
                    {
                        Ok(record) => state.lock().unwrap().notify_landmark_persisted(&record),
                        Err(e) => eprintln!(
                            "[rta-validator] post-crash L1 landmark recovery failed: {e}"
                        ),
                    }
                }
            }
        }
    }
    pending
}

/// Spawns the durable four-pillar [`StorageEngine`] task (`RFC-002 §4.1 & §5.2`):
/// services speculative `MerkleizedBatch` preparation/registration, executes the 5-step atomic
/// finality commit with zero re-hashing, and answers single-hop archive & verifiable proof queries.
///
/// Consensus pipeline operations (`SpeculativePrepare`, `SpeculativeRegister`, `Commit`) always
/// execute ahead of queued archive/RPC reads so read floods cannot stall BFT finality.
/// Optional multi-host MTC checkpoint + landmark auto-publisher hook attached to
/// [`spawn_qmdb_committer_with_mtc_publisher`] (`R2-MT-03`).
pub type MtcCommitCheckpointFn = Box<
    dyn FnMut(
            rta_core::mtc_plants::MtcCaTrack,
            &rta_core::mtc_plants::tiled_log::MtcTiledIssuanceLog,
            u64,
        ) -> Result<Option<rta_core::mtc_plants::tiled_log::MtcCheckpoint>, String>
        + Send,
>;

pub fn spawn_qmdb_committer<E, S>(
    context: E,
    store: StorageEngine<E, S>,
    state: Arc<Mutex<ConsensusState>>,
    rx: futures::channel::mpsc::UnboundedReceiver<ArchiveRequest>,
) -> Handle<()>
where
    E: StorageContext + Spawner + Supervisor,
    S: Strategy,
{
    spawn_qmdb_committer_with_mtc_publisher(context, store, state, rx, None)
}

/// Spawns the durable four-pillar [`StorageEngine`] task with an optional automatic MTC
/// checkpoint + landmark publisher (`R2-MT-03`).
pub fn spawn_qmdb_committer_with_mtc_publisher<E, S>(
    context: E,
    mut store: StorageEngine<E, S>,
    state: Arc<Mutex<ConsensusState>>,
    mut rx: futures::channel::mpsc::UnboundedReceiver<ArchiveRequest>,
    mut mtc_publisher: Option<MtcCommitCheckpointFn>,
) -> Handle<()>
where
    E: StorageContext + Spawner + Supervisor,
    S: Strategy,
{
    context.spawn(move |_| async move {
        if store.commit_anchor().is_none() {
            let (template, genesis_digest) = {
                let st = state.lock().unwrap();
                (st.template.clone(), st.genesis_digest)
            };
            if let Ok(genesis_chain) = template.instantiate_chain(&template.genesis_snapshot) {
                if let Err(e) = store
                    .seed_genesis_if_empty(&genesis_chain, digest_bytes(&genesis_digest))
                    .await
                {
                    eprintln!("FATAL: StorageEngine genesis seed failed: {e}");
                    if store.is_poisoned() {
                        return;
                    }
                }
            }
        }

        let participants = state.lock().unwrap().scheme.participants().len();
        let mut priority_queue: VecDeque<ArchiveRequest> = VecDeque::new();
        let mut mtc_publish_queue: VecDeque<ArchiveRequest> = VecDeque::new();
        let mut read_queue: VecDeque<ArchiveRequest> = VecDeque::new();
        let mut pending_landmark_boundaries: Vec<SimplexHeader> =
            reconcile_unpersisted_landmarks_on_open(&mut store, &state, participants).await;
        let mut closed = false;
        const MAX_QUEUED_MTC_PUBLISH: usize = 16;

        let route = |req: ArchiveRequest,
                     priority: &mut VecDeque<ArchiveRequest>,
                     mtc_pub: &mut VecDeque<ArchiveRequest>,
                     reads: &mut VecDeque<ArchiveRequest>| {
            match req {
                ArchiveRequest::SpeculativePrepare { .. }
                | ArchiveRequest::SpeculativeRegister { .. }
                | ArchiveRequest::SyncPendingBlocks(_)
                | ArchiveRequest::SpeculativeDiscard(_)
                | ArchiveRequest::Commit(_, _)
                | ArchiveRequest::PersistLandmark(_)
                | ArchiveRequest::UpgradeLandmarkStark { .. }
                | ArchiveRequest::PruneHotAuthUpTo(_, _) => priority.push_back(req),
                ArchiveRequest::PublishMtcCheckpoint { reply, .. }
                    if mtc_pub.len() >= MAX_QUEUED_MTC_PUBLISH =>
                {
                    reply.send_lossy(Some(Err("MTC_PUBLISH_QUEUE_FULL".into())));
                }
                ArchiveRequest::PublishMtcCheckpoint { .. } => mtc_pub.push_back(req),
                other => {
                    if reads.len() >= MAX_QUEUED_ARCHIVE_READS {
                        let _ = reads.pop_front();
                    }
                    reads.push_back(other);
                }
            }
        };

        loop {
            loop {
                match rx.try_recv() {
                    Ok(r) => route(r, &mut priority_queue, &mut mtc_publish_queue, &mut read_queue),
                    Err(futures::channel::mpsc::TryRecvError::Closed) => {
                        closed = true;
                        break;
                    }
                    Err(futures::channel::mpsc::TryRecvError::Empty) => break,
                }
            }
            if priority_queue.is_empty() && mtc_publish_queue.is_empty() && read_queue.is_empty() {
                if let Err(e) = store.flush_head().await {
                    eprintln!("FATAL: failed to flush storage head: {e}");
                    break;
                }
                if closed {
                    break;
                }
                match rx.next().await {
                    Some(r) => route(r, &mut priority_queue, &mut mtc_publish_queue, &mut read_queue),
                    None => break,
                }
                continue;
            }
            if let Some(req) = priority_queue
                .pop_front()
                .or_else(|| mtc_publish_queue.pop_front())
            {
                match req {
                    ArchiveRequest::SpeculativePrepare {
                        parent_digest,
                        height,
                        delta,
                        reply,
                    } => {
                        let res = store
                            .prepare_speculative_block(parent_digest, height, &delta)
                            .await;
                        reply.send_lossy(res);
                    }
                    ArchiveRequest::SpeculativeRegister {
                        prep_token,
                        simplex_digest,
                        header_hash,
                        height,
                        encoded_block,
                    } => {
                        let _ = store.register_speculative_block(
                            prep_token,
                            simplex_digest,
                            header_hash,
                        );
                        if let Some(encoded) = encoded_block {
                            if let Err(e) = store
                                .append_pending_block(height, simplex_digest, encoded)
                                .await
                            {
                                eprintln!("FATAL: {e}; halting committer task");
                                break;
                            }
                        }
                    }
                    ArchiveRequest::SyncPendingBlocks(reply) => {
                        reply.send_lossy(store.sync_pending_blocks().await);
                    }
                    ArchiveRequest::SpeculativeDiscard(prep_token) => {
                        let _ = store.discard_prepared_batch(prep_token);
                    }
                    ArchiveRequest::Commit(mut entry, delta) => {
                        let certified = !entry.encoded_certificate.is_empty();
                        match store.commit_entry(&mut entry, &delta).await {
                            Ok(summary) => {
                                state.lock().unwrap().set_last_storage_commit(summary);
                                if certified {
                                    if entry.height > store.max_landmark_covered_height()
                                        && !pending_landmark_boundaries
                                            .iter()
                                            .any(|h| h.height == entry.height)
                                        && is_l1_landmark_boundary(
                                            delta.global_economics.genesis_unix_ms,
                                            entry.height,
                                            entry.ledger_block.timestamp_unix_ms,
                                            entry.ledger_block.emission_slots,
                                        )
                                    {
                                        pending_landmark_boundaries
                                            .push(entry.simplex_block.effective_simplex_header());
                                    }
                                    // Any self-certified finalized block authenticates all pending
                                    // landmark boundaries at or below its height in ascending order.
                                    if entry.certified_digest == entry.digest {
                                        let mut remaining = Vec::new();
                                        for header in pending_landmark_boundaries.drain(..) {
                                            if header.height <= store.max_landmark_covered_height()
                                            {
                                                continue;
                                            }
                                            if header.height > entry.height {
                                                remaining.push(header);
                                                continue;
                                            }
                                            match persist_certified_landmark(
                                                &mut store, header, &entry,
                                            )
                                            .await
                                            {
                                                Ok(record) => state
                                                    .lock()
                                                    .unwrap()
                                                    .notify_landmark_persisted(&record),
                                                Err(e) => eprintln!(
                                                    "[rta-validator] L1 landmark persistence failed: {e}"
                                                ),
                                            }
                                        }
                                        pending_landmark_boundaries = remaining;
                                    }
                                }
                                if !delta.appended_mtc_entries.is_empty() {
                                    if let Some(ref mut publish_fn) = mtc_publisher {
                                        let now_unix = (entry.ledger_block.timestamp_unix_ms / 1_000).max(1);
                                        for track in [
                                            rta_core::mtc_plants::MtcCaTrack::TrackAPublicWebPki,
                                            rta_core::mtc_plants::MtcCaTrack::TrackBSovereignAgent,
                                        ] {
                                            if !delta
                                                .appended_mtc_entries
                                                .iter()
                                                .any(|(t, _)| *t == track)
                                            {
                                                continue;
                                            }
                                            let cp_opt = {
                                                let log_ref = store.mtc_tiled_store().current_log(track);
                                                publish_fn(track, log_ref, now_unix)
                                            };
                                            match cp_opt {
                                                Ok(Some(cp)) => {
                                                    let result = match store
                                                        .publish_mtc_checkpoint_durable(track, cp)
                                                        .await
                                                    {
                                                        Ok(()) => store
                                                            .allocate_mtc_landmark_durable(
                                                                track,
                                                                now_unix,
                                                                track.default_max_lifetime_secs(),
                                                            )
                                                            .await
                                                            .map(|_| ())
                                                            .map_err(|e| format!("CHECKPOINT_COMMITTED_LANDMARK_PENDING: {e}")),
                                                        Err(e) => Err(e),
                                                    };
                                                    if let Err(e) = result {
                                                        eprintln!(
                                                            "[rta-validator] MTC auto-checkpoint publish failed for {}: {e}",
                                                            track.slug()
                                                        );
                                                    }
                                                }
                                                Ok(None) => {}
                                                Err(e) => {
                                                    eprintln!(
                                                        "[rta-validator] MTC auto-checkpoint publish skipped for {}: {e}",
                                                        track.slug()
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                                let global = &delta.global_economics;
                                if let Some(id) = global
                                    .qvsp
                                    .and_then(|q| q.required_halt(entry.height, global.last_block_timestamp_ms))
                                {
                                    let hook = state.lock().unwrap().upgrade_halt;
                                    if let Some(halt) = hook {
                                        if let Err(e) = store.flush_head().await {
                                            eprintln!("Failed to sync upgrade boundary at #{}: {e}", entry.height);
                                            return;
                                        }
                                        halt(id);
                                        return;
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!(
                                    "FATAL: StorageEngine commit_block #{} failed: {e}",
                                    entry.height
                                );
                                if store.is_poisoned() {
                                    eprintln!(
                                        "FATAL: StorageEngine poisoned; halting committer task"
                                    );
                                    break;
                                }
                            }
                        }
                    }
                    ArchiveRequest::PublishMtcCheckpoint {
                        track,
                        checkpoint,
                        allocate_landmark,
                        operator_token,
                        landmark_ca_sig,
                        now_unix,
                        reply,
                    } => {
                        let res = async {
                            if !checkpoint.has_complete_note_meta() {
                                return Err("MISSING_CHECKPOINT_NOTE_KEY_ID_META".to_string());
                            }
                            let _ = checkpoint.to_c2sp_checkpoint_text()?;
                            let eff_now = now_unix.max(1);
                            if allocate_landmark {
                                store.authorize_external_mtc_landmark_alloc(
                                    track,
                                    &checkpoint,
                                    eff_now,
                                    operator_token.as_deref(),
                                    landmark_ca_sig.as_deref(),
                                )?;
                            }
                            let log_number = checkpoint.log_number;
                            store.publish_mtc_checkpoint_durable(track, checkpoint).await?;
                            if allocate_landmark {
                                let lm = store
                                    .allocate_mtc_landmark_for_log_durable(
                                        track,
                                        log_number,
                                        eff_now,
                                        track.default_max_lifetime_secs(),
                                    )
                                    .await
                                    .map_err(|e| format!("CHECKPOINT_COMMITTED_LANDMARK_PENDING: {e}"))?;
                                if lm.is_some() {
                                    store.note_external_mtc_landmark_allocated(track, eff_now);
                                }
                                Ok(lm)
                            } else {
                                Ok(None)
                            }
                        }
                        .await;
                        reply.send_lossy(Some(res));
                    }
                    ArchiveRequest::PersistLandmark(mut lm) => {
                        if store.max_landmark_covered_height() < lm.tree_size {
                            let res = async {
                                // A `Stark` binds its number through the signed checkpoint digest.
                                if matches!(lm.auth, L1LandmarkAuthProof::QuorumCert { .. }) {
                                    number_synced_landmark(&store, &mut lm).await?;
                                }
                                if store.landmark_by_id(lm.landmark_id).is_some() {
                                    return Err("L1_LANDMARK_ID_ALREADY_PERSISTED".into());
                                }
                                store.persist_l1_landmark((*lm).clone()).await
                            }
                            .await;
                            match res {
                                Ok(()) => {
                                    pending_landmark_boundaries
                                        .retain(|h| h.height > lm.tree_size);
                                    state.lock().unwrap().notify_landmark_persisted(&lm);
                                }
                                Err(e) => {
                                    eprintln!("[rta-validator] L1 landmark persistence failed: {e}")
                                }
                            }
                        }
                    }
                    ArchiveRequest::UpgradeLandmarkStark {
                        landmark_id,
                        statement,
                        stark_proof,
                        reply,
                    } => {
                        let epoch = store
                            .landmark_by_id(landmark_id)
                            .map_or(0, |lm| lm.epoch);
                        let (pks, root) = state.lock().unwrap().landmark_verifiers_for_epoch(epoch);
                        let res = if let Some(pin) = root {
                            store
                                .upgrade_l1_landmark_stark(
                                    landmark_id,
                                    statement,
                                    stark_proof,
                                    &pks,
                                    &pin,
                                )
                                .await
                        } else {
                            Err("L1_LANDMARK_MISSING_WOTS_VALIDATOR_SET_ROOT".into())
                        };
                        reply.send_lossy(Some(res));
                    }
                    ArchiveRequest::PruneHotAuthUpTo(cutoff, reply) => {
                        let res = store.prune_hot_auth_up_to(cutoff).await;
                        reply.send_lossy(Some(res));
                    }
                    _ => unreachable!(),
                }
            } else if let Some(req) = read_queue.pop_front() {
                match req {
                    ArchiveRequest::Block(digest, reply) => {
                        let block = store
                            .get_block_record_by_simplex_digest(&digest_bytes(&digest))
                            .await
                            .ok()
                            .flatten()
                            .and_then(|rec| cbor2::from_slice(&rec.simplex_block).ok());
                        reply.send_lossy(block);
                    }
                    ArchiveRequest::Range(from_height, reply) => {
                        reply.send_lossy(archived_range(&store, from_height).await);
                    }
                    ArchiveRequest::Info(height, reply) => {
                        reply.send_lossy(archived_info(&store, height, participants).await);
                    }
                    ArchiveRequest::OrderStatus(id, reply) => {
                        let status = async {
                            for (kind, key) in [
                                ("receipt", rta_core::state_delta::receipt_state_key(id)),
                                ("pending", rta_core::state_delta::syscall_state_key(id)),
                            ] {
                                let proof = store.prove_state_key_anchored(&key).await.ok()?;
                                if matches!(
                                    proof.proof,
                                    crate::storage_engine::VerifiableStateProof::Inclusion { .. }
                                ) {
                                    return Some(Some((kind, proof)));
                                }
                            }
                            Some(None)
                        }
                        .await;
                        reply.send_lossy(status);
                    }
                    ArchiveRequest::ThresholdProofs(slot, id, history, masters, reply) => {
                        reply.send_lossy(store.threshold_proofs_with_masters(slot, id, history, &masters).await.ok());
                    }
                    ArchiveRequest::ReadBeacon(key, reply) => {
                        use rta_core::state_delta::{decode_state_db_entry, DecodedStateEntry};
                        let value = match store.get_raw_state(&key).await {
                            Ok(Some(raw)) => match decode_state_db_entry(&key, &raw) {
                                Ok(DecodedStateEntry::BeaconEntry(entry)) => Some(Some(entry)),
                                _ => None,
                            },
                            Ok(None) => Some(None),
                            Err(_) => None,
                        };
                        reply.send_lossy(value);
                    }
                    ArchiveRequest::ProveState(state_key, reply) => {
                        reply.send_lossy(store.prove_state_key_anchored(&state_key).await.ok());
                    }
                    ArchiveRequest::ProveStateMany(keys, reply) => {
                        let out = async {
                            let mut proofs = Vec::with_capacity(keys.len());
                            for k in keys {
                                proofs.push(store.prove_state_key_anchored(&k).await.ok()?);
                            }
                            Some(proofs)
                        }
                        .await;
                        reply.send_lossy(out);
                    }
                    ArchiveRequest::ProveBlockMmb(leaf_idx, reply) => {
                        reply.send_lossy(store.prove_block_inclusion_anchored(leaf_idx).await.ok());
                    }
                    ArchiveRequest::BuildAncestryProof {
                        target_height,
                        certified_digest,
                        reply,
                    } => {
                        let out = async {
                            let cert_rec = store
                                .get_block_record_by_simplex_digest(&certified_digest)
                                .await
                                .ok()??;
                            let cert_blk: SimplexBlock =
                                cbor2::from_slice(&cert_rec.simplex_block).ok()?;
                            let certified_header = cert_blk.effective_simplex_header();
                            if target_height == 0 || target_height >= certified_header.height {
                                return None;
                            }
                            let proof_bytes = store
                                .prove_header_inclusion_at_size(
                                    certified_header.height - 1,
                                    target_height - 1,
                                )
                                .ok()?;
                            Some(SimplexAncestryProof {
                                certified_header,
                                inclusion_proof: ByteBuf::from(proof_bytes),
                            })
                        }
                        .await;
                        reply.send_lossy(out);
                    }
                    ArchiveRequest::ProveMtcLog(track, log_opt, leaf_idx, reply) => {
                        reply.send_lossy(
                            store
                                .prove_mtc_inclusion_anchored_for_log(track, log_opt, leaf_idx)
                                .await
                                .ok(),
                        );
                    }
                    ArchiveRequest::ServeMtcTlog {
                        track,
                        log_number,
                        subpath,
                        now_unix,
                        reply,
                    } => {
                        reply.send_lossy(Some(store.serve_mtc_http_resource(
                            track,
                            log_number,
                            &subpath,
                            now_unix,
                        )));
                    }
                    ArchiveRequest::GetLandmarks(reply) => {
                        reply.send_lossy(Some(store.landmarks_list()));
                    }
                    ArchiveRequest::ResolveLandmarkAuth {
                        target_height,
                        known_landmark_id,
                        reply,
                    } => {
                        let out = (|| {
                            if target_height == 0 {
                                return None;
                            }
                            let lm = match known_landmark_id {
                                Some(id) => store
                                    .landmark_by_id(id)
                                    .filter(|r| target_height <= r.tree_size)?
                                    .clone(),
                                None => store.covering_landmark_for_height(target_height)?.clone(),
                            };
                            let post_proof = store
                                .prove_header_inclusion_at_size(lm.tree_size, target_height - 1)
                                .ok()?;
                            let qc_anc = match &lm.auth {
                                L1LandmarkAuthProof::QuorumCert { ancestry_proof, .. } => {
                                    let cert_hdr = match ancestry_proof {
                                        Some(anc) => anc.certified_header.clone(),
                                        None => lm.header.clone(),
                                    };
                                    if target_height < cert_hdr.height {
                                        let p = store
                                            .prove_header_inclusion_at_size(
                                                cert_hdr.height - 1,
                                                target_height - 1,
                                            )
                                            .ok()?;
                                        Some(SimplexAncestryProof {
                                            certified_header: cert_hdr,
                                            inclusion_proof: ByteBuf::from(p),
                                        })
                                    } else {
                                        None
                                    }
                                }
                                L1LandmarkAuthProof::Stark { .. } => None,
                            };
                            Some((lm, post_proof, qc_anc))
                        })();
                        reply.send_lossy(out);
                    }
                    ArchiveRequest::ServeL1HeaderTlog {
                        subpath,
                        want_cbor,
                        reply,
                    } => {
                        reply.send_lossy(Some(store.serve_l1_header_tlog(&subpath, want_cbor)));
                    }
                    ArchiveRequest::LatestSelfCertifiedCut {
                        min_after_height,
                        epoch,
                        reply,
                    } => {
                        let out = async {
                            let top = store.committed_height();
                            let floor = store
                                .hot_pruned_below_height()
                                .max(min_after_height.saturating_add(1))
                                .max(top.saturating_sub(512));
                            if top < floor {
                                return None;
                            }
                            for h in (floor..=top).rev() {
                                if let Some(info) = archived_info(&store, h, participants).await {
                                    // Epochs never decrease with height: nothing older can match.
                                    if info.simplex_block.epoch < epoch {
                                        return None;
                                    }
                                    if info.simplex_block.epoch == epoch
                                        && info.digest == info.certified_digest
                                        && !info.encoded_certificate.is_empty()
                                    {
                                        return Some(info);
                                    }
                                }
                            }
                            None
                        }
                        .await;
                        reply.send_lossy(out);
                    }
                    _ => unreachable!(),
                }
            }
        }
    })
}
