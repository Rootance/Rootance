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
    /// Priority raw state batch fetch for lock-free pre-block QMDB prefetch (`Task 5.2`).
    PrefetchRawStates(
        Vec<[u8; 32]>,
        oneshot::Sender<Option<Vec<([u8; 32], Option<Vec<u8>>)>>>,
    ),
    /// Read authentication rows only if StateDb is at the snapshot used for admission.
    AuthAccountsAt(
        u64,
        Vec<AccountId>,
        oneshot::Sender<Option<Vec<(AccountId, Option<PasskeyAccountState>)>>>,
    ),
    /// Multi-key `StateDb` proofs anchored to one atomic commit turn (no intervening commit).
    ProveStateMany(Vec<[u8; 32]>, oneshot::Sender<Option<Vec<AnchoredStateProof>>>),
    /// Multi-key `StateDb` proofs without per-key `BlockArchive` lookups (`/rpc/app/*`, `Task 4.1`).
    ProveStateManyLight(
        Vec<[u8; 32]>,
        oneshot::Sender<
            Option<(
                crate::storage_engine::CommitAnchor,
                Vec<([u8; 32], crate::storage_engine::VerifiableStateProof)>,
            )>,
        >,
    ),
    /// Paginated collection record enumeration with `StateDb` inclusion proofs (`/rpc/app-list/*`, `Phase 3A`).
    ListCollectionRecords {
        ns_owner: rta_core::records::NamespaceOwner,
        collection_slug: String,
        slot: u8,
        cursor_after: Option<Vec<u8>>,
        limit: usize,
        reply: oneshot::Sender<
            Option<
                Result<
                    crate::storage_engine::collection_index::VerifiedCollectionRecordPage,
                    String,
                >,
            >,
        >,
    },
    /// `FastBeacon`-seeded `ARCHIVE_POOL` Proof-of-Retrievability audit (`/rpc/archive/retrievability-proof`, `Phase 4B`).
    ProveArchiveRetrievability {
        challenge: crate::storage_engine::retrievability::ArchiveRetrievabilityChallenge,
        reply: oneshot::Sender<
            Option<
                Result<
                    crate::storage_engine::retrievability::ArchiveRetrievabilityProof,
                    String,
                >,
            >,
        >,
    },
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
    #[cfg(test)]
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
    let first_id = store.covering_landmark(from_height, 0)?;
    let first_tree_size = store.landmark_index(first_id)?.tree_size;
    let mut blocks = Vec::new();
    let mut bytes: usize = 0;
    let mut height = from_height;
    while height <= first_tree_size && blocks.len() < MAX_SYNC_BATCH_BLOCKS {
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
    let mut max_pruned_seed_round = 0u64;
    for b in &blocks {
        for op in &b.canonical_sys_ops {
            if let rta_core::block::CanonicalSysOpEntry::SubmitBeaconSeed { round, .. } = op {
                max_pruned_seed_round = max_pruned_seed_round.max(*round);
            }
        }
        for tx in &b.canonical_txs {
            if let rta_core::block::CanonicalTxPayload::SubmitBeaconSeed { beacon_round, .. } =
                &tx.payload
            {
                max_pruned_seed_round = max_pruned_seed_round.max(*beacon_round);
            }
        }
    }
    let landmark_id = if store.landmark_index(first_id)?.beacon_round >= max_pruned_seed_round {
        first_id
    } else {
        store.covering_landmark(last.height, max_pruned_seed_round)?
    };
    let landmark = store.read_landmark(landmark_id).await.ok()??;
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
        landmark_id: latest.map_or(1, |(id, _)| id.saturating_add(1)),
        epoch: header.epoch,
        epoch_landmark_idx: latest
            .filter(|(_, r)| r.epoch == header.epoch)
            .map_or(0, |(_, r)| r.epoch_landmark_idx.saturating_add(1)),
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

/// Keep boundaries in height order until a local certificate or a synced landmark covers them.
/// A failed append must not shift every later landmark ID and epoch slot.
async fn persist_pending_boundaries<E: StorageContext + Spawner + Supervisor, S: Strategy>(
    store: &mut StorageEngine<E, S>,
    state: &Arc<Mutex<ConsensusState>>,
    pending: &mut VecDeque<SimplexHeader>,
    certified_header: SimplexHeader,
    certified_digest: [u8; 32],
    certificate: &MlDsa65Certificate,
) {
    while let Some(header) = pending.front() {
        if header.height > certified_header.height {
            break;
        }
        if header.height > store.max_landmark_covered_height() {
            match persist_certified_landmark_from_parts(
                store,
                header.clone(),
                certified_header.clone(),
                certified_digest,
                certificate,
            )
            .await
            {
                Ok(record) => state.lock().unwrap().notify_landmark_persisted(&record),
                Err(e) => {
                    eprintln!("[rta-validator] L1 landmark persistence failed: {e}");
                    break;
                }
            }
        }
        pending.pop_front();
    }
}

/// Services any newly arrived non-root-mutating high-priority speculative consensus requests
/// (`SpeculativePrepare`, `SpeculativeRegister`, `SyncPendingBlocks`, `SpeculativeDiscard`)
/// between 4-key batch proof chunks so large proof batches never stall live Simplex voting.
async fn yield_to_non_committing_priority_requests<
    E: StorageContext + Spawner + Supervisor,
    S: Strategy,
>(
    store: &mut StorageEngine<E, S>,
    rx: &mut futures::channel::mpsc::UnboundedReceiver<ArchiveRequest>,
    priority_queue: &mut VecDeque<ArchiveRequest>,
    mtc_publish_queue: &mut VecDeque<ArchiveRequest>,
    read_queue: &mut VecDeque<ArchiveRequest>,
    closed: &mut bool,
    route: impl Fn(
        ArchiveRequest,
        &mut VecDeque<ArchiveRequest>,
        &mut VecDeque<ArchiveRequest>,
        &mut VecDeque<ArchiveRequest>,
    ),
) -> Result<(), String> {
    loop {
        match rx.try_recv() {
            Ok(r) => route(r, priority_queue, mtc_publish_queue, read_queue),
            Err(futures::channel::mpsc::TryRecvError::Closed) => {
                *closed = true;
                break;
            }
            Err(futures::channel::mpsc::TryRecvError::Empty) => break,
        }
    }
    while matches!(
        priority_queue.front(),
        Some(
            ArchiveRequest::SpeculativePrepare { .. }
                | ArchiveRequest::SpeculativeRegister { .. }
                | ArchiveRequest::SyncPendingBlocks(_)
                | ArchiveRequest::SpeculativeDiscard(_)
        )
    ) {
        match priority_queue.pop_front().unwrap() {
            ArchiveRequest::SpeculativePrepare {
                parent_digest,
                height,
                delta,
                reply: prep_reply,
            } => {
                let res = store
                    .prepare_speculative_block(parent_digest, height, &delta)
                    .await;
                let failure = fatal(store, &res);
                prep_reply.send_lossy(res);
                failure?;
            }
            ArchiveRequest::SpeculativeRegister {
                prep_token,
                simplex_digest,
                header_hash,
                height,
                encoded_block,
            } => {
                let _ = store.register_speculative_block(prep_token, simplex_digest, header_hash);
                if let Some(encoded) = encoded_block {
                    store
                        .append_pending_block(height, simplex_digest, encoded)
                        .await?;
                }
            }
            ArchiveRequest::SyncPendingBlocks(sync_reply) => {
                let res = store.sync_pending_blocks().await;
                let failure = fatal(store, &res);
                sync_reply.send_lossy(res);
                failure?;
            }
            ArchiveRequest::SpeculativeDiscard(prep_token) => {
                let _ = store.discard_prepared_batch(prep_token);
            }
            _ => unreachable!(),
        }
    }
    Ok(())
}

///Genesis time that selects the landmark boundary rule.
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
        .map(|(id, r)| (r.tree_size, id, r.epoch, r.epoch_landmark_idx));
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
/// that were committed to `StateDb` before a crash interrupted landmark persistence (or
/// whose certifying descendant had not yet committed), preventing cross-validator `landmark_id` /
/// `epoch_landmark_idx` desynchronization on restart.
async fn reconcile_unpersisted_landmarks_on_open<
    E: StorageContext + Spawner + Supervisor,
    S: Strategy,
>(
    store: &mut StorageEngine<E, S>,
    state: &Arc<Mutex<ConsensusState>>,
    participants: usize,
) -> Result<VecDeque<SimplexHeader>, String> {
    let mut pending = VecDeque::new();
    let committed_top = store.committed_height();
    let start_h = store.max_landmark_covered_height().saturating_add(1);
    if start_h == 0 || start_h > committed_top {
        return Ok(pending);
    }
    // Never guess: `0` would select the clockless rule and persist landmarks at other heights.
    let genesis_ms = landmark_genesis_ms(store).await?;
    for h in start_h..=committed_top {
        // A skipped boundary would shift the number of every later landmark.
        let Some(rec) = store.get_block_record(h).await? else {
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
            pending.push_back(blk.effective_simplex_header());
        }
        if !pending.is_empty()
            && rec.certified_digest == rec.simplex_digest
            && !rec.simplex_finality_cert.is_empty()
        {
            if let Ok(cert) =
                MlDsa65Certificate::decode_cfg(rec.simplex_finality_cert.to_vec(), &participants)
            {
                persist_pending_boundaries(
                    store,
                    state,
                    &mut pending,
                    blk.effective_simplex_header(),
                    *rec.simplex_digest,
                    &cert,
                )
                .await;
            }
        }
    }
    Ok(pending)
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
    spawn_qmdb_committer_full(context, store, state, rx, None, None)
}

/// Spawns the durable four-pillar [`StorageEngine`] task coupled to a [`crate::term_keys::TermVoteKeyStore`]
/// so the dual-store snapshot-rollback counter advances automatically on every committed L1
/// landmark boundary during long-running validator operation.
pub fn spawn_qmdb_committer_with_rollback_guard<E, S>(
    context: E,
    store: StorageEngine<E, S>,
    state: Arc<Mutex<ConsensusState>>,
    rx: futures::channel::mpsc::UnboundedReceiver<ArchiveRequest>,
    vote_keystore: crate::term_keys::TermVoteKeyStore,
) -> Handle<()>
where
    E: StorageContext + Spawner + Supervisor,
    S: Strategy,
{
    spawn_qmdb_committer_full(context, store, state, rx, None, Some(vote_keystore))
}

/// Spawns the durable four-pillar [`StorageEngine`] task with an optional automatic MTC
/// checkpoint + landmark publisher (`R2-MT-03`).
///
/// The task ends at the first storage failure, or once nobody can send requests any more. It never
/// skips a block that it could not commit: consensus would go on with a state that is not on disk.
/// The validator must stop with it. After a restart it continues from what is on disk.
pub fn spawn_qmdb_committer_with_mtc_publisher<E, S>(
    context: E,
    store: StorageEngine<E, S>,
    state: Arc<Mutex<ConsensusState>>,
    rx: futures::channel::mpsc::UnboundedReceiver<ArchiveRequest>,
    mtc_publisher: Option<MtcCommitCheckpointFn>,
) -> Handle<()>
where
    E: StorageContext + Spawner + Supervisor,
    S: Strategy,
{
    spawn_qmdb_committer_full(context, store, state, rx, mtc_publisher, None)
}

fn spawn_qmdb_committer_full<E, S>(
    context: E,
    mut store: StorageEngine<E, S>,
    state: Arc<Mutex<ConsensusState>>,
    mut rx: futures::channel::mpsc::UnboundedReceiver<ArchiveRequest>,
    mut mtc_publisher: Option<MtcCommitCheckpointFn>,
    mut vote_keystore: Option<crate::term_keys::TermVoteKeyStore>,
) -> Handle<()>
where
    E: StorageContext + Spawner + Supervisor,
    S: Strategy,
{
    context.spawn(move |_| async move {
        if let Err(e) =
            run_committer(&mut store, &state, &mut rx, &mut mtc_publisher, &mut vote_keystore)
                .await
        {
            eprintln!("FATAL: storage failed, nothing more is committed: {e}");
        }
    })
}

/// Waits for the first of a validator's tasks to end and returns its name. Each of them has to run
/// for as long as the process does. Without storage, for example, consensus would go on in memory.
pub async fn first_to_stop(tasks: Vec<(&'static str, Handle<()>)>) -> &'static str {
    let tasks = tasks.into_iter().map(|(name, task)| {
        Box::pin(async move {
            let _ = task.await;
            name
        })
    });
    futures::future::select_all(tasks).await.0
}

/// The error in `result`, if it left the store unusable.
fn fatal<E: StorageContext + Spawner + Supervisor, S: Strategy, T>(
    store: &StorageEngine<E, S>,
    result: &Result<T, String>,
) -> Result<(), String> {
    match result {
        Err(e) if store.is_poisoned() => Err(e.clone()),
        _ => Ok(()),
    }
}

async fn run_committer<E, S>(
    store: &mut StorageEngine<E, S>,
    state: &Arc<Mutex<ConsensusState>>,
    rx: &mut futures::channel::mpsc::UnboundedReceiver<ArchiveRequest>,
    mtc_publisher: &mut Option<MtcCommitCheckpointFn>,
    vote_keystore: &mut Option<crate::term_keys::TermVoteKeyStore>,
) -> Result<(), String>
where
    E: StorageContext + Spawner + Supervisor,
    S: Strategy,
{
    if store.commit_anchor().is_none() {
        let (template, genesis_digest) = {
            let st = state.lock().unwrap();
            (st.template.clone(), st.genesis_digest)
        };
        if let Ok(genesis_chain) = template.instantiate_chain(&template.genesis_snapshot) {
            store
                .seed_genesis_if_empty(&genesis_chain, digest_bytes(&genesis_digest))
                .await
                .map_err(|e| format!("genesis seed: {e}"))?;
        }
    }

    let participants = state.lock().unwrap().scheme.participants().len();
    let mut priority_queue: VecDeque<ArchiveRequest> = VecDeque::new();
    let mut mtc_publish_queue: VecDeque<ArchiveRequest> = VecDeque::new();
    let mut read_queue: VecDeque<ArchiveRequest> = VecDeque::new();
    let mut pending_landmark_boundaries =
        reconcile_unpersisted_landmarks_on_open(store, state, participants)
            .await
            .map_err(|e| format!("L1 landmark recovery: {e}"))?;
    let mut closed = false;
    const MAX_QUEUED_MTC_PUBLISH: usize = 16;
    const MAX_RECENT_AUTH_PRE_COMMIT_BLOCKS: usize = 64;
    let mut recent_pre_commit_accounts: VecDeque<(
        u64,
        BTreeMap<AccountId, Option<PasskeyAccountState>>,
    )> = VecDeque::new();

    let route = |req: ArchiveRequest,
                 priority: &mut VecDeque<ArchiveRequest>,
                 mtc_pub: &mut VecDeque<ArchiveRequest>,
                 reads: &mut VecDeque<ArchiveRequest>| {
        match req {
            ArchiveRequest::SpeculativePrepare { .. }
            | ArchiveRequest::SpeculativeRegister { .. }
            | ArchiveRequest::SyncPendingBlocks(_)
            | ArchiveRequest::SpeculativeDiscard(_)
            | ArchiveRequest::PrefetchRawStates(_, _)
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
        // Landmark and MTC checkpoint writes have printed their own error by now.
        store.check_not_poisoned()?;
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
            store.flush_head().await?;
            if closed {
                return Ok(());
            }
            match rx.next().await {
                Some(r) => route(r, &mut priority_queue, &mut mtc_publish_queue, &mut read_queue),
                None => return Ok(()),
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
                    let failure = fatal(store, &res);
                    reply.send_lossy(res);
                    failure?;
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
                        store
                            .append_pending_block(height, simplex_digest, encoded)
                            .await?;
                    }
                }
                ArchiveRequest::SyncPendingBlocks(reply) => {
                    let res = store.sync_pending_blocks().await;
                    let failure = fatal(store, &res);
                    reply.send_lossy(res);
                    failure?;
                }
                ArchiveRequest::SpeculativeDiscard(prep_token) => {
                    let _ = store.discard_prepared_batch(prep_token);
                }
                ArchiveRequest::PrefetchRawStates(keys, reply) => {
                    reply.send_lossy(store.get_authenticated_states_batch(&keys).await.ok());
                }
                ArchiveRequest::Commit(mut entry, delta) => {
                    let pre_commit_accounts = if store
                        .commit_anchor()
                        .is_some_and(|a| a.height.checked_add(1) == Some(entry.height))
                    {
                        if let Some(ref hints) = delta.pre_commit_hints {
                            Some(hints.prior_accounts.clone())
                        } else {
                            let mut pre = BTreeMap::new();
                            let mut lookup_ids = Vec::new();
                            let mut lookup_keys = Vec::new();
                            for id in delta.accounts.keys() {
                                if id.is_system_reserved() {
                                    continue;
                                }
                                if delta.newly_created_accounts.contains(id) {
                                    pre.insert(*id, None);
                                } else {
                                    lookup_ids.push(*id);
                                    lookup_keys.push(rta_core::state_delta::acct_state_key(id));
                                }
                            }
                            if !lookup_keys.is_empty() {
                                let raws = store
                                    .get_raw_states_batch(&lookup_keys)
                                    .await
                                    .map_err(|e| {
                                        format!("pre-commit accounts batch #{}: {e}", entry.height)
                                    })?;
                                for (id, (_, raw_opt)) in lookup_ids.into_iter().zip(raws) {
                                    let acct = match raw_opt {
                                        Some(raw) => Some(
                                            rta_core::state_delta::decode_acct_value(&id, &raw)
                                                .map_err(|e| {
                                                    format!(
                                                        "decode pre-commit account #{}: {e}",
                                                        entry.height
                                                    )
                                                })?,
                                        ),
                                        None => None,
                                    };
                                    pre.insert(id, acct);
                                }
                            }
                            Some(pre)
                        }
                    } else {
                        None
                    };
                    let certified = !entry.encoded_certificate.is_empty();
                    let summary = store
                        .commit_entry(&mut entry, &delta)
                        .await
                        .map_err(|e| format!("commit block #{}: {e}", entry.height))?;
                    if let Some(pre) = pre_commit_accounts {
                        if recent_pre_commit_accounts
                            .back()
                            .is_some_and(|(h, _)| h.checked_add(1) != Some(entry.height))
                        {
                            recent_pre_commit_accounts.clear();
                        }
                        if recent_pre_commit_accounts.len() >= MAX_RECENT_AUTH_PRE_COMMIT_BLOCKS {
                            recent_pre_commit_accounts.pop_front();
                        }
                        recent_pre_commit_accounts.push_back((entry.height, pre));
                    } else {
                        recent_pre_commit_accounts.clear();
                    }
                    state.lock().unwrap().set_last_storage_commit(summary);
                    // A cold batch can end before its covering landmark, then
                    // switch to hot backfill. Count its boundaries just as on restart.
                    if is_l1_landmark_boundary(
                        delta.global_economics.genesis_unix_ms,
                        entry.height,
                        entry.ledger_block.timestamp_unix_ms,
                        entry.ledger_block.emission_slots,
                    ) {
                        pending_landmark_boundaries
                            .push_back(entry.simplex_block.effective_simplex_header());
                        if let Some(ks) = vote_keystore.as_mut() {
                            ks.record_voting_checkpoint().map_err(|e| {
                                format!("vote keystore rollback checkpoint #{}: {e}", entry.height)
                            })?;
                        }
                    }
                    if certified && entry.certified_digest == entry.digest
                        && !pending_landmark_boundaries.is_empty()
                    {
                        persist_pending_boundaries(
                            store,
                            state,
                            &mut pending_landmark_boundaries,
                            entry.simplex_block.effective_simplex_header(),
                            digest_bytes(&entry.digest),
                            &entry.certificate,
                        )
                        .await;
                    }
                    if !delta.appended_mtc_entries.is_empty() {
                        if let Some(publish_fn) = mtc_publisher.as_mut() {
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
                        .records
                        .and_then(|q| q.required_halt(entry.height, global.last_block_timestamp_ms))
                    {
                        let hook = state.lock().unwrap().upgrade_halt;
                        if let Some(halt) = hook {
                            store.flush_head().await.map_err(|e| {
                                format!("sync upgrade boundary #{}: {e}", entry.height)
                            })?;
                            halt(id);
                            return Ok(());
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
                    let failure = fatal(store, &res);
                    reply.send_lossy(Some(res));
                    failure?;
                }
                ArchiveRequest::PersistLandmark(mut lm) => {
                    if store.max_landmark_covered_height() < lm.tree_size {
                        let res = async {
                            // A `Stark` binds its number through the signed checkpoint digest.
                            if matches!(lm.auth, L1LandmarkAuthProof::QuorumCert { .. }) {
                                number_synced_landmark(store, &mut lm).await?;
                            }
                            if store.landmark_index(lm.landmark_id).is_some() {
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
                    let epoch = store.landmark_index(landmark_id).map_or(0, |lm| lm.epoch);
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
                    let failure = fatal(store, &res);
                    reply.send_lossy(Some(res));
                    failure?;
                }
                ArchiveRequest::PruneHotAuthUpTo(cutoff, reply) => {
                    let res = store.prune_hot_auth_up_to(cutoff).await;
                    let failure = fatal(store, &res);
                    reply.send_lossy(Some(res));
                    failure?;
                }
                _ => unreachable!(),
            }
        } else if let Some(req) = read_queue.pop_front() {
            match req {
                ArchiveRequest::AuthAccountsAt(height, ids, reply) => {
                    let Some(anchor_height) = store.commit_anchor().map(|a| a.height) else {
                        reply.send_lossy(None);
                        continue;
                    };
                    if anchor_height == height {
                        let keys: Vec<[u8; 32]> = ids
                            .iter()
                            .map(rta_core::state_delta::acct_state_key)
                            .collect();
                        // Mempool pre-admission lookups run before signature verification on
                        // untrusted sender IDs: use `get_raw_states_batch` (`0` disk I/O on
                        // nonexistent accounts via the in-RAM `Partitioned` prefix index, and
                        // constant-time leaf SHA-256 verification on existing external accounts)
                        // instead of building `O(log N)` QMDB exclusion proofs per spam sender.
                        let rows = store.get_raw_states_batch(&keys).await.and_then(|raws| {
                            ids.into_iter()
                                .zip(raws)
                                .map(|(id, (_, opt))| {
                                    let dec = opt
                                        .map(|r| rta_core::state_delta::decode_acct_value(&id, &r))
                                        .transpose()?;
                                    Ok((id, dec))
                                })
                                .collect::<Result<Vec<_>, String>>()
                        });
                        reply.send_lossy(rows.ok());
                    } else if anchor_height > height
                        && recent_pre_commit_accounts
                            .front()
                            .is_some_and(|(first_h, _)| *first_h <= height.saturating_add(1))
                        && recent_pre_commit_accounts
                            .back()
                            .is_some_and(|(last_h, _)| *last_h == anchor_height)
                    {
                        let mut out: Vec<Option<(AccountId, Option<PasskeyAccountState>)>> =
                            Vec::with_capacity(ids.len());
                        let mut miss_positions = Vec::new();
                        let mut miss_keys = Vec::new();
                        for (pos, id) in ids.into_iter().enumerate() {
                            if !id.is_system_reserved() {
                                if let Some(pre_val) = recent_pre_commit_accounts
                                    .iter()
                                    .filter(|(h, _)| *h > height)
                                    .find_map(|(_, m)| m.get(&id))
                                {
                                    out.push(Some((id, pre_val.clone())));
                                    continue;
                                }
                            }
                            out.push(None);
                            miss_positions.push((pos, id));
                            miss_keys.push(rta_core::state_delta::acct_state_key(&id));
                        }
                        let ok = if miss_keys.is_empty() {
                            Ok(out.into_iter().map(|x| x.unwrap()).collect())
                        } else {
                            store.get_raw_states_batch(&miss_keys).await.and_then(|raws| {
                                for ((pos, id), (_, opt)) in miss_positions.into_iter().zip(raws) {
                                    let dec = opt
                                        .map(|r| rta_core::state_delta::decode_acct_value(&id, &r))
                                        .transpose()?;
                                    out[pos] = Some((id, dec));
                                }
                                Ok(out.into_iter().map(|x| x.unwrap()).collect())
                            })
                        };
                        reply.send_lossy(ok.ok());
                    } else {
                        reply.send_lossy(None);
                    }
                }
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
                    reply.send_lossy(archived_range(store, from_height).await);
                }
                ArchiveRequest::Info(height, reply) => {
                    reply.send_lossy(archived_info(store, height, participants).await);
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
                    let mut fatal_err: Option<String> = None;
                    let mut proofs = Vec::with_capacity(keys.len());
                    let mut ok = true;
                    for (ci, chunk) in keys.chunks(4).enumerate() {
                        if ci > 0 {
                            if let Err(e) = yield_to_non_committing_priority_requests(
                                store,
                                rx,
                                &mut priority_queue,
                                &mut mtc_publish_queue,
                                &mut read_queue,
                                &mut closed,
                                route,
                            )
                            .await
                            {
                                fatal_err = Some(e);
                                ok = false;
                                break;
                            }
                        }
                        for k in chunk {
                            match store.prove_state_key_anchored(k).await {
                                Ok(p) => proofs.push(p),
                                Err(_) => {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        if !ok {
                            break;
                        }
                    }
                    reply.send_lossy(ok.then_some(proofs));
                    if let Some(e) = fatal_err {
                        return Err(e);
                    }
                }
                ArchiveRequest::ProveStateManyLight(keys, reply) => {
                    let mut fatal_err: Option<String> = None;
                    let anchor_opt = store.commit_anchor().cloned();
                    let mut out = Vec::with_capacity(keys.len());
                    let mut ok = anchor_opt.is_some() && store.check_not_poisoned().is_ok();
                    if let Some(ref anchor) = anchor_opt {
                        for (ci, chunk) in keys.chunks(4).enumerate() {
                            if !ok {
                                break;
                            }
                            if ci > 0 {
                                if let Err(e) = yield_to_non_committing_priority_requests(
                                    store,
                                    rx,
                                    &mut priority_queue,
                                    &mut mtc_publish_queue,
                                    &mut read_queue,
                                    &mut closed,
                                    route,
                                )
                                .await
                                {
                                    fatal_err = Some(e);
                                    ok = false;
                                    break;
                                }
                            }
                            for k in chunk {
                                match store.prove_state_key(k).await {
                                    Ok((root, proof))
                                        if <[u8; 32]>::from(root) == *anchor.state_root =>
                                    {
                                        out.push((*k, proof));
                                    }
                                    _ => {
                                        ok = false;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    reply.send_lossy(if ok {
                        anchor_opt.map(|a| (a, out))
                    } else {
                        None
                    });
                    if let Some(e) = fatal_err {
                        return Err(e);
                    }
                }
                ArchiveRequest::ListCollectionRecords {
                    ns_owner,
                    collection_slug,
                    slot,
                    cursor_after,
                    limit,
                    reply,
                } => {
                    let res = store
                        .list_collection_records_verified(
                            &ns_owner,
                            &collection_slug,
                            slot,
                            cursor_after.as_deref(),
                            limit,
                        )
                        .await;
                    reply.send_lossy(Some(res));
                }
                ArchiveRequest::ProveArchiveRetrievability { challenge, reply } => {
                    let res = store.build_archive_retrievability_proof(&challenge).await;
                    reply.send_lossy(Some(res));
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
                #[cfg(test)]
                ArchiveRequest::GetLandmarks(reply) => {
                    reply.send_lossy(Some(store.landmarks_list().await));
                }
                ArchiveRequest::ResolveLandmarkAuth {
                    target_height,
                    known_landmark_id,
                    reply,
                } => {
                    let out = async {
                        if target_height == 0 {
                            return None;
                        }
                        let id = match known_landmark_id {
                            Some(id) => id,
                            None => store.covering_landmark(target_height, 0)?,
                        };
                        store
                            .landmark_index(id)
                            .filter(|r| target_height <= r.tree_size)?;
                        let lm = store.read_landmark(id).await.ok()??;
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
                    }
                    .await;
                    reply.send_lossy(out);
                }
                ArchiveRequest::ServeL1HeaderTlog {
                    subpath,
                    want_cbor,
                    reply,
                } => {
                    reply.send_lossy(Some(store.serve_l1_header_tlog(&subpath, want_cbor).await));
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
                            if let Some(info) = archived_info(store, h, participants).await {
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
}
