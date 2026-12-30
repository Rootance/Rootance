//! Landmark-Anchored `qmdb::current::sync` + Content-Addressed External Value Sync (`Phase 3B`).
//!
//! Enables a fresh validator/gateway/archive store to bootstrap directly to an L1
//! Landmark-certified state snapshot `(height = H, state_root)` without executing historical
//! transactions `1..=H`. The caller supplies the trusted genesis digest and static anchor.
//! 1. Verifies `L1LandmarkRecord` offline (`Stark` 58-query `FinalityAggregateAir` against a
//!    pinned `32 B` `wots_validator_set_root`, or `QuorumCert` against pinned `ML-DSA-65` PKs);
//! 2. Verifies `target_header` (`1 <= H <= landmark.tree_size`) in `< 5 µs` against
//!    `landmark.post_header_log_root` via RFC 9162 inclusion proof;
//! 3. **Before** starting `qmdb::sync::sync`, authenticates the untrusted source's `ops_root`
//!    (`sync_target.root`) against `target_header.state_root` using Commonware's
//!    [`OpsRootWitness::verify::<Sha256>`] — closing the `ops_root -> canonical_state_root` gap;
//! 4. Runs `commonware_storage::qmdb::sync::sync` (`TenBillionScaleStateDb` or `SimPartitionedStateDb`),
//!    reconstructing the activity bitmap + grafted MMB tree and asserting `db.root() == state_root`
//!    and `WalCommitMeta` alignment;
//! 5. Streams all active external (`>= 64 B`) `FixedStateLeafV1` descriptors from the synced
//!    `StateDb`, fetches unique content-addressed blobs from the untrusted peer, verifies every
//!    blob via `verify_external_value_against_fixed_leaf` (`SHA-256` constant-time check), and
//!    persists them into `ExternalValueStore` (`Freezer`);
//! 6. Syncs `L1HeaderTiledLog` (`0..H`) verified against `target_header.parent_header_log_root` +
//!    `target_header.simplex_digest()`, syncs `MtcTiledLogStore` verified against
//!    `target_header.ct_mmb_root`, records the tip block + `GenesisStaticAnchor` + `CommitAnchor`
//!    + `L1LandmarkRecord`, and opens a live `StorageEngine` ready to validate `H + 1`.

use super::{
    value_store::ExternalValueStore, write_mtc_aux, ArchiveMode, BlockArchiveBackend, CommitAnchor,
    FixedStateLeaf, PersistedEngineMtcAux, SimPartitionedStateDb, StateDb, StateDbConfig,
    StorageEngine, StorageProfile, StoredBlockRecord, StoredHotAuthRecord, TenBillionScaleStateDb,
    WalCommitMeta, MAX_MTC_AUX_BYTES, RTA_STATE_MAX_VALUE_BYTES,
};
use bytes::Bytes;
use commonware_codec::DecodeExt as _;
use commonware_cryptography::{sha256::Digest as Sha256Digest, Sha256};
use commonware_parallel::Strategy;
use commonware_runtime::{
    buffer::paged::{page_size as aligned_page_size, CacheRef},
    ReadOptions, Spawner, Supervisor,
};
use commonware_storage::{
    archive::{
        immutable::{Archive as ImmutableArchive, Config as ImmutableArchiveConfig},
        prunable::{Archive as PrunableArchive, Config as PrunableArchiveConfig},
        Archive as _, Identifier as ArchiveIdentifier,
    },
    journal::{
        authenticated::{Config as AuthenticatedJournalConfig, ResidentHeight},
        contiguous::{
            fixed::{Config as FixedJournalConfig, Journal as FixedJournal},
            variable::{Config as VariableJournalConfig, Journal as VariableJournal},
            Contiguous as _,
        },
    },
    metadata::{Config as MetadataConfig, Metadata},
    mmb,
    qmdb::{
        self,
        any::ordered::fixed::Operation as FixedOrderedOperation,
        current::proof::OpsRootWitness,
        sync::{Config as QmdbSyncConfig, Source as QmdbSyncSource, Target as QmdbSyncTarget},
    },
    translator::{EightCap, FourCap},
    Context as StorageContext,
};
use commonware_utils::{
    sequence::{prefixed_u64::U64, FixedBytes},
    NZU32, NZU64, NZU8, NZUsize,
};
use futures::{pin_mut, StreamExt};
use rta_core::{
    block::{
        CanonicalSysOpEntry, CanonicalTxPayload, DetachedWitnessBundle, L1LandmarkRecord,
        SimplexHeader,
    },
    light_client::{
        decode_fixed_state_leaf_v1, verify_l1_landmark_record, DecodedFixedStateLeaf,
        FIXED_STATE_LEAF_BYTES,
    },
    mtc_plants::tiled_log::L1HeaderTiledLog,
    ring::PK_BYTES,
    state_delta::{decode_state_db_entry, DecodedStateEntry, GenesisStaticAnchor, TAG_BEACON_BUF},
};
use serde_bytes::ByteArray;
use std::{
    collections::BTreeSet,
    future::Future,
    num::{NonZeroU64, NonZeroUsize},
    ops::Range,
    path::PathBuf,
    sync::Arc,
};

/// Canonical fixed-leaf `StateDb` operation type streamed by `qmdb::sync::sync`.
pub type StateDbSyncOp = FixedOrderedOperation<mmb::Family, FixedBytes<32>, FixedStateLeaf>;

/// Manifest describing a Landmark-authenticated `StateDb` snapshot target (`Phase 3B`).
#[derive(Clone, Debug)]
pub struct LandmarkStateSyncManifest {
    pub target_header: SimplexHeader,
    pub header_inclusion_proof: Vec<u8>,
    pub sync_target: QmdbSyncTarget<mmb::Family, Sha256Digest>,
    pub ops_root_witness_bytes: Vec<u8>,
    pub genesis_static_anchor: GenesisStaticAnchor,
    pub genesis_simplex_digest: [u8; 32],
    pub tip_cold_block_record: StoredBlockRecord,
}

/// Summary returned upon completing [`StorageEngine::bootstrap_from_landmark_state_sync`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LandmarkStateSyncSummary {
    pub synced_height: u64,
    pub state_root: [u8; 32],
    pub ops_synced_start: u64,
    pub ops_synced_end: u64,
    pub external_values_synced: usize,
    pub header_leaves_synced: u64,
    pub mtc_ordinals_synced: u64,
}

/// Untrusted peer interface serving Merkle-proven QMDB operations plus content-addressed external
/// value blobs and transparency-log journals (every byte returned by this trait is treated as
/// untrusted and cryptographically verified before acceptance!).
pub trait StateSyncPeer: Send + Sync {
    type QmdbSource: QmdbSyncSource<
            Family = mmb::Family,
            Digest = Sha256Digest,
            Op = StateDbSyncOp,
        > + 'static;

    fn qmdb_source(&self) -> Self::QmdbSource;

    fn fetch_external_value(
        &self,
        value_sha256: &[u8; 32],
    ) -> impl Future<Output = Result<Option<Vec<u8>>, String>> + Send;

    fn fetch_header_digests(
        &self,
        range: Range<u64>,
    ) -> impl Future<Output = Result<Vec<[u8; 32]>, String>> + Send;

    fn fetch_mtc_journal_frames(
        &self,
        range: Range<u64>,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, String>> + Send;

    fn fetch_mtc_aux_bytes(
        &self,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, String>> + Send;

    /// Full archives need all bodies. Prunable replicas need the outstanding beacon round.
    fn fetch_cold_block(
        &self,
        height: u64,
    ) -> impl Future<Output = Result<StoredBlockRecord, String>> + Send {
        async move { Err(format!("STATE_SYNC_MISSING_ARCHIVE_BLOCK: #{height}")) }
    }

    fn fetch_beacon_witnesses(
        &self,
        height: u64,
    ) -> impl Future<Output = Result<DetachedWitnessBundle, String>> + Send {
        async move { Err(format!("STATE_SYNC_MISSING_BEACON_WITNESSES: #{height}")) }
    }
}

/// Lock-free `QmdbSyncSource` wrapper around `Arc<StorageEngine<E, S>>`.
pub struct SharedEngineQmdbSource<E: StorageContext + Spawner + Supervisor, S: Strategy>(
    pub Arc<StorageEngine<E, S>>,
);

impl<E: StorageContext + Spawner + Supervisor, S: Strategy> Clone
    for SharedEngineQmdbSource<E, S>
{
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<E: StorageContext + Spawner + Supervisor + 'static, S: Strategy> QmdbSyncSource
    for SharedEngineQmdbSource<E, S>
{
    type Family = mmb::Family;
    type Digest = Sha256Digest;
    type Op = StateDbSyncOp;
    type Error = qmdb::Error<mmb::Family>;

    async fn serve(
        &self,
        request: qmdb::sync::Request<mmb::Family>,
    ) -> qmdb::sync::source::Result<Self> {
        let db = self
            .0
            .try_db_ref()
            .map_err(|_| qmdb::Error::DataCorrupted("source StateDb poisoned"))?;
        db.serve(request).await
    }
}

impl<E: StorageContext + Spawner + Supervisor + 'static, S: Strategy> StateSyncPeer
    for Arc<StorageEngine<E, S>>
{
    type QmdbSource = SharedEngineQmdbSource<E, S>;

    fn qmdb_source(&self) -> Self::QmdbSource {
        SharedEngineQmdbSource(Arc::clone(self))
    }

    async fn fetch_cold_block(&self, height: u64) -> Result<StoredBlockRecord, String> {
        self.get_cold_block_record(height)
            .await?
            .ok_or_else(|| format!("STATE_SYNC_MISSING_ARCHIVE_BLOCK: #{height}"))
    }

    async fn fetch_beacon_witnesses(&self, height: u64) -> Result<DetachedWitnessBundle, String> {
        self.try_auth_archive_ref()?
            .get(ArchiveIdentifier::Index(height))
            .await
            .map_err(|e| format!("read beacon witnesses at #{height}: {e}"))?
            .and_then(|r| r.detached_witnesses)
            .ok_or_else(|| format!("STATE_SYNC_MISSING_BEACON_WITNESSES: #{height}"))
    }

    async fn fetch_external_value(
        &self,
        value_sha256: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, String> {
        self.try_value_store_ref()?
            .get_raw_external_blob_by_sha256(value_sha256)
            .await
    }

    async fn fetch_header_digests(&self, range: Range<u64>) -> Result<Vec<[u8; 32]>, String> {
        self.check_not_poisoned()?;
        let hj = self
            .header_journal
            .as_ref()
            .ok_or("source L1HeaderTiledLog journal missing")?;
        let bounds = hj.bounds();
        if range.start < bounds.start || range.end > bounds.end {
            return Err(format!(
                "requested header digest range {:?} outside {:?}",
                range, bounds
            ));
        }
        if range.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity((range.end - range.start) as usize);
        let stream = hj
            .replay(range, NZUsize!(64 * 1024), ReadOptions::default())
            .await
            .map_err(|e| format!("source header_journal replay failed: {e}"))?;
        pin_mut!(stream);
        while let Some(batch_res) = stream.next().await {
            let batch = batch_res.map_err(|e| format!("source header_journal frame error: {e}"))?;
            for fb in batch.items {
                let arr: [u8; 32] = fb
                    .as_ref()
                    .try_into()
                    .map_err(|_| "header digest length != 32".to_string())?;
                out.push(arr);
            }
        }
        Ok(out)
    }

    async fn fetch_mtc_journal_frames(&self, range: Range<u64>) -> Result<Vec<Vec<u8>>, String> {
        self.check_not_poisoned()?;
        let mj = self
            .mtc_journal
            .as_ref()
            .ok_or("source MtcTiledLogStore journal missing")?;
        let bounds = mj.bounds();
        if range.start < bounds.start || range.end > bounds.end {
            return Err(format!(
                "requested MTC journal range {:?} outside {:?}",
                range, bounds
            ));
        }
        if range.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity((range.end - range.start) as usize);
        let stream = mj
            .replay(range, NZUsize!(64 * 1024), ReadOptions::default())
            .await
            .map_err(|e| format!("source mtc_journal replay failed: {e}"))?;
        pin_mut!(stream);
        while let Some(batch_res) = stream.next().await {
            let batch = batch_res.map_err(|e| format!("source mtc_journal frame error: {e}"))?;
            out.extend(batch.items);
        }
        Ok(out)
    }

    async fn fetch_mtc_aux_bytes(&self) -> Result<Option<Vec<u8>>, String> {
        self.check_not_poisoned()?;
        let anchor = self.commit_anchor().ok_or("missing source CommitAnchor")?;
        // Local disk anchors refer to publication files on the source. Transfer the
        // committed generation layout without importing the peer's publication cache.
        let layout = self
            .mtc_store
            .inner()
            .to_frontier_only_clone()
            .to_disk_anchor_bytes()?;
        let aux = PersistedEngineMtcAux {
            committed_height: anchor.height,
            journal_ordinals: self.mtc_journal_ordinals,
            post_ct_mmb_leaves: anchor.ct_mmb_leaves,
            post_ct_mmb_root: anchor.ct_mmb_root,
            portable_store_bytes: layout.into(),
        };
        cbor2::to_canonical_vec(&aux)
            .map(Some)
            .map_err(|e| format!("encode PersistedEngineMtcAux: {e}"))
    }
}

fn tuning_for_profile(
    profile: StorageProfile,
) -> (
    CacheRef,
    ResidentHeight,
    NonZeroU64,
    NonZeroU64,
    NonZeroU64,
    NonZeroUsize,
    NonZeroUsize,
    NonZeroUsize,
    NonZeroUsize,
) {
    match profile {
        StorageProfile::Production {
            page_cache_mb,
            init_concurrency,
            ..
        } => {
            let pages = NonZeroUsize::new((page_cache_mb.max(16)) * 64).unwrap();
            let init_conc = NonZeroUsize::new(init_concurrency.clamp(1, 32)).unwrap();
            (
                CacheRef::new(aligned_page_size(16_384), pages),
                ResidentHeight::new(8).expect("valid resident height 8"),
                NZU64!(65_536),
                NZU64!(16_384),
                NZU64!(65_536),
                NZUsize!(1024 * 1024),
                NZUsize!(1024 * 1024),
                NZUsize!(4 * 1024 * 1024),
                init_conc,
            )
        }
        StorageProfile::Simulation { .. } | StorageProfile::SimulationTenBillionIndex { .. } => (
            CacheRef::new(aligned_page_size(4_096), NZUsize!(256)),
            ResidentHeight::new(5).expect("valid resident height 5"),
            NZU64!(256),
            NZU64!(128),
            NZU64!(256),
            NZUsize!(64 * 1024),
            NZUsize!(64 * 1024),
            NZUsize!(256 * 1024),
            NZUsize!(1),
        ),
    }
}

impl<E: StorageContext + Spawner + Supervisor, S: Strategy> StorageEngine<E, S> {
    /// Exports a self-contained [`LandmarkStateSyncManifest`] at this engine's current committed
    /// tip `target_header.height`, anchored under `landmark` (`target_header.height <= landmark.tree_size`).
    pub async fn export_landmark_state_sync_manifest(
        &self,
        landmark: &L1LandmarkRecord,
        target_header: SimplexHeader,
    ) -> Result<LandmarkStateSyncManifest, String> {
        self.check_not_poisoned()?;
        let anchor = self
            .commit_anchor
            .as_ref()
            .ok_or("cannot export state sync manifest from unseeded StorageEngine")?;
        if anchor.height != target_header.height
            || *anchor.state_root != *target_header.state_root
            || *anchor.simplex_digest != target_header.simplex_digest()
        {
            return Err(
                "target_header does not match StorageEngine's currently committed StateDb tip"
                    .into(),
            );
        }
        if target_header.height == 0 || target_header.height > landmark.tree_size {
            return Err(format!(
                "target_header height #{} outside landmark #{} tree_size {}",
                target_header.height, landmark.landmark_id, landmark.tree_size
            ));
        }
        let header_inclusion_proof = self
            .header_log
            .build_inclusion_proof_at_size(landmark.tree_size, target_header.height - 1)?;
        let db = self.try_db_ref()?;
        let sync_target = db.sync_target();
        let ops_root_witness_bytes = db.ops_root_witness_encoded();
        let genesis_static_anchor = self
            .genesis_static_anchor()?
            .ok_or("missing GenesisStaticAnchor in HeadMeta")?;
        let genesis_simplex_digest: [u8; 32] = self
            .try_head_meta_ref()?
            .get(&super::meta_genesis_digest_key())
            .ok_or("missing genesis_simplex_digest in HeadMeta")?
            .as_slice()
            .try_into()
            .map_err(|_| "genesis_simplex_digest length != 32".to_string())?;
        let tip_cold_block_record = self
            .get_cold_block_record(target_header.height)
            .await?
            .ok_or("missing tip cold StoredBlockRecord in BlockArchive")?;

        Ok(LandmarkStateSyncManifest {
            target_header,
            header_inclusion_proof,
            sync_target,
            ops_root_witness_bytes,
            genesis_static_anchor,
            genesis_simplex_digest,
            tip_cold_block_record,
        })
    }

    /// Bootstraps a fresh `StorageEngine` directly at `manifest.target_header.height` using
    /// Landmark-authenticated `qmdb::sync::sync` + `SHA-256`-verified external `Freezer` value
    /// sync (`Phase 3B`). Use the same independently trusted local genesis inputs as
    /// [`Self::check_genesis`]. Neither field in the peer manifest is covered by the landmark.
    #[allow(clippy::too_many_arguments)]
    pub async fn bootstrap_from_landmark_state_sync<P: StateSyncPeer>(
        context: E,
        partition_prefix: &str,
        strategy: S,
        profile: StorageProfile,
        mtc_tile_dir: Option<PathBuf>,
        landmark: &L1LandmarkRecord,
        validator_pks: Option<&[[u8; PK_BYTES]]>,
        pinned_wots_validator_root: Option<&[u8; 32]>,
        genesis_digest: &[u8; 32],
        genesis_anchor: &GenesisStaticAnchor,
        manifest: &LandmarkStateSyncManifest,
        peer: &P,
    ) -> Result<(Self, LandmarkStateSyncSummary), String> {
        // 1. Offline post-quantum verification of `L1LandmarkRecord` (`Stark` or `QuorumCert`):
        let trusted_lm =
            verify_l1_landmark_record(landmark, validator_pks, pinned_wots_validator_root)?;

        // 2. Authenticate `target_header` (`0` extra signatures, `< 5 µs`) against `trusted_lm`:
        trusted_lm
            .verify_target_header(&manifest.target_header, &manifest.header_inclusion_proof)?;
        if manifest.target_header.chain_id != manifest.genesis_static_anchor.chain_id {
            return Err("STATE_SYNC_GENESIS_CHAIN_ID_MISMATCH".into());
        }
        if &manifest.genesis_simplex_digest != genesis_digest
            || &manifest.genesis_static_anchor != genesis_anchor
        {
            return Err("STATE_SYNC_GENESIS_MISMATCH".into());
        }
        let target_height = manifest.target_header.height;
        let target_simplex_digest = manifest.target_header.simplex_digest();
        manifest.tip_cold_block_record.validate_encoded_size()?;
        manifest
            .tip_cold_block_record
            .check_cold_summary(&manifest.target_header)
            .map_err(|e| format!("STATE_SYNC_TIP_BLOCK_RECORD_HEADER_MISMATCH: {e}"))?;
        let tip_blk_hdr = super::retrievability::verify_cold_simplex_block_body(
            &manifest.tip_cold_block_record.simplex_block,
            &manifest.target_header.chain_id,
            target_height,
        )
        .map_err(|e| format!("STATE_SYNC_TIP_BLOCK_BODY_INVALID: {e}"))?;
        if tip_blk_hdr != manifest.target_header {
            return Err("STATE_SYNC_TIP_BLOCK_BODY_HEADER_MISMATCH".into());
        }

        // 3. CRITICAL: Authenticate `manifest.sync_target.root` (`ops_root`) against
        //    `manifest.target_header.state_root` via `OpsRootWitness` BEFORE syncing a single op!
        let expected_state_root = Sha256Digest::from(*manifest.target_header.state_root);
        let ops_witness = OpsRootWitness::<mmb::Family, Sha256Digest>::decode(
            Bytes::copy_from_slice(&manifest.ops_root_witness_bytes),
        )
        .map_err(|e| format!("STATE_SYNC_INVALID_OPS_ROOT_WITNESS: {e}"))?;
        if !ops_witness.verify::<Sha256>(&manifest.sync_target.root, &expected_state_root) {
            return Err("STATE_SYNC_OPS_ROOT_WITNESS_MISMATCH".into());
        }

        Self::check_state_layout(&context, partition_prefix).await?;
        let sync_ctx = context.child("state_sync_bootstrap");
        let (
            page_cache,
            resident_height,
            qmdb_items_per_section,
            archive_items_per_section,
            mmb_items_per_blob,
            write_buf,
            replay_buf,
            init_buf,
            init_concurrency,
        ) = tuning_for_profile(profile);

        let qmdb_cfg = StateDbConfig {
            merkle: AuthenticatedJournalConfig {
                partition: format!("{partition_prefix}-state-merkle"),
                resident_height,
                replay_buffer: replay_buf,
                strategy: strategy.clone(),
            },
            log: FixedJournalConfig {
                partition: format!("{partition_prefix}-state-log"),
                items_per_blob: qmdb_items_per_section,
                write_buffer: write_buf,
                replay_buffer: replay_buf,
                page_cache: page_cache.clone(),
            },
            grafted_metadata_partition: format!("{partition_prefix}-state-grafted-meta"),
            translator: FourCap,
            init_buffer: init_buf,
            init_concurrency,
        };

        // 4. Execute `commonware_storage::qmdb::sync::sync` (`P = 3` or `P = 2`), verifying every
        //    operation batch and boundary pinned node against `manifest.sync_target.root`!
        let ops_synced_start = *manifest.sync_target.range.start();
        let ops_synced_end = *manifest.sync_target.range.end();
        let synced_db: StateDb<E, S> = if profile.uses_p16m_index() {
            let db = qmdb::sync::sync(QmdbSyncConfig::<TenBillionScaleStateDb<E, S>, _> {
                context: sync_ctx.child("qmdb_p16m"),
                source: peer.qmdb_source(),
                target: manifest.sync_target.clone(),
                max_outstanding_requests: NZUsize!(4),
                fetch_batch_size: NZU64!(1024),
                apply_batch_size: NZU64!(2048),
                db_config: qmdb_cfg,
                update_rx: None,
                finish_rx: None,
                reached_target_tx: None,
            })
            .await
            .map_err(|e| format!("STATE_SYNC_QMDB_SYNC_FAILED: {e}"))?;
            StateDb::P16mFourCap(Box::new(db))
        } else {
            let db = qmdb::sync::sync(QmdbSyncConfig::<SimPartitionedStateDb<E, S>, _> {
                context: sync_ctx.child("qmdb_p64k"),
                source: peer.qmdb_source(),
                target: manifest.sync_target.clone(),
                max_outstanding_requests: NZUsize!(4),
                fetch_batch_size: NZU64!(512),
                apply_batch_size: NZU64!(1024),
                db_config: qmdb_cfg,
                update_rx: None,
                finish_rx: None,
                reached_target_tx: None,
            })
            .await
            .map_err(|e| format!("STATE_SYNC_QMDB_SYNC_FAILED: {e}"))?;
            StateDb::P64kFourCap(Box::new(db))
        };

        if synced_db.root() != expected_state_root {
            return Err(format!(
                "STATE_SYNC_CANONICAL_ROOT_MISMATCH: synced={} != header={}",
                hex::encode(<[u8; 32]>::from(synced_db.root())),
                hex::encode(*manifest.target_header.state_root)
            ));
        }

        let wm_fb = synced_db
            .get_metadata()
            .await
            .map_err(|e| format!("STATE_SYNC_GET_METADATA_FAILED: {e}"))?
            .ok_or("STATE_SYNC_MISSING_WAL_COMMIT_META")?;
        let wm = WalCommitMeta::from_fixed_bytes(&wm_fb);
        if wm.height != target_height
            || wm.block_mmb_leaves != target_height
            || *wm.ct_mmb_root != *manifest.target_header.ct_mmb_root
        {
            return Err("STATE_SYNC_WAL_COMMIT_META_HEADER_MISMATCH".into());
        }

        // 5. Fetch values as we scan the authenticated leaves. Freezer deduplicates on
        // insert, so there is no second, state-sized in-memory index of external values.
        let synced_db = synced_db
            .sync()
            .await
            .map_err(|e| format!("STATE_SYNC_DB_SYNC_FAILED: {e}"))?;

        let mut value_store = ExternalValueStore::open(
            sync_ctx.child("value_store"),
            partition_prefix,
            profile,
            page_cache.clone(),
            write_buf,
            replay_buf,
        )
        .await?;
        let mut external_values_synced = 0usize;
        let mut beacon_heights = BTreeSet::new();
        {
            let stream = synced_db.stream_range(..);
            pin_mut!(stream);
            while let Some(item) = stream.next().await {
                let (key, leaf_fb) =
                    item.map_err(|e| format!("STATE_SYNC_STREAM_ACTIVE_LEAVES_FAILED: {e}"))?;
                let leaf: &[u8; FIXED_STATE_LEAF_BYTES] = leaf_fb
                    .as_ref()
                    .try_into()
                    .map_err(|_| "StateDb FixedStateLeaf length != 64".to_string())?;
                let seed_bytes = match decode_fixed_state_leaf_v1(leaf)? {
                    DecodedFixedStateLeaf::Inline(raw) if raw.first() == Some(&TAG_BEACON_BUF) => {
                        raw.to_vec()
                    }
                    DecodedFixedStateLeaf::Inline(_) => continue,
                    DecodedFixedStateLeaf::External {
                        tag7, value_sha256, ..
                    } => {
                        let blob =
                            peer.fetch_external_value(&value_sha256)
                                .await?
                                .ok_or_else(|| {
                                    format!(
                                        "STATE_SYNC_PEER_MISSING_EXTERNAL_VALUE: sha256={}",
                                        hex::encode(value_sha256)
                                    )
                                })?;
                        let seed = (tag7 == TAG_BEACON_BUF).then(|| blob.clone());
                        if value_store
                            .put_verified_external_blob_nosync(leaf, blob)
                            .await?
                        {
                            external_values_synced += 1;
                        }
                        let Some(raw) = seed else { continue };
                        raw
                    }
                };
                let key = key.as_ref().try_into().map_err(|_| "invalid StateDb key")?;
                let DecodedStateEntry::BeaconSeedCommitment(seed) =
                    decode_state_db_entry(key, &seed_bytes)?
                else {
                    return Err("invalid beacon commitment".into());
                };
                if !(1..=target_height).contains(&seed.committed_height) {
                    return Err("STATE_SYNC_INVALID_BEACON_HEIGHT".into());
                }
                beacon_heights.insert(seed.committed_height);
            }
        }
        drop(synced_db);
        value_store.sync().await?;
        drop(value_store);

        // 6. Sync `L1HeaderTiledLog` (`0..wm.block_mmb_leaves`) and verify cryptographically
        //    against `manifest.target_header.parent_header_log_root` + `target_simplex_digest`!
        let mut header_journal = FixedJournal::<E, FixedBytes<32>>::init_at_most(
            sync_ctx.child("l1_hdr_tlog"),
            FixedJournalConfig {
                partition: format!("{partition_prefix}-l1-hdr-tlog"),
                items_per_blob: mmb_items_per_blob,
                write_buffer: write_buf,
                replay_buffer: replay_buf,
                page_cache: page_cache.clone(),
            },
            0,
        )
        .await
        .map_err(|e| format!("STATE_SYNC_HEADER_JOURNAL_INIT_FAILED: {e}"))?;
        let header_tile_dir = mtc_tile_dir.as_ref().map(|d| d.join("l1_headers"));
        let mut verify_header_log = L1HeaderTiledLog::with_tile_dir(header_tile_dir)?;
        let mut fetched_hdrs = 0u64;
        while fetched_hdrs < wm.block_mmb_leaves {
            let batch_end = (fetched_hdrs + 4096).min(wm.block_mmb_leaves);
            let digests = peer.fetch_header_digests(fetched_hdrs..batch_end).await?;
            if digests.len() as u64 != batch_end - fetched_hdrs {
                return Err("STATE_SYNC_TRUNCATED_HEADER_DIGEST_BATCH".into());
            }
            for d in digests {
                if fetched_hdrs + 1 == wm.block_mmb_leaves {
                    if verify_header_log.root_hash()
                        != *manifest.target_header.parent_header_log_root
                    {
                        return Err("STATE_SYNC_PARENT_HEADER_LOG_ROOT_MISMATCH".into());
                    }
                    if d != target_simplex_digest {
                        return Err("STATE_SYNC_TIP_HEADER_DIGEST_MISMATCH".into());
                    }
                }
                verify_header_log.append_header_digest(&d)?;
                let (next_hj, _) = header_journal
                    .append(&FixedBytes::new(d))
                    .await
                    .map_err(|e| format!("STATE_SYNC_HEADER_JOURNAL_APPEND_FAILED: {e}"))?;
                header_journal = next_hj;
                fetched_hdrs += 1;
            }
        }
        let post_header_log_root = verify_header_log.root_hash();
        if target_height == trusted_lm.tree_size
            && post_header_log_root != *trusted_lm.post_header_log_root
        {
            return Err("STATE_SYNC_LANDMARK_POST_HEADER_LOG_ROOT_MISMATCH".into());
        }
        let _ = verify_header_log.save_sealed_frontier();
        let header_journal = header_journal
            .sync()
            .await
            .map_err(|e| format!("STATE_SYNC_HEADER_JOURNAL_SYNC_FAILED: {e}"))?;
        drop(verify_header_log);

        // 7. Sync `mtc_tlog_journal` (`0..target_journal_ordinals`), verified on reopen against
        //    `wm.ct_mmb_root == manifest.target_header.ct_mmb_root`!
        let target_mtc_ordinals = if wm.ct_journal_ordinals > 0 {
            wm.ct_journal_ordinals
        } else {
            wm.ct_mmb_leaves
        };
        let mut mtc_journal = VariableJournal::<E, Vec<u8>>::init_at_most(
            sync_ctx.child("mtc_tlog_journal"),
            VariableJournalConfig {
                partition: format!("{partition_prefix}-mtc-tlog-journal"),
                items_per_section: qmdb_items_per_section,
                write_buffer: write_buf,
                replay_buffer: replay_buf,
                compression: None,
                codec_config: ((0..=RTA_STATE_MAX_VALUE_BYTES).into(), ()),
                page_cache: page_cache.clone(),
            },
            0,
        )
        .await
        .map_err(|e| format!("STATE_SYNC_MTC_JOURNAL_INIT_FAILED: {e}"))?;
        let mut fetched_mtc = 0u64;
        while fetched_mtc < target_mtc_ordinals {
            let batch_end = (fetched_mtc + 1024).min(target_mtc_ordinals);
            let frames = peer
                .fetch_mtc_journal_frames(fetched_mtc..batch_end)
                .await?;
            if frames.len() as u64 != batch_end - fetched_mtc {
                return Err("STATE_SYNC_TRUNCATED_MTC_JOURNAL_BATCH".into());
            }
            for f in frames {
                if f.len() > RTA_STATE_MAX_VALUE_BYTES {
                    return Err(format!(
                        "STATE_SYNC_MTC_JOURNAL_FRAME_TOO_LARGE: {} B > {RTA_STATE_MAX_VALUE_BYTES} B",
                        f.len()
                    ));
                }
                let (ordinal, ..) = super::decode_mtc_journal_frame(&f)?;
                if ordinal != fetched_mtc {
                    return Err("STATE_SYNC_MTC_JOURNAL_ORDINAL_MISMATCH".into());
                }
                let (next_mj, _) = mtc_journal
                    .append(&f)
                    .await
                    .map_err(|e| format!("STATE_SYNC_MTC_JOURNAL_APPEND_FAILED: {e}"))?;
                mtc_journal = next_mj;
                fetched_mtc += 1;
            }
        }
        let mtc_journal = mtc_journal
            .sync()
            .await
            .map_err(|e| format!("STATE_SYNC_MTC_JOURNAL_SYNC_FAILED: {e}"))?;
        drop(mtc_journal);

        // 8. Persist `tip_cold_block_record` in `BlockArchive` and write `GenesisStaticAnchor` +
        //    `CommitAnchor` + optional `PersistedEngineMtcAux` into `HeadMeta` + `landmark_journal`:
        let mut archive = match profile.archive_mode() {
            ArchiveMode::ValidatorPrunable { .. } => {
                let arch = PrunableArchive::init(
                    sync_ctx.child("block_archive"),
                    PrunableArchiveConfig {
                        translator: EightCap,
                        metadata_partition: format!("{partition_prefix}-archive-meta"),
                        key_partition: format!("{partition_prefix}-archive-key"),
                        key_page_cache: page_cache.clone(),
                        value_partition: format!("{partition_prefix}-archive-val"),
                        compression: Some(3),
                        codec_config: (),
                        items_per_section: archive_items_per_section,
                        key_write_buffer: write_buf,
                        value_write_buffer: write_buf,
                        replay_buffer: replay_buf,
                    },
                )
                .await
                .map_err(|e| format!("STATE_SYNC_ARCHIVE_INIT_FAILED: {e}"))?;
                BlockArchiveBackend::Prunable(arch)
            }
            ArchiveMode::FullImmutable => {
                let (
                    freezer_table_initial_size,
                    freezer_table_resize_chunk_size,
                    freezer_value_target_size,
                ) = match profile {
                    StorageProfile::Production { .. } => (65_536, NZU32!(8_192), 64 * 1024 * 1024),
                    StorageProfile::Simulation { .. }
                    | StorageProfile::SimulationTenBillionIndex { .. } => {
                        (1_024, NZU32!(256), 1024 * 1024)
                    }
                };
                let arch = ImmutableArchive::init(
                    sync_ctx.child("block_archive"),
                    ImmutableArchiveConfig {
                        metadata_partition: format!("{partition_prefix}-imm-archive-meta"),
                        freezer_table_partition: format!("{partition_prefix}-imm-freezer-table"),
                        freezer_table_initial_size,
                        freezer_table_resize_frequency: NZU8!(4),
                        freezer_table_resize_chunk_size,
                        freezer_key_partition: format!("{partition_prefix}-imm-freezer-key"),
                        freezer_key_page_cache: page_cache.clone(),
                        freezer_value_partition: format!("{partition_prefix}-imm-freezer-val"),
                        freezer_value_target_size,
                        freezer_value_compression: Some(3),
                        ordinal_partition: format!("{partition_prefix}-imm-ordinal"),
                        items_per_section: archive_items_per_section,
                        freezer_key_write_buffer: write_buf,
                        freezer_value_write_buffer: write_buf,
                        ordinal_write_buffer: write_buf,
                        replay_buffer: replay_buf,
                        codec_config: (),
                    },
                )
                .await
                .map_err(|e| format!("STATE_SYNC_IMM_ARCHIVE_INIT_FAILED: {e}"))?;
                BlockArchiveBackend::Immutable(arch)
            }
        };
        // A tip-only archive would open successfully but immediately fail the first
        // historical retrieval or scrub. Compare each body with the verified journal.
        let first_body = match profile.archive_mode() {
            ArchiveMode::FullImmutable => 1,
            ArchiveMode::ValidatorPrunable { .. } => {
                beacon_heights.first().copied().unwrap_or(target_height)
            }
        };
        for h in first_body..target_height {
            let rec = peer.fetch_cold_block(h).await?;
            rec.validate_encoded_size()?;
            let digest = header_journal
                .read(h - 1)
                .await
                .map_err(|e| format!("STATE_SYNC_HEADER_READ_FAILED at #{h}: {e}"))?;
            if digest.as_ref() != rec.simplex_digest.as_slice() {
                return Err(format!("STATE_SYNC_ARCHIVE_DIGEST_MISMATCH at #{h}"));
            }
            let header = super::retrievability::verify_cold_simplex_block_body(
                &rec.simplex_block,
                &genesis_anchor.chain_id,
                h,
            )?;
            rec.check_cold_summary(&header)?;
            archive = archive
                .put(h, digest, &rec)
                .await
                .map_err(|e| format!("STATE_SYNC_ARCHIVE_PUT_FAILED at #{h}: {e}"))?;
        }
        drop(header_journal);
        let archive = archive
            .put(
                target_height,
                FixedBytes::new(target_simplex_digest),
                &manifest.tip_cold_block_record,
            )
            .await
            .map_err(|e| format!("STATE_SYNC_ARCHIVE_PUT_TIP_FAILED: {e}"))?;
        let archive = archive
            .sync()
            .await
            .map_err(|e| format!("STATE_SYNC_ARCHIVE_SYNC_FAILED: {e}"))?;
        drop(archive);

        let mut head_meta = Metadata::<E, U64, Vec<u8>>::init(
            sync_ctx.child("head_meta"),
            MetadataConfig {
                partition: format!("{partition_prefix}-head-meta"),
                codec_config: ((0..=MAX_MTC_AUX_BYTES).into(), ()),
            },
        )
        .await
        .map_err(|e| format!("STATE_SYNC_HEAD_META_INIT_FAILED: {e}"))?;
        let static_bytes = cbor2::to_canonical_vec(genesis_anchor)
            .map_err(|e| format!("encode GenesisStaticAnchor: {e}"))?;
        head_meta.put(super::meta_genesis_key(), static_bytes);
        head_meta.put(super::meta_genesis_digest_key(), genesis_digest.to_vec());
        if let Some(aux_raw) = peer.fetch_mtc_aux_bytes().await? {
            if aux_raw.len() > MAX_MTC_AUX_BYTES {
                return Err(format!(
                    "STATE_SYNC_MTC_AUX_TOO_LARGE: {} B > {MAX_MTC_AUX_BYTES} B",
                    aux_raw.len()
                ));
            }
            let aux: PersistedEngineMtcAux = cbor2::from_slice(&aux_raw)
                .map_err(|e| format!("STATE_SYNC_INVALID_MTC_AUX: {e}"))?;
            if aux.committed_height > target_height || aux.journal_ordinals > target_mtc_ordinals {
                return Err("STATE_SYNC_MTC_AUX_AHEAD_OF_TARGET".into());
            }
            if aux.committed_height == target_height
                && aux.journal_ordinals == target_mtc_ordinals
                && (*aux.post_ct_mmb_root != *wm.ct_mmb_root
                    || aux.post_ct_mmb_leaves != wm.ct_mmb_leaves)
            {
                return Err("STATE_SYNC_MTC_AUX_ROOT_MISMATCH".into());
            }
            // Empty rotations and retired generations have no journal entries of their own.
            write_mtc_aux(&mut head_meta, aux_raw)?;
        }
        let commit_anchor = CommitAnchor {
            height: target_height,
            header_hash: manifest.target_header.header_hash,
            simplex_digest: ByteArray::new(target_simplex_digest),
            state_root: manifest.target_header.state_root,
            block_mmb_leaves: wm.block_mmb_leaves,
            block_mmb_root: ByteArray::new(post_header_log_root),
            ct_mmb_leaves: wm.ct_mmb_leaves,
            ct_mmb_root: wm.ct_mmb_root,
        };
        let anchor_bytes = cbor2::to_canonical_vec(&commit_anchor)
            .map_err(|e| format!("encode CommitAnchor: {e}"))?;
        head_meta.put(super::meta_commit_anchor_key(), anchor_bytes);
        let head_meta = head_meta
            .sync()
            .await
            .map_err(|e| format!("STATE_SYNC_HEAD_META_SYNC_FAILED: {e}"))?;
        drop(head_meta);

        if landmark.tree_size <= target_height {
            let lm_journal = VariableJournal::<E, Vec<u8>>::init(
                sync_ctx.child("landmark_journal"),
                VariableJournalConfig {
                    partition: format!("{partition_prefix}-landmark-journal"),
                    items_per_section: archive_items_per_section,
                    write_buffer: write_buf,
                    replay_buffer: replay_buf,
                    compression: None,
                    codec_config: ((0..=MAX_MTC_AUX_BYTES).into(), ()),
                    page_cache,
                },
            )
            .await
            .map_err(|e| format!("STATE_SYNC_LANDMARK_JOURNAL_INIT_FAILED: {e}"))?;
            let lm_bytes = cbor2::to_canonical_vec(landmark)
                .map_err(|e| format!("encode L1LandmarkRecord: {e}"))?;
            let (lm_journal, _) = lm_journal
                .append(&lm_bytes)
                .await
                .map_err(|e| format!("STATE_SYNC_LANDMARK_APPEND_FAILED: {e}"))?;
            let lm_journal = lm_journal
                .sync()
                .await
                .map_err(|e| format!("STATE_SYNC_LANDMARK_SYNC_FAILED: {e}"))?;
            drop(lm_journal);
        }

        // 9. Open the fully aligned 4-pillar `StorageEngine` (which also builds and checkpoints
        //    `SecondaryCollectionIndex` and cross-checks `MtcTiledLogStore.ct_mmb_root` ==
        //    `target_header.ct_mmb_root`!).
        let mut engine = Self::open_with_mtc_dir(
            context.child("state_sync_live"),
            partition_prefix,
            strategy,
            profile,
            mtc_tile_dir,
        )
        .await?;
        let opened_anchor = engine
            .commit_anchor()
            .ok_or("STATE_SYNC_OPENED_ENGINE_MISSING_COMMIT_ANCHOR")?;
        if opened_anchor.height != target_height
            || *opened_anchor.state_root != *manifest.target_header.state_root
            || *opened_anchor.ct_mmb_root != *manifest.target_header.ct_mmb_root
            || *opened_anchor.block_mmb_root != post_header_log_root
        {
            return Err("STATE_SYNC_OPENED_ENGINE_ANCHOR_MISMATCH".into());
        }
        // StateDb commits only seed digests. Ephemeral seeds are in the cold body,
        // while legacy seeds need the detached witnesses for live settlement.
        for h in beacon_heights {
            let rec = engine
                .get_cold_block_record(h)
                .await?
                .ok_or("missing beacon commitment block")?;
            let block: crate::consensus_node::SimplexBlock =
                cbor2::from_slice(&rec.simplex_block).map_err(|e| e.to_string())?;
            if !block
                .canonical_sys_ops
                .iter()
                .any(|op| matches!(op, CanonicalSysOpEntry::SubmitBeaconSeed { .. }))
                && !block
                    .canonical_txs
                    .iter()
                    .any(|tx| matches!(tx.payload, CanonicalTxPayload::SubmitBeaconSeed { .. }))
            {
                continue;
            }
            let witnesses = peer.fetch_beacon_witnesses(h).await?;
            let header = block.header.ok_or("missing beacon block header")?;
            if witnesses.stateless_state_witness.is_some()
                || witnesses.tx_witnesses.len() != block.canonical_txs.len()
                || witnesses.sysop_witnesses.len() != block.canonical_sys_ops.len()
                || witnesses.subtree_root() != *header.witness_subtree_root
            {
                return Err(format!("STATE_SYNC_INVALID_BEACON_WITNESSES at #{h}"));
            }
            let hot = StoredHotAuthRecord {
                simplex_finality_cert: Default::default(),
                detached_witnesses: Some(witnesses),
                certified_digest: None,
            };
            hot.validate_encoded_size()?;
            let auth = engine
                .take_auth_archive()?
                .put(h, FixedBytes::new(*rec.simplex_digest), &hot)
                .await
                .map_err(|e| format!("write beacon witnesses at #{h}: {e}"))?;
            engine.auth_archive = Some(
                auth.sync()
                    .await
                    .map_err(|e| format!("sync beacon witnesses: {e}"))?,
            );
        }

        Ok((
            engine,
            LandmarkStateSyncSummary {
                synced_height: target_height,
                state_root: *manifest.target_header.state_root,
                ops_synced_start,
                ops_synced_end,
                external_values_synced,
                header_leaves_synced: wm.block_mmb_leaves,
                mtc_ordinals_synced: target_mtc_ordinals,
            },
        ))
    }
}
