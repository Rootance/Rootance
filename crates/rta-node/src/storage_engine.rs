//! Clean-Slate Four-Pillar Storage Engine on Commonware `2026.12.0` (`RFC-002`).
//!
//! Generic over any Commonware storage runtime `E: commonware_storage::Context + Spawner + Supervisor`
//! and parallelization strategy `S: commonware_parallel::Strategy` (`commonware_parallel::Rayon`
//! in `rta-validator`, `commonware_parallel::Sequential` in deterministic `chaos_sim` tests):
//!
//! 1. **Pillar 1 (`BlockMmb` & Dual-Track `MtcTiledLogStore`)**: `mmb::full::Mmb<E, Sha256Digest, S>`
//!    using `StandardHasher::<Sha256>::new(Bagging::BackwardFold)` for finalized block headers, plus
//!    dual-track `C2SP mtc-tlog` (`Track A <PEN>.1` + `Track B <PEN>.2`) height-8 tiled transparency
//!    log backed by a Commonware `journal::contiguous::variable::Journal<E, Vec<u8>>` (`W4.2`).
//! 2. **Pillar 2 (`BlockArchive`)**: `archive::prunable::Archive` (validator 28-day window) or
//!    `archive::immutable::Archive` (`--archive-mode` permanent history) with `zstd` level-3
//!    compression and single-hop dual indexing (`Identifier::Index(height)` &
//!    `Identifier::Key(&FixedBytes<32>(simplex_digest))`).
//! 3. **Pillar 3 (`StateDb`)**: `qmdb::current::ordered::variable::partitioned::p64k::Db` over
//!    `mmb::Family` (`P = 2`, 65,536 partitions, inline up to ~33M keys; `GRAFT_CHUNK_BYTES = 32`,
//!    grafting height `h = 8`) providing the single authoritative `StateDb::root()`
//!    (`state_root`) with both `KeyValueProof` and `ExclusionProof` support.
//! 4. **Pillar 4 (`HeadMeta`)**: `metadata::Metadata<E, U64, Vec<u8>>` dual-blob ping-pong + CRC32
//!    storing the one-time `GenesisStaticAnchor` and the `CommitAnchor` mirror. It is synced on
//!    every block, so the permanent `LandmarkAnchorStore` lives in its own append-only
//!    `journal::contiguous::variable::Journal<E, Vec<u8>>` and `HeadMeta` keeps only the
//!    `PrunableAuthArchive` pruning watermark (`RFC-004` §4.3).
//!
//! Beside the pillars, a small journal keeps the verified blocks above the committed height, so
//! that consensus can continue after a restart (`storage_engine/pending.rs`).

use crate::genesis::EpochStart;
use crate::mtc_tiled_store::{MtcPendingLogBatch, MtcTiledLogStore};
use bytes::{BufMut, Bytes};
use cbor2::Cbor;
use commonware_codec::{
    Buf, Decode, Encode, EncodeSize, Error as CodecError, Read, ReadExt, Write,
};
use commonware_cryptography::{sha256::Digest as Sha256Digest, Sha256};
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::{
    buffer::paged::{page_size as aligned_page_size, CacheRef},
    ReadOptions, Spawner, Supervisor,
};
use commonware_storage::{
    archive::{
        self, immutable::Archive as ImmutableArchive, immutable::Config as ImmutableArchiveConfig,
        prunable::Archive as PrunableArchive, prunable::Config as PrunableArchiveConfig,
        Archive as _, Identifier as ArchiveIdentifier,
    },
    journal::{
        authenticated::{Config as AuthenticatedJournalConfig, ResidentHeight},
        contiguous::{
            fixed::{Config as FixedJournalConfig, Journal as FixedJournal},
            variable::{Config as VariableJournalConfig, Journal as VariableJournal},
            Contiguous as _,
        },
        segmented::variable::{Config as SegmentedJournalConfig, Journal as SegmentedJournal},
    },
    merkle::Location as MerkleLocation,
    metadata::{Config as MetadataConfig, Metadata},
    mmb,
    qmdb::{
        any::ordered::Update as OrderedUpdate,
        current::{
            batch::{
                MerkleizedBatch as QmdbMerkleizedBatch,
                UnmerkleizedBatch as QmdbUnmerkleizedBatch,
            },
            ordered::{
                fixed::partitioned::{Config as PartitionedStateDbConfig, Db as PartitionedDb},
                proof::constant::{ExclusionProof, KeyValueProof},
            },
        },
        value::FixedEncoding,
        Error as QmdbError,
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
    account_id::AccountId,
    block::{
        DetachedWitnessBundle, FinalizedBlockSummary, FinalizedPublicBlock, L1LandmarkAuthProof,
        L1LandmarkRecord,
    },
    chain_kernel::{PasskeyAccountState, Chain},
    committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot},
    identity::IdentityRegistration,
    mtc_plants::{
        evaluate_subtree_inclusion_proof, l1_header_leaf_hash, mtc_leaf_hash,
        tiled_log::{L1HeaderTiledLog, MtcDualTrackFrontier, MtcSingleLogFrontier},
        MtcCaTrack, MtcLogEntry, RTA_DEFAULT_PEN,
    },
    state_delta::{
        acct_state_key, cert_state_key, comm_state_key, decode_acct_value, decode_cert_value,
        decode_state_db_entry, global_state_key, ident_state_key, signer_state_key,
        DecodedStateEntry, ExternalBlockCommitments, GenesisStaticAnchor, GlobalEconomicsState,
        PersistedCertState, StateDelta,
    },
};
use serde_bytes::{ByteArray, ByteBuf};
use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;

/// Grafting bitmap chunk width (`32 B = 256 bits`, grafting height `h = 8`, `RFC-002 §2.1`).
pub const GRAFT_CHUNK_BYTES: usize = 32;

pub use rta_core::state_delta::RTA_STATE_MAX_VALUE_BYTES;

/// Maximum encoded CBOR size of a `StoredBlockRecord` in `BlockArchive` (`8 MiB`).
pub const MAX_STORED_BLOCK_RECORD_BYTES: usize = 8 * 1024 * 1024;

/// Maximum proof node count accepted when decoding untrusted `KeyValueProof` / `ExclusionProof` bytes.
pub const MAX_DECODED_PROOF_DIGESTS: usize = 4096;

/// Maximum keys serialized per `PagedIndexJournalFrame::SnapshotCoreChunk` (`16,384` × `34 B` ≈
/// `557 KiB` << `64 MiB` `MAX_MTC_AUX_BYTES`), preventing `CodecError::InvalidLength` restart bricks
/// regardless of active resident key cardinality (`F-01`).
pub const PAGED_INDEX_SNAPSHOT_CHUNK_KEYS: usize = 16_384;

/// Default periodic pruning cadence (`1,024` blocks, `RFC-002 §5.2`).
pub const DEFAULT_PRUNE_INTERVAL_BLOCKS: u64 = 1_024;

/// Default validator block archive retention window (`28 days` at `2.0 s` slots = `1,209,600` blocks).
pub const DEFAULT_VALIDATOR_RETENTION_BLOCKS: u64 = 1_209_600;

/// Hot retention window (`~24 hours` at `2.0 s` slots = `43,200` blocks) for per-block
/// `MlDsa65Certificate`s and `DetachedWitnessBundle`s inside `PrunableAuthArchive` (`RFC-004` §4.3).
/// Blocks below `H_tip - AUTH_HOT_RETENTION_BLOCKS` that are covered by a persisted L1 Landmark
/// have their transient certificates and witnesses physically pruned while `BlockArchive` retains
/// compact witness-free canonical blocks and `LandmarkAnchorStore` permanently retains all Landmarks.
pub const AUTH_HOT_RETENTION_BLOCKS: u64 = 43_200;

/// Default production page-cache budget (`256 MiB` = `16,384` × `16 KiB` pages, `RFC-002 §7.1`).
pub const DEFAULT_PRODUCTION_PAGE_CACHE_MB: usize = 256;

/// Default production verifiable-records / stake hot row cache budget (`128 MiB`; `0` disables paged mode).
pub const DEFAULT_PRODUCTION_APP_CACHE_MB: usize = 128;

const META_PREFIX_GENESIS: u8 = 0;
const META_PREFIX_ANCHOR: u8 = 1;
const META_PREFIX_GENESIS_DIGEST: u8 = 2;
const META_PREFIX_MTC_AUX: u8 = 3;
const META_PREFIX_LANDMARK: u8 = 4;
const META_PREFIX_PENDING_MTC: u8 = 6;
const META_PREFIX_PAGED_INDEX: u8 = 7;
const META_PREFIX_TILE_MIRROR: u8 = 8;

fn meta_paged_index_key() -> U64 {
    U64::new(META_PREFIX_PAGED_INDEX, 0)
}

fn meta_tile_mirror_key() -> U64 {
    U64::new(META_PREFIX_TILE_MIRROR, 0)
}

/// Compact snapshot of core non-paged `StateDb` keys plus bounded stake-checkpoint/G3 active sets
/// (`Task 5.2`: written only on initial build and periodic compaction, never per-block).
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
struct PersistedPagedCoreIndex {
    #[cbor(key = 1)]
    height: u64,
    #[cbor(key = 2)]
    state_root: ByteArray<32>,
    #[cbor(key = 3)]
    core_keys: BTreeSet<ByteArray<32>>,
    #[cbor(key = 6)]
    checkpoint_keys: BTreeSet<(u64, u64, rta_core::stake::StakeObject)>,
    #[cbor(key = 7)]
    active_sealed_proposal_keys: BTreeSet<ByteArray<32>>,
    #[cbor(key = 8)]
    #[serde(default)]
    total_app_rows: u64,
    #[cbor(key = 9)]
    #[serde(default)]
    total_stake_rows: u64,
    // Pre-account-paging snapshots lack this field. Rebuild those from StateDb.
    #[cbor(key = 10)]
    total_paged_accounts: u64,
    #[cbor(key = 11)]
    #[serde(default)]
    latest_strong_beacon_round: u64,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    total_paged_beacon_entries: Option<u64>,
    #[cbor(key = 13)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active_sealed_ballots_by_proposal: Option<BTreeMap<ByteArray<32>, BTreeSet<ByteArray<32>>>>,
}

/// Incremental `O(|delta|)` per-block journal frame (`~100–400 B`) appended to
/// `paged_index_journal` so `PersistedPagedCoreIndex` is never serialized per block.
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
struct PagedIndexDeltaEntry {
    #[cbor(key = 1)]
    height: u64,
    #[cbor(key = 2)]
    state_root: ByteArray<32>,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    core_upserts: Vec<ByteArray<32>>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    core_deletes: Vec<ByteArray<32>>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    checkpoint_upserts: Vec<(u64, u64, rta_core::stake::StakeObject)>,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    checkpoint_deletes: Vec<(u64, u64, rta_core::stake::StakeObject)>,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sealed_upserts: Vec<ByteArray<32>>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sealed_deletes: Vec<ByteArray<32>>,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    paged_accounts_delta: i64,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    app_rows_delta: i64,
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    stake_rows_delta: i64,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    paged_beacon_delta: i64,
    #[cbor(key = 13)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sealed_ballot_upserts: Vec<(ByteArray<32>, ByteArray<32>)>,
    #[cbor(key = 14)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sealed_ballot_deletes: Vec<(ByteArray<32>, ByteArray<32>)>,
}

#[inline]
fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
enum PagedIndexJournalFrame {
    Snapshot {
        #[cbor(key = 1)]
        snapshot: PersistedPagedCoreIndex,
    },
    Delta {
        #[cbor(key = 2)]
        delta: PagedIndexDeltaEntry,
    },
    SnapshotBegin {
        #[cbor(key = 3)]
        header: PersistedPagedCoreIndex,
        #[cbor(key = 4)]
        chunk_count: u32,
    },
    SnapshotCoreChunk {
        #[cbor(key = 5)]
        height: u64,
        #[cbor(key = 6)]
        chunk_idx: u32,
        #[cbor(key = 7)]
        keys: Vec<ByteArray<32>>,
    },
    SnapshotCommit {
        #[cbor(key = 5)]
        height: u64,
        #[cbor(key = 9)]
        state_root: ByteArray<32>,
        #[cbor(key = 10)]
        total_core_keys: u64,
    },
}

fn meta_pending_mtc_key() -> U64 {
    U64::new(META_PREFIX_PENDING_MTC, 0)
}

fn meta_landmark_index_key() -> U64 {
    U64::new(META_PREFIX_LANDMARK, 0)
}

fn meta_landmark_record_key(landmark_id: u64) -> U64 {
    U64::new(META_PREFIX_LANDMARK, landmark_id)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
struct PersistedLandmarkStoreMeta {
    /// Highest record id still stored under `META_PREFIX_LANDMARK` by an earlier layout (`0`
    /// once those records have moved to the append-only landmark journal).
    #[cbor(key = 1)]
    latest_landmark_id: u64,
    #[cbor(key = 2)]
    #[serde(default)]
    hot_pruned_below_height: u64,
}

fn meta_genesis_key() -> U64 {
    U64::new(META_PREFIX_GENESIS, 0)
}

fn meta_commit_anchor_key() -> U64 {
    U64::new(META_PREFIX_ANCHOR, 0)
}

fn meta_genesis_digest_key() -> U64 {
    U64::new(META_PREFIX_GENESIS_DIGEST, 0)
}

// Legacy releases wrote a whole anchor to key 0. Keep reading those
// snapshots, but atomically publish new large anchors in bounded chunks.
const MAX_MTC_AUX_BYTES: usize = 64 * RTA_STATE_MAX_VALUE_BYTES;
fn mtc_aux_parts(raw: &[u8]) -> Result<usize, String> {
    if !raw.starts_with(b"MAUX") {
        return Ok(0);
    }
    if raw.len() != 8 {
        return Err("invalid MTC anchor index".into());
    }
    let len = u32::from_be_bytes(raw[4..].try_into().unwrap()) as usize;
    if !(RTA_STATE_MAX_VALUE_BYTES + 1..=MAX_MTC_AUX_BYTES).contains(&len) {
        return Err("invalid MTC anchor size".into());
    }
    Ok(len.div_ceil(RTA_STATE_MAX_VALUE_BYTES))
}

fn read_mtc_aux<E: commonware_storage::Context>(
    meta: &Metadata<E, U64, Vec<u8>>,
) -> Result<Option<PersistedEngineMtcAux>, String> {
    let Some(raw) = meta.get(&meta_mtc_aux_key()) else {
        return Ok(None);
    };
    let count = mtc_aux_parts(raw)?;
    let mut joined = Vec::new();
    let bytes = if count == 0 {
        raw
    } else {
        for i in 1..=count {
            let part = meta
                .get(&U64::new(META_PREFIX_MTC_AUX, i as u64))
                .ok_or("missing MTC anchor chunk")?;
            if part.len() > RTA_STATE_MAX_VALUE_BYTES {
                return Err("oversized MTC anchor chunk".into());
            }
            joined.extend_from_slice(part);
        }
        if joined.len() != u32::from_be_bytes(raw[4..].try_into().unwrap()) as usize {
            return Err("incomplete MTC anchor".into());
        }
        &joined
    };
    cbor2::from_slice(bytes)
        .map(Some)
        .map_err(|e| format!("decode MTC anchor: {e}"))
}

fn write_mtc_aux<E: commonware_storage::Context>(
    meta: &mut Metadata<E, U64, Vec<u8>>,
    bytes: Vec<u8>,
) -> Result<(), String> {
    if bytes.len() > MAX_MTC_AUX_BYTES {
        return Err("MTC anchor exceeds storage budget".into());
    }
    let old = meta
        .get(&meta_mtc_aux_key())
        .map_or(Ok(0), |v| mtc_aux_parts(v))?;
    let mut count = 0;
    if bytes.len() > RTA_STATE_MAX_VALUE_BYTES {
        for part in bytes.chunks(RTA_STATE_MAX_VALUE_BYTES) {
            count += 1;
            meta.put(U64::new(META_PREFIX_MTC_AUX, count as u64), part.to_vec());
        }
        let mut index = b"MAUX".to_vec();
        index.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        meta.put(meta_mtc_aux_key(), index);
    } else {
        meta.put(meta_mtc_aux_key(), bytes);
    }
    for i in count + 1..=old {
        meta.remove(&U64::new(META_PREFIX_MTC_AUX, i as u64));
    }
    Ok(())
}

fn meta_mtc_aux_key() -> U64 {
    U64::new(META_PREFIX_MTC_AUX, 0)
}

/// Fixed `64 B` leaf value stored in `StateDb` (`FixedStateLeafV1`, `Phase 2`).
pub type FixedStateLeaf = FixedBytes<64>;

/// Production 10-billion-key `StateDb` (`RFC-005` §4.5 + `Phase 2` fixed `64 B` leaves: `P = 3` =
/// `16,777,216` prefix partitions + `FourCap` 4-byte `u32` translator, `129 B/op` `fixed::Journal`).
pub type TenBillionScaleStateDb<E, S = Sequential> = PartitionedDb<
    mmb::Family,
    E,
    FixedBytes<32>,
    FixedStateLeaf,
    Sha256,
    FourCap,
    3,
    GRAFT_CHUNK_BYTES,
    S,
>;

/// Lightweight 65,536-partition (`P = 2` + `FourCap`) `StateDb` used for multi-node in-process
/// simulation on 16 GB development hosts (`1.5 MiB` partition header table vs `402 MiB` at `P = 3`).
/// Produces bit-for-bit identical `StateDb::root()`, `KeyValueProof`, and `ExclusionProof` bytes.
pub type SimPartitionedStateDb<E, S = Sequential> = PartitionedDb<
    mmb::Family,
    E,
    FixedBytes<32>,
    FixedStateLeaf,
    Sha256,
    FourCap,
    2,
    GRAFT_CHUNK_BYTES,
    S,
>;

pub type StateDbConfig<S> = PartitionedStateDbConfig<FourCap, S>;

pub type StateDbUnmerkleizedBatch<S> = QmdbUnmerkleizedBatch<
    mmb::Family,
    Sha256,
    OrderedUpdate<FixedBytes<32>, FixedEncoding<FixedStateLeaf>>,
    GRAFT_CHUNK_BYTES,
    S,
>;

/// Authoritative active state database (`RFC-002 §2.1 Pillar 3` + `Phase 2` fixed-leaf QMDB).
pub enum StateDb<E: StorageContext, S: Strategy = Sequential> {
    /// Production 10-billion-key index (`P = 3`, `16,777,216` partitions, `FourCap` `u32` keys).
    P16mFourCap(Box<TenBillionScaleStateDb<E, S>>),
    /// Simulation 65,536-partition index (`P = 2`, `65,536` partitions, `FourCap` `u32` keys).
    P64kFourCap(Box<SimPartitionedStateDb<E, S>>),
}

impl<E: StorageContext + Spawner, S: Strategy> StateDb<E, S> {
    pub async fn init(
        use_p16m: bool,
        context: E,
        cfg: StateDbConfig<S>,
        max_size: Option<MerkleLocation<mmb::Family>>,
    ) -> Result<Self, QmdbError<mmb::Family>> {
        if use_p16m {
            Ok(Self::P16mFourCap(Box::new(
                TenBillionScaleStateDb::<E, S>::init(context, cfg, max_size).await?,
            )))
        } else {
            Ok(Self::P64kFourCap(Box::new(
                SimPartitionedStateDb::<E, S>::init(context, cfg, max_size).await?,
            )))
        }
    }

    #[inline]
    pub const fn is_p16m(&self) -> bool {
        matches!(self, Self::P16mFourCap(_))
    }

    #[inline]
    pub const fn partition_count(&self) -> usize {
        if self.is_p16m() {
            1usize << 24
        } else {
            1usize << 16
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        match self {
            Self::P16mFourCap(db) => db.is_empty(),
            Self::P64kFourCap(db) => db.is_empty(),
        }
    }

    #[inline]
    pub fn root(&self) -> Sha256Digest {
        match self {
            Self::P16mFourCap(db) => db.root(),
            Self::P64kFourCap(db) => db.root(),
        }
    }

    #[inline]
    pub fn ops_root(&self) -> Sha256Digest {
        match self {
            Self::P16mFourCap(db) => db.ops_root(),
            Self::P64kFourCap(db) => db.ops_root(),
        }
    }

    pub fn ops_root_witness_encoded(&self) -> Vec<u8> {
        match self {
            Self::P16mFourCap(db) => db.ops_root_witness().encode().to_vec(),
            Self::P64kFourCap(db) => db.ops_root_witness().encode().to_vec(),
        }
    }

    pub fn sync_target(
        &self,
    ) -> commonware_storage::qmdb::sync::Target<mmb::Family, Sha256Digest> {
        use commonware_storage::qmdb::sync::Database as _;
        match self {
            Self::P16mFourCap(db) => db.target(),
            Self::P64kFourCap(db) => db.target(),
        }
    }

    pub async fn serve(
        &self,
        request: commonware_storage::qmdb::sync::Request<mmb::Family>,
    ) -> Result<
        (
            commonware_storage::qmdb::sync::Response<
                mmb::Family,
                state_sync::StateDbSyncOp,
                Sha256Digest,
            >,
            Option<
                commonware_storage::qmdb::sync::Feedback<
                    commonware_storage::qmdb::sync::Response<
                        mmb::Family,
                        state_sync::StateDbSyncOp,
                        Sha256Digest,
                    >,
                >,
            >,
        ),
        QmdbError<mmb::Family>,
    > {
        use commonware_storage::qmdb::sync::Source as _;
        match self {
            Self::P16mFourCap(db) => db.serve(request).await,
            Self::P64kFourCap(db) => db.serve(request).await,
        }
    }

    pub async fn get(
        &self,
        key: &FixedBytes<32>,
    ) -> Result<Option<FixedStateLeaf>, QmdbError<mmb::Family>> {
        match self {
            Self::P16mFourCap(db) => db.get(key).await,
            Self::P64kFourCap(db) => db.get(key).await,
        }
    }

    pub async fn get_many(
        &self,
        keys: &[FixedBytes<32>],
    ) -> Result<Vec<Option<FixedStateLeaf>>, QmdbError<mmb::Family>> {
        match self {
            Self::P16mFourCap(db) => db.get_many(keys).await,
            Self::P64kFourCap(db) => db.get_many(keys).await,
        }
    }

    pub async fn prefetch(&self, keys: &[FixedBytes<32>]) -> Result<(), commonware_runtime::Error> {
        match self {
            Self::P16mFourCap(db) => db.prefetch(keys).await,
            Self::P64kFourCap(db) => db.prefetch(keys).await,
        }
    }

    pub async fn prefetch_child_floor(
        &self,
        batch: &QmdbBatchArc<S>,
    ) -> Result<(), commonware_runtime::Error> {
        match self {
            Self::P16mFourCap(db) => db.prefetch_child_floor(batch).await,
            Self::P64kFourCap(db) => db.prefetch_child_floor(batch).await,
        }
    }

    pub async fn get_metadata(&self) -> Result<Option<FixedStateLeaf>, QmdbError<mmb::Family>> {
        match self {
            Self::P16mFourCap(db) => db.get_metadata().await,
            Self::P64kFourCap(db) => db.get_metadata().await,
        }
    }

    #[inline]
    pub fn new_batch(&self) -> StateDbUnmerkleizedBatch<S> {
        match self {
            Self::P16mFourCap(db) => db.new_batch(),
            Self::P64kFourCap(db) => db.new_batch(),
        }
    }

    pub async fn merkleize_batch(
        &self,
        batch: StateDbUnmerkleizedBatch<S>,
    ) -> Result<QmdbBatchArc<S>, QmdbError<mmb::Family>> {
        match self {
            Self::P16mFourCap(db) => batch.merkleize(db).await,
            Self::P64kFourCap(db) => batch.merkleize(db).await,
        }
    }

    #[inline]
    pub fn validate_batch(&self, batch: &QmdbBatchArc<S>) -> Result<(), QmdbError<mmb::Family>> {
        match self {
            Self::P16mFourCap(db) => db.validate_batch(batch),
            Self::P64kFourCap(db) => db.validate_batch(batch),
        }
    }

    pub async fn apply_batch(
        self,
        batch: QmdbBatchArc<S>,
    ) -> Result<Self, QmdbError<mmb::Family>> {
        match self {
            Self::P16mFourCap(db) => Ok(Self::P16mFourCap(Box::new(db.apply_batch(batch).await?))),
            Self::P64kFourCap(db) => Ok(Self::P64kFourCap(Box::new(db.apply_batch(batch).await?))),
        }
    }

    pub async fn commit(self) -> Result<Self, QmdbError<mmb::Family>> {
        match self {
            Self::P16mFourCap(db) => Ok(Self::P16mFourCap(Box::new(db.commit().await?))),
            Self::P64kFourCap(db) => Ok(Self::P64kFourCap(Box::new(db.commit().await?))),
        }
    }

    pub async fn sync(self) -> Result<Self, QmdbError<mmb::Family>> {
        match self {
            Self::P16mFourCap(db) => Ok(Self::P16mFourCap(Box::new(db.sync().await?))),
            Self::P64kFourCap(db) => Ok(Self::P64kFourCap(Box::new(db.sync().await?))),
        }
    }

    #[inline]
    pub fn sync_boundary(&self) -> MerkleLocation<mmb::Family> {
        match self {
            Self::P16mFourCap(db) => db.sync_boundary(),
            Self::P64kFourCap(db) => db.sync_boundary(),
        }
    }

    pub async fn prune(
        self,
        boundary: MerkleLocation<mmb::Family>,
    ) -> Result<Self, QmdbError<mmb::Family>> {
        match self {
            Self::P16mFourCap(db) => Ok(Self::P16mFourCap(Box::new(db.prune(boundary).await?))),
            Self::P64kFourCap(db) => Ok(Self::P64kFourCap(Box::new(db.prune(boundary).await?))),
        }
    }

    pub async fn key_value_proof(
        &self,
        key: &FixedBytes<32>,
    ) -> Result<(StateKeyValueProof, FixedStateLeaf), QmdbError<mmb::Family>> {
        match self {
            Self::P16mFourCap(db) => db.key_value_proof(key).await,
            Self::P64kFourCap(db) => db.key_value_proof(key).await,
        }
    }

    pub async fn exclusion_proof(
        &self,
        key: &FixedBytes<32>,
    ) -> Result<StateExclusionProof, QmdbError<mmb::Family>> {
        match self {
            Self::P16mFourCap(db) => db.exclusion_proof(key).await,
            Self::P64kFourCap(db) => db.exclusion_proof(key).await,
        }
    }

    pub fn stream_range<'a>(
        &'a self,
        range: impl std::ops::RangeBounds<FixedBytes<32>> + Send + 'a,
    ) -> std::pin::Pin<
        Box<
            dyn futures::Stream<
                    Item = Result<(FixedBytes<32>, FixedStateLeaf), QmdbError<mmb::Family>>,
                > + Send
                + 'a,
        >,
    > {
        match self {
            Self::P16mFourCap(db) => Box::pin(db.stream_range(range)),
            Self::P64kFourCap(db) => Box::pin(db.stream_range(range)),
        }
    }
}

/// RFC 9162 inclusion proof over `L1HeaderTiledLog` (`RFC-004` §3.1, zero `commonware-*` proof deps).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct L1HeaderInclusionProof {
    #[cbor(key = 1)]
    pub tree_size: u64,
    #[cbor(key = 2)]
    pub leaf_idx: u64,
    #[cbor(key = 3)]
    pub proof_bytes: ByteBuf,
}

/// Grafted active key-value inclusion proof against `StateDb::root()`.
pub type StateKeyValueProof =
    KeyValueProof<mmb::Family, FixedBytes<32>, Sha256Digest, GRAFT_CHUNK_BYTES>;

/// Grafted ordered key non-existence proof against `StateDb::root()` (`< 1.2 KiB` fixed-leaf encoding).
pub type StateExclusionProof = ExclusionProof<
    mmb::Family,
    FixedBytes<32>,
    FixedEncoding<FixedStateLeaf>,
    Sha256Digest,
    GRAFT_CHUNK_BYTES,
>;

type QmdbBatchArc<S> = Arc<
    QmdbMerkleizedBatch<
        mmb::Family,
        Sha256,
        OrderedUpdate<FixedBytes<32>, FixedEncoding<FixedStateLeaf>>,
        GRAFT_CHUNK_BYTES,
        S,
    >,
>;

/// Block archive retention mode (`RFC-002 §2.1 Pillar 2 & §7.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveMode {
    /// Validator rolling window (`archive::prunable::Archive`).
    ValidatorPrunable { retention_blocks: u64 },
    /// Permanent full history (`archive::immutable::Archive`, `--archive-mode`).
    FullImmutable,
}

impl Default for ArchiveMode {
    fn default() -> Self {
        Self::ValidatorPrunable {
            retention_blocks: DEFAULT_VALIDATOR_RETENTION_BLOCKS,
        }
    }
}

/// Active `StateDb` partition-table scale (`F-14`):
/// - [`Self::TenBillionP16m`] (`P = 3`, `16,777,216` partitions, `~402 MiB` fixed partition header table, scales inline to 10B keys);
/// - [`Self::StandardP64k`] (`P = 2`, `65,536` partitions, `1.5 MiB` fixed partition header table, saves `400.5 MiB` RAM on 16–32 GB nodes while producing bit-for-bit identical `StateDb::root()` and proofs!).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StateIndexScale {
    #[default]
    TenBillionP16m,
    StandardP64k,
}

/// Storage tuning profile (`RFC-002 §7.1–§7.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageProfile {
    /// Production NVMe tuning (`16 KiB` physical-aligned pages, `ResidentHeight = 8`, configurable
    /// `init_concurrency` linked to `--threads`, `65,536` / `16,384` section sizes, `1 MiB` buffers, `zstd(3)`).
    Production {
        page_cache_mb: usize,
        archive_mode: ArchiveMode,
        prune_interval_blocks: u64,
        init_concurrency: usize,
        index_scale: StateIndexScale,
        enable_collection_index: bool,
    },
    /// Lightweight simulation & unit-test tuning (`4 KiB` physical-aligned pages, `ResidentHeight = 5`,
    /// small sections for fast multi-section pruning & `storage::faulty` torn-write tests).
    Simulation {
        archive_mode: ArchiveMode,
        prune_interval_blocks: u64,
    },
    /// Dedicated simulation profile opening the production 10-billion-key `P = 3` (`16,777,216`
    /// partitions + `FourCap`) `StateDb` index with lightweight simulation journal buffers (`RFC-005` §4.5).
    SimulationTenBillionIndex {
        archive_mode: ArchiveMode,
        prune_interval_blocks: u64,
    },
}

impl StorageProfile {
    pub fn production(page_cache_mb: usize, archive_mode: bool, threads: usize) -> Self {
        Self::production_with_index_scale(
            page_cache_mb,
            archive_mode,
            threads,
            StateIndexScale::TenBillionP16m,
        )
    }

    pub fn production_with_index_scale(
        page_cache_mb: usize,
        archive_mode: bool,
        threads: usize,
        index_scale: StateIndexScale,
    ) -> Self {
        Self::Production {
            page_cache_mb: page_cache_mb.max(16),
            archive_mode: if archive_mode {
                ArchiveMode::FullImmutable
            } else {
                ArchiveMode::default()
            },
            prune_interval_blocks: DEFAULT_PRUNE_INTERVAL_BLOCKS,
            init_concurrency: threads.clamp(1, 32),
            index_scale,
            enable_collection_index: false,
        }
    }

    /// Configures whether `SecondaryCollectionIndex` (`GET /rpc/app-list/*`) is kept resident in RAM.
    ///
    /// Pure consensus L1 validators leave this disabled (`false`) by default so 10M–100M+ `APPR`
    /// records never consume `~300 B/record` of validator RAM; RPC/indexer nodes pass
    /// `--enable-collection-index` (`true`), rebuilding automatically on first boot.
    #[inline]
    pub const fn with_collection_index(mut self, enabled: bool) -> Self {
        if let Self::Production {
            enable_collection_index,
            ..
        } = &mut self
        {
            *enable_collection_index = enabled;
        }
        self
    }

    #[inline]
    pub const fn collection_index_enabled(&self) -> bool {
        match *self {
            Self::Production {
                enable_collection_index,
                ..
            } => enable_collection_index,
            Self::Simulation { .. } | Self::SimulationTenBillionIndex { .. } => true,
        }
    }

    /// Returns `true` when `StateDb` opens with `P = 3` (`16,777,216` partitions + `FourCap`, `RFC-005` §4.5).
    #[inline]
    pub const fn uses_p16m_index(&self) -> bool {
        match self {
            Self::Production { index_scale, .. } => {
                matches!(index_scale, StateIndexScale::TenBillionP16m)
            }
            Self::SimulationTenBillionIndex { .. } => true,
            Self::Simulation { .. } => false,
        }
    }

    pub fn effective_page_cache_mb(&self) -> usize {
        match *self {
            Self::Production { page_cache_mb, .. } => page_cache_mb.max(16),
            Self::Simulation { .. } | Self::SimulationTenBillionIndex { .. } => 1,
        }
    }

    pub fn simulation_default() -> Self {
        Self::Simulation {
            archive_mode: ArchiveMode::ValidatorPrunable {
                retention_blocks: DEFAULT_VALIDATOR_RETENTION_BLOCKS,
            },
            prune_interval_blocks: 64,
        }
    }

    pub fn simulation_p16m() -> Self {
        Self::SimulationTenBillionIndex {
            archive_mode: ArchiveMode::ValidatorPrunable {
                retention_blocks: DEFAULT_VALIDATOR_RETENTION_BLOCKS,
            },
            prune_interval_blocks: 64,
        }
    }

    pub fn archive_mode(&self) -> ArchiveMode {
        match *self {
            Self::Production { archive_mode, .. }
            | Self::Simulation { archive_mode, .. }
            | Self::SimulationTenBillionIndex { archive_mode, .. } => archive_mode,
        }
    }

    pub fn prune_interval_blocks(&self) -> u64 {
        match *self {
            Self::Production {
                prune_interval_blocks,
                ..
            }
            | Self::Simulation {
                prune_interval_blocks,
                ..
            }
            | Self::SimulationTenBillionIndex {
                prune_interval_blocks,
                ..
            } => prune_interval_blocks.max(1),
        }
    }
}

impl Default for StorageProfile {
    fn default() -> Self {
        Self::simulation_default()
    }
}

/// Deterministic WAL metadata committed atomically inside `StateDb`'s `Operation::Commit`
/// (`RFC-002 §5.1–§5.2`).
///
/// Computed strictly prior to `header_hash` / `simplex_digest` so `Automaton::propose` and
/// `Automaton::verify` produce the exact `StateDb::root()` (`state_root`) in a single pass
/// and `Reporter::report` commits the cached `MerkleizedBatch` with zero re-hashing.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct WalCommitMeta {
    #[cbor(key = 1)]
    pub height: u64,
    #[cbor(key = 2)]
    pub block_mmb_leaves: u64,
    #[cbor(key = 3)]
    pub ct_mmb_leaves: u64,
    #[cbor(key = 4)]
    pub ct_mmb_root: ByteArray<32>,
    #[cbor(key = 5)]
    #[serde(default)]
    pub ct_journal_ordinals: u64,
}

impl WalCommitMeta {
    #[inline]
    pub fn to_fixed_bytes(&self) -> FixedStateLeaf {
        let mut out = [0u8; 64];
        out[0..8].copy_from_slice(&self.height.to_be_bytes());
        out[8..16].copy_from_slice(&self.block_mmb_leaves.to_be_bytes());
        out[16..24].copy_from_slice(&self.ct_mmb_leaves.to_be_bytes());
        out[24..56].copy_from_slice(self.ct_mmb_root.as_slice());
        out[56..64].copy_from_slice(&self.ct_journal_ordinals.to_be_bytes());
        FixedBytes::new(out)
    }

    #[inline]
    pub fn from_fixed_bytes(raw: &FixedStateLeaf) -> Self {
        let b = raw.as_ref();
        Self {
            height: u64::from_be_bytes(b[0..8].try_into().unwrap()),
            block_mmb_leaves: u64::from_be_bytes(b[8..16].try_into().unwrap()),
            ct_mmb_leaves: u64::from_be_bytes(b[16..24].try_into().unwrap()),
            ct_mmb_root: ByteArray::new(b[24..56].try_into().unwrap()),
            ct_journal_ordinals: u64::from_be_bytes(b[56..64].try_into().unwrap()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct PersistedEngineMtcAux {
    #[cbor(key = 1)]
    committed_height: u64,
    #[cbor(key = 2)]
    journal_ordinals: u64,
    #[cbor(key = 3)]
    post_ct_mmb_leaves: u64,
    #[cbor(key = 4)]
    post_ct_mmb_root: ByteArray<32>,
    #[cbor(key = 5)]
    portable_store_bytes: ByteBuf,
}

/// Cross-pillar crash-recovery commit anchor mirrored in `HeadMeta` (`RFC-002 §5.1`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CommitAnchor {
    #[cbor(key = 1)]
    pub height: u64,
    #[cbor(key = 2)]
    pub header_hash: ByteArray<32>,
    #[cbor(key = 3)]
    pub simplex_digest: ByteArray<32>,
    #[cbor(key = 4)]
    pub state_root: ByteArray<32>,
    #[cbor(key = 5)]
    pub block_mmb_leaves: u64,
    #[cbor(key = 6)]
    pub block_mmb_root: ByteArray<32>,
    #[cbor(key = 7)]
    pub ct_mmb_leaves: u64,
    #[cbor(key = 8)]
    pub ct_mmb_root: ByteArray<32>,
}

/// Durable finalized block record persisted in `BlockArchive` (`RFC-002 §2.1 Pillar 2`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct StoredBlockRecord {
    #[cbor(key = 1)]
    pub summary: FinalizedBlockSummary,
    /// Encoded `MlDsa65Certificate` of the Simplex finalization that committed this block.
    #[cbor(key = 2)]
    pub simplex_finality_cert: ByteBuf,
    #[cbor(key = 3)]
    pub block_mmb_leaf_index: u64,
    #[cbor(key = 4)]
    pub simplex_digest: ByteArray<32>,
    /// Canonical CBOR of the full `SimplexBlock` (served to lagging peers and RPC clients).
    #[cbor(key = 5)]
    pub simplex_block: ByteBuf,
    /// Simplex digest the certificate finalizes (this block, or a descendant committing it).
    #[cbor(key = 6)]
    pub certified_digest: ByteArray<32>,
}

const STORED_BLOCK_RECORD_CODEC_V2: u8 = 0x02;

impl StoredBlockRecord {
    fn encode_summary_cbor(&self) -> Vec<u8> {
        cbor2::to_canonical_vec(&self.summary).expect("FinalizedBlockSummary canonical CBOR")
    }

    /// Validates that the framed encoding fits within [`MAX_STORED_BLOCK_RECORD_BYTES`] before
    /// writing to `BlockArchive` so we never persist a record that cannot be decoded back.
    pub fn validate_encoded_size(&self) -> Result<usize, String> {
        let size = self.encode_size();
        if size > MAX_STORED_BLOCK_RECORD_BYTES {
            return Err(format!(
                "StoredBlockRecord encoded size {size} exceeds MAX_STORED_BLOCK_RECORD_BYTES ({MAX_STORED_BLOCK_RECORD_BYTES})"
            ));
        }
        Ok(size)
    }
}

impl Write for StoredBlockRecord {
    fn write(&self, buf: &mut impl BufMut) {
        let summary_cbor = self.encode_summary_cbor();
        let summary_len = u32::try_from(summary_cbor.len()).expect("summary fits u32");
        let cert_len = u32::try_from(self.simplex_finality_cert.len()).expect("cert fits u32");
        let block_len = u32::try_from(self.simplex_block.len()).expect("simplex_block fits u32");
        STORED_BLOCK_RECORD_CODEC_V2.write(buf);
        summary_len.write(buf);
        buf.put_slice(&summary_cbor);
        cert_len.write(buf);
        buf.put_slice(self.simplex_finality_cert.as_slice());
        self.block_mmb_leaf_index.write(buf);
        buf.put_slice(self.simplex_digest.as_slice());
        block_len.write(buf);
        buf.put_slice(self.simplex_block.as_slice());
        buf.put_slice(self.certified_digest.as_slice());
    }
}

impl EncodeSize for StoredBlockRecord {
    fn encode_size(&self) -> usize {
        let summary_len =
            cbor2::serialized_size(&self.summary).expect("FinalizedBlockSummary size") as usize;
        1 + 4
            + summary_len
            + 4
            + self.simplex_finality_cert.len()
            + 8
            + 32
            + 4
            + self.simplex_block.len()
            + 32
    }
}

impl Read for StoredBlockRecord {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _cfg: &Self::Cfg) -> Result<Self, CodecError> {
        let ver = u8::read(buf)?;
        if ver != STORED_BLOCK_RECORD_CODEC_V2 {
            return Err(CodecError::Invalid(
                "StoredBlockRecord",
                "unsupported codec version",
            ));
        }
        fn read_bounded_bytes(
            buf: &mut impl Buf,
            budget: &mut usize,
        ) -> Result<Vec<u8>, CodecError> {
            let len = u32::read(buf)? as usize;
            if len > *budget {
                return Err(CodecError::InvalidLength(len));
            }
            if buf.remaining() < len {
                return Err(CodecError::EndOfBuffer);
            }
            *budget -= len;
            let mut out = vec![0u8; len];
            buf.copy_to_slice(&mut out);
            Ok(out)
        }
        let mut budget = MAX_STORED_BLOCK_RECORD_BYTES.saturating_sub(1 + 4 + 4 + 8 + 32 + 4 + 32);
        let summary_raw = read_bounded_bytes(buf, &mut budget)?;
        let summary: FinalizedBlockSummary = cbor2::from_slice(&summary_raw)
            .map_err(|_| CodecError::Invalid("StoredBlockRecord", "invalid summary CBOR"))?;
        let cert_raw = read_bounded_bytes(buf, &mut budget)?;
        let block_mmb_leaf_index = u64::read(buf)?;
        if buf.remaining() < 32 {
            return Err(CodecError::EndOfBuffer);
        }
        let mut simplex_digest = [0u8; 32];
        buf.copy_to_slice(&mut simplex_digest);
        let simplex_block_raw = read_bounded_bytes(buf, &mut budget)?;
        if buf.remaining() < 32 {
            return Err(CodecError::EndOfBuffer);
        }
        let mut certified_digest = [0u8; 32];
        buf.copy_to_slice(&mut certified_digest);
        Ok(Self {
            summary,
            simplex_finality_cert: ByteBuf::from(cert_raw),
            block_mmb_leaf_index,
            simplex_digest: ByteArray::new(simplex_digest),
            simplex_block: ByteBuf::from(simplex_block_raw),
            certified_digest: ByteArray::new(certified_digest),
        })
    }
}

/// Hot-window authentication & detached PQ witness record persisted in `PrunableAuthArchive`
/// (`RFC-004` §4.3) and physically pruned once covered by a permanent `L1LandmarkRecord` and past
/// [`AUTH_HOT_RETENTION_BLOCKS`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct StoredHotAuthRecord {
    #[cbor(key = 1)]
    pub simplex_finality_cert: ByteBuf,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detached_witnesses: Option<DetachedWitnessBundle>,
    /// Simplex digest `simplex_finality_cert` finalizes. After a crash this record and the cold one
    /// can come from different finalizations of the same block, so the pair is stored together.
    /// Absent in records written before this field existed.
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certified_digest: Option<ByteArray<32>>,
}

const STORED_HOT_AUTH_CODEC_V1: u8 = 0x01;

impl StoredHotAuthRecord {
    fn validate_encoded_size(&self) -> Result<(), String> {
        let len = cbor2::serialized_size(self).map_err(|e| format!("encode hot auth: {e}"))?;
        if len > MAX_STORED_BLOCK_RECORD_BYTES as u64 {
            return Err(format!(
                "StoredHotAuthRecord exceeds MAX_STORED_BLOCK_RECORD_BYTES: {len}"
            ));
        }
        Ok(())
    }

    fn to_cbor(&self) -> Vec<u8> {
        cbor2::to_canonical_vec(self).expect("StoredHotAuthRecord canonical CBOR")
    }
}

impl Write for StoredHotAuthRecord {
    fn write(&self, buf: &mut impl BufMut) {
        let raw = self.to_cbor();
        let len = u32::try_from(raw.len()).expect("StoredHotAuthRecord fits u32");
        STORED_HOT_AUTH_CODEC_V1.write(buf);
        len.write(buf);
        buf.put_slice(&raw);
    }
}

impl EncodeSize for StoredHotAuthRecord {
    fn encode_size(&self) -> usize {
        1 + 4 + cbor2::serialized_size(self).expect("StoredHotAuthRecord size") as usize
    }
}

impl Read for StoredHotAuthRecord {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _cfg: &Self::Cfg) -> Result<Self, CodecError> {
        let ver = u8::read(buf)?;
        if ver != STORED_HOT_AUTH_CODEC_V1 {
            return Err(CodecError::Invalid(
                "StoredHotAuthRecord",
                "unsupported codec version",
            ));
        }
        let len = u32::read(buf)? as usize;
        if len > MAX_STORED_BLOCK_RECORD_BYTES {
            return Err(CodecError::InvalidLength(len));
        }
        if buf.remaining() < len {
            return Err(CodecError::EndOfBuffer);
        }
        let mut raw = vec![0u8; len];
        buf.copy_to_slice(&mut raw);
        cbor2::from_slice(&raw)
            .map_err(|_| CodecError::Invalid("StoredHotAuthRecord", "invalid CBOR"))
    }
}

/// Atomically anchored `StateDb` proof paired with the exact committed [`CommitAnchor`] and
/// finalized [`StoredBlockRecord`] (carrying the 43-of-64 `MlDsa65Certificate`) at that height.
#[derive(Clone, Debug)]
pub struct AnchoredStateProof {
    pub anchor: CommitAnchor,
    pub block_record: Option<StoredBlockRecord>,
    pub state_key: [u8; 32],
    pub proof: VerifiableStateProof,
}

/// Atomically anchored `BlockMmb` inclusion proof paired with the committed
/// [`CommitAnchor`] and finalized [`StoredBlockRecord`] at that height.
#[derive(Clone, Debug)]
pub struct AnchoredMmbProof {
    pub anchor: CommitAnchor,
    pub block_record: Option<StoredBlockRecord>,
    pub leaf_idx: u64,
    pub inactive_peaks: usize,
    pub root: Sha256Digest,
    pub anchored_to_header_root: bool,
    pub proof_bytes: Vec<u8>,
}

/// Durable CBOR journal frame persisted in `mtc_tlog_journal` for dual-track [`MtcTiledLogStore`]
/// crash recovery (`W4.2`). Carries `leaf_ordinal` (`0..ct_mmb_leaves`) so uncommitted Window-A
/// frames (`leaf_ordinal >= target_ct_leaves`) are ignored on recovery and superseded cleanly if a
/// subsequent block commits at the same ordinal.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct PersistedMtcJournalRecord {
    #[cbor(key = 1)]
    track_tag: u8,
    #[cbor(key = 2)]
    entry_wire: ByteBuf,
    #[cbor(key = 3)]
    leaf_ordinal: u64,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    log_number: Option<u16>,
}

fn encode_mtc_journal_frame(
    leaf_ordinal: u64,
    track: MtcCaTrack,
    log_number: u16,
    entry: &MtcLogEntry,
) -> Result<Vec<u8>, String> {
    let track_tag = match track {
        MtcCaTrack::TrackAPublicWebPki => 1u8,
        MtcCaTrack::TrackBSovereignAgent => 2u8,
    };
    let wire = entry.encode()?;
    cbor2::to_canonical_vec(&PersistedMtcJournalRecord {
        track_tag,
        entry_wire: ByteBuf::from(wire),
        leaf_ordinal,
        log_number: Some(log_number),
    })
    .map_err(|e| format!("encode PersistedMtcJournalRecord: {e}"))
}

fn decode_mtc_journal_frame(raw: &[u8]) -> Result<(u64, MtcCaTrack, u16, MtcLogEntry), String> {
    let rec: PersistedMtcJournalRecord =
        cbor2::from_slice(raw).map_err(|e| format!("decode PersistedMtcJournalRecord: {e}"))?;
    let track = match rec.track_tag {
        1 => MtcCaTrack::TrackAPublicWebPki,
        2 => MtcCaTrack::TrackBSovereignAgent,
        other => return Err(format!("invalid PersistedMtcJournalRecord track_tag {other}")),
    };
    let log_no = rec.log_number.unwrap_or_else(|| track.initial_log_number());
    if !track.allows_log_number(log_no) {
        return Err(format!("invalid PersistedMtcJournalRecord log_number {log_no}"));
    }
    let entry = MtcLogEntry::decode(&rec.entry_wire)?;
    Ok((rec.leaf_ordinal, track, log_no, entry))
}

/// Cryptographic binding for an inclusion proof targeting a draining historical (non-current)
/// MTC generation (`log_number < current_log_number`) so `AnchoredMtcInclusionProof::verify_against_ct_root`
/// authenticates `self.track_root_hash` through `historical_generations_digest -> ct_mmb_root` (`C3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoricalMtcGenerationBinding {
    pub current_track_log_number: u16,
    pub current_track_tree_size: u64,
    pub current_track_root_hash: [u8; 32],
    pub track_a_historical_logs: Vec<(u16, u64, [u8; 32])>,
    pub track_a_retired_ranges: Vec<(u64, u64)>,
    pub track_b_historical_logs: Vec<(u16, u64, [u8; 32])>,
    pub track_b_retired_ranges: Vec<(u64, u64)>,
}

/// Atomically anchored IETF PLANTS (`draft-ietf-plants-merkle-tree-certs-09` §4.4 / RFC 9162)
/// subtree inclusion proof against the dual-track [`MtcTiledLogStore`] commitment `anchor.ct_mmb_root`.
#[derive(Clone, Debug)]
pub struct AnchoredMtcInclusionProof {
    pub anchor: CommitAnchor,
    pub block_record: Option<StoredBlockRecord>,
    pub pen: u64,
    pub track: MtcCaTrack,
    pub log_number: u16,
    pub leaf_idx: u64,
    pub tree_size: u64,
    pub track_root_hash: [u8; 32],
    pub sibling_track_log_number: u16,
    pub sibling_track_tree_size: u64,
    pub sibling_track_root_hash: [u8; 32],
    pub historical_generations_digest: [u8; 32],
    pub historical_binding: Option<HistoricalMtcGenerationBinding>,
    pub encoded_entry: Vec<u8>,
    /// Concatenated 32-byte RFC 9162 / PLANTS §4.4 sibling hashes (`inclusion_proof<0..2^16-1>`).
    pub inclusion_proof: Vec<u8>,
}

impl AnchoredMtcInclusionProof {
    /// Verifies this RFC 9162 / IETF PLANTS subtree inclusion proof and confirms that the
    /// dual-track `(Track A, Track B)` tree heads commit directly to `expected_ct_mmb_root`.
    pub fn verify_against_ct_root(&self, expected_ct_mmb_root: &[u8; 32]) -> Result<MtcLogEntry, String> {
        if self.tree_size == 0 || self.leaf_idx >= self.tree_size {
            return Err("MTC_PROOF_LEAF_OUT_OF_RANGE".into());
        }
        let entry = MtcLogEntry::decode(&self.encoded_entry)?;
        let leaf_hash = mtc_leaf_hash(&self.encoded_entry);
        let computed_mth = evaluate_subtree_inclusion_proof(
            0,
            self.tree_size,
            self.leaf_idx,
            &leaf_hash,
            &self.inclusion_proof,
        )?;
        if computed_mth != self.track_root_hash {
            return Err("MTC_INCLUSION_PROOF_MTH_MISMATCH".into());
        }
        let (eff_track_log, eff_track_sz, eff_track_root) =
            if let Some(ref hb) = self.historical_binding {
                let target_list = match self.track {
                    MtcCaTrack::TrackAPublicWebPki => &hb.track_a_historical_logs,
                    MtcCaTrack::TrackBSovereignAgent => &hb.track_b_historical_logs,
                };
                if !target_list.contains(&(self.log_number, self.tree_size, self.track_root_hash)) {
                    return Err("MTC_HISTORICAL_GENERATION_NOT_IN_BINDING".into());
                }
                let mut hh = <sha2::Sha256 as sha2::Digest>::new();
                sha2::Digest::update(&mut hh, b"RTA-MTC-HIST-GENS-V3|");
                sha2::Digest::update(
                    &mut hh,
                    (hb.track_a_historical_logs.len() as u32).to_be_bytes(),
                );
                for &(no, sz, root) in &hb.track_a_historical_logs {
                    sha2::Digest::update(&mut hh, no.to_be_bytes());
                    sha2::Digest::update(&mut hh, sz.to_be_bytes());
                    sha2::Digest::update(&mut hh, root);
                }
                sha2::Digest::update(
                    &mut hh,
                    (hb.track_a_retired_ranges.len() as u32).to_be_bytes(),
                );
                for &(s, e) in &hb.track_a_retired_ranges {
                    sha2::Digest::update(&mut hh, s.to_be_bytes());
                    sha2::Digest::update(&mut hh, e.to_be_bytes());
                }
                sha2::Digest::update(
                    &mut hh,
                    (hb.track_b_historical_logs.len() as u32).to_be_bytes(),
                );
                for &(no, sz, root) in &hb.track_b_historical_logs {
                    sha2::Digest::update(&mut hh, no.to_be_bytes());
                    sha2::Digest::update(&mut hh, sz.to_be_bytes());
                    sha2::Digest::update(&mut hh, root);
                }
                sha2::Digest::update(
                    &mut hh,
                    (hb.track_b_retired_ranges.len() as u32).to_be_bytes(),
                );
                for &(s, e) in &hb.track_b_retired_ranges {
                    sha2::Digest::update(&mut hh, s.to_be_bytes());
                    sha2::Digest::update(&mut hh, e.to_be_bytes());
                }
                let computed_hist: [u8; 32] = sha2::Digest::finalize(hh).into();
                if computed_hist != self.historical_generations_digest {
                    return Err("MTC_HISTORICAL_GENERATIONS_DIGEST_MISMATCH".into());
                }
                (
                    hb.current_track_log_number,
                    hb.current_track_tree_size,
                    hb.current_track_root_hash,
                )
            } else {
                (self.log_number, self.tree_size, self.track_root_hash)
            };
        let ((a_log, a_sz, a_root), (b_log, b_sz, b_root)) = match self.track {
            MtcCaTrack::TrackAPublicWebPki => (
                (eff_track_log, eff_track_sz, eff_track_root),
                (
                    self.sibling_track_log_number,
                    self.sibling_track_tree_size,
                    self.sibling_track_root_hash,
                ),
            ),
            MtcCaTrack::TrackBSovereignAgent => (
                (
                    self.sibling_track_log_number,
                    self.sibling_track_tree_size,
                    self.sibling_track_root_hash,
                ),
                (eff_track_log, eff_track_sz, eff_track_root),
            ),
        };
        let mut h = <sha2::Sha256 as sha2::Digest>::new();
        sha2::Digest::update(&mut h, b"RTA-MTC-DUAL-TRACK-ROOT-V3|");
        sha2::Digest::update(&mut h, self.pen.to_be_bytes());
        sha2::Digest::update(&mut h, a_log.to_be_bytes());
        sha2::Digest::update(&mut h, a_sz.to_be_bytes());
        sha2::Digest::update(&mut h, a_root);
        sha2::Digest::update(&mut h, b_log.to_be_bytes());
        sha2::Digest::update(&mut h, b_sz.to_be_bytes());
        sha2::Digest::update(&mut h, b_root);
        if self.historical_generations_digest != [0u8; 32] {
            sha2::Digest::update(&mut h, self.historical_generations_digest);
        }
        let computed_ct_root: [u8; 32] = sha2::Digest::finalize(h).into();
        if &computed_ct_root != expected_ct_mmb_root {
            return Err("MTC_DUAL_TRACK_CT_ROOT_MISMATCH".into());
        }
        Ok(entry)
    }
}

/// External Landmark promotion authorization & cadence policy for `rta-validator` (`S2`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MtcValidatorLandmarkPolicy {
    pub operator_token: Option<String>,
    pub min_landmark_interval_secs: u64,
}

/// Finalized Simplex block payload passed to [`StorageEngine::commit_block`].
pub struct FinalizedBlockArchive<'a> {
    pub ledger_block: &'a FinalizedPublicBlock,
    pub simplex_digest: [u8; 32],
    pub simplex_block: &'a [u8],
    pub certificate: &'a [u8],
    pub certified_digest: [u8; 32],
}

/// Summary returned after committing a finalized block across all four storage pillars.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageCommitSummary {
    pub height: u64,
    pub state_root: Sha256Digest,
    pub block_mmb_root: Sha256Digest,
    pub block_mmb_leaves: u64,
    pub ct_mmb_root: Sha256Digest,
    pub ct_mmb_leaves: u64,
}

/// Wire-serializable verifiable `StateDb` proof (`KeyValueProof` or `ExclusionProof`, `RFC-002 §8`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum VerifiableStateProof {
    Inclusion {
        #[cbor(key = 1)]
        encoded_value: ByteBuf,
        #[cbor(key = 2)]
        proof_bytes: ByteBuf,
    },
    Exclusion {
        #[cbor(key = 2)]
        proof_bytes: ByteBuf,
    },
}

impl VerifiableStateProof {
    pub fn to_qmdb_proof(&self) -> rta_core::light_client::QmdbStateProof {
        match self {
            Self::Inclusion {
                encoded_value,
                proof_bytes,
            } => rta_core::light_client::QmdbStateProof::Inclusion {
                encoded_value: encoded_value.clone(),
                proof_bytes: proof_bytes.clone(),
            },
            Self::Exclusion { proof_bytes } => rta_core::light_client::QmdbStateProof::Exclusion {
                proof_bytes: proof_bytes.clone(),
            },
        }
    }

    pub fn from_qmdb_proof(proof: &rta_core::light_client::QmdbStateProof) -> Self {
        match proof {
            rta_core::light_client::QmdbStateProof::Inclusion {
                encoded_value,
                proof_bytes,
            } => Self::Inclusion {
                encoded_value: encoded_value.clone(),
                proof_bytes: proof_bytes.clone(),
            },
            rta_core::light_client::QmdbStateProof::Exclusion { proof_bytes } => Self::Exclusion {
                proof_bytes: proof_bytes.clone(),
            },
        }
    }

    /// Verify a CBOR envelope or the equivalent JSON response decoded by
    /// SimplexStateProofCbor::from_json. Exclusion returns None.
    pub fn verify_portable(
        env: &rta_core::light_client::SimplexStateProofCbor,
        expected_key: &[u8; 32],
        trust: &rta_core::light_client::SimplexVerifierTrust<'_>,
    ) -> Result<Option<Vec<u8>>, String> {
        env.verify(expected_key, trust, |key, root, qmdb_proof| {
            let proof = Self::from_qmdb_proof(qmdb_proof);
            Ok(proof
                .verify(key, &Sha256Digest::from(*root))?
                .map(<[u8]>::to_vec))
        })
        .map(|(value, _, _)| value)
    }

    /// Cryptographically verifies this proof against `state_root` for 32-byte hashed `state_key`.
    /// Returns `Ok(Some(encoded_value))` for valid inclusion, `Ok(None)` for valid exclusion, or `Err`.
    pub fn verify<'a>(
        &'a self,
        state_key: &[u8; 32],
        state_root: &Sha256Digest,
    ) -> Result<Option<&'a [u8]>, String> {
        let key_fb = FixedBytes::new(*state_key);
        match self {
            Self::Inclusion {
                encoded_value,
                proof_bytes,
            } => {
                if encoded_value.len() > RTA_STATE_MAX_VALUE_BYTES {
                    return Err(format!(
                        "StateDb proof value ({} B) exceeds RTA_STATE_MAX_VALUE_BYTES ({RTA_STATE_MAX_VALUE_BYTES} B)",
                        encoded_value.len()
                    ));
                }
                let kv_proof = StateKeyValueProof::decode_cfg(
                    Bytes::copy_from_slice(proof_bytes.as_slice()),
                    &(MAX_DECODED_PROOF_DIGESTS, ()),
                )
                .map_err(|e| format!("decode KeyValueProof: {e}"))?;
                let fixed_leaf = FixedBytes::new(
                    rta_core::light_client::encode_fixed_state_leaf_v1(encoded_value.as_slice()),
                );
                if !kv_proof.verify::<Sha256, FixedEncoding<FixedStateLeaf>>(
                    key_fb,
                    fixed_leaf,
                    state_root,
                ) {
                    return Err("KeyValueProof failed verification against StateDb::root()".into());
                }
                Ok(Some(encoded_value.as_slice()))
            }
            Self::Exclusion { proof_bytes } => {
                let excl_proof = StateExclusionProof::decode_cfg(
                    Bytes::copy_from_slice(proof_bytes.as_slice()),
                    &(MAX_DECODED_PROOF_DIGESTS, (), ()),
                )
                .map_err(|e| format!("decode ExclusionProof: {e}"))?;
                if !excl_proof.verify::<Sha256>(&key_fb, state_root) {
                    return Err(
                        "ExclusionProof failed verification against StateDb::root()".into(),
                    );
                }
                Ok(None)
            }
        }
    }
}

enum BlockArchiveBackend<E: StorageContext> {
    Prunable(PrunableArchive<EightCap, E, FixedBytes<32>, StoredBlockRecord>),
    Immutable(ImmutableArchive<E, FixedBytes<32>, StoredBlockRecord>),
}

impl<E: StorageContext> BlockArchiveBackend<E> {
    async fn put(
        self,
        height: u64,
        key: FixedBytes<32>,
        rec: &StoredBlockRecord,
    ) -> Result<Self, archive::Error> {
        match self {
            Self::Prunable(a) => Ok(Self::Prunable(a.put(height, key, rec).await?)),
            Self::Immutable(a) => Ok(Self::Immutable(a.put(height, key, rec).await?)),
        }
    }

    async fn sync(self) -> Result<Self, archive::Error> {
        match self {
            Self::Prunable(a) => Ok(Self::Prunable(a.sync().await?)),
            Self::Immutable(a) => Ok(Self::Immutable(a.sync().await?)),
        }
    }

    async fn get_by_index(&self, height: u64) -> Result<Option<StoredBlockRecord>, archive::Error> {
        match self {
            Self::Prunable(a) => a.get(ArchiveIdentifier::Index(height)).await,
            Self::Immutable(a) => a.get(ArchiveIdentifier::Index(height)).await,
        }
    }

    async fn get_by_key(
        &self,
        key: &FixedBytes<32>,
    ) -> Result<Option<StoredBlockRecord>, archive::Error> {
        match self {
            Self::Prunable(a) => a.get(ArchiveIdentifier::Key(key)).await,
            Self::Immutable(a) => a.get(ArchiveIdentifier::Key(key)).await,
        }
    }

    fn next_gap(&self, from_height: u64) -> (Option<u64>, Option<u64>) {
        match self {
            Self::Prunable(a) => a.next_gap(from_height),
            Self::Immutable(a) => a.next_gap(from_height),
        }
    }

    fn missing_items(&self, from_height: u64, max_items: usize) -> Vec<u64> {
        match self {
            Self::Prunable(a) => a.missing_items(from_height, max_items),
            Self::Immutable(a) => a.missing_items(from_height, max_items),
        }
    }

    async fn prune_if_supported(self, min_height: u64) -> Result<Self, archive::Error> {
        match self {
            Self::Prunable(a) => Ok(Self::Prunable(a.prune(min_height).await?)),
            Self::Immutable(a) => Ok(Self::Immutable(a)),
        }
    }
}

/// Unsealed speculative batch produced during `prepare_speculative_block`, before `simplex_digest`
/// and `header_hash` are sealed.
struct PreparedSpeculativeBatch<S: Strategy> {
    height: u64,
    parent_simplex_digest: [u8; 32],
    qmdb_batch: QmdbBatchArc<S>,
    post_mtc_frontier: MtcDualTrackFrontier,
    post_ct_journal_ordinals: u64,
    parent_header_log_frontier: MtcSingleLogFrontier,
}

/// Registered speculative batch indexed by `simplex_digest`, enabling multi-view child chaining
/// (`parent_batch.new_batch()`) and zero-rehash atomic commits in `Reporter::report`.
struct RegisteredSpeculativeBatch<S: Strategy> {
    height: u64,
    header_hash: [u8; 32],
    qmdb_batch: QmdbBatchArc<S>,
    post_mtc_frontier: MtcDualTrackFrontier,
    post_ct_journal_ordinals: u64,
    post_header_log_frontier: MtcSingleLogFrontier,
}

/// Clean-Slate Four-Pillar Storage Engine (`RFC-002` + `RFC-004` Unified `L1HeaderTiledLog`,
/// `PrunableAuthArchive`, permanent `LandmarkAnchorStore`, & Dual-Track `MtcTiledLogStore`).
pub struct StorageEngine<E: StorageContext + Spawner + Supervisor, S: Strategy = Sequential> {
    storage_ctx: E,
    partition_prefix: String,
    db: Option<StateDb<E, S>>,
    value_store: Option<value_store::ExternalValueStore<E>>,
    header_log: L1HeaderTiledLog,
    checkpoint_bodies: [std::sync::OnceLock<Arc<[u8]>>; 2],
    landmark_bodies: [std::sync::OnceLock<Arc<[u8]>>; 2],
    header_journal: Option<FixedJournal<E, FixedBytes<32>>>,
    mtc_store: MtcTiledLogStore,
    mtc_trust: BTreeMap<MtcCaTrack, rta_core::mtc_plants::MtcVerifierContext>,
    mtc_landmark_policies: BTreeMap<MtcCaTrack, MtcValidatorLandmarkPolicy>,
    mtc_last_external_landmark_unix: BTreeMap<MtcCaTrack, u64>,
    mtc_aux_dirty: bool,
    mtc_journal: Option<VariableJournal<E, Vec<u8>>>,
    mtc_journal_ordinals: u64,
    archive: Option<BlockArchiveBackend<E>>,
    auth_archive: Option<PrunableArchive<EightCap, E, FixedBytes<32>, StoredHotAuthRecord>>,
    landmarks: BTreeMap<u64, landmarks::LandmarkIndex>,
    landmark_journal: Option<VariableJournal<E, Vec<u8>>>,
    hot_pruned_below_height: u64,
    head_meta: Option<Metadata<E, U64, Vec<u8>>>,
    head_dirty: bool,
    pending: pending::PendingBlocks<E>,
    profile: StorageProfile,
    commit_anchor: Option<CommitAnchor>,
    poisoned: bool,
    next_prep_token: u64,
    prepared_batches: BTreeMap<u64, PreparedSpeculativeBatch<S>>,
    speculative_batches: BTreeMap<[u8; 32], RegisteredSpeculativeBatch<S>>,
    paged_core_index: Option<PersistedPagedCoreIndex>,
    paged_index_journal: Option<VariableJournal<E, Vec<u8>>>,
    paged_index_dirty: bool,
    collection_index: Option<collection_index::SecondaryCollectionIndex<E>>,
    mirrored_header_tree_size: u64,
}

pub mod collection_index;
mod commit;
mod journal;
mod landmarks;
mod pending;
mod proofs;
mod recovery;
pub mod retrievability;
pub mod state_sync;
pub mod tile_blobs;
pub mod value_store;

impl<E: StorageContext + Spawner + Supervisor> StorageEngine<E, Sequential> {
    /// Convenience constructor using `Sequential` strategy and `StorageProfile::simulation_default()`.
    pub async fn open_simulation(context: E, partition_prefix: &str) -> Result<Self, String> {
        Self::open(
            context,
            partition_prefix,
            Sequential,
            StorageProfile::simulation_default(),
        )
        .await
    }
}

impl<E: StorageContext + Spawner + Supervisor, S: Strategy> StorageEngine<E, S> {
    /// Returns `true` if a prior ownership-consuming storage I/O error left one or more pillar
    /// handles unavailable. Callers must close and re-open [`StorageEngine`] to recover.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    #[inline]
    pub const fn has_collection_index(&self) -> bool {
        self.collection_index.is_some()
    }

    /// Authoritative committed block height (Window-A visibility wall for `BlockArchive` readers).
    pub fn committed_height(&self) -> u64 {
        self.commit_anchor.as_ref().map_or(0, |a| a.height)
    }

    pub(crate) fn check_not_poisoned(&self) -> Result<(), String> {
        if self.poisoned {
            Err("STORAGE_ENGINE_POISONED: reopen StorageEngine to recover after I/O failure"
                .into())
        } else {
            Ok(())
        }
    }

    fn try_db_ref(&self) -> Result<&StateDb<E, S>, String> {
        self.check_not_poisoned()?;
        self.db
            .as_ref()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: StateDb handle missing".into())
    }

    pub(super) fn try_value_store_ref(&self) -> Result<&value_store::ExternalValueStore<E>, String> {
        self.check_not_poisoned()?;
        self.value_store
            .as_ref()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: ExternalValueStore handle missing".into())
    }

    pub(super) fn try_value_store_mut(
        &mut self,
    ) -> Result<&mut value_store::ExternalValueStore<E>, String> {
        self.check_not_poisoned()?;
        self.value_store
            .as_mut()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: ExternalValueStore handle missing".into())
    }

    pub(super) fn take_value_store(&mut self) -> Result<value_store::ExternalValueStore<E>, String> {
        self.check_not_poisoned()?;
        self.value_store
            .take()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: ExternalValueStore handle missing".into())
    }

    fn take_paged_index_journal(&mut self) -> Result<VariableJournal<E, Vec<u8>>, String> {
        self.check_not_poisoned()?;
        self.paged_index_journal
            .take()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: PagedIndex journal handle missing".into())
    }

    /// Flush the recoverable mirror when the queue drains or closes.
    pub async fn flush_head(&mut self) -> Result<(), String> {
        if self
            .collection_index
            .as_ref()
            .is_some_and(|idx| idx.is_dirty())
        {
            if let Some(ref mut idx) = self.collection_index {
                if let Err(e) = idx.flush().await {
                    self.poisoned = true;
                    return Err(e);
                }
            }
        }
        if self.paged_index_dirty {
            let journal = self.take_paged_index_journal()?;
            self.paged_index_journal = Some(journal.sync().await.map_err(|e| {
                self.poisoned = true;
                format!("PagedIndex journal sync failed: {e}")
            })?);
            self.paged_index_dirty = false;
        }
        if self.head_dirty {
            let meta = self.take_head_meta()?;
            self.head_meta = Some(meta.sync().await.map_err(|e| {
                self.poisoned = true;
                format!("HeadMeta sync failed: {e}")
            })?);
            self.head_dirty = false;
        }
        Ok(())
    }

    fn try_archive_ref(&self) -> Result<&BlockArchiveBackend<E>, String> {
        self.check_not_poisoned()?;
        self.archive
            .as_ref()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: BlockArchive handle missing".into())
    }

    fn try_head_meta_ref(&self) -> Result<&Metadata<E, U64, Vec<u8>>, String> {
        self.check_not_poisoned()?;
        self.head_meta
            .as_ref()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: HeadMeta handle missing".into())
    }

    fn take_db(&mut self) -> Result<StateDb<E, S>, String> {
        self.check_not_poisoned()?;
        self.db
            .take()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: StateDb handle missing".into())
    }

    fn take_archive(&mut self) -> Result<BlockArchiveBackend<E>, String> {
        self.check_not_poisoned()?;
        self.archive
            .take()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: BlockArchive handle missing".into())
    }

    /// Restore the last scheduled cutoff even when reopening between maintenance blocks.
    /// Commonware deletes whole sections, but hides a partial section only until restart.
    async fn prune_block_archive(&mut self, height: u64) -> Result<(), String> {
        let ArchiveMode::ValidatorPrunable { retention_blocks } = self.profile.archive_mode()
        else {
            return Ok(());
        };
        let last_maintenance = height - height % self.profile.prune_interval_blocks();
        if last_maintenance <= retention_blocks {
            return Ok(());
        }
        let archive = self.take_archive()?;
        let cutoff = last_maintenance - retention_blocks;
        match archive.prune_if_supported(cutoff).await {
            Ok(pruned) => self.archive = Some(pruned),
            Err(e) => {
                self.poisoned = true;
                return Err(format!("BlockArchive prune failed: {e}"));
            }
        }
        Ok(())
    }

    fn take_head_meta(&mut self) -> Result<Metadata<E, U64, Vec<u8>>, String> {
        self.check_not_poisoned()?;
        self.head_meta
            .take()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: HeadMeta handle missing".into())
    }

    /// Returns the number of in-memory `StateDb` prefix partitions (`16,777,216` for `P = 3`
    /// `TenBillionScaleStateDb`, `65,536` for `P = 2` simulation).
    pub fn state_db_partition_count(&self) -> Result<usize, String> {
        Ok(self.try_db_ref()?.partition_count())
    }

    /// Authoritative `StateDb::root()` (`state_root`), returning `Err` if poisoned.
    pub fn try_state_root(&self) -> Result<Sha256Digest, String> {
        Ok(self.try_db_ref()?.root())
    }

    /// Authoritative `StateDb::root()` (`state_root`).
    pub fn state_root(&self) -> Sha256Digest {
        self.try_state_root()
            .unwrap_or_else(|_| Sha256Digest::from([0u8; 32]))
    }

    /// Current unified RFC 9162 `L1HeaderTiledLog::root_hash()` (`MTH(D[0:committed_height])`).
    pub fn block_mmb_root(&self) -> Result<Sha256Digest, String> {
        self.check_not_poisoned()?;
        Ok(Sha256Digest::from(self.header_log.root_hash()))
    }

    pub fn try_block_mmb_leaves(&self) -> Result<u64, String> {
        self.check_not_poisoned()?;
        Ok(self.header_log.tree_size())
    }

    pub fn block_mmb_leaves(&self) -> u64 {
        self.try_block_mmb_leaves().unwrap_or(0)
    }

    #[inline]
    pub fn header_tiled_log(&self) -> &L1HeaderTiledLog {
        &self.header_log
    }

    /// Serves a static `C2SP tlog-tiles@v1.0.0` L1 header hash tile (`tile/<L>/...`).
    pub fn serve_l1_header_tile(&self, subpath: &str) -> Result<(bool, Arc<[u8]>), String> {
        self.check_not_poisoned()?;
        self.header_log.serve_c2sp_hash_tile_path(subpath)
    }

    /// Current unified dual-track `MtcTiledLogStore::ct_mmb_root()` (`W4.2`, bit-for-bit identical
    /// across standalone `Chain` and Simplex `StorageEngine`).
    pub fn ct_mmb_root(&self) -> Result<Sha256Digest, String> {
        self.check_not_poisoned()?;
        Ok(Sha256Digest::from(self.mtc_store.ct_mmb_root()))
    }

    pub fn try_ct_mmb_leaves(&self) -> Result<u64, String> {
        self.check_not_poisoned()?;
        Ok(self.mtc_store.inner().total_active_entries())
    }

    pub fn ct_mmb_leaves(&self) -> u64 {
        self.try_ct_mmb_leaves().unwrap_or(0)
    }

    #[inline]
    pub fn mtc_tiled_store(&self) -> &MtcTiledLogStore {
        &self.mtc_store
    }

    /// Serves a static `C2SP mtc-tlog@v0.2.0` + `tlog-tiles@v1.0.0` resource (`checkpoint`,
    /// `landmarks`, `tile/<L>/...`, `tile/entries/...`).
    pub fn serve_mtc_http_resource(
        &self,
        track: MtcCaTrack,
        log_number: u16,
        subpath: &str,
        now_unix: u64,
    ) -> crate::mtc_tiled_store::TlogReply {
        self.check_not_poisoned()?;
        self.mtc_store
            .serve_http_resource(track, log_number, subpath, now_unix)
    }

    pub fn commit_anchor(&self) -> Option<&CommitAnchor> {
        self.commit_anchor.as_ref()
    }

    /// Check the local genesis before restoring any signing or accounting state.
    pub fn check_genesis(
        &self,
        digest: &[u8; 32],
        anchor: &GenesisStaticAnchor,
    ) -> Result<(), String> {
        let recorded = self.try_head_meta_ref()?.get(&meta_genesis_digest_key());
        match (recorded, self.genesis_static_anchor()?) {
            (None, None) if self.commit_anchor.is_none() => Ok(()),
            (Some(bytes), Some(a)) if bytes.as_slice() == digest && &a == anchor => Ok(()),
            _ => Err("foreign or incomplete validator genesis".into()),
        }
    }

    pub fn genesis_static_anchor(&self) -> Result<Option<GenesisStaticAnchor>, String> {
        match self.try_head_meta_ref()?.get(&meta_genesis_key()) {
            Some(bytes) => cbor2::from_slice(bytes)
                .map(Some)
                .map_err(|e| format!("decode GenesisStaticAnchor: {e}")),
            None => Ok(None),
        }
    }

    /// Checks that the committed blocks fit the signed start of the Simplex epoch: the block at
    /// `start.height` is the signed one, no block after it belongs to another epoch, and no block up
    /// to it belongs to this one. A node that has not reached the start yet passes and catches up.
    pub async fn check_epoch_start(&self, start: &EpochStart) -> Result<(), String> {
        self.check_not_poisoned()?;
        let head = self.committed_height();
        if head == 0 {
            return Ok(());
        }
        if (1..=head).contains(&start.height) {
            // `BlockArchive` may have pruned this height. The header journal keeps every digest.
            let local = self
                .header_journal
                .as_ref()
                .ok_or("L1HeaderTiledLog journal handle missing")?
                .read(start.height - 1)
                .await
                .map_err(|e| format!("read header digest #{}: {e}", start.height))?;
            if local.as_ref() != start.digest.as_slice() {
                return Err(format!(
                    "EPOCH_START_MISMATCH: local block #{} is {}, the signed epoch start is {}",
                    start.height,
                    hex::encode(&local),
                    hex::encode(*start.digest),
                ));
            }
        }
        // The head alone cannot distinguish a transition one block early or late.
        // Check both sides while their bodies are retained. The permanent journal
        // above still pins the boundary digest after archive pruning.
        let boundary = [start.height, start.height.saturating_add(1)]
            .into_iter()
            .filter(|&h| start.height > 0 && h < head);
        for height in boundary.chain(std::iter::once(head)) {
            let Some(rec) = self.get_cold_block_record(height).await? else {
                if height == head {
                    return Err(format!("missing archive record of committed block #{head}"));
                }
                continue;
            };
            let block = cbor2::from_slice(&rec.simplex_block)
                .map_err(|e| format!("decode committed block #{height}: {e}"))?;
            use crate::genesis::CheckEpochStart as _;
            start.check_block(&block)?;
        }
        Ok(())
    }

    /// Flushes QMDB recovery metadata and the recoverable head mirror.
    pub async fn sync(&mut self) -> Result<(), String> {
        let db = self.take_db()?;
        match db.sync().await {
            Ok(db) => {
                self.db = Some(db);
                self.flush_head().await
            }
            Err(e) => {
                self.poisoned = true;
                Err(format!("StateDb sync failed: {e}"))
            }
        }
    }

    /// Seeds height-0 genesis state into `HeadMeta` (`GenesisStaticAnchor` + genesis Simplex
    /// digest + height-0 `CommitAnchor`), `CtMmb` (if genesis carries pre-logged certificates),
    /// and `StateDb` if the database has not yet committed any anchor. Idempotent on
    /// already-initialized stores.
    pub async fn seed_genesis_if_empty(
        &mut self,
        genesis_chain: &Chain,
        genesis_simplex_digest: [u8; 32],
    ) -> Result<CommitAnchor, String> {
        self.check_not_poisoned()?;
        if let Some(existing) = &self.commit_anchor {
            return Ok(existing.clone());
        }
        let full_delta = genesis_chain.try_export_full_state_delta()?;
        let static_anchor = genesis_chain.export_genesis_static_anchor();
        let static_bytes = cbor2::to_canonical_vec(&static_anchor)
            .map_err(|e| format!("encode GenesisStaticAnchor: {e}"))?;
        {
            let mut meta = self.take_head_meta()?;
            meta.put(meta_genesis_key(), static_bytes);
            meta.put(meta_genesis_digest_key(), genesis_simplex_digest.to_vec());
            match meta.sync().await {
                Ok(meta) => self.head_meta = Some(meta),
                Err(e) => {
                    self.poisoned = true;
                    return Err(format!("HeadMeta genesis sync failed: {e}"));
                }
            }
        }

        self.append_mtc_entries_durable(&full_delta.appended_mtc_entries)
            .await?;

        let ct_mmb_leaves = self.try_ct_mmb_leaves()?;
        let ct_mmb_root_arr: [u8; 32] = self.ct_mmb_root()?.into();
        let wal_meta = WalCommitMeta {
            height: genesis_chain.height,
            block_mmb_leaves: 0,
            ct_mmb_leaves,
            ct_mmb_root: ByteArray::new(ct_mmb_root_arr),
            ct_journal_ordinals: self.mtc_journal_ordinals,
        };
        let wal_meta_fb = wal_meta.to_fixed_bytes();
        let kv_writes = full_delta.to_kv_writes()?;
        if let Err(e) = self
            .try_value_store_mut()?
            .persist_external_writes_and_sync(&kv_writes)
            .await
        {
            self.poisoned = true;
            return Err(e);
        }
        let fixed_writes =
            value_store::ExternalValueStore::<E>::encode_kv_writes_to_fixed_leaves(&kv_writes);

        let db = self.take_db()?;
        let mut batch = db.new_batch();
        for (k, opt_leaf) in fixed_writes {
            batch = batch.write(k, opt_leaf);
        }
        let merkleized = match db
            .merkleize_batch(batch.with_metadata(Some(wal_meta_fb)))
            .await
        {
            Ok(b) => b,
            Err(e) => {
                self.db = Some(db);
                return Err(format!("StateDb genesis merkleize failed: {e}"));
            }
        };
        let db = match db.apply_batch(merkleized).await {
            Ok(d) => d,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("StateDb genesis apply_batch failed: {e}"));
            }
        };
        // Full `sync()` at genesis establishes both the recovery watermark and grafted metadata.
        let db = match db.sync().await {
            Ok(d) => d,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("StateDb genesis sync failed: {e}"));
            }
        };
        let state_root_arr: [u8; 32] = db.root().into();
        self.db = Some(db);
        if let Some(mut col_idx) = self.collection_index.take() {
            let res = col_idx
                .apply_finalized_delta(genesis_chain.height, state_root_arr, &full_delta, true)
                .await;
            self.collection_index = Some(col_idx);
            if let Err(e) = res {
                self.poisoned = true;
                return Err(e);
            }
        }

        let block_mmb_root_arr: [u8; 32] = self.block_mmb_root()?.into();
        let anchor = CommitAnchor {
            height: genesis_chain.height,
            header_hash: ByteArray::new(genesis_chain.last_block_header_hash),
            simplex_digest: ByteArray::new(genesis_simplex_digest),
            state_root: ByteArray::new(state_root_arr),
            block_mmb_leaves: 0,
            block_mmb_root: ByteArray::new(block_mmb_root_arr),
            ct_mmb_leaves,
            ct_mmb_root: ByteArray::new(ct_mmb_root_arr),
        };
        let anchor_bytes =
            cbor2::to_canonical_vec(&anchor).map_err(|e| format!("encode CommitAnchor: {e}"))?;
        {
            let mut meta = self.take_head_meta()?;
            meta.put(meta_commit_anchor_key(), anchor_bytes);
            match meta.sync().await {
                Ok(meta) => self.head_meta = Some(meta),
                Err(e) => {
                    self.poisoned = true;
                    return Err(format!("HeadMeta anchor sync failed: {e}"));
                }
            }
        }
        self.commit_anchor = Some(anchor.clone());
        Ok(anchor)
    }

    fn try_auth_archive_ref(
        &self,
    ) -> Result<&PrunableArchive<EightCap, E, FixedBytes<32>, StoredHotAuthRecord>, String> {
        self.check_not_poisoned()?;
        self.auth_archive
            .as_ref()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: PrunableAuthArchive handle missing".into())
    }

    fn take_auth_archive(
        &mut self,
    ) -> Result<PrunableArchive<EightCap, E, FixedBytes<32>, StoredHotAuthRecord>, String> {
        self.check_not_poisoned()?;
        self.auth_archive
            .take()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: PrunableAuthArchive handle missing".into())
    }

    async fn rehydrate_hot_auth_if_available(
        &self,
        mut rec: StoredBlockRecord,
    ) -> Result<StoredBlockRecord, String> {
        let height = rec.summary.height;
        if height == 0 || height < self.hot_pruned_below_height {
            return Ok(rec);
        }
        if let Some(hot) = self
            .try_auth_archive_ref()?
            .get(ArchiveIdentifier::Index(height))
            .await
            .map_err(|e| format!("PrunableAuthArchive get(#{height}) failed: {e}"))?
        {
            if rec.simplex_finality_cert.is_empty() {
                rec.simplex_finality_cert = hot.simplex_finality_cert;
                rec.certified_digest = hot.certified_digest.unwrap_or(rec.certified_digest);
            }
            if let Some(wit) = hot.detached_witnesses {
                if let Ok(mut blk) = cbor2::from_slice::<crate::consensus_node::SimplexBlock>(
                    &rec.simplex_block,
                ) {
                    if blk.detached_witnesses.is_none() {
                        blk.detached_witnesses = Some(wit);
                        if let Ok(full_bytes) = cbor2::to_canonical_vec(&blk) {
                            rec.simplex_block = ByteBuf::from(full_bytes);
                        }
                    }
                }
            }
        }
        Ok(rec)
    }

    /// Reads the raw cold witness-stripped `StoredBlockRecord` from `BlockArchive` without
    /// querying `PrunableAuthArchive` (used by tests & cold-storage inspection).
    pub async fn get_cold_block_record(
        &self,
        height: u64,
    ) -> Result<Option<StoredBlockRecord>, String> {
        let committed = self.committed_height();
        if height == 0 || height > committed {
            return Ok(None);
        }
        self.try_archive_ref()?
            .get_by_index(height)
            .await
            .map_err(|e| format!("BlockArchive get(#{height}) failed: {e}"))
    }

    /// Single-hop historical block lookup by height (`Identifier::Index(height)`), gated behind
    /// the `committed_height` Window-A visibility wall and transparently re-attaching hot
    /// `(MlDsa65Certificate, DetachedWitnessBundle)` when `height >= hot_pruned_below_height`.
    pub async fn get_block_record(&self, height: u64) -> Result<Option<StoredBlockRecord>, String> {
        let Some(rec) = self.get_cold_block_record(height).await? else {
            return Ok(None);
        };
        Ok(Some(self.rehydrate_hot_auth_if_available(rec).await?))
    }

    /// Single-hop historical block lookup by Simplex digest (`Identifier::Key(&FixedBytes<32>)`),
    /// gated behind the `committed_height` Window-A visibility wall.
    pub async fn get_block_record_by_simplex_digest(
        &self,
        digest: &[u8; 32],
    ) -> Result<Option<StoredBlockRecord>, String> {
        let committed = self.committed_height();
        if committed == 0 {
            return Ok(None);
        }
        let rec = self
            .try_archive_ref()?
            .get_by_key(&FixedBytes::new(*digest))
            .await
            .map_err(|e| format!("BlockArchive get(key) failed: {e}"))?;
        let Some(rec) = rec.filter(|r| r.summary.height > 0 && r.summary.height <= committed) else {
            return Ok(None);
        };
        Ok(Some(self.rehydrate_hot_auth_if_available(rec).await?))
    }

    /// Returns `(current_end, next_start)` gap around `from_height` clamped to `committed_height`
    /// for `CH_BACKFILL` sync.
    pub fn next_archive_gap(&self, from_height: u64) -> (Option<u64>, Option<u64>) {
        let committed = self.committed_height();
        if committed == 0 || from_height > committed {
            return (None, None);
        }
        let Ok(arch) = self.try_archive_ref() else {
            return (None, None);
        };
        let (cur_end, next_start) = arch.next_gap(from_height);
        (
            cur_end.map(|e| e.min(committed)),
            next_start.filter(|&s| s <= committed),
        )
    }

    /// Returns up to `max_items` missing block heights starting at `from_height`, clamped to
    /// `committed_height`.
    pub fn missing_archive_heights(&self, from_height: u64, max_items: usize) -> Vec<u64> {
        let committed = self.committed_height();
        if committed == 0 || from_height > committed || max_items == 0 {
            return Vec::new();
        }
        let Ok(arch) = self.try_archive_ref() else {
            return Vec::new();
        };
        arch.missing_items(from_height, max_items)
            .into_iter()
            .filter(|&h| h <= committed)
            .collect()
    }

    #[cfg(test)]
    pub(crate) async fn simulate_window_a_partial_commit(
        &mut self,
        finalized: FinalizedBlockArchive<'_>,
        delta: &StateDelta,
    ) -> Result<(), String> {
        self.check_not_poisoned()?;
        let blk = finalized.ledger_block;
        let height = blk.height;
        let block_leaf_idx = self
            .append_header_digest(&finalized.simplex_digest, true)
            .await?;

        self.append_mtc_entries_durable(&delta.appended_mtc_entries)
            .await?;

        let rec = StoredBlockRecord {
            summary: blk.to_summary("window-a-uncommitted"),
            simplex_finality_cert: ByteBuf::from(finalized.certificate.to_vec()),
            block_mmb_leaf_index: block_leaf_idx,
            simplex_digest: ByteArray::new(finalized.simplex_digest),
            simplex_block: ByteBuf::from(finalized.simplex_block.to_vec()),
            certified_digest: ByteArray::new(finalized.certified_digest),
        };
        let arch = self.take_archive()?;
        let arch = match arch
            .put(height, FixedBytes::new(finalized.simplex_digest), &rec)
            .await
        {
            Ok(a) => a,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("Window A BlockArchive put failed: {e}"));
            }
        };
        match arch.sync().await {
            Ok(a) => self.archive = Some(a),
            Err(e) => {
                self.poisoned = true;
                return Err(format!("Window A BlockArchive sync failed: {e}"));
            }
        }
        Ok(())
    }

    /// Test-only fault-injection helper (`RFC-002 §5.3 Window B`): executes Steps 1–4 including
    /// the authoritative `StateDb::commit().await`, then leaves `HeadMeta` UNSYNCED at the
    /// prior height so crash recovery must roll `HeadMeta` forward from `WalCommitMeta` + `BlockArchive`.
    #[cfg(test)]
    pub(crate) async fn simulate_window_b_commit_without_head_meta_sync(
        &mut self,
        finalized: FinalizedBlockArchive<'_>,
        delta: &StateDelta,
    ) -> Result<Sha256Digest, String> {
        self.check_not_poisoned()?;
        let blk = finalized.ledger_block;
        let height = blk.height;
        let block_leaf_idx = self
            .append_header_digest(&finalized.simplex_digest, true)
            .await?;

        self.append_mtc_entries_durable(&delta.appended_mtc_entries)
            .await?;

        let block_mmb_leaves = self.try_block_mmb_leaves()?;
        let ct_mmb_leaves = self.try_ct_mmb_leaves()?;
        let ct_mmb_root_arr: [u8; 32] = self.ct_mmb_root()?.into();

        let rec = StoredBlockRecord {
            summary: blk.to_summary("window-b-committed"),
            simplex_finality_cert: ByteBuf::from(finalized.certificate.to_vec()),
            block_mmb_leaf_index: block_leaf_idx,
            simplex_digest: ByteArray::new(finalized.simplex_digest),
            simplex_block: ByteBuf::from(finalized.simplex_block.to_vec()),
            certified_digest: ByteArray::new(finalized.certified_digest),
        };
        let arch = self.take_archive()?;
        let arch = match arch
            .put(height, FixedBytes::new(finalized.simplex_digest), &rec)
            .await
        {
            Ok(a) => a,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("Window B BlockArchive put failed: {e}"));
            }
        };
        match arch.sync().await {
            Ok(a) => self.archive = Some(a),
            Err(e) => {
                self.poisoned = true;
                return Err(format!("Window B BlockArchive sync failed: {e}"));
            }
        }

        let wal_meta = WalCommitMeta {
            height,
            block_mmb_leaves,
            ct_mmb_leaves,
            ct_mmb_root: ByteArray::new(ct_mmb_root_arr),
            ct_journal_ordinals: self.mtc_journal_ordinals,
        };
        let wal_meta_fb = wal_meta.to_fixed_bytes();
        let kv_writes = delta.to_kv_writes()?;
        if let Err(e) = self
            .try_value_store_mut()?
            .persist_external_writes_and_sync(&kv_writes)
            .await
        {
            self.poisoned = true;
            return Err(e);
        }
        let mut batch = self.try_db_ref()?.new_batch();
        for (k, opt_leaf) in
            value_store::ExternalValueStore::<E>::encode_kv_writes_to_fixed_leaves(&kv_writes)
        {
            batch = batch.write(k, opt_leaf);
        }
        let merkleized = self
            .try_db_ref()?
            .merkleize_batch(batch.with_metadata(Some(wal_meta_fb)))
            .await
            .map_err(|e| format!("Window B StateDb merkleize failed: {e}"))?;
        let db = self.take_db()?;
        let db = match db.apply_batch(merkleized).await {
            Ok(d) => d,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("Window B StateDb apply failed: {e}"));
            }
        };
        let db = match db.commit().await {
            Ok(d) => d,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("Window B StateDb commit failed: {e}"));
            }
        };
        let root = db.root();
        self.db = Some(db);
        // Deliberately skip `head_meta.put` + `head_meta.sync()` to simulate Window B power cut!
        Ok(root)
    }
}

#[cfg(test)]
pub(crate) mod tests;
