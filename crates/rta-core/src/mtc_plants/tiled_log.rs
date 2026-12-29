//! Height-8 (`8,192 B` immutable tile) `C2SP tlog-tiles@v1.0.0` + `C2SP mtc-tlog@v0.2.0`
//! Dual-Track Append-Only Tiled Issuance Log Engine (`RTA-REFACTOR-MTC-V3` §4.2 / `MT-03`, `MT-04`, `MT-08`).
//!
//! ## Key Architectural Properties
//! - **Bounded Memory (`O(log N)` Frontier + Unsealed Tails + LRU `8 KiB` Tile Cache, `MT-03`)**:
//!   Disk-backed logs never retain historical `levels` or `encoded_entries` in RAM. Resident state is
//!   strictly bounded to the 48-peak [`MtcSingleLogFrontier`] (`1.5 KiB`), `<= 7` unsealed hash tails
//!   (`< 57 KiB`), `< 256` unsealed entry tails (`~64 KiB`), and a fixed-capacity LRU cache of
//!   immutable `8,192 B` tiles. Rendered sealed HTTP bodies have a separate 8 MiB limit per log.
//! - **`O(log N)` Cold Start (`MT-03`)**:
//!   `open_from_dir` restores `meta.cbor` (`frontier` + unsealed tails as of the latest checkpoint),
//!   replays only the post-checkpoint delta from `append.wal`, and validates landmarks/checkpoints
//!   against sealed hash tiles in `O(log N)` without scanning or double-decoding historical entries.
//! - **Group-Commit WAL (`1` `fsync` per block) & Zero `.p/<W>` File Leak (`MT-04`)**:
//!   `append_entries` writes immutable full tiles only when a 256-entry boundary seals (unlinking any
//!   legacy `.p` directory) and appends a single integrity-checked frame to `append.wal` with 1 `fsync`.
//!   Partial `.p/<W>` tiles are served directly from the in-memory tail or sealed tile prefix.

use super::subtree::{
    find_covering_subtrees, is_valid_subtree_in_tree, mtc_leaf_hash, mtc_node_hash,
    EMPTY_TREE_SHA256,
};
use super::verify::{MtcVerifierContext, RevokedSerialRange, TrustedLandmarkSubtree};
use super::{
    encode_mtc_serial, CosignedSubtree, MtcCaTrack, MtcCosignature, MtcCosignerSigAlg, MtcLogEntry,
    MtcLogEntryPayload, TrustAnchorId, MTC_MAX_LOG_ENTRY_BYTES, MTC_MAX_TREE_SIZE, RTA_DEFAULT_PEN,
    TRACK_A_INITIAL_LOG_NUMBER, TRACK_A_MAX_LOG_NUMBER, TRACK_B_INITIAL_LOG_NUMBER,
    TRACK_B_MAX_LOG_NUMBER,
};
use crate::ring::ct_eq_bytes;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use cbor2::Cbor;
use serde_bytes::{ByteArray, ByteBuf};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};

mod checkpoint;
pub use checkpoint::*;
mod frontier;
pub use frontier::*;
mod headers;
pub use headers::*;
mod log;
mod store;

/// `C2SP tlog-tiles@v1.0.0` tile height (`H = 8`, `2^8 = 256` items per full tile).
pub const MTC_TILE_HEIGHT: usize = 8;
/// Number of hashes or log entries in one full height-8 tile (`256`).
pub const MTC_TILE_WIDTH: usize = 1 << MTC_TILE_HEIGHT;
/// Exact byte size of one full immutable hash tile (`256 * 32 = 8,192 B`).
pub const MTC_FULL_TILE_BYTES: usize = MTC_TILE_WIDTH * 32;

pub(crate) const MIRROR_MAX_CLOCK_SKEW_SECS: u64 = 300;

const MAX_LRU_HASH_TILES: usize = 128; // 128 * 8 KiB = 1 MiB
const MAX_LRU_ENTRY_TILES: usize = 16; // ~1 MiB
const WAL_FRAME_MAGIC: [u8; 4] = *b"MTC2";
const CTRL_CBOR_FRAME_MAGIC: [u8; 4] = *b"RTCM";
const MAX_CTRL_CBOR_BYTES: usize = 32 * 1024 * 1024;

pub(super) fn encode_checksummed_ctrl_cbor<T: serde::Serialize>(
    value: &T,
    err_ctx: &str,
) -> Result<Vec<u8>, String> {
    let payload = cbor2::to_canonical_vec(value).map_err(|e| format!("{err_ctx}: {e}"))?;
    if payload.len() > MAX_CTRL_CBOR_BYTES {
        return Err(format!(
            "{err_ctx}: payload size {} exceeds MAX_CTRL_CBOR_BYTES",
            payload.len()
        ));
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| format!("{err_ctx}: length overflow"))?;
    let digest: [u8; 32] = Sha256::digest(&payload).into();
    let mut out = Vec::with_capacity(40 + payload.len());
    out.extend_from_slice(&CTRL_CBOR_FRAME_MAGIC);
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(&digest);
    out.extend_from_slice(&payload);
    Ok(out)
}

pub(super) fn decode_checksummed_ctrl_cbor<T: serde::de::DeserializeOwned>(
    raw: &[u8],
    err_ctx: &str,
) -> Result<T, String> {
    if raw.starts_with(&CTRL_CBOR_FRAME_MAGIC) {
        if raw.len() < 40 {
            return Err(format!("{err_ctx}: truncated RTCM checksum header"));
        }
        let expected_len = u32::from_be_bytes(raw[4..8].try_into().unwrap()) as usize;
        if expected_len > MAX_CTRL_CBOR_BYTES || 40 + expected_len != raw.len() {
            return Err(format!("{err_ctx}: RTCM payload length mismatch"));
        }
        let expected_digest = &raw[8..40];
        let payload = &raw[40..];
        let actual_digest: [u8; 32] = Sha256::digest(payload).into();
        if !ct_eq_bytes(&actual_digest, expected_digest) {
            return Err(format!("{err_ctx}: RTCM SHA-256 checksum mismatch"));
        }
        return cbor2::from_slice(payload).map_err(|e| format!("{err_ctx}: {e}"));
    }
    // Legacy unframed CBOR map compatibility (`0xA0..=0xBF` definite-length CBOR map header).
    if raw.first().is_some_and(|b| (0xA0..=0xBF).contains(b)) {
        return cbor2::from_slice(raw).map_err(|e| format!("{err_ctx}: {e}"));
    }
    Err(format!("{err_ctx}: unrecognized or corrupted control-file magic"))
}

#[derive(Clone, Debug, Cbor)]
struct PersistedGenerationMeta {
    #[cbor(key = 1)]
    ca_id: TrustAnchorId,
    #[cbor(key = 2)]
    track: MtcCaTrack,
    #[cbor(key = 3)]
    log_number: u16,
    #[cbor(key = 4)]
    tree_size: u64,
    #[cbor(key = 5)]
    max_not_after_unix: u64,
    #[cbor(key = 6)]
    latest_checkpoint: Option<MtcCheckpoint>,
    #[cbor(key = 7)]
    landmarks: MtcLandmarkBundle,
    #[cbor(key = 8)]
    frontier_peaks: Vec<ByteArray<32>>,
    #[cbor(key = 9)]
    tail_hash_tiles: Vec<Vec<ByteArray<32>>>,
    #[cbor(key = 10)]
    tail_entries: Vec<ByteBuf>,
}

/// How long a log stays available after its last certificate expired, so that monitors which were
/// offline and verifiers with a slow clock can still fetch it.
pub const MTC_LOG_PRUNE_GRACE_SECS: u64 = 7 * 86_400;

/// Bounded ring-buffer cap on recent published checkpoints retained per log generation (`M10`).
pub const MTC_RECENT_CHECKPOINTS_CAP: usize = 64;

/// `O(Δ)` undo token for reverting a single-log append batch without re-reading `0..target_size`
/// (`R2-MT-01`, `M07`).
#[derive(Clone, Debug)]
pub struct MtcSingleLogUndo {
    pub log_number: u16,
    prev_frontier: MtcSingleLogFrontier,
    prev_tail_hash_tiles: [Vec<[u8; 32]>; 7],
    prev_tail_entries: Vec<Arc<[u8]>>,
    prev_mem_hash_lens: [usize; 7],
    prev_mem_entry_len: usize,
    prev_max_not_after_unix: u64,
    prev_wal_len: Option<u64>,
}

/// `O(Δ)` undo token for reverting a dual-track atomic append across Track A and Track B (`R2-MT-01`).
#[derive(Clone, Debug, Default)]
pub struct MtcDualTrackUndo {
    pub track_a: Option<MtcSingleLogUndo>,
    pub track_b: Option<MtcSingleLogUndo>,
}

#[derive(Clone, Debug, Cbor)]
struct WalAppendFrame {
    #[cbor(key = 1)]
    start_index: u64,
    #[cbor(key = 2)]
    batch_max_na: u64,
    #[cbor(key = 3)]
    entries: Vec<ByteBuf>,
}

const TILE_CACHE_SHARDS: usize = 8;
const MAX_LRU_HASH_TILES_PER_SHARD: usize = MAX_LRU_HASH_TILES / TILE_CACHE_SHARDS; // 16 * 8 = 128 tiles (1 MiB)
const MAX_LRU_ENTRY_TILES_PER_SHARD: usize = MAX_LRU_ENTRY_TILES / TILE_CACHE_SHARDS; // 2 * 8 = 16 bundles (~1 MiB)

#[derive(Debug, Default)]
struct TileCacheShard {
    hash_order: VecDeque<(u8, u64)>,
    hash_map: BTreeMap<(u8, u64), (Arc<[[u8; 32]; MTC_TILE_WIDTH]>, Option<Arc<[u8]>>)>,
    entry_order: VecDeque<u64>,
    entry_map: BTreeMap<u64, (Arc<Vec<u8>>, Option<Arc<[u8]>>)>,
}

/// 8-way sharded integer-keyed LRU tile cache (`P4`: eliminates single-mutex contention and
/// `String`-keyed duplicate `http` maps while preserving `Arc<[u8]>` pointer sharing for HTTP GETs).
#[derive(Debug, Default)]
pub(super) struct ShardedTileCache {
    shards: [Mutex<TileCacheShard>; TILE_CACHE_SHARDS],
}

impl ShardedTileCache {
    #[inline]
    fn hash_shard_idx(lvl: u8, idx: u64) -> usize {
        (((lvl as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ idx.wrapping_mul(0xBF58_476D_1CE4_E5B9)) as usize)
            & (TILE_CACHE_SHARDS - 1)
    }

    #[inline]
    fn entry_shard_idx(idx: u64) -> usize {
        (idx.wrapping_mul(0xBF58_476D_1CE4_E5B9) as usize) & (TILE_CACHE_SHARDS - 1)
    }

    pub(super) fn get_hash_tile(
        &self,
        lvl: u8,
        idx: u64,
    ) -> Option<Arc<[[u8; 32]; MTC_TILE_WIDTH]>> {
        let mut s = self.shards[Self::hash_shard_idx(lvl, idx)].lock().unwrap();
        let tile = s.hash_map.get(&(lvl, idx)).map(|(t, _)| Arc::clone(t))?;
        if s.hash_order.back() != Some(&(lvl, idx)) {
            if let Some(pos) = s.hash_order.iter().position(|&k| k == (lvl, idx)) {
                s.hash_order.remove(pos);
            }
            s.hash_order.push_back((lvl, idx));
        }
        Some(tile)
    }

    pub(super) fn insert_hash_tile(
        &self,
        lvl: u8,
        idx: u64,
        tile: Arc<[[u8; 32]; MTC_TILE_WIDTH]>,
    ) {
        let mut s = self.shards[Self::hash_shard_idx(lvl, idx)].lock().unwrap();
        if let Some(existing) = s.hash_map.get_mut(&(lvl, idx)) {
            existing.0 = tile;
            existing.1 = None;
            if let Some(pos) = s.hash_order.iter().position(|&k| k == (lvl, idx)) {
                s.hash_order.remove(pos);
            }
            s.hash_order.push_back((lvl, idx));
            return;
        }
        if s.hash_map.len() >= MAX_LRU_HASH_TILES_PER_SHARD {
            if let Some(evict) = s.hash_order.pop_front() {
                s.hash_map.remove(&evict);
            }
        }
        s.hash_map.insert((lvl, idx), (tile, None));
        s.hash_order.push_back((lvl, idx));
    }

    pub(super) fn serve_sealed_hash_http(
        &self,
        lvl: u8,
        idx: u64,
        load: impl FnOnce() -> Result<Arc<[[u8; 32]; MTC_TILE_WIDTH]>, String>,
    ) -> Result<Arc<[u8]>, String> {
        let shard = &self.shards[Self::hash_shard_idx(lvl, idx)];
        {
            let mut s = shard.lock().unwrap();
            if let Some((tile, ref mut http_opt)) = s.hash_map.get_mut(&(lvl, idx)) {
                let body = match http_opt {
                    Some(b) => Arc::clone(b),
                    None => {
                        let b: Arc<[u8]> = tile.as_flattened().into();
                        *http_opt = Some(Arc::clone(&b));
                        b
                    }
                };
                if s.hash_order.back() != Some(&(lvl, idx)) {
                    if let Some(pos) = s.hash_order.iter().position(|&k| k == (lvl, idx)) {
                        s.hash_order.remove(pos);
                    }
                    s.hash_order.push_back((lvl, idx));
                }
                return Ok(body);
            }
        }
        let tile = load()?;
        let body: Arc<[u8]> = tile.as_flattened().into();
        let mut s = shard.lock().unwrap();
        if let Some((_, ref mut http_opt)) = s.hash_map.get_mut(&(lvl, idx)) {
            return Ok(http_opt.get_or_insert_with(|| Arc::clone(&body)).clone());
        }
        if s.hash_map.len() >= MAX_LRU_HASH_TILES_PER_SHARD {
            if let Some(evict) = s.hash_order.pop_front() {
                s.hash_map.remove(&evict);
            }
        }
        s.hash_map
            .insert((lvl, idx), (tile, Some(Arc::clone(&body))));
        s.hash_order.push_back((lvl, idx));
        Ok(body)
    }

    pub(super) fn get_entry_tile(&self, idx: u64) -> Option<Arc<Vec<u8>>> {
        let mut s = self.shards[Self::entry_shard_idx(idx)].lock().unwrap();
        let bundle = s.entry_map.get(&idx).map(|(b, _)| Arc::clone(b))?;
        if s.entry_order.back() != Some(&idx) {
            if let Some(pos) = s.entry_order.iter().position(|&k| k == idx) {
                s.entry_order.remove(pos);
            }
            s.entry_order.push_back(idx);
        }
        Some(bundle)
    }

    pub(super) fn insert_entry_tile(&self, idx: u64, bundle: Arc<Vec<u8>>) {
        let mut s = self.shards[Self::entry_shard_idx(idx)].lock().unwrap();
        if let Some(existing) = s.entry_map.get_mut(&idx) {
            existing.0 = bundle;
            existing.1 = None;
            if let Some(pos) = s.entry_order.iter().position(|&k| k == idx) {
                s.entry_order.remove(pos);
            }
            s.entry_order.push_back(idx);
            return;
        }
        if s.entry_map.len() >= MAX_LRU_ENTRY_TILES_PER_SHARD {
            if let Some(evict) = s.entry_order.pop_front() {
                s.entry_map.remove(&evict);
            }
        }
        s.entry_map.insert(idx, (bundle, None));
        s.entry_order.push_back(idx);
    }

    pub(super) fn serve_sealed_entry_http(
        &self,
        idx: u64,
        load: impl FnOnce() -> Result<Arc<Vec<u8>>, String>,
    ) -> Result<Arc<[u8]>, String> {
        let shard = &self.shards[Self::entry_shard_idx(idx)];
        {
            let mut s = shard.lock().unwrap();
            if let Some((bundle, ref mut http_opt)) = s.entry_map.get_mut(&idx) {
                let body = match http_opt {
                    Some(b) => Arc::clone(b),
                    None => {
                        let b: Arc<[u8]> = bundle.as_slice().into();
                        *http_opt = Some(Arc::clone(&b));
                        b
                    }
                };
                if s.entry_order.back() != Some(&idx) {
                    if let Some(pos) = s.entry_order.iter().position(|&k| k == idx) {
                        s.entry_order.remove(pos);
                    }
                    s.entry_order.push_back(idx);
                }
                return Ok(body);
            }
        }
        let bundle = load()?;
        let body: Arc<[u8]> = bundle.as_slice().into();
        let mut s = shard.lock().unwrap();
        if let Some((_, ref mut http_opt)) = s.entry_map.get_mut(&idx) {
            return Ok(http_opt.get_or_insert_with(|| Arc::clone(&body)).clone());
        }
        if s.entry_map.len() >= MAX_LRU_ENTRY_TILES_PER_SHARD {
            if let Some(evict) = s.entry_order.pop_front() {
                s.entry_map.remove(&evict);
            }
        }
        s.entry_map.insert(idx, (bundle, Some(Arc::clone(&body))));
        s.entry_order.push_back(idx);
        Ok(body)
    }

    pub(super) fn evict_hash_tile(&self, lvl: u8, idx: u64) {
        let mut s = self.shards[Self::hash_shard_idx(lvl, idx)].lock().unwrap();
        if s.hash_map.remove(&(lvl, idx)).is_some() {
            if let Some(pos) = s.hash_order.iter().position(|&k| k == (lvl, idx)) {
                s.hash_order.remove(pos);
            }
        }
    }

    pub(super) fn evict_entry_tile(&self, idx: u64) {
        let mut s = self.shards[Self::entry_shard_idx(idx)].lock().unwrap();
        if s.entry_map.remove(&idx).is_some() {
            if let Some(pos) = s.entry_order.iter().position(|&k| k == idx) {
                s.entry_order.remove(pos);
            }
        }
    }

    pub(super) fn clear(&self) {
        for sh in &self.shards {
            *sh.lock().unwrap() = TileCacheShard::default();
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct WalAppendHandle(Mutex<Option<fs::File>>);

impl Clone for WalAppendHandle {
    /// Clones (such as read-only `mtc_http_view` snapshots) never inherit or pin an open `O_APPEND`
    /// file descriptor (`R4`).
    fn clone(&self) -> Self {
        Self(Mutex::new(None))
    }
}

impl WalAppendHandle {
    #[inline]
    pub(super) fn lock(&self) -> std::sync::MutexGuard<'_, Option<fs::File>> {
        self.0.lock().unwrap()
    }

    #[inline]
    pub(super) fn close(&self) {
        *self.0.lock().unwrap() = None;
    }
}

#[derive(Debug)]
struct RenderedLandmarks {
    count: usize,
    expired: usize,
    body: Arc<[u8]>,
}

type SharedHashTiles = Arc<Vec<Arc<[[u8; 32]; MTC_TILE_WIDTH]>>>;

/// One append-only height-8 tiled issuance log generation `(track, log_number)` (`MT-03`, `MT-04`).
#[derive(Clone, Debug)]
pub struct MtcTiledIssuanceLog {
    pub ca_id: TrustAnchorId,
    pub track: MtcCaTrack,
    pub log_number: u16,
    frontier: MtcSingleLogFrontier,
    /// Unsealed tail hashes per tile level `L = 0..=6` (`< 256` hashes per level).
    tail_hash_tiles: [Vec<[u8; 32]>; 7],
    /// Unsealed tail entry wires (`< 256` entries).
    tail_entries: Vec<Arc<[u8]>>,
    /// Sealed tile lists are shared until a seal or rollback changes that level.
    mem_hash_tiles: [SharedHashTiles; 7],
    /// In-memory-only sealed 256-entry bundles (`Arc`-shared; empty in disk mode).
    mem_entry_tiles: Arc<Vec<Arc<Vec<u8>>>>,
    /// Bounded `~2 MiB` 8-way sharded LRU cache for disk-backed immutable tiles (`MT-03`, `P4`).
    disk_cache: Arc<ShardedTileCache>,
    /// Counter of disk `fsync` calls performed by this log handle (`MT-04` observability).
    fsync_ops: Arc<AtomicU64>,
    pub max_not_after_unix: u64,
    pub latest_checkpoint: Option<MtcCheckpoint>,
    /// Trust-roster fingerprint under which `latest_checkpoint` passed `install_checkpoint` (`None`
    /// for staged/CA-only checkpoints minted without `verify_quorum`; `S2`).
    latest_checkpoint_verified_trust: Option<[u8; 32]>,
    checkpoint_bodies: [std::sync::OnceLock<Arc<[u8]>>; 2],
    landmarks_body: Arc<Mutex<Option<RenderedLandmarks>>>,
    append_file: WalAppendHandle,
    /// Optional intra-block WAL group-commit buffer so multiple `AppendMtcLogEntry` operations in
    /// one block coalesce into a single `append.wal` frame & 1 `fsync` (`P1`, `P2`).
    defer_wal_sync: bool,
    deferred_wal_start_index: Option<u64>,
    deferred_wal_max_na: u64,
    deferred_wal_entries: Vec<Vec<u8>>,
    /// Bounded history of recent published checkpoints (up to [`MTC_RECENT_CHECKPOINTS_CAP`]) so
    /// already-settled orders can recover covering subtrees even after later checkpoints advance (`M10`).
    pub recent_checkpoints: Vec<Arc<MtcCheckpoint>>,
    pub landmarks: Arc<MtcLandmarkBundle>,
    log_dir: Option<PathBuf>,
    /// When `true`, retains ONLY the `1.5 KiB` binary-carry `frontier` and `max_not_after_unix`
    /// (zero tile/entry buffers, zero disk I/O) — used by `rta-validator`'s canonical chain so
    /// `StorageEngine` is the single disk-backed tile owner (`R2-MT-02`).
    frontier_only: bool,
}

type PreparedAppendBatch = (u64, Vec<Vec<u8>>, Vec<[u8; 32]>, u64, Vec<u64>);

pub(crate) fn fold_power_of_two_hashes(slice: &[[u8; 32]]) -> [u8; 32] {
    debug_assert!(!slice.is_empty() && slice.len().is_power_of_two());
    if slice.len() == 1 {
        return slice[0];
    }
    let mut buf = [[0u8; 32]; MTC_TILE_WIDTH / 2];
    let mut width = slice.len() / 2;
    for i in 0..width {
        buf[i] = mtc_node_hash(&slice[2 * i], &slice[2 * i + 1]);
    }
    while width > 1 {
        width /= 2;
        for i in 0..width {
            buf[i] = mtc_node_hash(&buf[2 * i], &buf[2 * i + 1]);
        }
    }
    buf[0]
}

fn cleanup_sealed_partial_dir(base_dir: &Path, full_rel_path: &str) {
    let partial_dir = base_dir.join(format!("{full_rel_path}.p"));
    if partial_dir.exists() {
        let _ = fs::remove_dir_all(&partial_dir);
    }
}

fn encode_entry_bundle_slice(entries: &[Arc<[u8]>]) -> Vec<u8> {
    let total: usize = entries.iter().map(|e| 2 + e.len()).sum();
    let mut out = Vec::with_capacity(total);
    for e in entries {
        out.extend_from_slice(&(e.len() as u16).to_be_bytes());
        out.extend_from_slice(e);
    }
    out
}

fn slice_entry_bundle_prefix(raw: &[u8], target_count: usize) -> Result<Vec<u8>, String> {
    let mut pos = 0usize;
    let mut count = 0usize;
    while count < target_count {
        if pos + 2 > raw.len() {
            return Err("TRUNCATED_ENTRY_BUNDLE_RECORD_LEN".into());
        }
        let len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
        if len > MTC_MAX_LOG_ENTRY_BYTES || pos + 2 + len > raw.len() {
            return Err("TRUNCATED_ENTRY_BUNDLE_RECORD_DATA".into());
        }
        pos += 2 + len;
        count += 1;
    }
    Ok(raw[..pos].to_vec())
}

fn extract_nth_entry_from_bundle(raw: &[u8], target_idx: usize) -> Result<&[u8], String> {
    let mut pos = 0usize;
    let mut idx = 0usize;
    while pos < raw.len() {
        if pos + 2 > raw.len() {
            return Err("TRUNCATED_ENTRY_BUNDLE_RECORD_LEN".into());
        }
        let len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
        pos += 2;
        if len > MTC_MAX_LOG_ENTRY_BYTES || pos + len > raw.len() {
            return Err("TRUNCATED_ENTRY_BUNDLE_RECORD_DATA".into());
        }
        if idx == target_idx {
            return Ok(&raw[pos..pos + len]);
        }
        pos += len;
        idx += 1;
    }
    Err("ENTRY_INDEX_NOT_IN_BUNDLE".into())
}

/// Cryptographically authenticates a cold-read sealed 256-entry C2SP bundle against its
/// verified level-0 hash tile before caching or serving with `Cache-Control: immutable` (`F-05`).
pub(super) fn verify_sealed_entry_bundle_against_leaves(
    raw: &[u8],
    expected_leaves: &[[u8; 32]; MTC_TILE_WIDTH],
) -> Result<(), String> {
    let mut pos = 0usize;
    for expected_leaf in expected_leaves.iter() {
        if pos + 2 > raw.len() {
            return Err("CORRUPT_SEALED_ENTRY_BUNDLE_TRUNCATED_LEN".into());
        }
        let len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
        pos += 2;
        if len == 0 || len > MTC_MAX_LOG_ENTRY_BYTES || pos + len > raw.len() {
            return Err("CORRUPT_SEALED_ENTRY_BUNDLE_RECORD_BOUNDS".into());
        }
        let actual_leaf = mtc_leaf_hash(&raw[pos..pos + len]);
        if !ct_eq_bytes(&actual_leaf, expected_leaf) {
            return Err("CORRUPT_SEALED_ENTRY_BUNDLE_LEAF_HASH_MISMATCH".into());
        }
        pos += len;
    }
    if pos != raw.len() {
        return Err("CORRUPT_SEALED_ENTRY_BUNDLE_TRAILING_BYTES".into());
    }
    Ok(())
}

/// Split a bundle once, audit the unseen suffix and fold in log order.
pub fn audit_and_fold_entry_bundle(
    raw: &[u8],
    expected_count: usize,
    skip_prefix_count: usize,
    track: MtcCaTrack,
    expected_ca_id: &TrustAnchorId,
    frontier: &mut MtcSingleLogFrontier,
) -> Result<(), String> {
    audit_and_fold_entry_bundle_with_leaves(
        raw,
        expected_count,
        skip_prefix_count,
        track,
        expected_ca_id,
        frontier,
        None,
    )
}

/// Audits an entry bundle and optionally appends the audited unseen leaf hashes to `out_leaves`
/// so Mirror Cosigners can verify covering subtrees in `[prev_size, tree_size)` locally (`P3`).
pub(crate) fn audit_and_fold_entry_bundle_with_leaves(
    raw: &[u8],
    expected_count: usize,
    skip_prefix_count: usize,
    track: MtcCaTrack,
    expected_ca_id: &TrustAnchorId,
    frontier: &mut MtcSingleLogFrontier,
    mut out_leaves: Option<&mut Vec<[u8; 32]>>,
) -> Result<(), String> {
    use rayon::prelude::*;
    if expected_count > MTC_TILE_WIDTH || skip_prefix_count > expected_count {
        return Err("MIRROR_ENTRY_BUNDLE_COUNT_MISMATCH".into());
    }
    let mut entries = Vec::with_capacity(expected_count - skip_prefix_count);
    let mut rest = raw;
    for i in 0..expected_count {
        let len = u16::from_be_bytes(
            rest.get(..2)
                .ok_or("MIRROR_TRUNCATED_ENTRY_BUNDLE_LEN")?
                .try_into()
                .unwrap(),
        ) as usize;
        let wire = rest
            .get(2..2 + len)
            .ok_or("MIRROR_TRUNCATED_ENTRY_BUNDLE_BODY")?;
        if i >= skip_prefix_count {
            entries.push(wire);
        }
        rest = &rest[2 + len..];
    }
    if !rest.is_empty() {
        return Err("MIRROR_ENTRY_BUNDLE_COUNT_MISMATCH".into());
    }
    let audit = |entry_wire: &&[u8]| -> Result<[u8; 32], String> {
        let entry = MtcLogEntry::decode(entry_wire)?;
        if !entry.extensions.is_empty() {
            return Err("MIRROR_ENTRY_NON_EMPTY_EXTENSIONS_FORBIDDEN".into());
        }
        if let MtcLogEntryPayload::TbsCertEntry(ref tbs) = entry.payload {
            if &tbs.issuer_ca_id()? != expected_ca_id {
                return Err("MIRROR_ENTRY_CA_ID_MISMATCH".into());
            }
            tbs.validate_for_track(track)?;
        }
        Ok(mtc_leaf_hash(entry_wire))
    };
    let mut next = *frontier;
    if entries.len() >= 32 {
        let hashes: Result<Vec<_>, _> = entries.par_iter().map(audit).collect();
        let hashes = hashes?;
        for &leaf in &hashes {
            next.append_leaf_hash(leaf)?;
        }
        if let Some(ref mut dst) = out_leaves {
            dst.extend_from_slice(&hashes);
        }
    } else {
        for wire in &entries {
            let leaf = audit(wire)?;
            next.append_leaf_hash(leaf)?;
            if let Some(ref mut dst) = out_leaves {
                dst.push(leaf);
            }
        }
    }
    *frontier = next;
    Ok(())
}

fn decode_entry_bundle_unchecked(
    raw: &[u8],
    expected_count: usize,
    out: &mut Vec<Vec<u8>>,
) -> Result<(), String> {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < raw.len() {
        if pos + 2 > raw.len() {
            return Err("TRUNCATED_ENTRY_BUNDLE_RECORD_LEN".into());
        }
        let len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
        pos += 2;
        if len > MTC_MAX_LOG_ENTRY_BYTES || pos + len > raw.len() {
            return Err("TRUNCATED_ENTRY_BUNDLE_RECORD_DATA".into());
        }
        out.push(raw[pos..pos + len].to_vec());
        pos += len;
        count += 1;
    }
    if count != expected_count {
        return Err(format!(
            "ENTRY_BUNDLE_COUNT_MISMATCH: expected {expected_count}, got {count}"
        ));
    }
    Ok(())
}

pub(crate) fn canonicalize_cosigs(sigs: &mut Vec<MtcCosignature>) -> Result<(), String> {
    sigs.sort_by(|a, b| {
        super::compare_cosigner_ids(a.cosigner_id.as_bytes(), b.cosigner_id.as_bytes())
    });
    for w in sigs.windows(2) {
        if w[0].cosigner_id == w[1].cosigner_id {
            return Err("DUPLICATE_COSIGNER_ID_IN_CHECKPOINT".into());
        }
    }
    Ok(())
}

fn write_immutable_tile_no_dir_sync(
    target: &Path,
    bytes: &[u8],
    fsync_counter: &AtomicU64,
) -> Result<(), String> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("MKDIR_FAILED: {e}"))?;
    }
    let tmp = target.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp).map_err(|e| format!("CREATE_TMP_FAILED: {e}"))?;
        f.write_all(bytes)
            .map_err(|e| format!("WRITE_TMP_FAILED: {e}"))?;
        f.sync_data()
            .map_err(|e| format!("FSYNC_TILE_FAILED: {e}"))?;
        fsync_counter.fetch_add(1, AtomicOrdering::Relaxed);
    }
    fs::rename(&tmp, target).map_err(|e| format!("ATOMIC_RENAME_FAILED: {e}"))
}

/// Syncs every directory from `log_dir` down to `files`. Without this a power loss can undo the
/// rename of a synced tile after the WAL that could rebuild it was truncated.
fn sync_tile_dirs(
    log_dir: &Path,
    files: &[PathBuf],
    fsync_counter: &AtomicU64,
) -> Result<(), String> {
    let dirs: std::collections::BTreeSet<&Path> = files
        .iter()
        .flat_map(|file| {
            file.ancestors()
                .skip(1)
                .take_while(|dir| dir.starts_with(log_dir))
        })
        .collect();
    // Deepest first, so a synced directory never names a child that is not durable yet.
    for dir in dirs.into_iter().rev() {
        sync_parent_dir_counted(dir, fsync_counter)?;
    }
    Ok(())
}

/// Atomically replaces a file that can be written again from durable data. Not synced, so a power
/// loss may leave it empty.
fn write_derived_file(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = target.with_extension("tmp");
    fs::write(&tmp, bytes).map_err(|e| format!("WRITE_TMP_FAILED: {e}"))?;
    fs::rename(&tmp, target).map_err(|e| format!("ATOMIC_RENAME_FAILED: {e}"))
}

fn sync_parent_dir_counted(dir_path: &Path, fsync_counter: &AtomicU64) -> Result<(), String> {
    #[cfg(unix)]
    if !dir_path.as_os_str().is_empty() {
        let dir =
            fs::File::open(dir_path).map_err(|e| format!("OPEN_PARENT_DIR_FAILED: {e}"))?;
        dir.sync_all()
            .map_err(|e| format!("FSYNC_PARENT_DIR_FAILED: {e}"))?;
        fsync_counter.fetch_add(1, AtomicOrdering::Relaxed);
    }
    #[cfg(not(unix))]
    let _ = (dir_path, fsync_counter);
    Ok(())
}

fn atomic_write_file_counted(
    target: &Path,
    bytes: &[u8],
    fsync_counter: &AtomicU64,
) -> Result<(), String> {
    write_immutable_tile_no_dir_sync(target, bytes, fsync_counter)?;
    if let Some(parent) = target.parent() {
        sync_parent_dir_counted(parent, fsync_counter)?;
    }
    Ok(())
}

fn atomic_write_file(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let dummy = AtomicU64::new(0);
    atomic_write_file_counted(target, bytes, &dummy)
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct PortableGenerationSnapshot {
    #[cbor(key = 1)]
    log_number: u16,
    #[cbor(key = 2)]
    encoded_entries: Vec<ByteBuf>,
    #[cbor(key = 3)]
    max_not_after_unix: u64,
    #[cbor(key = 4)]
    latest_checkpoint: Option<MtcCheckpoint>,
    #[cbor(key = 5)]
    landmarks: MtcLandmarkBundle,
    #[cbor(key = 6)]
    #[serde(default)]
    recent_checkpoints: Vec<MtcCheckpoint>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct PortableDualTrackStoreSnapshot {
    #[cbor(key = 1)]
    pen: u64,
    #[cbor(key = 2)]
    track_a_current_log: u16,
    #[cbor(key = 3)]
    track_a_retired_ranges: Vec<RevokedSerialRange>,
    #[cbor(key = 4)]
    track_a_generations: Vec<PortableGenerationSnapshot>,
    #[cbor(key = 5)]
    track_b_current_log: u16,
    #[cbor(key = 6)]
    track_b_retired_ranges: Vec<RevokedSerialRange>,
    #[cbor(key = 7)]
    track_b_generations: Vec<PortableGenerationSnapshot>,
}

#[derive(Clone, Debug, Cbor)]
struct PersistedDualTrackIndex {
    #[cbor(key = 1)]
    pen: u64,
    #[cbor(key = 2)]
    track_a_current_log: u16,
    #[cbor(key = 3)]
    track_a_active_logs: Vec<u16>,
    #[cbor(key = 4)]
    track_a_retired_ranges: Vec<RevokedSerialRange>,
    #[cbor(key = 5)]
    track_b_current_log: u16,
    #[cbor(key = 6)]
    track_b_active_logs: Vec<u16>,
    #[cbor(key = 7)]
    track_b_retired_ranges: Vec<RevokedSerialRange>,
}

/// Atomic dual-track commit watermark persisted in `dual_commit.cbor` so crash recovery never
/// exposes a unilateral Track A disk commit if Track B failed to persist (`M07`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct PersistedDualTrackCommitMarker {
    #[cbor(key = 1)]
    track_a_log: u16,
    #[cbor(key = 2)]
    track_a_size: u64,
    #[cbor(key = 3)]
    track_b_log: u16,
    #[cbor(key = 4)]
    track_b_size: u64,
}

/// Snapshots share the generation directory and clone only a written log.
#[derive(Clone, Debug, Default)]
struct Generations(Arc<BTreeMap<u16, Arc<MtcTiledIssuanceLog>>>);

impl std::ops::Deref for Generations {
    type Target = BTreeMap<u16, Arc<MtcTiledIssuanceLog>>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Generations {
    fn insert(&mut self, id: u16, log: MtcTiledIssuanceLog) {
        Arc::make_mut(&mut self.0).insert(id, Arc::new(log));
    }
    fn remove(&mut self, id: &u16) -> Option<Arc<MtcTiledIssuanceLog>> {
        Arc::make_mut(&mut self.0).remove(id)
    }
    fn get_mut(&mut self, id: &u16) -> Option<&mut MtcTiledIssuanceLog> {
        Arc::make_mut(&mut self.0).get_mut(id).map(Arc::make_mut)
    }
}

impl FromIterator<(u16, MtcTiledIssuanceLog)> for Generations {
    fn from_iter<I: IntoIterator<Item = (u16, MtcTiledIssuanceLog)>>(iter: I) -> Self {
        Self(Arc::new(
            iter.into_iter()
                .map(|(id, log)| (id, Arc::new(log)))
                .collect(),
        ))
    }
}

/// Dual-track height-8 log store with one commitment and per-generation pruning.
#[derive(Clone, Debug)]
pub struct MtcDualTrackTiledStore {
    pub pen: u64,
    base_dir: Option<PathBuf>,
    track_a_logs: Generations,
    pub track_a_current_log: u16,
    pub track_a_retired_ranges: Vec<RevokedSerialRange>,
    track_b_logs: Generations,
    pub track_b_current_log: u16,
    pub track_b_retired_ranges: Vec<RevokedSerialRange>,
}

#[derive(Clone, Debug, Cbor)]
struct FrontierOnlyGenCbor {
    #[cbor(key = 1)]
    log_number: u16,
    #[cbor(key = 2)]
    tree_size: u64,
    #[cbor(key = 3)]
    frontier_peaks: Vec<ByteArray<32>>,
    #[cbor(key = 4)]
    max_not_after_unix: u64,
}

#[derive(Clone, Debug, Cbor)]
struct FrontierOnlyDualTrackStoreCbor {
    #[cbor(key = 1)]
    pen: u64,
    #[cbor(key = 2)]
    track_a_current_log: u16,
    #[cbor(key = 3)]
    track_a_retired_ranges: Vec<RevokedSerialRange>,
    #[cbor(key = 4)]
    track_a_generations: Vec<FrontierOnlyGenCbor>,
    #[cbor(key = 5)]
    track_b_current_log: u16,
    #[cbor(key = 6)]
    track_b_retired_ranges: Vec<RevokedSerialRange>,
    #[cbor(key = 7)]
    track_b_generations: Vec<FrontierOnlyGenCbor>,
}

#[derive(Clone, Debug, Cbor)]
struct DiskGenerationAnchorCbor {
    #[cbor(key = 1)]
    log_number: u16,
    #[cbor(key = 2)]
    tree_size: u64,
    #[cbor(key = 3)]
    root_hash: ByteArray<32>,
    #[cbor(key = 4)]
    max_not_after_unix: u64,
    /// Landmarks published by then. `meta.cbor` is synced before any anchor that counts them.
    #[cbor(key = 5)]
    landmark_count: u64,
    /// Checkpoints and landmarks of a store without tile files. With tile files, `meta.cbor` holds
    /// them, and repeating them here would add their signatures to every ledger commit.
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    publication: Option<GenerationPublicationCbor>,
}

#[derive(Clone, Debug, Cbor)]
struct GenerationPublicationCbor {
    #[cbor(key = 1)]
    latest_checkpoint: Option<MtcCheckpoint>,
    #[cbor(key = 2)]
    landmarks: MtcLandmarkBundle,
    #[cbor(key = 3)]
    #[serde(default)]
    recent_checkpoints: Vec<MtcCheckpoint>,
}

/// What one log published since a `MtcPublicationMark` was taken.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MtcPublicationDelta {
    #[cbor(key = 1)]
    pub(crate) log_number: u16,
    /// Present if there is a newer or updated one.
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) latest_checkpoint: Option<MtcCheckpoint>,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) landmarks: Vec<MtcLandmarkRecord>,
}

#[cfg(any(test, feature = "standalone-gateway"))]
pub(super) fn checkpoint_publication_digest(cp: &MtcCheckpoint) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"RTA-MTC-CP-MARK-V1|");
    h.update((cp.ca_id.as_bytes().len() as u32).to_be_bytes());
    h.update(cp.ca_id.as_bytes());
    h.update(cp.log_number.to_be_bytes());
    h.update(cp.timestamp_unix.to_be_bytes());
    h.update(cp.prev_tree_size.to_be_bytes());
    h.update(cp.tree_size.to_be_bytes());
    h.update(cp.root_hash.as_slice());
    for sub in [cp.left_covering, cp.right_covering] {
        h.update(sub.start.to_be_bytes());
        h.update(sub.end.to_be_bytes());
        h.update(sub.subtree_hash.as_slice());
    }
    for sigs in [
        &cp.checkpoint_signatures,
        &cp.left_subtree_signatures,
        &cp.right_subtree_signatures,
    ] {
        h.update((sigs.len() as u32).to_be_bytes());
        for sig in sigs {
            h.update((sig.cosigner_id.as_bytes().len() as u32).to_be_bytes());
            h.update(sig.cosigner_id.as_bytes());
            h.update((sig.signature.len() as u32).to_be_bytes());
            h.update(sig.signature.as_slice());
        }
    }
    h.update((cp.checkpoint_note_meta.len() as u32).to_be_bytes());
    for m in &cp.checkpoint_note_meta {
        h.update((m.cosigner_id.as_bytes().len() as u32).to_be_bytes());
        h.update(m.cosigner_id.as_bytes());
        h.update(m.key_id.as_slice());
        h.update(m.timestamp_unix.to_be_bytes());
    }
    h.finalize().into()
}

/// Per log number: how many landmark records there were, and `(tree_size, timestamp_unix, digest)`
/// of the latest checkpoint so same-second targeted coverings and `note_meta` updates are tracked.
#[cfg(any(test, feature = "standalone-gateway"))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct MtcPublicationMark(BTreeMap<u16, (usize, Option<(u64, u64, [u8; 32])>)>);

#[derive(Clone, Debug, Cbor)]
struct DiskDualTrackStoreAnchorCbor {
    #[cbor(key = 1)]
    pen: u64,
    #[cbor(key = 2)]
    track_a_current_log: u16,
    #[cbor(key = 3)]
    track_a_retired_ranges: Vec<RevokedSerialRange>,
    #[cbor(key = 4)]
    track_a_generations: Vec<DiskGenerationAnchorCbor>,
    #[cbor(key = 5)]
    track_b_current_log: u16,
    #[cbor(key = 6)]
    track_b_retired_ranges: Vec<RevokedSerialRange>,
    #[cbor(key = 7)]
    track_b_generations: Vec<DiskGenerationAnchorCbor>,
}

#[cfg(test)]
mod frontier_tests {
    use super::*;
    use crate::mtc_plants::TbsCertLogEntryParams;

    #[test]
    fn mtc_checkpoint_binds_both_coverings_and_witness_times() {
        use crate::mtc_plants::{
            build_unsigned_mtc_ca_certificate_der, sign_cosigned_subtree_mldsa44,
            MtcCaCertificateParams, MtcCosignerPolicy, TrustedCosignerKey, MTC_MIN_SERIAL,
        };
        use fips204::{
            ml_dsa_44,
            traits::{KeyGen, SerDes},
        };

        let now = 1_780_000_000;
        let track = MtcCaTrack::TrackAPublicWebPki;
        let ca = track.ca_id(RTA_DEFAULT_PEN);
        let ids = [
            ca.clone(),
            TrustAnchorId::from_arcs(&[32_473, 1]).unwrap(),
            TrustAnchorId::from_arcs(&[44_123, 2]).unwrap(),
        ];
        let keys = [1, 2, 3].map(|seed| ml_dsa_44::KG::keygen_from_seed(&[seed; 32]));
        let alg = MtcCosignerSigAlg::MlDsa44;
        let der = build_unsigned_mtc_ca_certificate_der(&MtcCaCertificateParams {
            ca_id: ca.clone(),
            cosigner_alg: alg,
            cosigner_public_key: keys[0].0.clone().into_bytes().to_vec(),
            serial_number: 1,
            not_before_unix: now - 500,
            not_after_unix: now + 86_400,
            min_serial: MTC_MIN_SERIAL,
            max_serial: (2 << 48) - 1,
        })
        .unwrap();
        let mirrors = (1..=2)
            .map(|i| TrustedCosignerKey {
                cosigner_id: ids[i].clone(),
                operator_org_id: format!("org-{i}"),
                is_ca_cosigner: false,
                sig_alg: alg,
                public_key_bytes: keys[i].0.clone().into_bytes().to_vec(),
            })
            .collect();
        let trust = MtcVerifierContext::from_ca_certificate_der(
            &der,
            track,
            MtcCosignerPolicy::track_a_cqrp(),
            track.default_max_lifetime_secs(),
            mirrors,
            vec![],
            vec![],
        )
        .unwrap();
        let mut log = MtcTiledIssuanceLog::new(ca, track, 1, None).unwrap();
        log.append_entries(&[(); 3].map(|_| MtcLogEntry::null_entry()))
            .unwrap();
        let sign = |sub: &CosignedSubtree| {
            ids.iter()
                .zip(&keys)
                .map(|(id, (_, sk))| {
                    let subject = CosignedSubtree {
                        cosigner_id: id.clone(),
                        ..sub.clone()
                    };
                    Ok(MtcCosignature {
                        cosigner_id: id.clone(),
                        signature: sign_cosigned_subtree_mldsa44(sk, &subject)?.into(),
                    })
                })
                .collect::<Result<Vec<_>, String>>()
        };
        let cp = log.mint_checkpoint(now, sign).unwrap();
        assert!(cp.right_covering.start < cp.right_covering.end);
        log.install_checkpoint(cp.clone(), now, &trust).unwrap();
        let reject = |log: &mut MtcTiledIssuanceLog, bad: MtcCheckpoint| {
            assert!(bad.verify_quorum(&trust).is_err());
            let prev = log.latest_checkpoint.clone();
            assert!(log.install_checkpoint(bad, now, &trust).is_err());
            assert_eq!(log.latest_checkpoint, prev);
        };
        let mut bad = cp.clone();
        bad.left_subtree_signatures
            .retain(|s| s.cosigner_id != ids[2]);
        reject(&mut log, bad);
        let mut bad = cp.clone();
        bad.left_subtree_signatures[0].signature[0] ^= 1;
        reject(&mut log, bad);
        let mut bad = cp.clone();
        bad.right_subtree_signatures.clear();
        reject(&mut log, bad);
        let mut bad = cp.clone();
        bad.left_covering = AlignedSubtreeDigest {
            start: 0,
            end: 0,
            subtree_hash: EMPTY_TREE_SHA256.into(),
        };
        bad.right_covering = bad.left_covering;
        bad.left_subtree_signatures.clear();
        bad.right_subtree_signatures.clear();
        assert!(log.persist_local_checkpoint(bad.clone(), now).is_err());
        reject(&mut log, bad);
        let mut bad = cp.clone();
        bad.prev_tree_size = bad.tree_size + 1;
        reject(&mut log, bad);
        for group in 0..3 {
            let mut bad = cp.clone();
            let sigs = match group {
                0 => &mut bad.checkpoint_signatures,
                1 => &mut bad.left_subtree_signatures,
                _ => &mut bad.right_subtree_signatures,
            };
            sigs.swap(0, 1);
            reject(&mut log, bad);
        }
        let mut bad = cp.clone();
        bad.checkpoint_signatures
            .push(bad.checkpoint_signatures.last().unwrap().clone());
        reject(&mut log, bad);

        for ts in [now - 300, now + 300, now - 301, now + 301, 1] {
            let mut witnessed = cp.clone();
            for (i, id) in ids.iter().enumerate() {
                let key = trust.trusted_cosigner(id.as_bytes()).unwrap();
                witnessed
                    .record_cosigner_note_meta(
                        id.clone(),
                        alg,
                        &key.public_key_bytes,
                        if i == 2 { ts } else { now },
                    )
                    .unwrap();
            }
            let subject = CosignedSubtree {
                cosigner_id: ids[2].clone(),
                timestamp: ts,
                log_id: cp.ca_id.issuance_log_id(1).unwrap(),
                start: 0,
                end: cp.tree_size,
                subtree_hash: *cp.root_hash,
            };
            witnessed
                .checkpoint_signatures
                .iter_mut()
                .find(|s| s.cosigner_id == ids[2])
                .unwrap()
                .signature = sign_cosigned_subtree_mldsa44(&keys[2].1, &subject)
                .unwrap()
                .into();
            if now.abs_diff(ts) == 300 {
                log.install_checkpoint(witnessed, now, &trust).unwrap();
            } else {
                reject(&mut log, witnessed);
            }
        }
        let mut unchanged = log.mint_checkpoint(now, sign).unwrap();
        unchanged.verify_quorum(&trust).unwrap();
        unchanged.right_subtree_signatures = cp.right_subtree_signatures;
        reject(&mut log, unchanged);
    }

    #[test]
    fn mtc_sealed_header_hint_restores_upper_tiles_and_rejects_torn_data() {
        let dir = std::env::temp_dir().join(format!("rta-frontier-{}", std::process::id()));
        let mut log = L1HeaderTiledLog::with_tile_dir(Some(dir.clone())).unwrap();
        for i in 0u64..768 {
            log.append_header_digest(&mtc_leaf_hash(&i.to_be_bytes()))
                .unwrap();
        }
        log.save_sealed_frontier().unwrap();
        assert!(dir.join("frontier.cbor").metadata().unwrap().len() < 2560);
        let mut restored = L1HeaderTiledLog::with_tile_dir(Some(dir.clone())).unwrap();
        assert_eq!(restored.load_sealed_frontier(767), None);
        assert_eq!(restored.load_sealed_frontier(800), Some(768));
        let tail = [[91; 32]; 32];
        restored.append_header_digests(&tail).unwrap();
        log.append_header_digests(&tail).unwrap();
        assert_eq!(restored.root_hash(), log.root_hash());
        for idx in [0, 256, 767, 798] {
            assert_eq!(
                log.build_inclusion_proof_at_size(800, idx).unwrap(),
                restored.build_inclusion_proof_at_size(800, idx).unwrap()
            );
        }
        let (_, a) = log.serve_c2sp_hash_tile_path("tile/0/000").unwrap();
        let (_, b) = log.serve_c2sp_hash_tile_path("tile/0/000").unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        fs::write(dir.join("frontier.tails"), [0; 96]).unwrap();
        assert!(restored.load_sealed_frontier(800).is_none());
        fs::write(dir.join("frontier.cbor"), b"truncated").unwrap();
        assert!(restored.load_sealed_frontier(800).is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn mtc_copy_on_write_and_single_pass_bundle_ranges() {
        let track = MtcCaTrack::TrackAPublicWebPki;
        let mut store = MtcDualTrackTiledStore::default_in_memory();
        store
            .append_to_current_log(track, &vec![MtcLogEntry::null_entry(); 513])
            .unwrap();
        let snapshot = store.clone();
        assert!(std::ptr::eq(
            store.current_log(track),
            snapshot.current_log(track)
        ));
        let before = snapshot.current_log(track);
        let first = before
            .audit_entries_through(MtcSingleLogFrontier::new(1), 37)
            .unwrap();
        let end = before.audit_entries_through(first, 513).unwrap();
        assert_eq!(end.root_hash(), before.root_hash());
        store
            .append_to_current_log(track, &[MtcLogEntry::null_entry()])
            .unwrap();
        assert!(Arc::ptr_eq(
            &before.mem_entry_tiles,
            &store.current_log(track).mem_entry_tiles
        ));
        assert!(Arc::ptr_eq(
            &before.mem_hash_tiles[0],
            &store.current_log(track).mem_hash_tiles[0]
        ));
        assert_eq!(before.tree_size(), 513);
        assert_eq!(store.current_log(track).tree_size(), 514);
        let mut next = first;
        assert!(
            audit_and_fold_entry_bundle(&[0, 6, 0], 1, 0, track, &before.ca_id, &mut next).is_err()
        );
        assert_eq!(next, first);
    }

    #[test]
    fn dual_track_frontier_matches_tiled_store_and_bounds_disk_memory_and_fsync() {
        let mut store = MtcDualTrackTiledStore::default_in_memory();
        let mut frontier = MtcDualTrackFrontier::default_rta();
        assert_eq!(store.ct_commitment_root(), [0u8; 32]);
        assert_eq!(frontier.ct_commitment_root(), [0u8; 32]);

        let now = 1_780_000_000u64;
        for i in 0..270u64 {
            let track = if i % 2 == 0 {
                MtcCaTrack::TrackAPublicWebPki
            } else {
                MtcCaTrack::TrackBSovereignAgent
            };
            let entry = match track {
                MtcCaTrack::TrackAPublicWebPki => {
                    let tbs = TbsCertLogEntryParams {
                        issuer_ca_id: track.ca_id(RTA_DEFAULT_PEN),
                        track,
                        not_before_unix: now,
                        not_after_unix: now + 7 * 86_400 - 1,
                        common_name: format!("h{i}.mtc.example"),
                        dns_sans: vec![format!("h{i}.mtc.example")],
                        ip_sans: vec![],
                        uri_sans: vec![],
                        email_sans: vec![],
                        spki_alg_tlv: crate::mtc_plants::DER_ALG_ID_ML_DSA_65.to_vec(),
                        spki_sha256: [((i & 0xFF) as u8) ^ 0x5A; 32],
                        subject_key_id: None,
                        authority_key_id: None,
                        aia_ca_issuers_url: None,
                    }
                    .encode_entry()
                    .unwrap();
                    MtcLogEntry::new_tbs_cert(tbs)
                }
                MtcCaTrack::TrackBSovereignAgent => {
                    let tbs = TbsCertLogEntryParams {
                        issuer_ca_id: track.ca_id(RTA_DEFAULT_PEN),
                        track,
                        not_before_unix: now,
                        not_after_unix: now + 30 * 86_400 - 1,
                        common_name: String::new(),
                        dns_sans: vec![],
                        ip_sans: vec![],
                        uri_sans: vec![format!("urn:rta:agent:{i}")],
                        email_sans: vec![],
                        spki_alg_tlv: crate::mtc_plants::DER_ALG_ID_ML_DSA_65.to_vec(),
                        spki_sha256: [((i & 0xFF) as u8) ^ 0xA5; 32],
                        subject_key_id: None,
                        authority_key_id: None,
                        aia_ca_issuers_url: None,
                    }
                    .encode_entry()
                    .unwrap();
                    MtcLogEntry::new_tbs_cert(tbs)
                }
            };
            let (l1, idx1, s1) = store
                .append_to_current_log(track, std::slice::from_ref(&entry))
                .unwrap();
            let (l2, idx2, s2) = frontier.append_entry(track, &entry).unwrap();
            assert_eq!((l1, idx1, s1[0]), (l2, idx2, s2));
            assert_eq!(frontier, store.frontier());
            assert_eq!(frontier.ct_commitment_root(), store.ct_commitment_root());
        }

        // Verify disk-backed mode bounds uncached resident entries (< 256) and uses 1 fsync per non-sealing batch (`MT-03`, `MT-04`):
        let tmp = std::env::temp_dir().join(format!(
            "rta-mt03-mt04-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut dlog = MtcTiledIssuanceLog::new(
            MtcCaTrack::TrackAPublicWebPki.ca_id(RTA_DEFAULT_PEN),
            MtcCaTrack::TrackAPublicWebPki,
            1,
            Some(tmp.clone()),
        )
        .unwrap();
        let mut batch300 = Vec::with_capacity(300);
        for i in 0..300u64 {
            let tbs = TbsCertLogEntryParams {
                issuer_ca_id: MtcCaTrack::TrackAPublicWebPki.ca_id(RTA_DEFAULT_PEN),
                track: MtcCaTrack::TrackAPublicWebPki,
                not_before_unix: now,
                not_after_unix: now + 7 * 86_400 - 1 - i.abs_diff(150),
                common_name: format!("d{i}.mtc.example"),
                dns_sans: vec![format!("d{i}.mtc.example")],
                ip_sans: vec![],
                uri_sans: vec![],
                email_sans: vec![],
                spki_alg_tlv: crate::mtc_plants::DER_ALG_ID_ML_DSA_65.to_vec(),
                spki_sha256: [(i & 0xFF) as u8; 32],
                subject_key_id: None,
                authority_key_id: None,
                aia_ca_issuers_url: None,
            }
            .encode_entry()
            .unwrap();
            batch300.push(MtcLogEntry::new_tbs_cert(tbs));
        }
        // A valid first entry must not mask a later issuer mismatch or policy error.
        let MtcLogEntryPayload::TbsCertEntry(second) = &batch300[1].payload else {
            unreachable!()
        };
        let mut wrong_issuer = second.clone();
        wrong_issuer.issuer_tlv = MtcCaTrack::TrackBSovereignAgent
            .ca_id(RTA_DEFAULT_PEN)
            .to_pkix_dn_der()
            .into();
        let mut missing_extensions = second.clone();
        missing_extensions.tail_tlvs.clear();
        for (invalid, expected) in [
            (wrong_issuer, "LOG_ENTRY_ISSUER_DOES_NOT_MATCH_CA_ID"),
            (missing_extensions, "MTC_ENTRY_MISSING_EXTENSIONS"),
        ] {
            let pair = [batch300[0].clone(), MtcLogEntry::tbs_cert(invalid)];
            assert_eq!(dlog.append_entries(&pair).unwrap_err(), expected);
        }
        assert_eq!(dlog.tree_size(), 0);
        dlog.append_entries(&batch300).unwrap();
        assert_eq!(dlog.max_not_after_unix, now + 7 * 86_400 - 1);
        assert_eq!(dlog.uncached_resident_entry_count(), 300 - 256);
        let fsync_before = dlog.fsync_count();
        dlog.append_entries(&batch300[..10]).unwrap();
        assert_eq!(
            dlog.fsync_count() - fsync_before,
            1,
            "non-sealing block append must perform exactly 1 group-commit WAL fsync (`MT-04`)"
        );
        let root_expected = dlog.root_hash();
        drop(dlog);
        let reopened = MtcTiledIssuanceLog::open_from_dir(tmp.clone()).unwrap();
        assert_eq!(reopened.tree_size(), 310);
        assert_eq!(reopened.root_hash(), root_expected);
        assert_eq!(reopened.get_entry(5).unwrap(), batch300[5]);
        assert_eq!(reopened.get_entry(305).unwrap(), batch300[5]);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn mtc_journaled_rotation_checkpoints_retiring_generation_for_anchor_reopen() {
        let track = MtcCaTrack::TrackAPublicWebPki;
        let tmp = std::env::temp_dir().join(format!(
            "rta-mtc-journaled-rotate-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut store = MtcDualTrackTiledStore::open_or_init(&tmp, RTA_DEFAULT_PEN).unwrap();
        store
            .append_journaled(&vec![MtcLogEntry::null_entry(); 5], &[])
            .unwrap();
        let log1_root = store.log(track, 1).unwrap().root_hash();
        let next = store.rotate_to_next_log(track).unwrap();
        assert_eq!(next, 2);
        store
            .append_journaled(&vec![MtcLogEntry::null_entry(); 3], &[])
            .unwrap();
        store.checkpoint_journaled_tails().unwrap();
        let log2_root = store.log(track, 2).unwrap().root_hash();
        let expected_ct_root = store.ct_commitment_root();
        let anchor = store.to_disk_anchor_bytes().unwrap();
        drop(store);

        let reopened = MtcDualTrackTiledStore::open_and_reconcile_disk_anchor(tmp.clone(), &anchor)
            .unwrap()
            .expect("MTDA disk anchor should reopen disk store");
        assert_eq!(reopened.current_log_number(track), 2);
        assert_eq!(reopened.log(track, 1).unwrap().tree_size(), 5);
        assert_eq!(reopened.log(track, 1).unwrap().root_hash(), log1_root);
        assert_eq!(reopened.log(track, 2).unwrap().tree_size(), 3);
        assert_eq!(reopened.log(track, 2).unwrap().root_hash(), log2_root);
        assert_eq!(reopened.ct_commitment_root(), expected_ct_root);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn mtc_anchor_reopen_restores_generation_dropped_by_unfinished_prune() {
        let track = MtcCaTrack::TrackAPublicWebPki;
        let tmp = std::env::temp_dir().join(format!(
            "rta-mtc-torn-prune-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut store = MtcDualTrackTiledStore::open_or_init(&tmp, RTA_DEFAULT_PEN).unwrap();
        store
            .append_journaled(&vec![MtcLogEntry::null_entry(); 5], &[])
            .unwrap();
        store.rotate_to_next_log(track).unwrap();
        store.checkpoint_journaled_tails().unwrap();
        let expected_ct_root = store.ct_commitment_root();
        let anchor = store.to_disk_anchor_bytes().unwrap();
        // Crash after the pruned index is written but before the snapshot that authorizes it.
        assert_eq!(
            store
                .stage_prune_expired_logs(track, MTC_LOG_PRUNE_GRACE_SECS + 1)
                .unwrap(),
            vec![1]
        );
        drop(store);

        let reopened = MtcDualTrackTiledStore::open_and_reconcile_disk_anchor(tmp.clone(), &anchor)
            .unwrap()
            .expect("MTDA disk anchor should reopen disk store");
        assert_eq!(reopened.log(track, 1).unwrap().tree_size(), 5);
        assert_eq!(reopened.ct_commitment_root(), expected_ct_root);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn disk_anchor_stays_small_and_reopens_published_state() {
        let track = MtcCaTrack::TrackAPublicWebPki;
        let tmp = std::env::temp_dir().join(format!("rta-mtc-slim-anchor-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let mut store = MtcDualTrackTiledStore::open_or_init(&tmp, RTA_DEFAULT_PEN).unwrap();
        let ca = track.ca_id(RTA_DEFAULT_PEN);
        let sign = |sub: &CosignedSubtree| {
            Ok(vec![MtcCosignature {
                cosigner_id: sub.cosigner_id.clone(),
                signature: ByteBuf::from(vec![7; crate::mtc_plants::ML_DSA_44_SIG_BYTES]),
            }])
        };
        let mut anchor = Vec::new();
        for n in 1..=5u64 {
            store
                .append_to_current_log(track, &[MtcLogEntry::null_entry()])
                .unwrap();
            store
                .current_log_mut(track)
                .mint_checkpoint(1_780_000_000 + n, sign)
                .unwrap();
            // The last checkpoint is published after the ledger wrote its anchor.
            if n < 5 {
                anchor = store.to_disk_anchor_bytes().unwrap();
            }
        }
        assert!(anchor.len() < 400, "{} bytes", anchor.len());
        drop(store);

        // Entry 5 never reached the ledger, so its checkpoint goes with it.
        let reopened =
            MtcDualTrackTiledStore::open_and_reconcile_disk_anchor(tmp.clone(), &anchor)
                .unwrap()
                .unwrap();
        assert_eq!(reopened.current_log(track).tree_size(), 4);
        assert!(reopened.current_log(track).latest_checkpoint.is_none());
        drop(reopened);

        let mut store = MtcDualTrackTiledStore::open_or_init(&tmp, RTA_DEFAULT_PEN).unwrap();
        let log = store.current_log_mut(track);
        let cp = log.mint_checkpoint(1_780_000_100, sign).unwrap();
        assert_eq!((cp.tree_size, &cp.ca_id), (4, &ca));
        drop(store);
        let reopened =
            MtcDualTrackTiledStore::open_and_reconcile_disk_anchor(tmp.clone(), &anchor)
                .unwrap()
                .unwrap();
        assert_eq!(reopened.current_log(track).latest_checkpoint, Some(cp));
        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn wal_replay_replaces_a_stale_sealed_tile() {
        let tmp = std::env::temp_dir().join(format!("rta-mtc-stale-tile-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let track = MtcCaTrack::TrackAPublicWebPki;
        let ca = track.ca_id(RTA_DEFAULT_PEN);
        let mut log = MtcTiledIssuanceLog::new(ca, track, 1, Some(tmp.clone())).unwrap();
        log.append_entries(&vec![MtcLogEntry::null_entry(); MTC_TILE_WIDTH])
            .unwrap();
        let root = log.root_hash();
        drop(log);
        for rel in [
            format_c2sp_hash_tile_path(0, 0, None),
            format_c2sp_entry_bundle_path(0, None),
        ] {
            fs::write(tmp.join(rel), b"left over from a rolled back batch").unwrap();
        }
        let reopened = MtcTiledIssuanceLog::open_from_dir(tmp.clone()).unwrap();
        assert_eq!(reopened.root_hash(), root);
        assert_eq!(reopened.get_entry(7).unwrap(), MtcLogEntry::null_entry());
        fs::remove_dir_all(&tmp).unwrap();
    }
}
