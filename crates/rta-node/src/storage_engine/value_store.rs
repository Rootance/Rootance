//! Content-Addressed Two-Tier External Value Store (`Phase 2` + `F-10` Generational Reclamation).
//!
//! Decouples variable-length `StateDb` payloads (`64 B ..= 1 MiB`) from `StateDb`'s consensus-critical
//! operation log so `StateDb` runs as a fixed-width `qmdb::current::ordered::fixed::partitioned::Db`
//! (`129 B/op` `fixed::Journal` + `64 B` `FixedStateLeafV1`):
//! - Values `<= 63 B` (`RVOTE`, `DACME`, `FRAUD`, compact `DELEG`/`STKCP`) live 100% inline inside
//!   the `64 B` `FixedStateLeafV1` leaf with **zero** `ExternalValueStore` reads or writes.
//! - Permanent write-once archive payloads `>= 64 B` (`TAG_SLASH`, `TAG_THRESHOLD_HISTORY`, and
//!   `NS_BEACON`'s `PublicTimelockKey` / `TimestampAnchor` / `StrongBeacon`) live in the permanent
//!   `immutable_freezer` (`0 B` in-RAM hash table, `zstd`-compressed sections, never rewritten).
//! - Mutable/expirable payloads `>= 64 B` (`GLOBAL` mutating every block, `ACCT` mutating every tx,
//!   `APPC`, `APPR`, `CERT`, `TPK`, etc.) live in a **two-slot alternating mutable `Freezer` tier**
//!   (`s0` / `s1`, also `0 B` in-RAM hash table!). Once `active_mut` crosses its insertion threshold,
//!   it rotates to `sealed_mut` (`O(1)`). Every later block then sweeps a bounded number of
//!   `StateDb` leaves (`PRODUCTION_SWEEP_LEAVES_PER_BLOCK`) and copies live survivors forward into
//!   `active_mut`, so no block waits for a scan of the whole state. After the last leaf,
//!   `active_mut` is synced before `Metadata::sync()` and `sealed_mut` is atomically `destroy()`ed
//!   to reclaim 100% of dead historical blobs & hash slots. The next rotation waits until at least
//!   as many blobs were inserted as survived, which keeps the copying cost per insert constant.
//!   `compact_external_values` runs a whole cycle in one call.
//! - Every cold read cryptographically re-verifies `verify_external_value_against_fixed_leaf(&leaf, &raw)`
//!   (`encode_fixed_state_leaf_v1(&raw) == leaf` in constant time, including `SHA-256`), catching
//!   any disk bit-rot or malicious local value tampering before bytes reach consensus or RPC callers.

use super::{StateDb, StorageEngine, StorageProfile, RTA_STATE_MAX_VALUE_BYTES};
use bytes::Bytes;
use cbor2::Cbor;
use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_parallel::Strategy;
use commonware_runtime::{buffer::paged::CacheRef, Spawner, Supervisor};
use commonware_storage::{
    freezer::{
        Checkpoint as FreezerCheckpoint, Config as FreezerConfig, Freezer,
        Identifier as FreezerIdentifier,
    },
    metadata::{Config as MetadataConfig, Metadata},
    Context as StorageContext,
};
use commonware_utils::{
    sequence::{prefixed_u64::U64, FixedBytes},
    NZU32, NZU8,
};
use futures::{pin_mut, stream, StreamExt, TryStreamExt};
use rta_core::{
    light_client::{
        decode_fixed_state_leaf_v1, encode_fixed_state_leaf_v1,
        verify_external_value_against_fixed_leaf, DecodedFixedStateLeaf,
        FIXED_STATE_INLINE_MAX_BYTES, FIXED_STATE_LEAF_BYTES,
    },
    ring::ct_eq_bytes,
    state_delta::{is_pure_immutable_state_tag, is_write_once_archive_state_value},
};
use serde_bytes::ByteBuf;
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    num::{NonZeroU32, NonZeroUsize},
    ops::Bound,
    sync::{Arc, Mutex},
};

const FREEZER_CHECKPOINT_META_KEY: U64 = U64::new(0, 0);
const MUTABLE_TIER_META_KEY: U64 = U64::new(0, 1);

/// Default mutable generation rotation threshold in production (`131,072` unique external blobs).
pub const PRODUCTION_MUTABLE_ROTATION_BLOBS: u64 = 131_072;
/// Default mutable generation rotation threshold in simulation (`512` unique external blobs).
pub const SIMULATION_MUTABLE_ROTATION_BLOBS: u64 = 512;
/// `StateDb` leaves swept per committed block in production while a sealed generation is reclaimed.
pub const PRODUCTION_SWEEP_LEAVES_PER_BLOCK: usize = 512;
/// The same bound in simulation, small enough that sweeps span several blocks there too.
pub const SIMULATION_SWEEP_LEAVES_PER_BLOCK: usize = 16;
/// Concurrent disk reads when resolving a batch of external values.
const BATCH_READ_CONCURRENCY: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct MutableValueTierMeta {
    #[cbor(key = 1)]
    active_slot: u8,
    #[cbor(key = 2)]
    active_checkpoint: ByteBuf,
    #[cbor(key = 3)]
    active_inserts: u64,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sealed: Option<(u8, ByteBuf, u64)>,
    #[cbor(key = 5)]
    #[serde(default)]
    compactions_completed: u64,
    #[cbor(key = 6)]
    #[serde(default)]
    reclaimed_blobs_total: u64,
    #[cbor(key = 7)]
    #[serde(default)]
    rotate_at_inserts: u64,
}

/// Diagnostic & compaction report for [`ExternalValueStore`] (`F-10`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExternalValueCompactionReport {
    pub active_slot: u8,
    pub active_inserts: u64,
    pub has_sealed_generation: bool,
    pub migrated_live_blobs: u64,
    pub reclaimed_dead_blobs: u64,
    pub compactions_completed: u64,
    pub reclaimed_blobs_total: u64,
}

struct SealedMutableGeneration<E: StorageContext> {
    slot: u8,
    freezer: Freezer<E, FixedBytes<32>, Vec<u8>>,
    checkpoint_bytes: Vec<u8>,
    total_inserts: u64,
    /// Last `StateDb` key swept. Not persisted: after a restart the sweep starts over and skips
    /// the blobs it already copied.
    cursor: Option<FixedBytes<32>>,
    /// Live blobs copied forward since `cursor` started.
    migrated: u64,
}

#[derive(Clone)]
struct TierFreezerParams {
    partition_prefix: String,
    page_cache: CacheRef,
    write_buf: NonZeroUsize,
    replay_buf: NonZeroUsize,
    table_initial_size: u32,
    table_resize_chunk_size: NonZeroU32,
    value_target_size: u64,
    compression: Option<u8>,
    rotation_threshold: u64,
    sweep_leaves_per_block: usize,
}

struct BoundedVerifiedBlobCache {
    budget_bytes: usize,
    used_bytes: usize,
    order: VecDeque<[u8; 32]>,
    entries: HashMap<[u8; 32], ([u8; FIXED_STATE_LEAF_BYTES], Arc<[u8]>)>,
}

impl BoundedVerifiedBlobCache {
    fn new(budget_bytes: usize) -> Self {
        Self {
            budget_bytes,
            used_bytes: 0,
            order: VecDeque::new(),
            entries: HashMap::new(),
        }
    }

    fn get(
        &self,
        sha256: &[u8; 32],
        expected_leaf: &[u8; FIXED_STATE_LEAF_BYTES],
    ) -> Option<Arc<[u8]>> {
        let (cached_leaf, blob) = self.entries.get(sha256)?;
        ct_eq_bytes(cached_leaf, expected_leaf).then(|| Arc::clone(blob))
    }

    fn insert(&mut self, sha256: [u8; 32], leaf: [u8; FIXED_STATE_LEAF_BYTES], blob: Arc<[u8]>) {
        if self.budget_bytes == 0 || blob.len() > self.budget_bytes {
            return;
        }
        if self.entries.contains_key(&sha256) {
            return;
        }
        let cost = blob.len().saturating_add(96);
        while self.used_bytes.saturating_add(cost) > self.budget_bytes {
            let Some(evict) = self.order.pop_front() else {
                break;
            };
            if let Some((_, old)) = self.entries.remove(&evict) {
                self.used_bytes = self.used_bytes.saturating_sub(old.len().saturating_add(96));
            }
        }
        self.used_bytes = self.used_bytes.saturating_add(cost);
        self.order.push_back(sha256);
        self.entries.insert(sha256, (leaf, blob));
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.used_bytes = 0;
    }
}

/// Content-addressed external value store backed by a permanent write-once Commonware [`Freezer`]
/// plus a two-slot alternating mutable [`Freezer`] tier (`s0` / `s1`) and ping-pong [`Metadata`].
pub struct ExternalValueStore<E: StorageContext> {
    context: E,
    params: TierFreezerParams,
    next_ctx_seq: u64,
    immutable_freezer: Option<Freezer<E, FixedBytes<32>, Vec<u8>>>,
    active_slot: u8,
    active_mut: Option<Freezer<E, FixedBytes<32>, Vec<u8>>>,
    active_ckpt_bytes: Option<Vec<u8>>,
    active_inserts: u64,
    sealed_mut: Option<SealedMutableGeneration<E>>,
    compactions_completed: u64,
    reclaimed_blobs_total: u64,
    /// Rotation threshold set by the last sweep from the number of survivors (`0` before one).
    rotate_at_inserts: u64,
    meta: Option<Metadata<E, U64, Vec<u8>>>,
    immutable_dirty: bool,
    mutable_dirty: bool,
    hot_cache: Mutex<BoundedVerifiedBlobCache>,
}

impl<E: StorageContext> ExternalValueStore<E> {
    async fn init_mutable_slot_freezer(
        context: &E,
        params: &TierFreezerParams,
        slot: u8,
        seq: u64,
        checkpoint: Option<FreezerCheckpoint>,
    ) -> Result<Freezer<E, FixedBytes<32>, Vec<u8>>, String> {
        if slot > 1 {
            return Err(format!("invalid mutable ExternalValueStore slot {slot}"));
        }
        let prefix = &params.partition_prefix;
        let slot_label = if slot == 0 { "val_mut_s0" } else { "val_mut_s1" };
        Freezer::<E, FixedBytes<32>, Vec<u8>>::init(
            context.child(slot_label).with_attribute("seq", seq),
            FreezerConfig {
                key_partition: format!("{prefix}-val-mut-s{slot}-key"),
                key_write_buffer: params.write_buf,
                key_page_cache: params.page_cache.clone(),
                value_partition: format!("{prefix}-val-mut-s{slot}-val"),
                value_compression: params.compression,
                value_write_buffer: params.write_buf,
                value_target_size: params.value_target_size,
                table_partition: format!("{prefix}-val-mut-s{slot}-table"),
                table_initial_size: params.table_initial_size,
                table_resize_frequency: NZU8!(4),
                table_resize_chunk_size: params.table_resize_chunk_size,
                table_replay_buffer: params.replay_buf,
                codec_config: ((0..=RTA_STATE_MAX_VALUE_BYTES).into(), ()),
            },
            checkpoint,
        )
        .await
        .map_err(|e| format!("ExternalValueStore mutable slot s{slot} Freezer init failed: {e}"))
    }

    pub async fn open(
        context: E,
        partition_prefix: &str,
        profile: StorageProfile,
        page_cache: CacheRef,
        write_buf: NonZeroUsize,
        replay_buf: NonZeroUsize,
    ) -> Result<Self, String> {
        let meta = Metadata::<E, U64, Vec<u8>>::init(
            context.child("val_freezer_meta"),
            MetadataConfig {
                partition: format!("{partition_prefix}-val-freezer-meta"),
                codec_config: ((0..=4096).into(), ()),
            },
        )
        .await
        .map_err(|e| format!("ExternalValueStore Metadata init failed: {e}"))?;

        // CRITICAL: Never pass `None` to `Freezer::init` when a persisted checkpoint exists,
        // because `Freezer::init(..., None)` wipes existing partitions!
        let imm_checkpoint = match meta.get(&FREEZER_CHECKPOINT_META_KEY) {
            Some(raw) => Some(
                FreezerCheckpoint::decode(Bytes::copy_from_slice(raw.as_slice())).map_err(|e| {
                    format!("decode ExternalValueStore immutable FreezerCheckpoint failed: {e}")
                })?,
            ),
            None => None,
        };

        let (
            table_initial_size,
            table_resize_chunk_size,
            value_target_size,
            compression,
            cache_bytes,
            rotation_threshold,
            sweep_leaves_per_block,
        ) = match profile {
            StorageProfile::Production { .. } => (
                65_536,
                NZU32!(8_192),
                64 * 1024 * 1024,
                Some(3),
                16 * 1024 * 1024,
                PRODUCTION_MUTABLE_ROTATION_BLOBS,
                PRODUCTION_SWEEP_LEAVES_PER_BLOCK,
            ),
            StorageProfile::Simulation { .. }
            | StorageProfile::SimulationTenBillionIndex { .. } => (
                1_024,
                NZU32!(256),
                1024 * 1024,
                Some(1),
                1024 * 1024,
                SIMULATION_MUTABLE_ROTATION_BLOBS,
                SIMULATION_SWEEP_LEAVES_PER_BLOCK,
            ),
        };

        let immutable_freezer = Freezer::<E, FixedBytes<32>, Vec<u8>>::init(
            context.child("val_freezer"),
            FreezerConfig {
                key_partition: format!("{partition_prefix}-val-freezer-key"),
                key_write_buffer: write_buf,
                key_page_cache: page_cache.clone(),
                value_partition: format!("{partition_prefix}-val-freezer-val"),
                value_compression: compression,
                value_write_buffer: write_buf,
                value_target_size,
                table_partition: format!("{partition_prefix}-val-freezer-table"),
                table_initial_size,
                table_resize_frequency: NZU8!(4),
                table_resize_chunk_size,
                table_replay_buffer: replay_buf,
                codec_config: ((0..=RTA_STATE_MAX_VALUE_BYTES).into(), ()),
            },
            imm_checkpoint,
        )
        .await
        .map_err(|e| format!("ExternalValueStore Freezer init failed: {e}"))?;

        let params = TierFreezerParams {
            partition_prefix: partition_prefix.to_string(),
            page_cache,
            write_buf,
            replay_buf,
            table_initial_size,
            table_resize_chunk_size,
            value_target_size,
            compression,
            rotation_threshold,
            sweep_leaves_per_block,
        };

        let mut next_ctx_seq = 1u64;
        let (
            active_slot,
            active_mut,
            active_ckpt_bytes,
            active_inserts,
            sealed_mut,
            compactions_completed,
            reclaimed_blobs_total,
            rotate_at_inserts,
        ) = if let Some(raw_mut_meta) = meta.get(&MUTABLE_TIER_META_KEY) {
            let mut_meta: MutableValueTierMeta = cbor2::from_slice(raw_mut_meta)
                .map_err(|e| format!("decode MutableValueTierMeta failed: {e}"))?;
            if mut_meta.active_slot > 1 {
                return Err(format!(
                    "corrupt MutableValueTierMeta active_slot {}",
                    mut_meta.active_slot
                ));
            }
            let act_ckpt = FreezerCheckpoint::decode(Bytes::copy_from_slice(
                mut_meta.active_checkpoint.as_slice(),
            ))
            .map_err(|e| format!("decode active mutable FreezerCheckpoint failed: {e}"))?;
            let act_f = Self::init_mutable_slot_freezer(
                &context,
                &params,
                mut_meta.active_slot,
                next_ctx_seq,
                Some(act_ckpt),
            )
            .await?;
            next_ctx_seq += 1;

            let sealed_opt = if let Some((s_slot, s_ckpt_buf, s_inserts)) = mut_meta.sealed {
                if s_slot > 1 || s_slot == mut_meta.active_slot {
                    return Err(format!(
                        "corrupt MutableValueTierMeta sealed_slot {s_slot} vs active_slot {}",
                        mut_meta.active_slot
                    ));
                }
                let s_ckpt =
                    FreezerCheckpoint::decode(Bytes::copy_from_slice(s_ckpt_buf.as_slice()))
                        .map_err(|e| {
                            format!("decode sealed mutable FreezerCheckpoint failed: {e}")
                        })?;
                let s_f = Self::init_mutable_slot_freezer(
                    &context,
                    &params,
                    s_slot,
                    next_ctx_seq,
                    Some(s_ckpt),
                )
                .await?;
                next_ctx_seq += 1;
                Some(SealedMutableGeneration {
                    slot: s_slot,
                    freezer: s_f,
                    checkpoint_bytes: s_ckpt_buf.into_vec(),
                    total_inserts: s_inserts,
                    cursor: None,
                    migrated: 0,
                })
            } else {
                None
            };
            (
                mut_meta.active_slot,
                act_f,
                Some(mut_meta.active_checkpoint.into_vec()),
                mut_meta.active_inserts,
                sealed_opt,
                mut_meta.compactions_completed,
                mut_meta.reclaimed_blobs_total,
                mut_meta.rotate_at_inserts,
            )
        } else {
            let act_f =
                Self::init_mutable_slot_freezer(&context, &params, 0, next_ctx_seq, None).await?;
            next_ctx_seq += 1;
            (0u8, act_f, None, 0u64, None, 0u64, 0u64, 0u64)
        };

        Ok(Self {
            context,
            params,
            next_ctx_seq,
            immutable_freezer: Some(immutable_freezer),
            active_slot,
            active_mut: Some(active_mut),
            active_ckpt_bytes,
            active_inserts,
            sealed_mut,
            compactions_completed,
            reclaimed_blobs_total,
            rotate_at_inserts,
            meta: Some(meta),
            immutable_dirty: false,
            mutable_dirty: false,
            hot_cache: Mutex::new(BoundedVerifiedBlobCache::new(cache_bytes)),
        })
    }

    #[inline]
    pub const fn active_mutable_inserts(&self) -> u64 {
        self.active_inserts
    }

    #[inline]
    pub const fn has_sealed_generation(&self) -> bool {
        self.sealed_mut.is_some()
    }

    #[inline]
    pub fn mutable_rotation_threshold(&self) -> u64 {
        self.params.rotation_threshold.max(self.rotate_at_inserts)
    }

    #[inline]
    pub fn compaction_stats(&self) -> ExternalValueCompactionReport {
        ExternalValueCompactionReport {
            active_slot: self.active_slot,
            active_inserts: self.active_inserts,
            has_sealed_generation: self.sealed_mut.is_some(),
            migrated_live_blobs: 0,
            reclaimed_dead_blobs: 0,
            compactions_completed: self.compactions_completed,
            reclaimed_blobs_total: self.reclaimed_blobs_total,
        }
    }

    fn build_mutable_meta(&self, active_ckpt: Vec<u8>) -> Result<Vec<u8>, String> {
        let meta = MutableValueTierMeta {
            active_slot: self.active_slot,
            active_checkpoint: ByteBuf::from(active_ckpt),
            active_inserts: self.active_inserts,
            sealed: self.sealed_mut.as_ref().map(|s| {
                (
                    s.slot,
                    ByteBuf::from(s.checkpoint_bytes.clone()),
                    s.total_inserts,
                )
            }),
            compactions_completed: self.compactions_completed,
            reclaimed_blobs_total: self.reclaimed_blobs_total,
            rotate_at_inserts: self.rotate_at_inserts,
        };
        cbor2::to_canonical_vec(&meta).map_err(|e| format!("encode MutableValueTierMeta: {e}"))
    }

    /// Pure deterministic CPU encoding of `StateDelta::to_kv_writes()` into `64 B` fixed `StateDb`
    /// leaves (used by speculative `prepare_speculative_block` with **zero** disk writes).
    pub fn encode_kv_writes_to_fixed_leaves(
        writes: &[([u8; 32], Option<Vec<u8>>)],
    ) -> Vec<(FixedBytes<32>, Option<FixedBytes<FIXED_STATE_LEAF_BYTES>>)> {
        writes
            .iter()
            .map(|(k, opt_v)| {
                let opt_leaf = opt_v
                    .as_deref()
                    .map(|raw| FixedBytes::new(encode_fixed_state_leaf_v1(raw)));
                (FixedBytes::new(*k), opt_leaf)
            })
            .collect()
    }

    /// Clears the in-memory hot value cache (used by [`super::StorageEngine::scrub_storage_integrity`]
    /// and cold-tamper tests to force full on-disk `Freezer` reads + `SHA-256` verification).
    pub fn clear_hot_cache(&self) {
        if let Ok(mut guard) = self.hot_cache.lock() {
            guard.clear();
        }
    }

    /// Persists all external (`>= 64 B`) payloads in `writes` into either permanent
    /// `immutable_freezer` (write-once archive records) or `active_mut` (mutable/expirable records),
    /// deduplicated by `Sha256(raw_value)`, and syncs before `StateDb::commit()`.
    pub async fn persist_external_writes_and_sync(
        &mut self,
        writes: &[([u8; 32], Option<Vec<u8>>)],
    ) -> Result<usize, String> {
        let mut unique_ext: BTreeMap<[u8; 32], ([u8; FIXED_STATE_LEAF_BYTES], &[u8])> =
            BTreeMap::new();
        for (_, opt_v) in writes {
            let Some(raw) = opt_v.as_deref() else {
                continue;
            };
            if raw.len() <= FIXED_STATE_INLINE_MAX_BYTES {
                continue;
            }
            if raw.len() > RTA_STATE_MAX_VALUE_BYTES {
                return Err(format!(
                    "StateDb external value ({} B) exceeds RTA_STATE_MAX_VALUE_BYTES ({RTA_STATE_MAX_VALUE_BYTES} B)",
                    raw.len()
                ));
            }
            let leaf = encode_fixed_state_leaf_v1(raw);
            let sha: [u8; 32] = leaf[14..46].try_into().unwrap();
            unique_ext.entry(sha).or_insert((leaf, raw));
        }

        if unique_ext.is_empty() && !self.immutable_dirty && !self.mutable_dirty {
            return Ok(0);
        }

        let mut imm_freezer = self.immutable_freezer.take().ok_or_else(|| {
            "ExternalValueStore poisoned: immutable Freezer handle missing".to_string()
        })?;
        let mut act_freezer = self.active_mut.take().ok_or_else(|| {
            "ExternalValueStore poisoned: active mutable Freezer handle missing".to_string()
        })?;
        let mut inserted = 0usize;
        for (sha, (leaf, raw)) in unique_ext {
            let key_fb = FixedBytes::new(sha);
            if is_write_once_archive_state_value(raw) {
                let exists = imm_freezer.has(&key_fb).await.map_err(|e| {
                    format!("ExternalValueStore immutable Freezer::has failed: {e}")
                })?;
                if !exists {
                    let raw_vec = raw.to_vec();
                    imm_freezer = imm_freezer
                        .put(key_fb, &raw_vec)
                        .await
                        .map_err(|e| {
                            format!("ExternalValueStore immutable Freezer::put failed: {e}")
                        })?
                        .0;
                    self.immutable_dirty = true;
                    inserted += 1;
                }
            } else {
                let exists = act_freezer
                    .has(&key_fb)
                    .await
                    .map_err(|e| format!("ExternalValueStore mutable Freezer::has failed: {e}"))?;
                if !exists {
                    let raw_vec = raw.to_vec();
                    act_freezer = act_freezer
                        .put(key_fb, &raw_vec)
                        .await
                        .map_err(|e| {
                            format!("ExternalValueStore mutable Freezer::put failed: {e}")
                        })?
                        .0;
                    self.active_inserts = self.active_inserts.saturating_add(1);
                    self.mutable_dirty = true;
                    inserted += 1;
                }
            }
            if let Ok(mut guard) = self.hot_cache.lock() {
                guard.insert(sha, leaf, Arc::<[u8]>::from(raw));
            }
        }
        self.immutable_freezer = Some(imm_freezer);
        self.active_mut = Some(act_freezer);
        if self.immutable_dirty || self.mutable_dirty {
            self.sync().await?;
        }
        Ok(inserted)
    }

    /// Verifies `blob` against an authenticated `64 B` external `StateDb` leaf and stages it into
    /// the appropriate tier (`immutable_freezer` vs `active_mut`) without flushing yet
    /// (used by batch state sync, followed by [`Self::sync`]).
    pub async fn put_verified_external_blob_nosync(
        &mut self,
        expected_leaf: &[u8; FIXED_STATE_LEAF_BYTES],
        blob: Vec<u8>,
    ) -> Result<bool, String> {
        verify_external_value_against_fixed_leaf(expected_leaf, &blob)?;
        let sha: [u8; 32] = expected_leaf[14..46].try_into().unwrap();
        let key_fb = FixedBytes::new(sha);
        let added = if is_write_once_archive_state_value(&blob) {
            let imm_freezer = self.immutable_freezer.take().ok_or_else(|| {
                "ExternalValueStore poisoned: immutable Freezer handle missing".to_string()
            })?;
            let exists = imm_freezer
                .has(&key_fb)
                .await
                .map_err(|e| format!("ExternalValueStore immutable Freezer::has failed: {e}"))?;
            let (imm_freezer, ins) = if exists {
                (imm_freezer, false)
            } else {
                let (f, _) = imm_freezer
                    .put(key_fb, &blob)
                    .await
                    .map_err(|e| format!("ExternalValueStore immutable Freezer::put failed: {e}"))?;
                self.immutable_dirty = true;
                (f, true)
            };
            self.immutable_freezer = Some(imm_freezer);
            ins
        } else {
            let act_freezer = self.active_mut.take().ok_or_else(|| {
                "ExternalValueStore poisoned: active mutable Freezer handle missing".to_string()
            })?;
            let exists = act_freezer
                .has(&key_fb)
                .await
                .map_err(|e| format!("ExternalValueStore mutable Freezer::has failed: {e}"))?;
            let (act_freezer, ins) = if exists {
                (act_freezer, false)
            } else {
                let (f, _) = act_freezer
                    .put(key_fb, &blob)
                    .await
                    .map_err(|e| format!("ExternalValueStore mutable Freezer::put failed: {e}"))?;
                self.active_inserts = self.active_inserts.saturating_add(1);
                self.mutable_dirty = true;
                (f, true)
            };
            self.active_mut = Some(act_freezer);
            ins
        };
        if let Ok(mut guard) = self.hot_cache.lock() {
            guard.insert(sha, *expected_leaf, Arc::<[u8]>::from(blob));
        }
        Ok(added)
    }

    /// Flushes dirty `Freezer` tiers and atomically records checkpoints in ping-pong `Metadata`.
    pub async fn sync(&mut self) -> Result<(), String> {
        if !self.immutable_dirty && !self.mutable_dirty {
            return Ok(());
        }
        let mut meta = self
            .meta
            .take()
            .ok_or_else(|| "ExternalValueStore poisoned: Metadata handle missing".to_string())?;
        if self.immutable_dirty {
            let imm_freezer = self.immutable_freezer.take().ok_or_else(|| {
                "ExternalValueStore poisoned: immutable Freezer handle missing".to_string()
            })?;
            let (imm_freezer, checkpoint) = imm_freezer
                .sync()
                .await
                .map_err(|e| format!("ExternalValueStore immutable Freezer::sync failed: {e}"))?;
            meta.put(FREEZER_CHECKPOINT_META_KEY, checkpoint.encode().to_vec());
            self.immutable_freezer = Some(imm_freezer);
            self.immutable_dirty = false;
        }
        if self.mutable_dirty {
            let act_freezer = self.active_mut.take().ok_or_else(|| {
                "ExternalValueStore poisoned: active mutable Freezer handle missing".to_string()
            })?;
            let (act_freezer, act_ckpt) = act_freezer
                .sync()
                .await
                .map_err(|e| format!("ExternalValueStore mutable Freezer::sync failed: {e}"))?;
            let ckpt_bytes = act_ckpt.encode().to_vec();
            self.active_ckpt_bytes = Some(ckpt_bytes.clone());
            self.active_mut = Some(act_freezer);
            let encoded_mut = self.build_mutable_meta(ckpt_bytes)?;
            meta.put(MUTABLE_TIER_META_KEY, encoded_mut);
            self.mutable_dirty = false;
        }
        let meta = meta
            .sync()
            .await
            .map_err(|e| format!("ExternalValueStore Metadata::sync failed: {e}"))?;
        self.meta = Some(meta);
        Ok(())
    }

    /// Rotates `active_mut` (`slot`) into `sealed_mut` in `O(1)` and opens a fresh empty
    /// `active_mut` on `1 - slot` (`checkpoint = None`, which also cleans up any remnants of a
    /// previously interrupted `destroy()`).
    pub async fn rotate_mutable_generation(&mut self) -> Result<bool, String> {
        if self.sealed_mut.is_some() || self.active_inserts == 0 {
            return Ok(false);
        }
        self.sync().await?;
        let old_slot = self.active_slot;
        let old_inserts = self.active_inserts;
        let old_ckpt_bytes = match self.active_ckpt_bytes.clone() {
            Some(b) => b,
            None => {
                let act = self.active_mut.take().ok_or_else(|| {
                    "ExternalValueStore poisoned: active mutable Freezer missing".to_string()
                })?;
                let (act, ckpt) = act
                    .sync()
                    .await
                    .map_err(|e| format!("sync active mutable Freezer before rotate: {e}"))?;
                let bytes = ckpt.encode().to_vec();
                self.active_ckpt_bytes = Some(bytes.clone());
                self.active_mut = Some(act);
                bytes
            }
        };
        let new_slot = 1 - old_slot;
        let seq = self.next_ctx_seq;
        self.next_ctx_seq += 1;
        let new_active =
            Self::init_mutable_slot_freezer(&self.context, &self.params, new_slot, seq, None)
                .await?;
        let (new_active, new_ckpt) = new_active
            .sync()
            .await
            .map_err(|e| format!("sync newly opened mutable slot s{new_slot}: {e}"))?;
        let new_ckpt_bytes = new_ckpt.encode().to_vec();

        let old_active = self.active_mut.take().ok_or_else(|| {
            "ExternalValueStore poisoned: active mutable Freezer missing".to_string()
        })?;
        let mut meta = self
            .meta
            .take()
            .ok_or_else(|| "ExternalValueStore poisoned: Metadata missing".to_string())?;

        self.sealed_mut = Some(SealedMutableGeneration {
            slot: old_slot,
            freezer: old_active,
            checkpoint_bytes: old_ckpt_bytes,
            total_inserts: old_inserts,
            cursor: None,
            migrated: 0,
        });
        self.active_slot = new_slot;
        self.active_mut = Some(new_active);
        self.active_ckpt_bytes = Some(new_ckpt_bytes.clone());
        self.active_inserts = 0;

        let encoded_mut = self.build_mutable_meta(new_ckpt_bytes)?;
        meta.put(MUTABLE_TIER_META_KEY, encoded_mut);
        let meta = meta
            .sync()
            .await
            .map_err(|e| format!("sync Metadata after mutable generation rotation: {e}"))?;
        self.meta = Some(meta);
        Ok(true)
    }

    /// Sweeps up to `max_leaves` further `StateDb` leaves, copying live external blobs that still
    /// reside exclusively in `sealed_mut` forward into `active_mut`. The call that reaches the last
    /// leaf commits the new checkpoint in `Metadata` and calls `Freezer::destroy()` on `sealed_mut`
    /// to reclaim 100% of dead historical blobs (`GLOBAL`, `ACCT`, overwritten `APPR`, etc.) on
    /// disk (`F-10`).
    ///
    /// Blocks may commit between two calls: their values always go to `active_mut`, so a leaf
    /// behind the cursor never needs `sealed_mut` again.
    pub async fn compact_sealed_generation<S: Strategy>(
        &mut self,
        db: &StateDb<E, S>,
        max_leaves: usize,
    ) -> Result<ExternalValueCompactionReport, String>
    where
        E: Spawner,
    {
        let Some(mut sealed) = self.sealed_mut.take() else {
            return Ok(self.compaction_stats());
        };
        let imm_freezer = self.immutable_freezer.take().ok_or_else(|| {
            "ExternalValueStore poisoned: immutable Freezer handle missing".to_string()
        })?;
        let act_freezer = self.active_mut.take().ok_or_else(|| {
            "ExternalValueStore poisoned: active mutable Freezer handle missing".to_string()
        })?;
        let mut act_opt = Some(act_freezer);
        let mut cursor = sealed.cursor.clone();
        let mut migrated = 0u64;

        // `Ok(true)` once every leaf has been swept.
        let sweep_res: Result<bool, String> = async {
            if !db.is_empty() {
                let start = cursor.clone().map_or(Bound::Unbounded, Bound::Excluded);
                let stream = db.stream_range((start, Bound::Unbounded)).take(max_leaves);
                pin_mut!(stream);
                let mut visited = 0usize;
                while let Some(item) = stream.next().await {
                    let (key, leaf_fb) = item
                        .map_err(|e| format!("ExternalValueStore compaction StateDb scan: {e}"))?;
                    visited += 1;
                    cursor = Some(key);
                    let leaf_arr: &[u8; FIXED_STATE_LEAF_BYTES] = leaf_fb
                        .as_ref()
                        .try_into()
                        .map_err(|_| "StateDb FixedStateLeaf length != 64".to_string())?;
                    let DecodedFixedStateLeaf::External {
                        tag7, value_sha256, ..
                    } = decode_fixed_state_leaf_v1(leaf_arr)?
                    else {
                        continue;
                    };
                    let key_fb = FixedBytes::new(value_sha256);
                    if is_pure_immutable_state_tag(tag7) {
                        let in_imm = imm_freezer.has(&key_fb).await.map_err(|e| {
                            format!("ExternalValueStore compaction immutable has: {e}")
                        })?;
                        if in_imm {
                            continue;
                        }
                    }
                    let in_act = act_opt
                        .as_ref()
                        .ok_or("active mutable Freezer missing")?
                        .has(&key_fb)
                        .await
                        .map_err(|e| format!("ExternalValueStore compaction active has: {e}"))?;
                    if in_act {
                        continue;
                    }
                    let in_imm = imm_freezer
                        .has(&key_fb)
                        .await
                        .map_err(|e| format!("ExternalValueStore compaction immutable has: {e}"))?;
                    if in_imm {
                        continue;
                    }
                    let raw = sealed
                        .freezer
                        .get(FreezerIdentifier::Key(&key_fb))
                        .await
                        .map_err(|e| format!("ExternalValueStore compaction sealed get: {e}"))?
                        .ok_or_else(|| {
                            format!(
                                "COMPACT_MISSING_LIVE_EXTERNAL_VALUE: sha256={}",
                                hex::encode(value_sha256)
                            )
                        })?;
                    verify_external_value_against_fixed_leaf(leaf_arr, &raw)?;
                    let cur_act = act_opt.take().ok_or("active mutable Freezer missing")?;
                    let next_act = cur_act
                        .put(key_fb, &raw)
                        .await
                        .map_err(|e| format!("ExternalValueStore compaction active put: {e}"))?
                        .0;
                    act_opt = Some(next_act);
                    self.active_inserts = self.active_inserts.saturating_add(1);
                    migrated += 1;
                }
                return Ok(visited < max_leaves);
            }
            Ok(true)
        }
        .await;

        if !matches!(sweep_res, Ok(true)) {
            self.immutable_freezer = Some(imm_freezer);
            self.active_mut = act_opt;
            // The next block's `sync` makes the copies durable. Until the sweep ends, `sealed_mut`
            // still holds them, so a crash before that loses nothing.
            self.mutable_dirty |= migrated > 0;
            if sweep_res.is_ok() {
                sealed.cursor = cursor;
                sealed.migrated += migrated;
            }
            self.sealed_mut = Some(sealed);
            sweep_res?;
            return Ok(ExternalValueCompactionReport {
                migrated_live_blobs: migrated,
                ..self.compaction_stats()
            });
        }
        let migrated_live = sealed.migrated + migrated;

        let act_freezer = act_opt.ok_or_else(|| {
            "ExternalValueStore poisoned: active mutable Freezer handle missing".to_string()
        })?;

        let (act_freezer, act_ckpt) = match act_freezer.sync().await {
            Ok(pair) => pair,
            Err(e) => {
                self.immutable_freezer = Some(imm_freezer);
                self.sealed_mut = Some(sealed);
                return Err(format!(
                    "ExternalValueStore compaction active Freezer::sync failed: {e}"
                ));
            }
        };
        let act_ckpt_bytes = act_ckpt.encode().to_vec();
        self.immutable_freezer = Some(imm_freezer);
        self.active_mut = Some(act_freezer);
        self.active_ckpt_bytes = Some(act_ckpt_bytes.clone());
        self.mutable_dirty = false;

        let reclaimed_now = sealed.total_inserts.saturating_sub(migrated_live);
        self.compactions_completed = self.compactions_completed.saturating_add(1);
        self.reclaimed_blobs_total = self.reclaimed_blobs_total.saturating_add(reclaimed_now);
        self.rotate_at_inserts = self
            .active_inserts
            .saturating_add(self.active_inserts.max(self.params.rotation_threshold));

        // Atomic commit point: once `Metadata` records `sealed = None` alongside `act_ckpt_bytes`,
        // `active_mut` + `immutable_freezer` durably own 100% of live external state values!
        let mut meta = self
            .meta
            .take()
            .ok_or_else(|| "ExternalValueStore poisoned: Metadata missing".to_string())?;
        let encoded_mut = self.build_mutable_meta(act_ckpt_bytes)?;
        meta.put(MUTABLE_TIER_META_KEY, encoded_mut);
        let meta = meta
            .sync()
            .await
            .map_err(|e| format!("ExternalValueStore compaction Metadata::sync failed: {e}"))?;
        self.meta = Some(meta);

        // Destroy retired `sealed` Freezer blobs (`{key,val,table}`) from disk.
        sealed.freezer.destroy().await.map_err(|e| {
            format!(
                "ExternalValueStore destroy retired mutable slot s{} failed: {e}",
                sealed.slot
            )
        })?;

        Ok(ExternalValueCompactionReport {
            active_slot: self.active_slot,
            active_inserts: self.active_inserts,
            has_sealed_generation: false,
            migrated_live_blobs: migrated_live,
            reclaimed_dead_blobs: reclaimed_now,
            compactions_completed: self.compactions_completed,
            reclaimed_blobs_total: self.reclaimed_blobs_total,
        })
    }

    /// Performs a full deterministic compaction cycle in a single call, rotating the current
    /// active mutable generation if needed and immediately sweeping + destroying dead blobs.
    pub async fn compact_all_dead_mutable_values<S: Strategy>(
        &mut self,
        db: &StateDb<E, S>,
    ) -> Result<ExternalValueCompactionReport, String>
    where
        E: Spawner,
    {
        let mut total_migrated = 0u64;
        let mut total_reclaimed = 0u64;
        if self.sealed_mut.is_some() {
            let r1 = self.compact_sealed_generation(db, usize::MAX).await?;
            total_migrated = total_migrated.saturating_add(r1.migrated_live_blobs);
            total_reclaimed = total_reclaimed.saturating_add(r1.reclaimed_dead_blobs);
        }
        if self.active_inserts > 0 {
            self.rotate_mutable_generation().await?;
            let r2 = self.compact_sealed_generation(db, usize::MAX).await?;
            total_migrated = total_migrated.saturating_add(r2.migrated_live_blobs);
            total_reclaimed = total_reclaimed.saturating_add(r2.reclaimed_dead_blobs);
        }
        Ok(ExternalValueCompactionReport {
            active_slot: self.active_slot,
            active_inserts: self.active_inserts,
            has_sealed_generation: self.sealed_mut.is_some(),
            migrated_live_blobs: total_migrated,
            reclaimed_dead_blobs: total_reclaimed,
            compactions_completed: self.compactions_completed,
            reclaimed_blobs_total: self.reclaimed_blobs_total,
        })
    }

    async fn fetch_cold_blob_ordered(
        &self,
        prefer_immutable_first: bool,
        value_sha256: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, String> {
        let imm = self.immutable_freezer.as_ref().ok_or_else(|| {
            "ExternalValueStore poisoned: immutable Freezer handle missing".to_string()
        })?;
        let act = self.active_mut.as_ref().ok_or_else(|| {
            "ExternalValueStore poisoned: active mutable Freezer handle missing".to_string()
        })?;
        let key_fb = FixedBytes::new(*value_sha256);

        if prefer_immutable_first {
            if let Some(raw) = imm
                .get(FreezerIdentifier::Key(&key_fb))
                .await
                .map_err(|e| format!("ExternalValueStore immutable Freezer::get failed: {e}"))?
            {
                return Ok(Some(raw));
            }
        }
        if let Some(raw) = act
            .get(FreezerIdentifier::Key(&key_fb))
            .await
            .map_err(|e| format!("ExternalValueStore active mutable Freezer::get failed: {e}"))?
        {
            return Ok(Some(raw));
        }
        if let Some(ref sealed) = self.sealed_mut {
            if let Some(raw) = sealed
                .freezer
                .get(FreezerIdentifier::Key(&key_fb))
                .await
                .map_err(|e| {
                    format!("ExternalValueStore sealed mutable Freezer::get failed: {e}")
                })?
            {
                return Ok(Some(raw));
            }
        }
        if !prefer_immutable_first {
            if let Some(raw) = imm
                .get(FreezerIdentifier::Key(&key_fb))
                .await
                .map_err(|e| format!("ExternalValueStore immutable Freezer::get failed: {e}"))?
            {
                return Ok(Some(raw));
            }
        }
        Ok(None)
    }

    /// Resolves a `64 B` `StateDb` leaf to its authoritative raw value bytes (`0..=1 MiB`),
    /// performing zero I/O for inline leaves (`<= 63 B`) and full `SHA-256` leaf verification
    /// for external leaves (`>= 64 B`).
    pub async fn resolve_leaf(
        &self,
        leaf_fb: &FixedBytes<FIXED_STATE_LEAF_BYTES>,
    ) -> Result<Vec<u8>, String> {
        let leaf_arr: &[u8; FIXED_STATE_LEAF_BYTES] = leaf_fb
            .as_ref()
            .try_into()
            .map_err(|_| "StateDb FixedStateLeaf length != 64".to_string())?;
        match decode_fixed_state_leaf_v1(leaf_arr)? {
            DecodedFixedStateLeaf::Inline(slice) => Ok(slice.to_vec()),
            DecodedFixedStateLeaf::External {
                tag7, value_sha256, ..
            } => {
                if let Ok(guard) = self.hot_cache.lock() {
                    if let Some(hit) = guard.get(&value_sha256, leaf_arr) {
                        return Ok(hit.to_vec());
                    }
                }
                let raw = self
                    .fetch_cold_blob_ordered(is_pure_immutable_state_tag(tag7), &value_sha256)
                    .await?
                    .ok_or_else(|| {
                        format!(
                            "MISSING_EXTERNAL_STATE_VALUE: sha256={}",
                            hex::encode(value_sha256)
                        )
                    })?;
                verify_external_value_against_fixed_leaf(leaf_arr, &raw)?;
                if let Ok(mut guard) = self.hot_cache.lock() {
                    guard.insert(value_sha256, *leaf_arr, Arc::<[u8]>::from(raw.as_slice()));
                }
                Ok(raw)
            }
        }
    }

    /// Resolves a batch of `Option<FixedBytes<64>>` leaves returned by `StateDb::get_many`.
    pub async fn resolve_leaves_batch(
        &self,
        leaves: &[Option<FixedBytes<FIXED_STATE_LEAF_BYTES>>],
    ) -> Result<Vec<Option<Vec<u8>>>, String> {
        let reads: Vec<_> = leaves
            .iter()
            .map(|opt| async move {
                match opt {
                    Some(leaf) => self.resolve_leaf(leaf).await.map(Some),
                    None => Ok(None),
                }
            })
            .collect();
        stream::iter(reads)
            .buffered(BATCH_READ_CONCURRENCY)
            .try_collect()
            .await
    }

    /// Serves a raw external value blob by its `32 B` `SHA-256` content digest to a state-sync
    /// peer (`Phase 3B`; the receiving node independently verifies the returned bytes against its
    /// authenticated `StateDb` `64 B` leaf).
    pub async fn get_raw_external_blob_by_sha256(
        &self,
        value_sha256: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, String> {
        self.fetch_cold_blob_ordered(false, value_sha256).await
    }

    #[cfg(test)]
    pub(crate) async fn inject_unverified_blob_for_test(
        &mut self,
        sha256: [u8; 32],
        forged_blob: Vec<u8>,
    ) -> Result<(), String> {
        self.clear_hot_cache();
        let key_fb = FixedBytes::new(sha256);
        let imm = self
            .immutable_freezer
            .take()
            .ok_or_else(|| "ExternalValueStore immutable Freezer missing".to_string())?;
        let in_imm = imm
            .has(&key_fb)
            .await
            .map_err(|e| format!("test inject immutable Freezer::has failed: {e}"))?;
        let imm = if in_imm {
            let (f, _) = imm
                .put(key_fb.clone(), &forged_blob)
                .await
                .map_err(|e| format!("test inject immutable Freezer::put failed: {e}"))?;
            self.immutable_dirty = true;
            f
        } else {
            imm
        };
        self.immutable_freezer = Some(imm);

        let act = self
            .active_mut
            .take()
            .ok_or_else(|| "ExternalValueStore active mutable Freezer missing".to_string())?;
        let (act, _) = act
            .put(key_fb, &forged_blob)
            .await
            .map_err(|e| format!("test inject mutable Freezer::put failed: {e}"))?;
        self.active_mut = Some(act);
        self.mutable_dirty = true;
        self.sync().await
    }
}

impl<E: StorageContext + Spawner + Supervisor, S: Strategy> StorageEngine<E, S> {
    /// Reclaims dead historical mutable `>= 64 B` values (`GLOBAL`, `ACCT`, overwritten `APPR`,
    /// etc.) from `ExternalValueStore` while preserving 100% of active `StateDb` external leaves
    /// and permanent write-once archive records (`F-10`).
    pub async fn compact_external_values(
        &mut self,
    ) -> Result<ExternalValueCompactionReport, String> {
        self.check_not_poisoned()?;
        let db = self.take_db()?;
        let mut val_store = self.take_value_store()?;
        self.poisoned = true;
        let res = val_store.compact_all_dead_mutable_values(&db).await;
        self.db = Some(db);
        self.value_store = Some(val_store);
        match res {
            Ok(report) => {
                self.poisoned = false;
                Ok(report)
            }
            Err(e) => Err(e),
        }
    }

    pub fn external_value_compaction_stats(
        &self,
    ) -> Result<ExternalValueCompactionReport, String> {
        Ok(self.try_value_store_ref()?.compaction_stats())
    }

    /// Runs after every committed block: advances the sweep of a sealed generation, or at a
    /// `periodic` boundary seals the active one if it is due.
    pub(super) async fn maybe_maintain_external_value_store(
        &mut self,
        periodic: bool,
    ) -> Result<(), String> {
        let (sweeping, rotation_due) = {
            let vs = self.try_value_store_ref()?;
            (
                vs.has_sealed_generation(),
                periodic && vs.active_mutable_inserts() >= vs.mutable_rotation_threshold(),
            )
        };
        if sweeping {
            let db = self.take_db()?;
            let mut val_store = self.take_value_store()?;
            let leaves = val_store.params.sweep_leaves_per_block;
            self.poisoned = true;
            let res = val_store.compact_sealed_generation(&db, leaves).await;
            self.db = Some(db);
            self.value_store = Some(val_store);
            res?;
            self.poisoned = false;
        } else if rotation_due {
            let mut val_store = self.take_value_store()?;
            self.poisoned = true;
            let res = val_store.rotate_mutable_generation().await;
            self.value_store = Some(val_store);
            res?;
            self.poisoned = false;
        }
        Ok(())
    }
}
