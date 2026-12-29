//! Content-Addressed External Value Store (`Phase 2` — `Freezer` + `SHA-256` Anti-Tamper Verification).
//!
//! Decouples variable-length `StateDb` payloads (`64 B ..= 1 MiB`) from `StateDb`'s consensus-critical
//! operation log so `StateDb` runs as a fixed-width `qmdb::current::ordered::fixed::partitioned::Db`
//! (`129 B/op` `fixed::Journal` + `64 B` `FixedStateLeafV1`):
//! - Values `<= 63 B` (`RVOTE`, `DACME`, `FRAUD`, compact `DELEG`/`STKCP`) live 100% inline inside
//!   the `64 B` `FixedStateLeafV1` leaf with **zero** `ExternalValueStore` reads or writes.
//! - Values `>= 64 B` (`ACCT`, `APPC`, `APPR`, `CERT`, `BEACON`, `TKDM`, `GLOBAL`, etc.) are stored
//!   once in Commonware's disk-resident `Freezer<E, FixedBytes<32>, Vec<u8>>` (`0 B` in-RAM hash
//!   table, `zstd`-compressed value sections, incremental extendible hash table on disk) keyed by
//!   `Sha256(raw_value)`.
//! - Speculative consensus batches (`prepare_speculative_block`) compute deterministic `64 B` leaves
//!   in CPU memory and write **zero** bytes to `Freezer`; only finalized blocks persist external
//!   values in Step 3 (synced *before* Step 4 `StateDb::commit()`).
//! - Every cold read cryptographically re-verifies `verify_external_value_against_fixed_leaf(&leaf, &raw)`
//!   (`encode_fixed_state_leaf_v1(&raw) == leaf` in constant time, including `SHA-256`), catching
//!   any disk bit-rot or malicious local value tampering before bytes reach consensus or RPC callers.

use super::{StorageProfile, RTA_STATE_MAX_VALUE_BYTES};
use bytes::Bytes;
use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_runtime::buffer::paged::CacheRef;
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
use rta_core::{
    light_client::{
        decode_fixed_state_leaf_v1, encode_fixed_state_leaf_v1,
        verify_external_value_against_fixed_leaf, DecodedFixedStateLeaf,
        FIXED_STATE_INLINE_MAX_BYTES, FIXED_STATE_LEAF_BYTES,
    },
    ring::ct_eq_bytes,
};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    num::NonZeroUsize,
    sync::{Arc, Mutex},
};

const FREEZER_CHECKPOINT_META_KEY: U64 = U64::new(0, 0);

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

    fn insert(
        &mut self,
        sha256: [u8; 32],
        leaf: [u8; FIXED_STATE_LEAF_BYTES],
        blob: Arc<[u8]>,
    ) {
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

/// Content-addressed external value store backed by Commonware [`Freezer`] + ping-pong [`Metadata`].
pub struct ExternalValueStore<E: StorageContext> {
    freezer: Option<Freezer<E, FixedBytes<32>, Vec<u8>>>,
    meta: Option<Metadata<E, U64, Vec<u8>>>,
    dirty: bool,
    hot_cache: Mutex<BoundedVerifiedBlobCache>,
}

impl<E: StorageContext> ExternalValueStore<E> {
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
                codec_config: ((0..=256).into(), ()),
            },
        )
        .await
        .map_err(|e| format!("ExternalValueStore Metadata init failed: {e}"))?;

        // CRITICAL: Never pass `None` to `Freezer::init` when a persisted checkpoint exists,
        // because `Freezer::init(..., None)` wipes existing partitions!
        let checkpoint = match meta.get(&FREEZER_CHECKPOINT_META_KEY) {
            Some(raw) => Some(
                FreezerCheckpoint::decode(Bytes::copy_from_slice(raw.as_slice()))
                    .map_err(|e| format!("decode ExternalValueStore FreezerCheckpoint failed: {e}"))?,
            ),
            None => None,
        };

        let (table_initial_size, table_resize_chunk_size, value_target_size, compression, cache_bytes) =
            match profile {
                StorageProfile::Production { .. } => {
                    (65_536, NZU32!(8_192), 64 * 1024 * 1024, Some(3), 16 * 1024 * 1024)
                }
                StorageProfile::Simulation { .. }
                | StorageProfile::SimulationTenBillionIndex { .. } => {
                    (1_024, NZU32!(256), 1024 * 1024, Some(1), 1024 * 1024)
                }
            };

        let freezer = Freezer::<E, FixedBytes<32>, Vec<u8>>::init(
            context.child("val_freezer"),
            FreezerConfig {
                key_partition: format!("{partition_prefix}-val-freezer-key"),
                key_write_buffer: write_buf,
                key_page_cache: page_cache,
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
            checkpoint,
        )
        .await
        .map_err(|e| format!("ExternalValueStore Freezer init failed: {e}"))?;

        Ok(Self {
            freezer: Some(freezer),
            meta: Some(meta),
            dirty: false,
            hot_cache: Mutex::new(BoundedVerifiedBlobCache::new(cache_bytes)),
        })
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

    /// Persists all external (`>= 64 B`) payloads in `writes` into `Freezer` (deduplicated by
    /// `Sha256(raw_value)` via `Freezer::has`) and syncs both `Freezer` and its ping-pong
    /// `FreezerCheckpoint` `Metadata` before `StateDb::commit()`.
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

        if unique_ext.is_empty() && !self.dirty {
            return Ok(0);
        }

        let mut freezer = self
            .freezer
            .take()
            .ok_or_else(|| "ExternalValueStore poisoned: Freezer handle missing".to_string())?;
        let mut inserted = 0usize;
        for (sha, (leaf, raw)) in unique_ext {
            let key_fb = FixedBytes::new(sha);
            let exists = match freezer.has(&key_fb).await {
                Ok(b) => b,
                Err(e) => {
                    return Err(format!("ExternalValueStore Freezer::has failed: {e}"));
                }
            };
            if !exists {
                let raw_vec = raw.to_vec();
                freezer = match freezer.put(key_fb, &raw_vec).await {
                    Ok((f, _)) => f,
                    Err(e) => {
                        return Err(format!("ExternalValueStore Freezer::put failed: {e}"));
                    }
                };
                self.dirty = true;
                inserted += 1;
            }
            if let Ok(mut guard) = self.hot_cache.lock() {
                guard.insert(sha, leaf, Arc::<[u8]>::from(raw));
            }
        }
        self.freezer = Some(freezer);
        if self.dirty {
            self.sync().await?;
        }
        Ok(inserted)
    }

    /// Verifies `blob` against an authenticated `64 B` external `StateDb` leaf and stages it into
    /// `Freezer` without flushing yet (used by batch state sync, followed by [`Self::sync`]).
    pub async fn put_verified_external_blob_nosync(
        &mut self,
        expected_leaf: &[u8; FIXED_STATE_LEAF_BYTES],
        blob: Vec<u8>,
    ) -> Result<bool, String> {
        verify_external_value_against_fixed_leaf(expected_leaf, &blob)?;
        let sha: [u8; 32] = expected_leaf[14..46].try_into().unwrap();
        let key_fb = FixedBytes::new(sha);
        let freezer = self
            .freezer
            .take()
            .ok_or_else(|| "ExternalValueStore poisoned: Freezer handle missing".to_string())?;
        let exists = freezer
            .has(&key_fb)
            .await
            .map_err(|e| format!("ExternalValueStore Freezer::has failed: {e}"))?;
        let (freezer, added) = if exists {
            (freezer, false)
        } else {
            let (f, _) = freezer
                .put(key_fb, &blob)
                .await
                .map_err(|e| format!("ExternalValueStore Freezer::put failed: {e}"))?;
            self.dirty = true;
            (f, true)
        };
        self.freezer = Some(freezer);
        if let Ok(mut guard) = self.hot_cache.lock() {
            guard.insert(sha, *expected_leaf, Arc::<[u8]>::from(blob));
        }
        Ok(added)
    }

    /// Flushes `Freezer` journals + extendible hash table and atomically records the returned
    /// [`FreezerCheckpoint`] in ping-pong `Metadata`.
    pub async fn sync(&mut self) -> Result<(), String> {
        if !self.dirty {
            return Ok(());
        }
        let freezer = self
            .freezer
            .take()
            .ok_or_else(|| "ExternalValueStore poisoned: Freezer handle missing".to_string())?;
        let mut meta = self
            .meta
            .take()
            .ok_or_else(|| "ExternalValueStore poisoned: Metadata handle missing".to_string())?;
        let (freezer, checkpoint) = freezer
            .sync()
            .await
            .map_err(|e| format!("ExternalValueStore Freezer::sync failed: {e}"))?;
        meta.put(FREEZER_CHECKPOINT_META_KEY, checkpoint.encode().to_vec());
        let meta = meta
            .sync()
            .await
            .map_err(|e| format!("ExternalValueStore Metadata::sync failed: {e}"))?;
        self.freezer = Some(freezer);
        self.meta = Some(meta);
        self.dirty = false;
        Ok(())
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
            DecodedFixedStateLeaf::External { value_sha256, .. } => {
                if let Ok(guard) = self.hot_cache.lock() {
                    if let Some(hit) = guard.get(&value_sha256, leaf_arr) {
                        return Ok(hit.to_vec());
                    }
                }
                let freezer = self.freezer.as_ref().ok_or_else(|| {
                    "ExternalValueStore poisoned: Freezer handle missing".to_string()
                })?;
                let raw = freezer
                    .get(FreezerIdentifier::Key(&FixedBytes::new(value_sha256)))
                    .await
                    .map_err(|e| format!("ExternalValueStore Freezer::get failed: {e}"))?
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
        let mut out = Vec::with_capacity(leaves.len());
        for opt in leaves {
            match opt {
                Some(leaf) => out.push(Some(self.resolve_leaf(leaf).await?)),
                None => out.push(None),
            }
        }
        Ok(out)
    }

    /// Serves a raw external value blob by its `32 B` `SHA-256` content digest to a state-sync
    /// peer (`Phase 3B`; the receiving node independently verifies the returned bytes against its
    /// authenticated `StateDb` `64 B` leaf).
    pub async fn get_raw_external_blob_by_sha256(
        &self,
        value_sha256: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, String> {
        let freezer = self.freezer.as_ref().ok_or_else(|| {
            "ExternalValueStore poisoned: Freezer handle missing".to_string()
        })?;
        freezer
            .get(FreezerIdentifier::Key(&FixedBytes::new(*value_sha256)))
            .await
            .map_err(|e| format!("ExternalValueStore Freezer::get failed: {e}"))
    }

    #[cfg(test)]
    pub(crate) async fn inject_unverified_blob_for_test(
        &mut self,
        sha256: [u8; 32],
        forged_blob: Vec<u8>,
    ) -> Result<(), String> {
        self.clear_hot_cache();
        let freezer = self
            .freezer
            .take()
            .ok_or_else(|| "ExternalValueStore Freezer missing".to_string())?;
        let (freezer, _) = freezer
            .put(FixedBytes::new(sha256), &forged_blob)
            .await
            .map_err(|e| format!("test inject Freezer::put failed: {e}"))?;
        self.freezer = Some(freezer);
        self.dirty = true;
        self.sync().await
    }
}
