//! Commonware `Storage` (`Blob`) mirror and cryptographic parent-hash verifier for immutable
//! height-8 (`8,192 B`) transparency tiles (`F-05`).
//!
//! Bridges `L1HeaderTiledLog` sealed tiles into Commonware's runtime `Storage` abstraction so
//! deterministic `commonware_runtime::storage::faulty` torn-write / bit-rot fault injection tests
//! cover sealed `8,192 B` `.tile` blobs with cryptographic `fold_power_of_two_hashes` verification.

use super::*;
use commonware_runtime::Blob as _;
use rta_core::mtc_plants::{mtc_node_hash, tiled_log::MTC_FULL_TILE_BYTES};

fn fold_256_hashes(raw_tile: &[u8; MTC_FULL_TILE_BYTES]) -> [u8; 32] {
    let mut layer = [[0u8; 32]; 256];
    for (i, chunk) in raw_tile.chunks_exact(32).enumerate() {
        layer[i].copy_from_slice(chunk);
    }
    let mut width = 256usize;
    while width > 1 {
        let half = width / 2;
        for i in 0..half {
            layer[i] = mtc_node_hash(&layer[2 * i], &layer[2 * i + 1]);
        }
        width = half;
    }
    layer[0]
}

fn header_tile_blob_name(level: u8, tile_index: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    out.push(level);
    out.extend_from_slice(&tile_index.to_be_bytes());
    out
}

impl<E: StorageContext + Spawner + Supervisor, S: Strategy> StorageEngine<E, S> {
    fn header_tile_blob_partition(&self) -> String {
        format!("{}-l1-header-tiles", self.partition_prefix)
    }

    /// Mirrors newly sealed `8,192 B` `L1HeaderTiledLog` full tiles into Commonware `Storage`
    /// `Blob`s (`{prefix}-l1-header-tiles`), writing each newly sealed tile atomically and syncing
    /// before returning (`F-05`). Tracks `self.mirrored_header_tree_size` so periodic 256-block
    /// commits mirror only newly sealed tiles in `O(1)` instead of re-opening all historical tiles.
    pub async fn mirror_sealed_header_tiles_to_blobs(&mut self) -> Result<u64, String> {
        let part = self.header_tile_blob_partition();
        let cur_size = self.header_log.tree_size();
        let prev_size = self.mirrored_header_tree_size.min(cur_size);
        let mut written = 0u64;
        for lvl in 0..=5u8 {
            let start_idx = (prev_size >> (usize::from(lvl) * 8)) / 256;
            let sealed = (cur_size >> (usize::from(lvl) * 8)) / 256;
            for idx in start_idx..sealed {
                // Length alone is not enough: a crash can leave a full-length blob whose bytes
                // never reached the disk.
                if self.read_verified_header_tile_blob(lvl, idx).await.is_ok() {
                    continue;
                }
                let name = header_tile_blob_name(lvl, idx);
                let (blob, len) = self
                    .storage_ctx
                    .open(&part, &name)
                    .await
                    .map_err(|e| format!("open header tile blob L{lvl}/{idx}: {e}"))?;
                let tile_bytes = self.header_log.read_hash_tile(lvl, idx, None)?;
                if tile_bytes.len() != MTC_FULL_TILE_BYTES {
                    return Err("unexpected partial tile length for sealed header tile".into());
                }
                if len > MTC_FULL_TILE_BYTES as u64 {
                    blob.resize(MTC_FULL_TILE_BYTES as u64)
                        .await
                        .map_err(|e| format!("resize torn header tile blob L{lvl}/{idx}: {e}"))?;
                }
                blob.write_at(0, tile_bytes, commonware_runtime::WriteOptions::default())
                    .await
                    .map_err(|e| format!("write header tile blob L{lvl}/{idx}: {e}"))?;
                blob.sync()
                    .await
                    .map_err(|e| format!("sync header tile blob L{lvl}/{idx}: {e}"))?;
                written += 1;
            }
        }
        self.mirrored_header_tree_size = cur_size;
        if let Some(ref mut meta) = self.head_meta {
            meta.put(meta_tile_mirror_key(), cur_size.to_be_bytes().to_vec());
            self.head_dirty = true;
        }
        Ok(written)
    }

    /// Reads a sealed `8,192 B` `L1HeaderTiledLog` tile from Commonware `Storage` `Blob`s and
    /// cryptographically verifies that its 256 hashes fold to `header_log.expected_sealed_tile_parent_hash`
    /// (`F-05`), rejecting torn writes, truncations, or silent bit-flips under `storage::faulty`.
    pub async fn read_verified_header_tile_blob(
        &self,
        level: u8,
        tile_index: u64,
    ) -> Result<[u8; MTC_FULL_TILE_BYTES], String> {
        let expected_parent = self
            .header_log
            .expected_sealed_tile_parent_hash(level, tile_index)?;
        let part = self.header_tile_blob_partition();
        let name = header_tile_blob_name(level, tile_index);
        let (blob, len) = self
            .storage_ctx
            .open(&part, &name)
            .await
            .map_err(|e| format!("open header tile blob L{level}/{tile_index}: {e}"))?;
        if len != MTC_FULL_TILE_BYTES as u64 {
            return Err(format!(
                "CORRUPT_HEADER_TILE_BLOB_LENGTH: L{level}/{tile_index} len={len} != {MTC_FULL_TILE_BYTES}"
            ));
        }
        let buf = blob
            .read_at(0, MTC_FULL_TILE_BYTES, ReadOptions::default())
            .await
            .map_err(|e| format!("read header tile blob L{level}/{tile_index}: {e}"))?;
        let arr: [u8; MTC_FULL_TILE_BYTES] = buf
            .coalesce()
            .as_ref()
            .try_into()
            .map_err(|_| "CORRUPT_HEADER_TILE_BLOB_SLICE".to_string())?;
        let actual_parent = fold_256_hashes(&arr);
        if actual_parent != expected_parent {
            return Err(format!(
                "CORRUPT_HEADER_TILE_BLOB_PARENT_HASH_MISMATCH: L{level}/{tile_index}"
            ));
        }
        Ok(arr)
    }

    /// Verify every present tile and require the complete prefix through the mirror watermark.
    /// A crash can leave newer tiles pending. Scanning avoids creating empty files on a miss.
    pub async fn verify_mirrored_header_tile_blobs(&self) -> Result<u64, String> {
        let watermark = self
            .try_head_meta_ref()?
            .get(&meta_tile_mirror_key())
            .map(|raw| <[u8; 8]>::try_from(raw.as_slice()).map(u64::from_be_bytes))
            .transpose()
            .map_err(|_| "CORRUPT_HEADER_TILE_MIRROR_WATERMARK")?
            .unwrap_or(0);
        let mut required = (0..=5)
            .map(|level| watermark >> (8 * (level + 1)))
            .sum::<u64>();
        let part = self.header_tile_blob_partition();
        let names = match self.storage_ctx.scan(&part).await {
            Ok(list) => list,
            Err(commonware_runtime::Error::PartitionMissing(_)) => Vec::new(),
            Err(e) => return Err(format!("scan header tile blobs partition {part}: {e}")),
        };
        let mut verified = 0u64;
        for name in names {
            if name.len() != 9 {
                return Err(format!(
                    "CORRUPT_HEADER_TILE_BLOB_NAME_LEN: {} != 9",
                    name.len()
                ));
            }
            let lvl = name[0];
            let idx = u64::from_be_bytes(name[1..9].try_into().unwrap());
            let _ = self.read_verified_header_tile_blob(lvl, idx).await?;
            if idx < watermark >> (8 * (usize::from(lvl) + 1)) {
                required -= 1;
            }
            verified += 1;
        }
        if required != 0 {
            return Err(format!(
                "MISSING_HEADER_TILE_BLOBS: {required} below watermark {watermark}"
            ));
        }
        Ok(verified)
    }
}
