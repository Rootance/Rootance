use super::*;

/// Computes the canonical RFC 9162 leaf hash for finalized L1 block header `simplex_digest`
/// (`mtc_leaf_hash(b"RTA-L1-HDR|" || simplex_digest)`, `RFC-004` §3.2).
#[inline]
pub fn l1_header_leaf_hash(simplex_digest: &[u8; 32]) -> [u8; 32] {
    let mut preimage = [0u8; 11 + 32];
    preimage[..11].copy_from_slice(b"RTA-L1-HDR|");
    preimage[11..].copy_from_slice(simplex_digest);
    mtc_leaf_hash(&preimage)
}

/// Unified height-8 (`8,192 B` immutable tile) RFC 9162 L1 Block Header Transparency Log
/// (`RFC-004` §3.1, replacing `BlockMmb` across `rta-core`, `rta-node`, and `rta-cli`).
///
/// Every finalized block `height >= 1` occupies 0-based leaf index `leaf_idx = height - 1` with
/// leaf hash [`l1_header_leaf_hash`]`(&simplex_digest)`. Thus `SimplexHeader(height).parent_header_log_root`
/// equals `MTH(D[0:height-1])`, and any descendant block `H + k` (`k >= 1`) or Landmark `L`
/// directly authenticates `SimplexHeader(H)` via a single `< 640 B` RFC 9162 inclusion proof.
#[derive(Clone, Debug)]
pub struct L1HeaderTiledLog {
    frontier: MtcSingleLogFrontier,
    tail_hash_tiles: [Vec<[u8; 32]>; 7],
    mem_hash_tiles: [Vec<Arc<[[u8; 32]; MTC_TILE_WIDTH]>>; 7],
    tile_dir: Option<PathBuf>,
    disk_cache: Arc<ShardedTileCache>,
    fsync_ops: Arc<AtomicU64>,
}

#[derive(Cbor)]
struct SealedHeaderFrontier {
    #[cbor(key = 1)]
    size: u64,
    #[cbor(key = 2)]
    peaks: Vec<ByteArray<32>>,
}

impl Default for L1HeaderTiledLog {
    fn default() -> Self {
        Self::new_in_memory()
    }
}

impl L1HeaderTiledLog {
    pub fn new_in_memory() -> Self {
        Self {
            frontier: MtcSingleLogFrontier::new(1),
            tail_hash_tiles: core::array::from_fn(|_| Vec::new()),
            mem_hash_tiles: core::array::from_fn(|_| Vec::new()),
            tile_dir: None,
            disk_cache: Arc::new(ShardedTileCache::default()),
            fsync_ops: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn with_tile_dir(tile_dir: Option<PathBuf>) -> Result<Self, String> {
        if let Some(ref dir) = tile_dir {
            fs::create_dir_all(dir)
                .map_err(|e| format!("CREATE_L1_HEADER_TILE_DIR_FAILED: {e}"))?;
        }
        Ok(Self {
            frontier: MtcSingleLogFrontier::new(1),
            tail_hash_tiles: core::array::from_fn(|_| Vec::new()),
            mem_hash_tiles: core::array::from_fn(|_| Vec::new()),
            tile_dir,
            disk_cache: Arc::new(ShardedTileCache::default()),
            fsync_ops: Arc::new(AtomicU64::new(0)),
        })
    }

    #[inline]
    pub const fn tree_size(&self) -> u64 {
        self.frontier.tree_size
    }

    #[inline]
    pub const fn frontier(&self) -> MtcSingleLogFrontier {
        self.frontier
    }

    #[inline]
    pub fn root_hash(&self) -> [u8; 32] {
        self.frontier.root_hash()
    }

    /// Persist an optional acceleration hint only. Higher-level partial tiles
    /// are needed to serve historical paths after restart, even at a leaf seal.
    /// Keep them out of the compact frontier and validate them against its peaks.
    pub fn save_sealed_frontier(&self) -> Result<(), String> {
        let Some(dir) = &self.tile_dir else {
            return Ok(());
        };
        let size = self.tree_size();
        if size == 0 || !size.is_multiple_of(MTC_TILE_WIDTH as u64) {
            return Ok(());
        }
        let mut tails = Vec::new();
        for tile in &self.tail_hash_tiles[1..] {
            tails.extend_from_slice(tile.as_flattened());
        }
        let bytes = encode_checksummed_ctrl_cbor(
            &SealedHeaderFrontier {
                size,
                peaks: self.frontier.active_peaks(),
            },
            "ENCODE_L1_FRONTIER_CBOR_FAILED",
        )?;
        // Fsync disposable temp files before atomic rename so reopened hints are never torn (`R1`).
        for (name, data) in [("frontier.tails", tails), ("frontier.cbor", bytes)] {
            let tmp = dir.join(format!("{name}.tmp"));
            (|| -> std::io::Result<()> {
                let mut f = fs::File::create(&tmp)?;
                f.write_all(&data)?;
                f.sync_data()?;
                drop(f);
                fs::rename(&tmp, dir.join(name))
            })()
            .map_err(|e| format!("save L1 frontier: {e}"))?;
        }
        sync_parent_dir_counted(dir, &self.fsync_ops)?;
        Ok(())
    }

    /// Load only a sealed prefix. Callers must compare the replayed root to
    /// an independently persisted commit anchor before exposing any data.
    pub fn load_sealed_frontier(&mut self, limit: u64) -> Option<u64> {
        let dir = self.tile_dir.as_ref()?;
        let path = dir.join("frontier.cbor");
        if path.metadata().ok()?.len() > 2600 {
            return None;
        }
        let SealedHeaderFrontier { size, peaks } =
            decode_checksummed_ctrl_cbor(&fs::read(path).ok()?, "DECODE_L1_FRONTIER").ok()?;
        if size == 0 || size > limit || !size.is_multiple_of(MTC_TILE_WIDTH as u64) {
            return None;
        }
        let frontier = MtcSingleLogFrontier::from_active_peaks(1, size, &peaks).ok()?;
        let path = dir.join("frontier.tails");
        if path.metadata().ok()?.len() > 6 * MTC_FULL_TILE_BYTES as u64 {
            return None;
        }
        let bytes = fs::read(path).ok()?;
        let (chunks, remainder) = bytes.as_chunks::<32>();
        let mut chunks = chunks.iter();
        if !remainder.is_empty() {
            return None;
        }
        let mut tails: [Vec<[u8; 32]>; 7] = Default::default();
        for (level, tile) in tails.iter_mut().enumerate().skip(1) {
            let offset = level * MTC_TILE_HEIGHT;
            let width = ((size >> offset) & 255) as usize;
            for _ in 0..width {
                tile.push(*chunks.next()?);
            }
            let mut end = width;
            while end != 0 {
                let bit = end.trailing_zeros() as usize;
                let start = end - (1 << bit);
                if fold_power_of_two_hashes(&tile[start..end])
                    != **frontier.peaks.get(offset + bit)?
                {
                    return None;
                }
                end = start;
            }
        }
        if chunks.next().is_some() {
            return None;
        }
        self.frontier = frontier;
        self.tail_hash_tiles = tails;
        Some(size)
    }

    /// Appends a finalized block header's `simplex_digest` at `leaf_idx = self.tree_size()`,
    /// sealing immutable `8,192 B` height-8 tiles whenever a `256`-entry boundary is crossed.
    pub fn append_header_digest(&mut self, simplex_digest: &[u8; 32]) -> Result<u64, String> {
        self.append_raw_leaf_hash(l1_header_leaf_hash(simplex_digest))
    }

    /// Appends a batch of finalized block `simplex_digest`s sequentially.
    pub fn append_header_digests(&mut self, digests: &[[u8; 32]]) -> Result<(), String> {
        for d in digests {
            self.append_header_digest(d)?;
        }
        Ok(())
    }

    pub fn append_raw_leaf_hash(&mut self, leaf_h: [u8; 32]) -> Result<u64, String> {
        let prev_size = self.frontier.tree_size;
        let _ = self.frontier.append_leaf_hash(leaf_h)?;
        let is_disk = self.tile_dir.is_some();

        self.tail_hash_tiles[0].push(leaf_h);
        let mut lvl = 0usize;
        while self.tail_hash_tiles[lvl].len() == MTC_TILE_WIDTH {
            let total_before_seal = (prev_size + 1) >> (lvl * MTC_TILE_HEIGHT);
            let t_idx = (total_before_seal / (MTC_TILE_WIDTH as u64)) - 1;
            let mut arr = [[0u8; 32]; MTC_TILE_WIDTH];
            arr.copy_from_slice(&self.tail_hash_tiles[lvl]);
            self.tail_hash_tiles[lvl].clear();
            let parent_h = fold_power_of_two_hashes(&arr);
            let arc_tile = Arc::new(arr);
            if let Some(ref dir) = self.tile_dir {
                let rel = format_c2sp_hash_tile_path(lvl as u8, t_idx, None);
                let path = dir.join(&rel);
                if !path.exists() {
                    let mut bytes = Vec::with_capacity(MTC_FULL_TILE_BYTES);
                    for h in arc_tile.iter() {
                        bytes.extend_from_slice(h);
                    }
                    write_immutable_tile_no_dir_sync(&path, &bytes, &self.fsync_ops)?;
                    if let Some(parent) = path.parent() {
                        sync_parent_dir_counted(parent, &self.fsync_ops)?;
                    }
                }
                cleanup_sealed_partial_dir(dir, &rel);
                self.disk_cache
                    .insert_hash_tile(lvl as u8, t_idx, Arc::clone(&arc_tile));
            }
            if !is_disk {
                self.mem_hash_tiles[lvl].push(arc_tile);
            }
            if lvl + 1 < 7 {
                self.tail_hash_tiles[lvl + 1].push(parent_h);
                lvl += 1;
            } else {
                break;
            }
        }
        Ok(prev_size)
    }

    pub fn clear_disk_cache(&self) {
        self.disk_cache.clear();
    }

    pub fn expected_sealed_tile_parent_hash(
        &self,
        tile_level: u8,
        tile_index: u64,
    ) -> Result<[u8; 32], String> {
        let lvl = tile_level as usize;
        let parent_lvl = lvl + 1;
        if parent_lvl >= 7 {
            return Err("L1_HDR_SEALED_TILE_LEVEL_OUT_OF_RANGE".into());
        }
        let sealed_at_lvl = (self.tree_size() >> (lvl * MTC_TILE_HEIGHT)) / (MTC_TILE_WIDTH as u64);
        if tile_index >= sealed_at_lvl {
            return Err("L1_HDR_SEALED_TILE_OUT_OF_BOUNDS".into());
        }
        let parent_tile = tile_index / (MTC_TILE_WIDTH as u64);
        let parent_offset = (tile_index % (MTC_TILE_WIDTH as u64)) as usize;
        let sealed_at_parent = sealed_at_lvl / (MTC_TILE_WIDTH as u64);
        if parent_tile < sealed_at_parent {
            let pt = self.load_sealed_hash_tile(parent_lvl as u8, parent_tile)?;
            Ok(pt[parent_offset])
        } else {
            self.tail_hash_tiles[parent_lvl]
                .get(parent_offset)
                .copied()
                .ok_or_else(|| "L1_HDR_PARENT_TAIL_OUT_OF_BOUNDS".into())
        }
    }

    fn load_sealed_hash_tile(
        &self,
        tile_level: u8,
        tile_index: u64,
    ) -> Result<Arc<[[u8; 32]; MTC_TILE_WIDTH]>, String> {
        let lvl = tile_level as usize;
        if self.tile_dir.is_none() {
            return self
                .mem_hash_tiles
                .get(lvl)
                .and_then(|v| v.get(tile_index as usize))
                .cloned()
                .ok_or_else(|| "L1_HDR_MEM_TILE_OUT_OF_BOUNDS".to_string());
        }
        if let Some(hit) = self.disk_cache.get_hash_tile(tile_level, tile_index) {
            return Ok(hit);
        }
        let expected_parent = self.expected_sealed_tile_parent_hash(tile_level, tile_index)?;
        let dir = self.tile_dir.as_ref().unwrap();
        let rel = format_c2sp_hash_tile_path(tile_level, tile_index, None);
        let raw = fs::read(dir.join(rel)).map_err(|e| format!("READ_L1_HDR_SEALED_TILE: {e}"))?;
        if raw.len() != MTC_FULL_TILE_BYTES {
            return Err("CORRUPT_L1_HDR_SEALED_TILE_LEN".into());
        }
        let mut arr = [[0u8; 32]; MTC_TILE_WIDTH];
        for (i, chunk) in raw.chunks_exact(32).enumerate() {
            arr[i].copy_from_slice(chunk);
        }
        let folded = fold_power_of_two_hashes(&arr);
        if !ct_eq_bytes(&folded, &expected_parent) {
            return Err(format!(
                "CORRUPT_L1_HDR_SEALED_TILE_HASH_MISMATCH: level={tile_level} index={tile_index}"
            ));
        }
        let arc = Arc::new(arr);
        self.disk_cache
            .insert_hash_tile(tile_level, tile_index, Arc::clone(&arc));
        Ok(arc)
    }

    fn aligned_power_of_two_node_hash(&self, h: usize, node_idx: u64) -> Result<[u8; 32], String> {
        let lvl = h / MTC_TILE_HEIGHT;
        let intra_h = h % MTC_TILE_HEIGHT;
        if lvl > 6 {
            return Err("SUBTREE_HEIGHT_EXCEEDS_UINT48".into());
        }
        let span = 1usize << intra_h;
        let base_idx = node_idx << intra_h;
        let tile_idx = base_idx / (MTC_TILE_WIDTH as u64);
        let offset = (base_idx % (MTC_TILE_WIDTH as u64)) as usize;
        let total_at_lvl = self.tree_size() >> (lvl * MTC_TILE_HEIGHT);
        let sealed_at_lvl = total_at_lvl / (MTC_TILE_WIDTH as u64);

        if tile_idx < sealed_at_lvl {
            let tile = self.load_sealed_hash_tile(lvl as u8, tile_idx)?;
            Ok(fold_power_of_two_hashes(&tile[offset..offset + span]))
        } else if tile_idx == sealed_at_lvl {
            let slice = self.tail_hash_tiles[lvl]
                .get(offset..offset + span)
                .ok_or("L1_HDR_TAIL_HASH_SLICE_OUT_OF_BOUNDS")?;
            Ok(fold_power_of_two_hashes(slice))
        } else {
            Err("L1_HDR_SUBTREE_TILE_OUT_OF_BOUNDS".into())
        }
    }

    /// Computes historical snapshot root `MTH(D[0:snapshot_size])` for any `snapshot_size <= self.tree_size()`
    /// in **`O(log(snapshot_size))`**.
    pub fn historical_root(&self, snapshot_size: u64) -> Result<[u8; 32], String> {
        if snapshot_size > self.tree_size() {
            return Err(format!(
                "L1_HDR_SNAPSHOT_OUT_OF_RANGE: snapshot {snapshot_size} > tree_size {}",
                self.tree_size()
            ));
        }
        if snapshot_size == self.tree_size() {
            return Ok(self.root_hash());
        }
        self.range_hash_internal(0, snapshot_size)
    }

    fn range_hash_internal(&self, start: u64, end: u64) -> Result<[u8; 32], String> {
        let size = end - start;
        if size == 0 {
            return Ok(EMPTY_TREE_SHA256);
        }
        if size.is_power_of_two() {
            let h = size.trailing_zeros() as usize;
            return self.aligned_power_of_two_node_hash(h, start >> h);
        }
        let h = (63 - (size - 1).leading_zeros()) as usize;
        let k = 1u64 << h;
        let left = self.aligned_power_of_two_node_hash(h, start >> h)?;
        let right = self.range_hash_internal(start + k, end)?;
        Ok(mtc_node_hash(&left, &right))
    }

    /// Builds an RFC 9162 inclusion proof (`<= 48 * 32 B`, `< 640 B` for `<= 10^6` blocks) for
    /// 0-based `leaf_idx` against any historical tree snapshot `snapshot_size` (`leaf_idx < snapshot_size <= self.tree_size()`).
    /// Verifies directly with [`crate::mtc_plants::subtree::evaluate_subtree_inclusion_proof`]`(0, snapshot_size, leaf_idx, &proof, leaf_hash)`.
    pub fn build_inclusion_proof_at_size(
        &self,
        snapshot_size: u64,
        leaf_idx: u64,
    ) -> Result<Vec<u8>, String> {
        if snapshot_size > self.tree_size() {
            return Err(format!(
                "L1_HDR_INCLUSION_SNAPSHOT_EXCEEDS_TREE: {snapshot_size} > {}",
                self.tree_size()
            ));
        }
        if leaf_idx >= snapshot_size {
            return Err(format!(
                "L1_HDR_LEAF_OUT_OF_RANGE: leaf_idx {leaf_idx} >= snapshot_size {snapshot_size}"
            ));
        }
        let mut out = Vec::with_capacity(24 * 32);
        self.append_inclusion_range(0, snapshot_size, leaf_idx, &mut out)?;
        Ok(out)
    }

    fn append_inclusion_range(
        &self,
        start: u64,
        end: u64,
        index: u64,
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        let size = end - start;
        if size <= 1 {
            return Ok(());
        }
        let k = 1u64 << (63 - (size - 1).leading_zeros());
        let split = start + k;
        if index < split {
            self.append_inclusion_range(start, split, index, out)?;
            out.extend_from_slice(&self.range_hash_internal(split, end)?);
        } else {
            self.append_inclusion_range(split, end, index, out)?;
            out.extend_from_slice(&self.range_hash_internal(start, split)?);
        }
        Ok(())
    }

    /// Builds an RFC 9162 consistency proof (`SUBTREE_PROOF(0, old_size, D_{new_size})`) proving
    /// `MTH(D[0:old_size])` is a prefix of `MTH(D[0:new_size])` in **`O(log(new_size))`**.
    pub fn build_prefix_consistency_proof(
        &self,
        old_size: u64,
        new_size: u64,
    ) -> Result<Vec<u8>, String> {
        if old_size > new_size || new_size > self.tree_size() {
            return Err(format!(
                "INVALID_L1_HDR_CONSISTENCY_SIZES: old={old_size}, new={new_size}, cur={}",
                self.tree_size()
            ));
        }
        if old_size == 0 || old_size == new_size {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(24 * 32);
        self.append_consistency_subproof(0, new_size, old_size, true, &mut out)?;
        Ok(out)
    }

    fn append_consistency_subproof(
        &self,
        base: u64,
        n: u64,
        m: u64,
        omit_base: bool,
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        if m == n {
            if !omit_base {
                out.extend_from_slice(&self.range_hash_internal(base, base + n)?);
            }
            return Ok(());
        }
        let k = 1u64 << (63 - (n - 1).leading_zeros());
        if m <= k {
            self.append_consistency_subproof(base, k, m, omit_base, out)?;
            out.extend_from_slice(&self.range_hash_internal(base + k, base + n)?);
        } else {
            self.append_consistency_subproof(base + k, n - k, m - k, false, out)?;
            out.extend_from_slice(&self.range_hash_internal(base, base + k)?);
        }
        Ok(())
    }

    /// Computes the `popcount(snapshot_size)` active RFC 9162 peak hashes at any historical
    /// `snapshot_size <= self.tree_size()` in ascending bit-height order (`<= 20` 32B hashes).
    pub fn active_peaks_at_size(&self, snapshot_size: u64) -> Result<Vec<ByteArray<32>>, String> {
        if snapshot_size > self.tree_size() {
            return Err(format!(
                "L1_HDR_SNAPSHOT_OUT_OF_RANGE: requested {snapshot_size} > current {}",
                self.tree_size()
            ));
        }
        let mut cursor = snapshot_size;
        let mut mask = snapshot_size;
        let mut out = Vec::with_capacity(snapshot_size.count_ones() as usize);
        while mask != 0 {
            let h = mask.trailing_zeros();
            let span = 1u64 << h;
            let start = cursor - span;
            out.push(ByteArray::new(self.range_hash_internal(start, cursor)?));
            cursor = start;
            mask &= mask - 1;
        }
        Ok(out)
    }

    /// Serves a static `C2SP tlog-tiles@v1.0.0` hash tile (`tile/<L>/<N>` or `tile/<L>/<N>.p/<W>`)
    /// for `/chain/tlog/tile/*` (`8,192 B` full tiles, `Cache-Control: immutable`).
    pub fn read_hash_tile(
        &self,
        tile_level: u8,
        tile_index: u64,
        partial_width: Option<u16>,
    ) -> Result<Vec<u8>, String> {
        let width = match partial_width {
            None => MTC_TILE_WIDTH,
            Some(w) if (1..=255).contains(&w) => w as usize,
            _ => return Err("INVALID_L1_HDR_TILE_PARTIAL_WIDTH".into()),
        };
        if tile_level > 6 {
            return Err("L1_HDR_TILE_LEVEL_OUT_OF_RANGE".into());
        }
        let lvl = tile_level as usize;
        let total_at_lvl = self.tree_size() >> (lvl * MTC_TILE_HEIGHT);
        let sealed_at_lvl = total_at_lvl / (MTC_TILE_WIDTH as u64);

        if tile_index < sealed_at_lvl {
            let tile = self.load_sealed_hash_tile(tile_level, tile_index)?;
            let mut out = Vec::with_capacity(width * 32);
            for h in &tile[..width] {
                out.extend_from_slice(h);
            }
            Ok(out)
        } else if tile_index == sealed_at_lvl {
            let slice = self.tail_hash_tiles[lvl]
                .get(..width)
                .ok_or("L1_HDR_TILE_OUT_OF_BOUNDS")?;
            let mut out = Vec::with_capacity(width * 32);
            for h in slice {
                out.extend_from_slice(h);
            }
            Ok(out)
        } else {
            Err("L1_HDR_TILE_OUT_OF_BOUNDS".into())
        }
    }

    /// Parses and serves a relative `tile/<L>/...` hash tile path, returning `(is_immutable_full_tile, bytes)`.
    pub fn serve_c2sp_hash_tile_path(&self, rel_path: &str) -> Result<(bool, Arc<[u8]>), String> {
        match parse_c2sp_tile_rel_path(rel_path)? {
            C2spTileRequest::HashTile {
                level,
                tile_index,
                partial_width,
            } => {
                let sealed = partial_width.is_none()
                    && level <= 6
                    && tile_index < self.tree_size() >> (8 * (level + 1));
                let bytes = if sealed {
                    self.disk_cache
                        .serve_sealed_hash_http(level, tile_index, || {
                            self.load_sealed_hash_tile(level, tile_index)
                        })?
                } else {
                    self.read_hash_tile(level, tile_index, partial_width)?
                        .into()
                };
                Ok((partial_width.is_none(), bytes))
            }
            C2spTileRequest::EntryBundle { .. } => {
                Err("L1_HDR_TLOG_SERVES_HASH_TILES_ONLY".into())
            }
        }
    }
}
