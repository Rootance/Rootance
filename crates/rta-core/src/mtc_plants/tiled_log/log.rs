use super::*;

impl MtcTiledIssuanceLog {
    pub fn new(
        ca_id: TrustAnchorId,
        track: MtcCaTrack,
        log_number: u16,
        log_dir: Option<PathBuf>,
    ) -> Result<Self, String> {
        if log_number == 0 {
            return Err("MTC_LOG_NUMBER_ZERO_FORBIDDEN".into());
        }
        if let Some(ref dir) = log_dir {
            fs::create_dir_all(dir).map_err(|e| format!("CREATE_LOG_DIR_FAILED: {e}"))?;
        }
        let out = Self {
            ca_id,
            track,
            log_number,
            frontier: MtcSingleLogFrontier::new(log_number),
            tail_hash_tiles: core::array::from_fn(|_| Vec::new()),
            tail_entries: Vec::new(),
            mem_hash_tiles: Default::default(),
            mem_entry_tiles: Default::default(),
            disk_cache: Arc::new(ShardedTileCache::default()),
            fsync_ops: Arc::new(AtomicU64::new(0)),
            max_not_after_unix: 0,
            latest_checkpoint: None,
            latest_checkpoint_verified_trust: None,
            checkpoint_bodies: Default::default(),
            landmarks_body: Default::default(),
            append_file: Default::default(),
            defer_wal_sync: false,
            deferred_wal_start_index: None,
            deferred_wal_max_na: 0,
            deferred_wal_entries: Vec::new(),
            recent_checkpoints: Vec::new(),
            landmarks: Arc::new(MtcLandmarkBundle::new(log_number)),
            log_dir,
            frontier_only: false,
        };
        if out.log_dir.is_some() {
            out.persist_checkpoint_and_compact_wal(0, false, true)?;
        }
        Ok(out)
    }

    /// Number of disk `fsync` calls executed on this log instance (`MT-04`).
    #[inline]
    pub fn fsync_count(&self) -> u64 {
        self.fsync_ops.load(AtomicOrdering::Relaxed)
    }

    /// Number of entry wires permanently resident outside the bounded LRU cache (`< 256` in disk mode; `MT-03`).
    #[inline]
    pub fn uncached_resident_entry_count(&self) -> usize {
        self.mem_entry_tiles.len() * MTC_TILE_WIDTH + self.tail_entries.len()
    }

    #[inline]
    pub fn is_frontier_only(&self) -> bool {
        self.frontier_only
    }

    /// Closes any cached `O_APPEND` WAL file descriptor (`R4`).
    #[inline]
    pub fn close_append_handle(&self) {
        self.append_file.close();
    }

    pub fn clear_disk_cache(&self) {
        self.disk_cache.clear();
    }

    /// Creates a lightweight `O(1)` (`~1.5 KiB`) frontier-only view of this log (`R2-MT-02`).
    pub fn to_frontier_only_clone(&self) -> Self {
        Self {
            ca_id: self.ca_id.clone(),
            track: self.track,
            log_number: self.log_number,
            frontier: self.frontier,
            tail_hash_tiles: core::array::from_fn(|_| Vec::new()),
            tail_entries: Vec::new(),
            mem_hash_tiles: Default::default(),
            mem_entry_tiles: Default::default(),
            disk_cache: Arc::new(ShardedTileCache::default()),
            fsync_ops: Arc::new(AtomicU64::new(0)),
            max_not_after_unix: self.max_not_after_unix,
            latest_checkpoint: None,
            latest_checkpoint_verified_trust: None,
            checkpoint_bodies: Default::default(),
            landmarks_body: Default::default(),
            append_file: Default::default(),
            defer_wal_sync: false,
            deferred_wal_start_index: None,
            deferred_wal_max_na: 0,
            deferred_wal_entries: Vec::new(),
            recent_checkpoints: Vec::new(),
            landmarks: Arc::new(MtcLandmarkBundle::new(self.log_number)),
            log_dir: None,
            frontier_only: true,
        }
    }

    /// Recovers an existing `MtcTiledIssuanceLog` generation from its on-disk `C2SP tlog-tiles` directory
    /// in **`O(log N + Δ_wal)`** (`MT-03`).
    pub fn open_from_dir(log_dir: PathBuf) -> Result<Self, String> {
        Self::open_from_dir_internal(log_dir, None)
    }

    /// Recovers and cross-verifies an on-disk generation against caller-pinned `(ca_id, track, log_number)` (`S04`).
    pub fn open_from_dir_verified(
        log_dir: PathBuf,
        expected_ca_id: &TrustAnchorId,
        expected_track: MtcCaTrack,
        expected_log_number: u16,
    ) -> Result<Self, String> {
        Self::open_from_dir_internal(
            log_dir,
            Some((expected_ca_id, expected_track, expected_log_number)),
        )
    }

    pub(super) fn open_from_dir_internal(
        log_dir: PathBuf,
        expected: Option<(&TrustAnchorId, MtcCaTrack, u16)>,
    ) -> Result<Self, String> {
        let meta_bytes = fs::read(log_dir.join("meta.cbor"))
            .map_err(|e| format!("READ_LOG_META_FAILED: {e}"))?;
        let meta: PersistedGenerationMeta =
            decode_checksummed_ctrl_cbor(&meta_bytes, "DECODE_LOG_META_FAILED")?;
        if !meta.track.allows_log_number(meta.log_number) {
            return Err("DISK_LOG_META_TRACK_LOG_NUMBER_MISMATCH".into());
        }
        if let Some((exp_ca, exp_track, exp_no)) = expected {
            if &meta.ca_id != exp_ca || meta.track != exp_track || meta.log_number != exp_no {
                return Err("DISK_LOG_META_IDENTITY_MISMATCH".into());
            }
        }
        if meta.tree_size > MTC_MAX_TREE_SIZE {
            return Err("DISK_LOG_META_TREE_SIZE_EXCEEDS_UINT48".into());
        }
        if meta.frontier_peaks.len() != 48 || meta.tail_hash_tiles.len() != 7 {
            return Err("DISK_LOG_META_MALFORMED_FRONTIER_OR_TAILS".into());
        }
        let mut peaks = [ByteArray::new([0u8; 32]); 48];
        for (i, p) in meta.frontier_peaks.into_iter().enumerate() {
            peaks[i] = p;
        }
        let mut tail_hash_tiles: [Vec<[u8; 32]>; 7] = core::array::from_fn(|_| Vec::new());
        for (lvl, raw_lvl) in meta.tail_hash_tiles.into_iter().enumerate() {
            let expected_rem = ((meta.tree_size >> (lvl * MTC_TILE_HEIGHT)) % (MTC_TILE_WIDTH as u64)) as usize;
            if raw_lvl.len() != expected_rem {
                return Err("DISK_LOG_META_TAIL_HASH_LEN_MISMATCH".into());
            }
            tail_hash_tiles[lvl] = raw_lvl.into_iter().map(|b| *b).collect();
        }
        let expected_entry_rem = (meta.tree_size % (MTC_TILE_WIDTH as u64)) as usize;
        if meta.tail_entries.len() != expected_entry_rem {
            return Err("DISK_LOG_META_TAIL_ENTRY_LEN_MISMATCH".into());
        }
        let mut tail_entries = Vec::with_capacity(expected_entry_rem);
        for raw_e in meta.tail_entries {
            let v = raw_e.into_vec();
            let entry = MtcLogEntry::decode(&v)?;
            if let MtcLogEntryPayload::TbsCertEntry(ref tbs) = entry.payload {
                if tbs.issuer_ca_id()? != meta.ca_id {
                    return Err("DISK_LOG_ENTRY_ISSUER_MISMATCH".into());
                }
            }
            tail_entries.push(v.into());
        }

        // Older checkpoints only save a mirror round trip for orders that were being finished, so
        // the latest one is all a restart needs.
        let recent_checkpoints = meta
            .latest_checkpoint
            .iter()
            .cloned()
            .map(Arc::new)
            .collect();
        let mut out = Self {
            ca_id: meta.ca_id,
            track: meta.track,
            log_number: meta.log_number,
            frontier: MtcSingleLogFrontier {
                log_number: meta.log_number,
                tree_size: meta.tree_size,
                peaks,
            },
            tail_hash_tiles,
            tail_entries,
            mem_hash_tiles: Default::default(),
            mem_entry_tiles: Default::default(),
            disk_cache: Arc::new(ShardedTileCache::default()),
            fsync_ops: Arc::new(AtomicU64::new(0)),
            max_not_after_unix: meta.max_not_after_unix,
            latest_checkpoint: meta.latest_checkpoint,
            latest_checkpoint_verified_trust: None,
            checkpoint_bodies: Default::default(),
            landmarks_body: Default::default(),
            append_file: Default::default(),
            defer_wal_sync: false,
            deferred_wal_start_index: None,
            deferred_wal_max_na: 0,
            deferred_wal_entries: Vec::new(),
            recent_checkpoints,
            landmarks: Arc::new(meta.landmarks),
            log_dir: Some(log_dir.clone()),
            frontier_only: false,
        };

        // Replay any uncompacted group-commit frames from `append.wal`, truncating and syncing
        // any torn trailing bytes before accepting subsequent appends (`M06`):
        let wal_path = log_dir.join("append.wal");
        if wal_path.exists() {
            use std::io::Read;
            let file =
                fs::File::open(&wal_path).map_err(|e| format!("READ_APPEND_WAL_FAILED: {e}"))?;
            let len = file.metadata().map_err(|e| e.to_string())?.len();
            let mut reader = std::io::BufReader::new(file);
            let mut valid_pos = 0u64;
            let mut frame = Vec::new();
            while len - valid_pos >= 40 {
                frame.resize(40, 0);
                reader.read_exact(&mut frame).map_err(|e| e.to_string())?;
                let size = u32::from_be_bytes(frame[4..8].try_into().unwrap()) as usize;
                if frame[..4] != WAL_FRAME_MAGIC {
                    return Err("CORRUPT_MTC_APPEND_WAL_MAGIC".into());
                }
                if size as u64 > len - valid_pos - 40 {
                    break;
                }
                frame.resize(40 + size, 0);
                reader
                    .read_exact(&mut frame[40..])
                    .map_err(|e| e.to_string())?;
                valid_pos += out.replay_wal_bytes(&frame)? as u64;
            }
            if valid_pos < len {
                let f = OpenOptions::new()
                    .write(true)
                    .open(&wal_path)
                    .map_err(|e| format!("TRUNCATE_TORN_MTC_WAL_OPEN_FAILED: {e}"))?;
                f.set_len(valid_pos)
                    .map_err(|e| format!("TRUNCATE_TORN_MTC_WAL_LEN_FAILED: {e}"))?;
                f.sync_all()
                    .map_err(|e| format!("TRUNCATE_TORN_MTC_WAL_SYNC_FAILED: {e}"))?;
                out.fsync_ops.fetch_add(1, AtomicOrdering::Relaxed);
            }
        }

        // Cross-check frontier peaks against persisted sealed hash tiles in `O(log N)`:
        let n = out.tree_size();
        if n > 0 {
            let tile_root = out.subtree_hash(0, n)?;
            if !ct_eq_bytes(&tile_root, &out.root_hash()) {
                return Err("DISK_LOG_FRONTIER_TILE_ROOT_MISMATCH".into());
            }
        }
        out.validate_landmarks_and_checkpoint_integrity()?;
        Ok(out)
    }

    fn replay_wal_bytes(&mut self, raw: &[u8]) -> Result<usize, String> {
        let mut pos = 0usize;
        while pos < raw.len() {
            if pos + 40 > raw.len() {
                // Torn trailing header from abrupt power loss before `fsync`: stop cleanly at last durable frame.
                break;
            }
            if raw[pos..pos + 4] != WAL_FRAME_MAGIC {
                return Err("CORRUPT_MTC_APPEND_WAL_MAGIC".into());
            }
            let frame_len =
                u32::from_be_bytes(raw[pos + 4..pos + 8].try_into().unwrap()) as usize;
            let expected_digest = &raw[pos + 8..pos + 40];
            if pos + 40 + frame_len > raw.len() {
                // Torn trailing payload before `fsync`: ignore uncommitted tail.
                break;
            }
            let payload = &raw[pos + 40..pos + 40 + frame_len];
            let actual_digest: [u8; 32] = Sha256::digest(payload).into();
            if !ct_eq_bytes(&actual_digest, expected_digest) {
                return Err("CORRUPT_MTC_APPEND_WAL_CHECKSUM".into());
            }
            pos += 40 + frame_len;

            let frame: WalAppendFrame = cbor2::from_slice(payload)
                .map_err(|e| format!("DECODE_MTC_APPEND_WAL_FRAME: {e}"))?;
            if frame.start_index < self.tree_size() {
                continue;
            }
            if frame.start_index != self.tree_size() {
                return Err("MTC_APPEND_WAL_GAP_DETECTED".into());
            }
            let mut wires = Vec::with_capacity(frame.entries.len());
            let mut leaves = Vec::with_capacity(frame.entries.len());
            let mut batch_max_na = self.max_not_after_unix.max(frame.batch_max_na);
            for b in frame.entries {
                let v = b.into_vec();
                let entry = MtcLogEntry::decode(&v)?;
                if let MtcLogEntryPayload::TbsCertEntry(ref tbs) = entry.payload {
                    if tbs.issuer_ca_id()? != self.ca_id {
                        return Err("WAL_LOG_ENTRY_ISSUER_MISMATCH".into());
                    }
                    let (_, na) = tbs.validity_unix()?;
                    batch_max_na = batch_max_na.max(na);
                }
                leaves.push(mtc_leaf_hash(&v));
                wires.push(v);
            }
            let _ = self.ingest_validated_batch_in_memory(&wires, &leaves, batch_max_na, true)?;
        }
        Ok(pos)
    }

    /// Validates that persisted `landmarks` and `latest_checkpoint` match this log's Merkle tiles (`M05`, `S04`).
    pub fn validate_landmarks_and_checkpoint_integrity(&self) -> Result<(), String> {
        let cur_n = self.tree_size();
        if self.landmarks.log_number != self.log_number || self.landmarks.records.is_empty() {
            return Err("CORRUPT_LANDMARK_BUNDLE_HEADER".into());
        }
        if self.landmarks.records[0] != MtcLandmarkRecord::landmark_zero() {
            return Err("CORRUPT_LANDMARK_ZERO_ANCHOR".into());
        }
        for (idx, rec) in self.landmarks.records.iter().enumerate().skip(1) {
            let prev = &self.landmarks.records[idx - 1];
            if rec.landmark_number != idx as u64
                || rec.tree_size <= prev.tree_size
                || rec.tree_size > cur_n
                || rec.expiry_unix < prev.expiry_unix
            {
                return Err("CORRUPT_LANDMARK_SEQUENCE_MONOTONICITY".into());
            }
            for sub in [rec.left_subtree, rec.right_subtree] {
                if sub.start < sub.end {
                    let expected = self.subtree_hash(sub.start, sub.end)?;
                    if !ct_eq_bytes(&expected, &*sub.subtree_hash) {
                        return Err("CORRUPT_LANDMARK_SUBTREE_HASH_MISMATCH".into());
                    }
                } else if sub.start != sub.end || *sub.subtree_hash != EMPTY_TREE_SHA256 {
                    return Err("CORRUPT_EMPTY_LANDMARK_SUBTREE".into());
                }
            }
        }
        if let Some(ref cp) = self.latest_checkpoint {
            if cp.ca_id != self.ca_id || cp.log_number != self.log_number || cp.tree_size > cur_n {
                return Err("CORRUPT_CHECKPOINT_METADATA_BOUNDS".into());
            }
            let expected_root = if cp.tree_size == cur_n {
                self.root_hash()
            } else {
                self.subtree_hash_internal(0, cp.tree_size)?
            };
            if !ct_eq_bytes(&*cp.root_hash, &expected_root) {
                return Err("CORRUPT_CHECKPOINT_ROOT_HASH_MISMATCH".into());
            }
            cp.validate_covering_ranges()?;
            for sub in [cp.left_covering, cp.right_covering] {
                if sub.start < sub.end {
                    let expected = self.subtree_hash(sub.start, sub.end)?;
                    if !ct_eq_bytes(&expected, &*sub.subtree_hash) {
                        return Err("CORRUPT_CHECKPOINT_COVERING_SUBTREE_MISMATCH".into());
                    }
                } else if *sub.subtree_hash != EMPTY_TREE_SHA256 {
                    return Err("CORRUPT_EMPTY_CHECKPOINT_COVERING_SUBTREE".into());
                }
            }
        }
        Ok(())
    }

    #[inline]
    pub fn tree_size(&self) -> u64 {
        self.frontier.tree_size
    }

    /// Exports the compact `O(1)` `Copy` binary-carry RFC 9162 peak frontier of this log (`48 * 32 B`).
    #[inline]
    pub fn frontier(&self) -> MtcSingleLogFrontier {
        self.frontier
    }

    /// Truncates an in-memory or disk-backed log back to `target_size` leaves and restores exact
    /// `max_not_after_unix` / `latest_checkpoint` metadata (`S03`, `MT-02`).
    pub fn truncate_to_size(&mut self, target_size: u64) -> Result<(), String> {
        let cur = self.tree_size();
        if target_size > cur {
            return Err(format!(
                "MTC_TRUNCATE_OUT_OF_RANGE: target {target_size} > current {cur}"
            ));
        }
        if target_size == cur {
            return Ok(());
        }
        if self.landmarks.latest_tree_size() > target_size {
            return Err("MTC_TRUNCATE_PAST_PUBLISHED_LANDMARK_FORBIDDEN".into());
        }
        self.abort_deferred_wal_sync();
        self.close_append_handle();
        // Rebuild one tile at a time before touching the live log or files.
        let mut rebuilt = Self::new(self.ca_id.clone(), self.track, self.log_number, None)?;
        rebuilt.log_dir = self.log_dir.clone();
        for idx in 0..target_size.div_ceil(MTC_TILE_WIDTH as u64) {
            let n = (target_size - idx * MTC_TILE_WIDTH as u64).min(MTC_TILE_WIDTH as u64) as usize;
            let raw = self.read_entry_bundle(idx, (n < MTC_TILE_WIDTH).then_some(n as u16))?;
            let mut wires = Vec::with_capacity(n);
            decode_entry_bundle_unchecked(&raw, n, &mut wires)?;
            let mut leaves = Vec::with_capacity(n);
            let mut max_na = 0;
            for wire in &wires {
                if let MtcLogEntryPayload::TbsCertEntry(tbs) = MtcLogEntry::decode(wire)?.payload {
                    max_na = max_na.max(tbs.validity_unix()?.1);
                }
                leaves.push(mtc_leaf_hash(wire));
            }
            rebuilt.ingest_validated_batch_in_memory(&wires, &leaves, max_na, false)?;
        }
        if let Some(ref dir) = self.log_dir {
            let old_entry_bundles = cur / (MTC_TILE_WIDTH as u64);
            let new_entry_bundles = target_size / (MTC_TILE_WIDTH as u64);
            for b_idx in new_entry_bundles..old_entry_bundles {
                let _ = fs::remove_file(dir.join(format_c2sp_entry_bundle_path(b_idx, None)));
            }
            for lvl in 0..7u8 {
                let shift = ((lvl as usize) + 1) * MTC_TILE_HEIGHT;
                let old_tiles = if shift < 64 { cur >> shift } else { 0 };
                let new_tiles = if shift < 64 { target_size >> shift } else { 0 };
                for t_idx in new_tiles..old_tiles {
                    let _ = fs::remove_file(dir.join(format_c2sp_hash_tile_path(lvl, t_idx, None)));
                }
            }
            self.disk_cache.clear();
        }
        self.disk_cache = Default::default();
        self.frontier = rebuilt.frontier;
        self.tail_entries = rebuilt.tail_entries;
        self.tail_hash_tiles = rebuilt.tail_hash_tiles;
        self.mem_hash_tiles = rebuilt.mem_hash_tiles;
        self.mem_entry_tiles = rebuilt.mem_entry_tiles;
        self.max_not_after_unix = rebuilt.max_not_after_unix;
        if self
            .latest_checkpoint
            .as_ref()
            .is_some_and(|cp| cp.tree_size > target_size)
        {
            self.latest_checkpoint = None;
            self.checkpoint_bodies = Default::default();
        }
        self.recent_checkpoints.retain(|cp| cp.tree_size <= target_size);
        self.persist_checkpoint_and_truncate_wal(0, false, true, true)
    }

    pub(super) fn collect_all_entry_wires_up_to(&self, limit: u64) -> Result<Vec<Vec<u8>>, String> {
        let n = limit as usize;
        let full = n / MTC_TILE_WIDTH;
        let rem = n % MTC_TILE_WIDTH;
        let mut out = Vec::with_capacity(n);
        for b_idx in 0..full as u64 {
            let raw = self.read_entry_bundle(b_idx, None)?;
            decode_entry_bundle_unchecked(&raw, MTC_TILE_WIDTH, &mut out)?;
        }
        if rem > 0 {
            let raw = self.read_entry_bundle(full as u64, Some(rem as u16))?;
            decode_entry_bundle_unchecked(&raw, rem, &mut out)?;
        }
        Ok(out)
    }

    /// `O(1)` root hash evaluation from the incremental 48-peak binary-carry frontier.
    #[inline]
    pub fn root_hash(&self) -> [u8; 32] {
        self.frontier.root_hash()
    }

    /// Pre-validates an append batch without mutating in-memory or on-disk log state (`S08`).
    pub fn validate_append_batch(&self, entries: &[MtcLogEntry]) -> Result<(), String> {
        let _ = self.prepare_append_batch(entries)?;
        Ok(())
    }

    pub(super) fn prepare_append_batch(&self, entries: &[MtcLogEntry]) -> Result<PreparedAppendBatch, String> {
        use rayon::prelude::*;
        let start_index = self.tree_size();
        if entries.is_empty() {
            return Ok((
                start_index,
                Vec::new(),
                Vec::new(),
                self.max_not_after_unix,
                Vec::new(),
            ));
        }
        let new_size = start_index
            .checked_add(entries.len() as u64)
            .ok_or("MTC_TREE_SIZE_U64_OVERFLOW")?;
        if new_size > MTC_MAX_TREE_SIZE {
            return Err("MTC_LOG_EXCEEDS_UINT48_CAPACITY".into());
        }
        // `P5`: Rayon parallel validation, serialization & SHA-256 leaf hashing for batches >= 16.
        if entries.len() >= 16 {
            let expected_ca = &self.ca_id;
            let expected_ca_dn = expected_ca.to_pkix_dn_der();
            let track = self.track;
            let log_no = self.log_number;
            let per_entry: Result<Vec<(Vec<u8>, [u8; 32], u64, u64)>, String> = entries
                .par_iter()
                .enumerate()
                .map(|(off, entry)| {
                    let mut entry_na = 0u64;
                    if let MtcLogEntryPayload::TbsCertEntry(ref tbs) = entry.payload {
                        if tbs.issuer_tlv.as_slice() != expected_ca_dn.as_slice()
                            && &tbs.issuer_ca_id()? != expected_ca
                        {
                            return Err("LOG_ENTRY_ISSUER_DOES_NOT_MATCH_CA_ID".into());
                        }
                        entry_na = tbs.validate_and_get_expiry(track)?;
                    }
                    let wire = entry.encode()?;
                    let leaf_h = mtc_leaf_hash(&wire);
                    let serial = encode_mtc_serial(log_no, start_index + (off as u64))?;
                    Ok((wire, leaf_h, entry_na, serial))
                })
                .collect();
            let items = per_entry?;
            let mut batch_wires = Vec::with_capacity(items.len());
            let mut batch_leaves = Vec::with_capacity(items.len());
            let mut serials = Vec::with_capacity(items.len());
            let mut batch_max_na = self.max_not_after_unix;
            for (w, h, na, s) in items {
                batch_wires.push(w);
                batch_leaves.push(h);
                batch_max_na = batch_max_na.max(na);
                serials.push(s);
            }
            return Ok((
                start_index,
                batch_wires,
                batch_leaves,
                batch_max_na,
                serials,
            ));
        }

        let mut batch_wires = Vec::with_capacity(entries.len());
        let mut batch_leaves = Vec::with_capacity(entries.len());
        let mut batch_max_na = self.max_not_after_unix;
        let mut serials = Vec::with_capacity(entries.len());
        let mut validated_issuer = None;
        for (off, entry) in entries.iter().enumerate() {
            if let MtcLogEntryPayload::TbsCertEntry(ref tbs) = entry.payload {
                // Reuse the issuer check only for byte-identical DER in this batch.
                let issuer = tbs.issuer_tlv.as_slice();
                if validated_issuer != Some(issuer) {
                    if tbs.issuer_ca_id()? != self.ca_id {
                        return Err("LOG_ENTRY_ISSUER_DOES_NOT_MATCH_CA_ID".into());
                    }
                    validated_issuer = Some(issuer);
                }
                batch_max_na = batch_max_na.max(tbs.validate_and_get_expiry(self.track)?);
            }
            let wire = entry.encode()?;
            batch_leaves.push(mtc_leaf_hash(&wire));
            batch_wires.push(wire);
            serials.push(encode_mtc_serial(
                self.log_number,
                start_index + (off as u64),
            )?);
        }
        Ok((
            start_index,
            batch_wires,
            batch_leaves,
            batch_max_na,
            serials,
        ))
    }

    #[allow(clippy::type_complexity)]
    pub(super) fn ingest_validated_batch_in_memory(
        &mut self,
        batch_wires: &[Vec<u8>],
        batch_leaves: &[[u8; 32]],
        batch_max_na: u64,
        ensure_sealed_on_disk: bool,
    ) -> Result<
        (
            Vec<(u8, u64, Arc<[[u8; 32]; MTC_TILE_WIDTH]>)>,
            Vec<(u64, Arc<Vec<u8>>)>,
        ),
        String,
    > {
        if self.frontier_only {
            for leaf in batch_leaves {
                self.frontier.append_leaf_hash(*leaf)?;
            }
            self.max_not_after_unix = self.max_not_after_unix.max(batch_max_na);
            return Ok((Vec::new(), Vec::new()));
        }
        let is_disk = self.log_dir.is_some();
        let mut newly_sealed_hashes = Vec::new();
        let mut newly_sealed_entries = Vec::new();

        for (wire, &leaf_h) in batch_wires.iter().zip(batch_leaves.iter()) {
            let prev_size = self.frontier.tree_size;
            let _ = self.frontier.append_leaf_hash(leaf_h)?;

            self.tail_entries.push(Arc::from(wire.as_slice()));
            if self.tail_entries.len() == MTC_TILE_WIDTH {
                let b_idx = prev_size / (MTC_TILE_WIDTH as u64);
                let encoded = Arc::new(encode_entry_bundle_slice(&self.tail_entries));
                self.tail_entries.clear();
                if is_disk {
                    newly_sealed_entries.push((b_idx, encoded));
                } else {
                    Arc::make_mut(&mut self.mem_entry_tiles).push(encoded);
                }
            }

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
                if is_disk {
                    newly_sealed_hashes.push((lvl as u8, t_idx, arc_tile));
                } else {
                    Arc::make_mut(&mut self.mem_hash_tiles[lvl]).push(arc_tile);
                }
                if lvl + 1 < 7 {
                    self.tail_hash_tiles[lvl + 1].push(parent_h);
                    lvl += 1;
                } else {
                    break;
                }
            }
        }
        self.max_not_after_unix = self.max_not_after_unix.max(batch_max_na);

        if ensure_sealed_on_disk {
            self.write_sealed_tiles(&newly_sealed_hashes, &newly_sealed_entries, true)?;
        }
        Ok((newly_sealed_hashes, newly_sealed_entries))
    }

    /// Durably writes newly sealed tiles and drops the partial tiles they replace. WAL replay sets
    /// `keep_identical`, because most of the tiles it seals again are already on disk.
    fn write_sealed_tiles(
        &self,
        hashes: &[(u8, u64, Arc<[[u8; 32]; MTC_TILE_WIDTH]>)],
        entries: &[(u64, Arc<Vec<u8>>)],
        keep_identical: bool,
    ) -> Result<(), String> {
        let Some(ref dir) = self.log_dir else {
            return Ok(());
        };
        let mut written = Vec::new();
        let mut write = |rel: &str, bytes: &[u8]| -> Result<(), String> {
            let path = dir.join(rel);
            // A file of the same name may be left over from entries that were rolled back.
            if !keep_identical || !fs::read(&path).is_ok_and(|old| old == bytes) {
                write_immutable_tile_no_dir_sync(&path, bytes, &self.fsync_ops)?;
                written.push(path);
            }
            cleanup_sealed_partial_dir(dir, rel);
            Ok(())
        };
        for (lvl, idx, tile) in hashes {
            write(&format_c2sp_hash_tile_path(*lvl, *idx, None), tile.as_flattened())?;
            self.disk_cache.insert_hash_tile(*lvl, *idx, Arc::clone(tile));
        }
        for (idx, bundle) in entries {
            write(&format_c2sp_entry_bundle_path(*idx, None), bundle)?;
            self.disk_cache.insert_entry_tile(*idx, Arc::clone(bundle));
        }
        sync_tile_dirs(dir, &written, &self.fsync_ops)
    }

    /// Captures an `O(1)` in-memory / WAL undo snapshot of this log generation (`R2-MT-01`),
    /// supporting both `frontier_only` validator logs and full tiled logs without reading entry tiles.
    pub fn capture_undo(&self) -> MtcSingleLogUndo {
        self.capture_undo_for_append(false)
    }

    pub(super) fn capture_undo_for_append(&self, journaled: bool) -> MtcSingleLogUndo {
        let saved_wal_len = if journaled {
            None
        } else if let Some(ref dir) = self.log_dir {
            let wal_path = dir.join("append.wal");
            Some(fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0))
        } else {
            None
        };
        MtcSingleLogUndo {
            log_number: self.log_number,
            prev_frontier: self.frontier,
            prev_tail_hash_tiles: self.tail_hash_tiles.clone(),
            prev_tail_entries: self.tail_entries.clone(),
            prev_mem_hash_lens: core::array::from_fn(|i| self.mem_hash_tiles[i].len()),
            prev_mem_entry_len: self.mem_entry_tiles.len(),
            prev_max_not_after_unix: self.max_not_after_unix,
            prev_wal_len: saved_wal_len,
        }
    }

    pub(super) fn apply_prepared_append(
        &mut self,
        start_index: u64,
        batch_wires: Vec<Vec<u8>>,
        batch_leaves: Vec<[u8; 32]>,
        batch_max_na: u64,
        journaled: bool,
    ) -> Result<Option<MtcSingleLogUndo>, String> {
        if batch_wires.is_empty() {
            return Ok(None);
        }
        let undo = self.capture_undo_for_append(journaled);

        let res = (|| -> Result<(), String> {
            let (sealed_h, sealed_e) = self.ingest_validated_batch_in_memory(
                &batch_wires,
                &batch_leaves,
                batch_max_na,
                false,
            )?;
            if self.log_dir.is_some() {
                self.write_sealed_tiles(&sealed_h, &sealed_e, false)?;
                // The node already journals these exact entries in the pre-QMDB
                // barrier. Standalone callers still require the local WAL.
                if journaled {
                    return Ok(());
                }
                if self.defer_wal_sync {
                    if self.deferred_wal_start_index.is_none() {
                        self.deferred_wal_start_index = Some(start_index);
                    }
                    self.deferred_wal_max_na = self.deferred_wal_max_na.max(batch_max_na);
                    self.deferred_wal_entries.extend(batch_wires);
                    return Ok(());
                }
                self.write_and_fsync_wal_frame(start_index, batch_max_na, batch_wires)?;
            }
            Ok(())
        })();

        if let Err(e) = res {
            // Roll back both in-memory state and any newly written disk tiles / partial WAL (`S02`, `M07`):
            let _ = self.rollback_undo(undo);
            return Err(e);
        }
        Ok(Some(undo))
    }

    /// Reverts an append batch in **`O(Δ)`** time without re-reading `0..target_size` (`R2-MT-01`, `M07`).
    pub fn rollback_undo(&mut self, undo: MtcSingleLogUndo) -> Result<(), String> {
        if undo.log_number != self.log_number {
            return Err(format!(
                "MTC_UNDO_LOG_NUMBER_MISMATCH: expected {}, got {}",
                self.log_number, undo.log_number
            ));
        }
        let target_size = undo.prev_frontier.tree_size;
        let cur_size = self.tree_size();
        if target_size > cur_size {
            return Err(format!(
                "MTC_UNDO_OUT_OF_RANGE: target {target_size} > current {cur_size}"
            ));
        }
        if self.landmarks.latest_tree_size() > target_size {
            return Err("MTC_ROLLBACK_PAST_PUBLISHED_LANDMARK_FORBIDDEN".into());
        }
        self.abort_deferred_wal_sync();
        if let Some(ref dir) = self.log_dir {
            let old_entry_bundles = cur_size / (MTC_TILE_WIDTH as u64);
            let new_entry_bundles = target_size / (MTC_TILE_WIDTH as u64);
            for b_idx in new_entry_bundles..old_entry_bundles {
                let _ = fs::remove_file(dir.join(format_c2sp_entry_bundle_path(b_idx, None)));
                self.disk_cache.evict_entry_tile(b_idx);
            }
            for lvl in 0..7u8 {
                let shift = ((lvl as usize) + 1) * MTC_TILE_HEIGHT;
                let old_tiles = if shift < 64 { cur_size >> shift } else { 0 };
                let new_tiles = if shift < 64 { target_size >> shift } else { 0 };
                for t_idx in new_tiles..old_tiles {
                    let _ = fs::remove_file(dir.join(format_c2sp_hash_tile_path(lvl, t_idx, None)));
                    self.disk_cache.evict_hash_tile(lvl, t_idx);
                }
            }
            if let Some(prev_wal_len) = undo.prev_wal_len {
                self.close_append_handle();
                let wal_path = dir.join("append.wal");
                if wal_path.exists() {
                    let f = OpenOptions::new()
                        .write(true)
                        .open(&wal_path)
                        .map_err(|e| format!("ROLLBACK_OPEN_MTC_WAL_FAILED: {e}"))?;
                    f.set_len(prev_wal_len)
                        .map_err(|e| format!("ROLLBACK_TRUNCATE_MTC_WAL_FAILED: {e}"))?;
                    f.sync_all()
                        .map_err(|e| format!("ROLLBACK_SYNC_MTC_WAL_FAILED: {e}"))?;
                    self.fsync_ops.fetch_add(1, AtomicOrdering::Relaxed);
                }
            }
        }
        if target_size / 256 != cur_size / 256 {
            self.disk_cache = Default::default();
        }
        self.frontier = undo.prev_frontier;
        self.tail_hash_tiles = undo.prev_tail_hash_tiles;
        self.tail_entries = undo.prev_tail_entries;
        for (i, &len) in undo.prev_mem_hash_lens.iter().enumerate() {
            if self.mem_hash_tiles[i].len() > len {
                Arc::make_mut(&mut self.mem_hash_tiles[i]).truncate(len);
            }
        }
        if self.mem_entry_tiles.len() > undo.prev_mem_entry_len {
            Arc::make_mut(&mut self.mem_entry_tiles).truncate(undo.prev_mem_entry_len);
        }
        self.max_not_after_unix = undo.prev_max_not_after_unix;
        if self
            .latest_checkpoint
            .as_ref()
            .is_some_and(|cp| cp.tree_size > target_size)
        {
            self.latest_checkpoint = None;
            self.checkpoint_bodies = Default::default();
        }
        self.recent_checkpoints.retain(|cp| cp.tree_size <= target_size);
        Ok(())
    }

    fn write_and_fsync_wal_frame(
        &self,
        start_index: u64,
        batch_max_na: u64,
        batch_wires: Vec<Vec<u8>>,
    ) -> Result<(), String> {
        let Some(ref dir) = self.log_dir else {
            return Ok(());
        };
        let frame = WalAppendFrame {
            start_index,
            batch_max_na,
            entries: batch_wires.into_iter().map(ByteBuf::from).collect(),
        };
        let payload = cbor2::to_canonical_vec(&frame)
            .map_err(|e| format!("ENCODE_MTC_WAL_FRAME: {e}"))?;
        let len_u32 = u32::try_from(payload.len()).map_err(|_| "MTC_WAL_FRAME_TOO_LARGE")?;
        let digest: [u8; 32] = Sha256::digest(&payload).into();
        let mut record = Vec::with_capacity(40 + payload.len());
        record.extend_from_slice(&WAL_FRAME_MAGIC);
        record.extend_from_slice(&len_u32.to_be_bytes());
        record.extend_from_slice(&digest);
        record.extend_from_slice(&payload);

        let wal_path = dir.join("append.wal");
        let mut handle = self.append_file.lock();
        if handle.is_none() {
            *handle = Some(
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&wal_path)
                    .map_err(|e| format!("OPEN_MTC_WAL_FAILED: {e}"))?,
            );
        }
        let f = handle.as_mut().unwrap();
        f.write_all(&record)
            .map_err(|e| format!("WRITE_MTC_WAL_FAILED: {e}"))?;
        f.sync_data()
            .map_err(|e| format!("FSYNC_MTC_WAL_FAILED: {e}"))?;
        self.fsync_ops.fetch_add(1, AtomicOrdering::Relaxed);
        Ok(())
    }

    pub(super) fn begin_deferred_wal_sync(&mut self) {
        self.defer_wal_sync = true;
        self.deferred_wal_start_index = None;
        self.deferred_wal_max_na = 0;
        self.deferred_wal_entries.clear();
    }

    pub(super) fn flush_deferred_wal_sync(&mut self) -> Result<bool, String> {
        self.defer_wal_sync = false;
        let entries = std::mem::take(&mut self.deferred_wal_entries);
        let max_na = self.deferred_wal_max_na;
        self.deferred_wal_max_na = 0;
        let Some(start_idx) = self.deferred_wal_start_index.take() else {
            return Ok(false);
        };
        if entries.is_empty() {
            return Ok(false);
        }
        self.write_and_fsync_wal_frame(start_idx, max_na, entries)?;
        Ok(true)
    }

    pub(super) fn abort_deferred_wal_sync(&mut self) {
        self.defer_wal_sync = false;
        self.deferred_wal_start_index = None;
        self.deferred_wal_max_na = 0;
        self.deferred_wal_entries.clear();
    }

    /// Appends a single pre-validated `MTCLogEntry` wire payload without double-decoding or
    /// re-encoding (`P5`: used by `SystemOp::AppendMtcLogEntry` after `apply_system_op` validation).
    pub fn append_prevalidated_wire_reversible(
        &mut self,
        entry_wire: &[u8],
        entry_not_after_unix: u64,
    ) -> Result<(u64, u64, Option<MtcSingleLogUndo>), String> {
        let start_index = self.tree_size();
        let new_size = start_index
            .checked_add(1)
            .ok_or("MTC_TREE_SIZE_U64_OVERFLOW")?;
        if new_size > MTC_MAX_TREE_SIZE {
            return Err("MTC_LOG_EXCEEDS_UINT48_CAPACITY".into());
        }
        let serial = encode_mtc_serial(self.log_number, start_index)?;
        let leaf_h = mtc_leaf_hash(entry_wire);
        let batch_max_na = self.max_not_after_unix.max(entry_not_after_unix);
        let undo = self.apply_prepared_append(
            start_index,
            vec![entry_wire.to_vec()],
            vec![leaf_h],
            batch_max_na,
            false,
        )?;
        Ok((start_index, serial, undo))
    }

    /// Appends a batch of `MtcLogEntry` records atomically, returning `(first_index, serial_numbers)`.
    pub fn append_entries(&mut self, entries: &[MtcLogEntry]) -> Result<(u64, Vec<u64>), String> {
        let (first_index, serials, _undo) = self.append_entries_reversible(entries)?;
        Ok((first_index, serials))
    }

    /// Appends a batch of `MtcLogEntry` records atomically and returns an `O(Δ)` [`MtcSingleLogUndo`]
    /// handle (`R2-MT-01`).
    pub fn append_entries_reversible(
        &mut self,
        entries: &[MtcLogEntry],
    ) -> Result<(u64, Vec<u64>, Option<MtcSingleLogUndo>), String> {
        if entries.is_empty() {
            return Ok((self.tree_size(), Vec::new(), None));
        }
        let (start_index, batch_wires, batch_leaves, batch_max_na, serials) =
            self.prepare_append_batch(entries)?;
        let undo = self.apply_prepared_append(
            start_index,
            batch_wires,
            batch_leaves,
            batch_max_na,
            false,
        )?;
        Ok((start_index, serials, undo))
    }

    fn expected_sealed_tile_parent_hash(
        &self,
        lvl: u8,
        tile_index: u64,
    ) -> Result<[u8; 32], String> {
        let lvl_usize = lvl as usize;
        let parent_lvl = lvl_usize + 1;
        if parent_lvl >= 7 {
            return Err("SEALED_HASH_TILE_LEVEL_OUT_OF_RANGE".into());
        }
        let sealed_at_lvl =
            (self.tree_size() >> (lvl_usize * MTC_TILE_HEIGHT)) / (MTC_TILE_WIDTH as u64);
        if tile_index >= sealed_at_lvl {
            return Err("SEALED_HASH_TILE_OUT_OF_BOUNDS".into());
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
                .ok_or_else(|| "SEALED_HASH_TILE_PARENT_TAIL_OUT_OF_BOUNDS".into())
        }
    }

    fn load_sealed_hash_tile(
        &self,
        lvl: u8,
        tile_index: u64,
    ) -> Result<Arc<[[u8; 32]; MTC_TILE_WIDTH]>, String> {
        if self.log_dir.is_none() {
            return self.mem_hash_tiles[lvl as usize]
                .get(tile_index as usize)
                .cloned()
                .ok_or_else(|| "MEM_HASH_TILE_OUT_OF_BOUNDS".to_string());
        }
        if let Some(hit) = self.disk_cache.get_hash_tile(lvl, tile_index) {
            return Ok(hit);
        }
        let expected_parent = self.expected_sealed_tile_parent_hash(lvl, tile_index)?;
        let dir = self.log_dir.as_ref().unwrap();
        let rel = format_c2sp_hash_tile_path(lvl, tile_index, None);
        let raw = fs::read(dir.join(rel)).map_err(|e| format!("READ_SEALED_HASH_TILE: {e}"))?;
        if raw.len() != MTC_FULL_TILE_BYTES {
            return Err("CORRUPT_SEALED_HASH_TILE_SIZE".into());
        }
        let mut arr = [[0u8; 32]; MTC_TILE_WIDTH];
        for (i, slot) in arr.iter_mut().enumerate() {
            slot.copy_from_slice(&raw[i * 32..(i + 1) * 32]);
        }
        let folded = fold_power_of_two_hashes(&arr);
        if !ct_eq_bytes(&folded, &expected_parent) {
            return Err(format!(
                "CORRUPT_SEALED_HASH_TILE_PARENT_MISMATCH: level={lvl} index={tile_index}"
            ));
        }
        let arc = Arc::new(arr);
        self.disk_cache
            .insert_hash_tile(lvl, tile_index, Arc::clone(&arc));
        Ok(arc)
    }

    fn load_sealed_entry_tile(&self, tile_index: u64) -> Result<Arc<Vec<u8>>, String> {
        if self.log_dir.is_none() {
            return self
                .mem_entry_tiles
                .get(tile_index as usize)
                .cloned()
                .ok_or_else(|| "MEM_ENTRY_BUNDLE_OUT_OF_BOUNDS".to_string());
        }
        if let Some(hit) = self.disk_cache.get_entry_tile(tile_index) {
            return Ok(hit);
        }
        let expected_leaves = self.load_sealed_hash_tile(0, tile_index)?;
        let dir = self.log_dir.as_ref().unwrap();
        let rel = format_c2sp_entry_bundle_path(tile_index, None);
        let raw =
            fs::read(dir.join(rel)).map_err(|e| format!("READ_SEALED_ENTRY_BUNDLE: {e}"))?;
        verify_sealed_entry_bundle_against_leaves(&raw, &expected_leaves)?;
        let arc = Arc::new(raw);
        self.disk_cache
            .insert_entry_tile(tile_index, Arc::clone(&arc));
        Ok(arc)
    }

    /// Evaluates any power-of-two aligned node `(h, node_idx)` (`size = 1 << h`, `start = node_idx << h`)
    /// from a single height-8 tile at level `L = h / 8`.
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
                .ok_or("TAIL_HASH_SLICE_OUT_OF_BOUNDS")?;
            Ok(fold_power_of_two_hashes(slice))
        } else {
            Err("SUBTREE_TILE_OUT_OF_BOUNDS".into())
        }
    }

    /// Computes `MTH(D[start:end])` for any valid aligned subtree `[start, end)` in **`O(log(end - start))`**.
    pub fn subtree_hash(&self, start: u64, end: u64) -> Result<[u8; 32], String> {
        let n = self.tree_size();
        if !is_valid_subtree_in_tree(start, end, n) {
            return Err(format!("INVALID_SUBTREE_QUERY: [{start}, {end}) in n={n}"));
        }
        if start == 0 && end == n {
            return Ok(self.root_hash());
        }
        self.subtree_hash_internal(start, end)
    }

    fn subtree_hash_internal(&self, start: u64, end: u64) -> Result<[u8; 32], String> {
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
        let right = self.subtree_hash_internal(start + k, end)?;
        Ok(mtc_node_hash(&left, &right))
    }

    /// Constructs the concatenated 32-byte-hash subtree inclusion proof for `index` in `[start, end)`
    /// in **`O(log(end - start))`**.
    pub fn build_inclusion_proof(
        &self,
        start: u64,
        end: u64,
        index: u64,
    ) -> Result<Vec<u8>, String> {
        let n = self.tree_size();
        if !is_valid_subtree_in_tree(start, end, n) {
            return Err(format!("INVALID_SUBTREE: [{start}, {end}) in n={n}"));
        }
        if index < start || index >= end {
            return Err(format!(
                "INDEX_OUT_OF_SUBTREE_RANGE: index {index} not in [{start}, {end})"
            ));
        }
        let mut out = Vec::with_capacity(48 * 32);
        self.append_inclusion_fast(start, end, index, &mut out)?;
        Ok(out)
    }

    fn append_inclusion_fast(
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
        // `P4`: Single-pass intra-tile inclusion proof — whenever `[start, end)` lies inside a
        // single height-8 leaf tile, load that level-0 tile at most ONCE and fold in stack memory!
        let tile_idx = start / (MTC_TILE_WIDTH as u64);
        if size <= (MTC_TILE_WIDTH as u64) && tile_idx == ((end - 1) / (MTC_TILE_WIDTH as u64)) {
            let off_s = (start % (MTC_TILE_WIDTH as u64)) as usize;
            let off_e = off_s + (size as usize);
            let rel_idx = (index - start) as usize;
            let sealed_l0 = self.tree_size() / (MTC_TILE_WIDTH as u64);
            if tile_idx < sealed_l0 {
                let tile = self.load_sealed_hash_tile(0, tile_idx)?;
                Self::append_inclusion_from_slice(&tile[off_s..off_e], rel_idx, out);
                return Ok(());
            } else if tile_idx == sealed_l0 {
                let slice = self.tail_hash_tiles[0]
                    .get(off_s..off_e)
                    .ok_or("TAIL_HASH_SLICE_OUT_OF_BOUNDS")?;
                Self::append_inclusion_from_slice(slice, rel_idx, out);
                return Ok(());
            }
        }
        let k = 1u64 << (63 - (size - 1).leading_zeros());
        let split = start + k;
        if index < split {
            self.append_inclusion_fast(start, split, index, out)?;
            out.extend_from_slice(&self.subtree_hash_internal(split, end)?);
        } else {
            self.append_inclusion_fast(split, end, index, out)?;
            out.extend_from_slice(&self.subtree_hash_internal(start, split)?);
        }
        Ok(())
    }

    fn fold_arbitrary_leaf_slice(leaves: &[[u8; 32]]) -> [u8; 32] {
        if leaves.is_empty() {
            return EMPTY_TREE_SHA256;
        }
        if leaves.len().is_power_of_two() {
            return fold_power_of_two_hashes(leaves);
        }
        let k = 1usize << (usize::BITS - 1 - (leaves.len() - 1).leading_zeros());
        let left = fold_power_of_two_hashes(&leaves[..k]);
        let right = Self::fold_arbitrary_leaf_slice(&leaves[k..]);
        mtc_node_hash(&left, &right)
    }

    fn append_inclusion_from_slice(leaves: &[[u8; 32]], rel_idx: usize, out: &mut Vec<u8>) {
        if leaves.len() <= 1 {
            return;
        }
        let k = 1usize << (usize::BITS - 1 - (leaves.len() - 1).leading_zeros());
        if rel_idx < k {
            Self::append_inclusion_from_slice(&leaves[..k], rel_idx, out);
            out.extend_from_slice(&Self::fold_arbitrary_leaf_slice(&leaves[k..]));
        } else {
            Self::append_inclusion_from_slice(&leaves[k..], rel_idx - k, out);
            out.extend_from_slice(&fold_power_of_two_hashes(&leaves[..k]));
        }
    }

    /// Constructs the `SUBTREE_PROOF(start, end, D_n)` consistency proof for snapshot size `n <= self.tree_size()`
    /// in **`O(log n)`**.
    pub fn build_consistency_proof(
        &self,
        snapshot_tree_size: u64,
        start: u64,
        end: u64,
    ) -> Result<Vec<u8>, String> {
        if snapshot_tree_size > self.tree_size()
            || !is_valid_subtree_in_tree(start, end, snapshot_tree_size)
        {
            return Err(format!(
                "INVALID_CONSISTENCY_QUERY: [{start}, {end}) in snapshot={snapshot_tree_size}"
            ));
        }
        if start == end {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(48 * 32);
        self.append_subproof_fast(0, snapshot_tree_size, start, end, true, &mut out)?;
        Ok(out)
    }

    fn append_subproof_fast(
        &self,
        base: u64,
        n: u64,
        rel_start: u64,
        rel_end: u64,
        omit_base: bool,
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        if rel_start == 0 && rel_end == n {
            if !omit_base {
                out.extend_from_slice(&self.subtree_hash_internal(base, base + n)?);
            }
            return Ok(());
        }
        let k = 1u64 << (63 - (n - 1).leading_zeros());
        if rel_end <= k {
            self.append_subproof_fast(base, k, rel_start, rel_end, omit_base, out)?;
            out.extend_from_slice(&self.subtree_hash_internal(base + k, base + n)?);
        } else if k <= rel_start {
            self.append_subproof_fast(base + k, n - k, rel_start - k, rel_end - k, omit_base, out)?;
            out.extend_from_slice(&self.subtree_hash_internal(base, base + k)?);
        } else {
            debug_assert_eq!(rel_start, 0);
            self.append_subproof_fast(base + k, n - k, 0, rel_end - k, false, out)?;
            out.extend_from_slice(&self.subtree_hash_internal(base, base + k)?);
        }
        Ok(())
    }

    /// Reads a static `8,192 B` full hash tile (`partial_width == None`) or partial hash tile
    /// (`partial_width == Some(w)`) directly from sealed tiles or the live unsealed tail.
    pub fn read_hash_tile(
        &self,
        tile_level: u8,
        tile_index: u64,
        partial_width: Option<u16>,
    ) -> Result<Vec<u8>, String> {
        let width = match partial_width {
            None => MTC_TILE_WIDTH,
            Some(w) if (1..=255).contains(&w) => w as usize,
            _ => return Err("INVALID_HASH_TILE_PARTIAL_WIDTH".into()),
        };
        if tile_level > 6 {
            return Err("HASH_TILE_LEVEL_NOT_YET_POPULATED".into());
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
                .ok_or("HASH_TILE_OUT_OF_BOUNDS")?;
            let mut out = Vec::with_capacity(width * 32);
            for h in slice {
                out.extend_from_slice(h);
            }
            Ok(out)
        } else {
            Err("HASH_TILE_OUT_OF_BOUNDS".into())
        }
    }

    /// Reads a `C2SP mtc-tlog` entry bundle (`[uint16_be(len) || MTCLogEntry]*` for `256` or `W` entries).
    pub fn read_entry_bundle(
        &self,
        tile_index: u64,
        partial_width: Option<u16>,
    ) -> Result<Vec<u8>, String> {
        let width = match partial_width {
            None => MTC_TILE_WIDTH,
            Some(w) if (1..=255).contains(&w) => w as usize,
            _ => return Err("INVALID_ENTRY_BUNDLE_PARTIAL_WIDTH".into()),
        };
        let sealed_bundles = self.tree_size() / (MTC_TILE_WIDTH as u64);
        if tile_index < sealed_bundles {
            let full_raw = self.load_sealed_entry_tile(tile_index)?;
            if width == MTC_TILE_WIDTH {
                return Ok((*full_raw).clone());
            }
            slice_entry_bundle_prefix(&full_raw, width)
        } else if tile_index == sealed_bundles {
            let slice = self
                .tail_entries
                .get(..width)
                .ok_or("ENTRY_BUNDLE_OUT_OF_BOUNDS")?;
            Ok(encode_entry_bundle_slice(slice))
        } else {
            Err("ENTRY_BUNDLE_OUT_OF_BOUNDS".into())
        }
    }

    /// Serves any `C2SP tlog-tiles` relative path (`tile/<L>/...` or `tile/entries/...`).
    pub fn serve_c2sp_tile_path(&self, rel_path: &str) -> Result<Arc<[u8]>, String> {
        match parse_c2sp_tile_rel_path(rel_path)? {
            C2spTileRequest::HashTile {
                level,
                tile_index,
                partial_width: None,
            } if level <= 6 && tile_index < self.tree_size() >> (8 * (level + 1)) => {
                self.disk_cache
                    .serve_sealed_hash_http(level, tile_index, || {
                        self.load_sealed_hash_tile(level, tile_index)
                    })
            }
            C2spTileRequest::HashTile {
                level,
                tile_index,
                partial_width,
            } => self
                .read_hash_tile(level, tile_index, partial_width)
                .map(Into::into),
            C2spTileRequest::EntryBundle {
                tile_index,
                partial_width: None,
            } if tile_index < self.tree_size() / 256 => {
                self.disk_cache.serve_sealed_entry_http(tile_index, || {
                    self.load_sealed_entry_tile(tile_index)
                })
            }
            C2spTileRequest::EntryBundle {
                tile_index,
                partial_width,
            } => self
                .read_entry_bundle(tile_index, partial_width)
                .map(Into::into),
        }
    }

    pub fn checkpoint_body(&self, cbor: bool) -> Result<Arc<[u8]>, String> {
        let cp = self
            .latest_checkpoint
            .as_ref()
            .ok_or("CHECKPOINT_NOT_YET_MINTED")?;
        let cell = &self.checkpoint_bodies[cbor as usize];
        if let Some(bytes) = cell.get() {
            return Ok(bytes.clone());
        }
        let bytes = if cbor {
            cbor2::to_canonical_vec(cp).map_err(|e| e.to_string())?
        } else {
            cp.to_c2sp_checkpoint_text()?.into_bytes()
        };
        Ok(cell.get_or_init(|| bytes.into()).clone())
    }

    pub fn landmarks_body(&self, now: u64) -> Arc<[u8]> {
        let records = &self.landmarks.records;
        let expired = records.partition_point(|r| !r.is_active(now));
        let mut cache = self.landmarks_body.lock().unwrap();
        if let Some(hit) = cache
            .as_ref()
            .filter(|c| c.count == records.len() && c.expired == expired)
        {
            return hit.body.clone();
        }
        let body: Arc<[u8]> = self
            .landmarks
            .encode_c2sp_landmarks_text(now)
            .into_bytes()
            .into();
        *cache = Some(RenderedLandmarks {
            count: records.len(),
            expired,
            body: body.clone(),
        });
        body
    }

    /// Reads raw `MTCLogEntry` at 0-based `index` (hitting tail or LRU entry-bundle cache).
    pub fn get_entry(&self, index: u64) -> Result<MtcLogEntry, String> {
        if index >= self.tree_size() {
            return Err(format!("MTC_ENTRY_NOT_FOUND: index={index}"));
        }
        let sealed_bundles = self.tree_size() / (MTC_TILE_WIDTH as u64);
        let b_idx = index / (MTC_TILE_WIDTH as u64);
        let intra = (index % (MTC_TILE_WIDTH as u64)) as usize;
        if b_idx == sealed_bundles {
            let wire = self
                .tail_entries
                .get(intra)
                .ok_or_else(|| format!("MTC_ENTRY_NOT_FOUND: index={index}"))?;
            MtcLogEntry::decode(wire)
        } else {
            let raw = self.load_sealed_entry_tile(b_idx)?;
            let wire = extract_nth_entry_from_bundle(&raw, intra)?;
            MtcLogEntry::decode(wire)
        }
    }

    /// Replay each bundle once, starting at a previously verified frontier.
    pub fn audit_entries_through(
        &self,
        mut frontier: MtcSingleLogFrontier,
        end: u64,
    ) -> Result<MtcSingleLogFrontier, String> {
        if frontier.log_number != self.log_number
            || frontier.tree_size > end
            || end > self.tree_size()
        {
            return Err("MIRROR_INVALID_ENTRY_RANGE".into());
        }
        let width = MTC_TILE_WIDTH as u64;
        while frontier.tree_size < end {
            let tile = frontier.tree_size / width;
            let skip = (frontier.tree_size % width) as usize;
            let count = (end - tile * width).min(width) as usize;
            let bytes = if count == MTC_TILE_WIDTH {
                self.load_sealed_entry_tile(tile)?
            } else {
                Arc::new(self.read_entry_bundle(tile, Some(count as u16))?)
            };
            audit_and_fold_entry_bundle(
                &bytes,
                count,
                skip,
                self.track,
                &self.ca_id,
                &mut frontier,
            )?;
        }
        Ok(frontier)
    }

    /// Publishes a new `MtcCheckpoint` covering `[prev_checkpoint_size, current_tree_size)` (`draft-09` §6.3).
    pub fn mint_checkpoint<F>(
        &mut self,
        timestamp_unix: u64,
        sign_fn: F,
    ) -> Result<MtcCheckpoint, String>
    where
        F: FnMut(&CosignedSubtree) -> Result<Vec<MtcCosignature>, String>,
    {
        self.mint_checkpoint_inner(timestamp_unix, None, true, sign_fn)
    }

    /// Stages a CA-only checkpoint in memory without writing `meta.cbor` or compacting `append.wal`
    /// on disk before independent Mirror Cosigner quorum verification completes (`MT-02`, `M03`).
    pub fn mint_checkpoint_in_memory_only<F>(
        &mut self,
        timestamp_unix: u64,
        sign_fn: F,
    ) -> Result<MtcCheckpoint, String>
    where
        F: FnMut(&CosignedSubtree) -> Result<Vec<MtcCosignature>, String>,
    {
        self.mint_checkpoint_inner(timestamp_unix, None, false, sign_fn)
    }

    /// Mints an in-memory checkpoint covering `[prev_size_override, tree_size)` so already-settled
    /// entries remain cosignable even after later checkpoints advance (`M10`).
    pub fn mint_checkpoint_in_memory_with_prev_size<F>(
        &mut self,
        timestamp_unix: u64,
        prev_size_override: u64,
        sign_fn: F,
    ) -> Result<MtcCheckpoint, String>
    where
        F: FnMut(&CosignedSubtree) -> Result<Vec<MtcCosignature>, String>,
    {
        self.mint_checkpoint_inner(timestamp_unix, Some(prev_size_override), false, sign_fn)
    }

    pub(super) fn mint_checkpoint_inner<F>(
        &mut self,
        timestamp_unix: u64,
        prev_size_override: Option<u64>,
        persist_on_disk: bool,
        mut sign_fn: F,
    ) -> Result<MtcCheckpoint, String>
    where
        F: FnMut(&CosignedSubtree) -> Result<Vec<MtcCosignature>, String>,
    {
        if timestamp_unix == 0 {
            return Err("CHECKPOINT_TIMESTAMP_MUST_BE_NON_ZERO".into());
        }
        let tree_size = self.tree_size();
        let prev_size = match prev_size_override {
            Some(p) if p <= tree_size => p,
            Some(_) => return Err("CHECKPOINT_PREV_SIZE_EXCEEDS_TREE_SIZE".into()),
            None => self.latest_checkpoint.as_ref().map_or(0, |cp| cp.tree_size),
        };
        let root_hash = self.root_hash();
        let ((ls, le), (rs, re)) = find_covering_subtrees(prev_size, tree_size)?;
        let lh = self.subtree_hash_internal(ls, le)?;
        let rh = self.subtree_hash_internal(rs, re)?;
        let log_id = self.ca_id.issuance_log_id(self.log_number)?;

        let mut cp_sigs = sign_fn(&CosignedSubtree {
            cosigner_id: self.ca_id.clone(),
            timestamp: timestamp_unix,
            log_id: log_id.clone(),
            start: 0,
            end: tree_size,
            subtree_hash: root_hash,
        })?;
        canonicalize_cosigs(&mut cp_sigs)?;

        let mut left_sigs = if ls < le {
            let mut s = sign_fn(&CosignedSubtree {
                cosigner_id: self.ca_id.clone(),
                timestamp: 0,
                log_id: log_id.clone(),
                start: ls,
                end: le,
                subtree_hash: lh,
            })?;
            canonicalize_cosigs(&mut s)?;
            s
        } else {
            Vec::new()
        };
        let mut right_sigs = if rs < re {
            let mut s = sign_fn(&CosignedSubtree {
                cosigner_id: self.ca_id.clone(),
                timestamp: 0,
                log_id,
                start: rs,
                end: re,
                subtree_hash: rh,
            })?;
            canonicalize_cosigs(&mut s)?;
            s
        } else {
            Vec::new()
        };
        if ls == 0 && le == tree_size && rs == re {
            right_sigs.clear();
        }
        if ls == le {
            left_sigs.clear();
        }

        let cp = MtcCheckpoint {
            ca_id: self.ca_id.clone(),
            log_number: self.log_number,
            timestamp_unix,
            prev_tree_size: prev_size,
            tree_size,
            root_hash: ByteArray::new(root_hash),
            left_covering: AlignedSubtreeDigest {
                start: ls,
                end: le,
                subtree_hash: ByteArray::new(lh),
            },
            right_covering: AlignedSubtreeDigest {
                start: rs,
                end: re,
                subtree_hash: ByteArray::new(rh),
            },
            checkpoint_signatures: cp_sigs,
            left_subtree_signatures: left_sigs,
            right_subtree_signatures: right_sigs,
            checkpoint_note_meta: Vec::new(),
        };
        if persist_on_disk {
            self.persist_local_checkpoint(cp.clone(), timestamp_unix)?;
        } else {
            self.record_published_checkpoint(cp.clone());
        }
        Ok(cp)
    }

    /// Returns `true` iff `self.latest_checkpoint == Some(cp)` AND `cp` already passed
    /// `verify_quorum` under `trust`'s exact pinned cosigner roster & quorum policy (`S2`).
    #[inline]
    pub fn is_checkpoint_verified_under(
        &self,
        cp: &MtcCheckpoint,
        trust: &MtcVerifierContext,
    ) -> bool {
        self.latest_checkpoint_verified_trust == Some(trust.trust_fingerprint())
            && self.latest_checkpoint.as_ref() == Some(cp)
    }

    #[inline]
    pub fn has_quorum_verified_checkpoint_under(&self, trust: &MtcVerifierContext) -> bool {
        self.latest_checkpoint.is_some()
            && self.latest_checkpoint_verified_trust == Some(trust.trust_fingerprint())
    }

    /// Installation of an external bundle always requires locally pinned keys.
    /// A staged CA-only head can be audited but cannot become a landmark.
    pub fn install_checkpoint(
        &mut self,
        cp: MtcCheckpoint,
        now: u64,
        trust: &MtcVerifierContext,
    ) -> Result<(), String> {
        if trust.track != self.track || cp.ca_id != self.ca_id || cp.log_number != self.log_number {
            return Err("CHECKPOINT_LOG_MISMATCH".into());
        }
        if self.is_checkpoint_verified_under(&cp, trust) {
            return Ok(());
        }
        if let Some(ref prev) = self.latest_checkpoint {
            if cp.tree_size < prev.tree_size {
                return Err("CHECKPOINT_TREE_SIZE_REGRESSION".into());
            }
            if self.has_quorum_verified_checkpoint_under(trust)
                && cp.tree_size == prev.tree_size
                && *cp.root_hash != *prev.root_hash
            {
                return Err("CHECKPOINT_EQUIVOCATION_AT_SAME_TREE_SIZE".into());
            }
        }
        cp.verify_quorum(trust)?;
        self.persist_local_checkpoint(cp, now)?;
        self.latest_checkpoint_verified_trust = Some(trust.trust_fingerprint());
        Ok(())
    }

    pub(super) fn persist_local_checkpoint(&mut self, cp: MtcCheckpoint, now: u64) -> Result<(), String> {
        if self
            .latest_checkpoint
            .as_ref()
            .is_some_and(|prev| cp.tree_size < prev.tree_size)
        {
            return Err("CHECKPOINT_TREE_SIZE_REGRESSION".into());
        }
        let previous = self.latest_checkpoint.replace(cp.clone());
        if let Err(e) = self.validate_landmarks_and_checkpoint_integrity() {
            self.latest_checkpoint = previous;
            return Err(e);
        }
        let history = self.recent_checkpoints.clone();
        self.record_published_checkpoint(cp);
        if let Err(e) = self.persist_checkpoint_and_compact_wal(now, false, false) {
            self.latest_checkpoint = previous;
            self.recent_checkpoints = history;
            return Err(e);
        }
        Ok(())
    }

    /// Records `cp` as the latest checkpoint and retains it in the bounded `recent_checkpoints`
    /// ring buffer so already-settled orders remain completable across subsequent checkpoints (`M10`).
    pub fn record_published_checkpoint(&mut self, cp: MtcCheckpoint) {
        self.checkpoint_bodies = Default::default();
        self.latest_checkpoint_verified_trust = None;
        self.latest_checkpoint = Some(cp.clone());
        if let Some(pos) = self.recent_checkpoints.iter().position(|c| {
            c.tree_size == cp.tree_size
                && c.left_covering == cp.left_covering
                && c.right_covering == cp.right_covering
        }) {
            self.recent_checkpoints[pos] = Arc::new(cp);
        } else {
            self.recent_checkpoints.push(Arc::new(cp));
            if self.recent_checkpoints.len() > MTC_RECENT_CHECKPOINTS_CAP {
                let drop_n = self.recent_checkpoints.len() - MTC_RECENT_CHECKPOINTS_CAP;
                self.recent_checkpoints.drain(0..drop_n);
            }
        }
    }

    /// Looks up any published checkpoint (`latest_checkpoint` or bounded `recent_checkpoints`) that
    /// contains a cosigned covering subtree for `index` (`M10`).
    pub fn find_covering_checkpoint_for_index(&self, index: u64) -> Option<MtcCheckpoint> {
        if let Some(ref cp) = self.latest_checkpoint {
            if cp.tree_size > index && cp.covering_for_index(index).is_some() {
                return Some(cp.clone());
            }
        }
        for cp in self.recent_checkpoints.iter().rev() {
            if cp.tree_size > index && cp.covering_for_index(index).is_some() {
                return Some((**cp).clone());
            }
        }
        None
    }

    /// Computes a valid aligned covering subtree `(start, end, subtree_hash)` inside `[0, tree_size)`
    /// containing `index` (`draft-09` §4.2), used as a fallback for targeted cosigning if `index`
    /// predates all cached `recent_checkpoints` (`M10`).
    pub fn aligned_covering_subtree_for_index(&self, index: u64) -> Result<AlignedSubtreeDigest, String> {
        let n = self.tree_size();
        if index >= n {
            return Err("MTC_COVERING_INDEX_OUT_OF_RANGE".into());
        }
        let ((ls, le), (rs, re)) = find_covering_subtrees(index, n)?;
        let (start, end) = if index >= ls && index < le {
            (ls, le)
        } else if index >= rs && index < re {
            (rs, re)
        } else {
            (index, index + 1)
        };
        let subtree_hash = self.subtree_hash_internal(start, end)?;
        Ok(AlignedSubtreeDigest {
            start,
            end,
            subtree_hash: ByteArray::new(subtree_hash),
        })
    }

    /// Persists updated `checkpoint_note_meta` (`MT-08`, `M03`) to `meta.cbor` and `checkpoint` on disk if disk-backed.
    pub fn flush_checkpoint_note_meta(&self, now_unix: u64) -> Result<(), String> {
        if self.log_dir.is_some() {
            self.persist_checkpoint_and_compact_wal(now_unix, true, false)?;
        }
        Ok(())
    }

    /// Allocates a new Landmark strictly up to the latest policy-cosigned checkpoint boundary (`draft-09` §6.4.2, `M06`).
    pub fn allocate_landmark(
        &mut self,
        now_unix: u64,
        max_cert_lifetime_secs: u64,
        trust: &MtcVerifierContext,
    ) -> Result<Option<MtcLandmarkRecord>, String> {
        let prev_rec = self.landmarks.records.last().unwrap();
        let Some(ref cp) = self.latest_checkpoint else {
            if self.tree_size() == prev_rec.tree_size {
                return Ok(None);
            }
            return Err("LANDMARK_REQUIRES_COSIGNED_CHECKPOINT".into());
        };
        if trust.track != self.track
            || cp.ca_id != self.ca_id
            || cp.log_number != self.log_number
            || cp.tree_size > self.tree_size()
            || *cp.root_hash != self.subtree_hash_internal(0, cp.tree_size)?
        {
            return Err("LANDMARK_CHECKPOINT_LOG_MISMATCH".into());
        }
        cp.verify_quorum(trust)?;
        let target_size = cp.tree_size;
        if target_size <= prev_rec.tree_size {
            return Ok(None);
        }
        let prev_size = prev_rec.tree_size;
        let prev_exp = prev_rec.expiry_unix;
        let lm_number = prev_rec.landmark_number + 1;
        let expiry_unix = now_unix
            .saturating_add(max_cert_lifetime_secs)
            .max(self.max_not_after_unix.saturating_add(1))
            .max(prev_exp);

        let ((ls, le), (rs, re)) = find_covering_subtrees(prev_size, target_size)?;
        let lh = self.subtree_hash_internal(ls, le)?;
        let rh = self.subtree_hash_internal(rs, re)?;
        let rec = MtcLandmarkRecord {
            landmark_number: lm_number,
            tree_size: target_size,
            expiry_unix,
            left_subtree: AlignedSubtreeDigest {
                start: ls,
                end: le,
                subtree_hash: ByteArray::new(lh),
            },
            right_subtree: AlignedSubtreeDigest {
                start: rs,
                end: re,
                subtree_hash: ByteArray::new(rh),
            },
        };
        self.landmarks_body = Default::default();
        Arc::make_mut(&mut self.landmarks).records.push(rec.clone());
        if self.log_dir.is_some() {
            if let Err(e) = self.persist_checkpoint_and_compact_wal(now_unix, false, true) {
                Arc::make_mut(&mut self.landmarks).records.pop();
                return Err(e);
            }
        }
        Ok(Some(rec))
    }

    pub(super) fn persist_checkpoint_and_compact_wal(
        &self,
        now_unix: u64,
        require_checkpoint_note_meta: bool,
        write_landmarks: bool,
    ) -> Result<(), String> {
        self.persist_checkpoint_and_truncate_wal(
            now_unix,
            require_checkpoint_note_meta,
            write_landmarks,
            false,
        )
    }

    fn persist_checkpoint_and_truncate_wal(
        &self,
        now_unix: u64,
        require_checkpoint_note_meta: bool,
        write_landmarks: bool,
        sync_wal_truncation: bool,
    ) -> Result<(), String> {
        let Some(ref dir) = self.log_dir else {
            return Ok(());
        };
        let meta = PersistedGenerationMeta {
            ca_id: self.ca_id.clone(),
            track: self.track,
            log_number: self.log_number,
            tree_size: self.tree_size(),
            max_not_after_unix: self.max_not_after_unix,
            latest_checkpoint: self.latest_checkpoint.clone(),
            landmarks: (*self.landmarks).clone(),
            frontier_peaks: self.frontier.peaks.to_vec(),
            tail_hash_tiles: self
                .tail_hash_tiles
                .iter()
                .map(|lvl| lvl.iter().copied().map(ByteArray::new).collect())
                .collect(),
            tail_entries: self
                .tail_entries
                .iter()
                .map(|wire| ByteBuf::from(wire.as_ref()))
                .collect(),
        };
        let meta_cbor = encode_checksummed_ctrl_cbor(&meta, "ENCODE_LOG_META_CBOR_FAILED")?;

        // `landmarks` and `checkpoint` are exports of `meta.cbor` for static file servers. Nothing
        // reads them back, and reconciling with the ledger at startup writes them again, so only
        // `meta.cbor` and the directory are synced (`P2`).
        if write_landmarks || !dir.join("landmarks").exists() {
            let lm_text = self.landmarks.encode_c2sp_landmarks_text(now_unix);
            write_derived_file(&dir.join("landmarks"), lm_text.as_bytes())?;
        }

        if let Some(ref cp) = self.latest_checkpoint {
            if cp.has_complete_note_meta() || require_checkpoint_note_meta {
                let cp_text = cp.to_c2sp_checkpoint_text()?;
                write_derived_file(&dir.join("checkpoint"), cp_text.as_bytes())?;
            }
        }

        // Publish authoritative `meta.cbor` only after derived files succeeded, then sync parent dir ONCE.
        write_immutable_tile_no_dir_sync(&dir.join("meta.cbor"), &meta_cbor, &self.fsync_ops)?;
        sync_parent_dir_counted(dir, &self.fsync_ops)?;

        // Close any cached `O_APPEND` WAL handle BEFORE truncating `append.wal` (`R4`), now that
        // `meta.cbor` durably anchors `tree_size` + tails (`MT-04`):
        self.close_append_handle();
        let wal_path = dir.join("append.wal");
        if wal_path.exists() {
            let f = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&wal_path)
                .map_err(|e| format!("TRUNCATE_MTC_WAL_FAILED: {e}"))?;
            // Replay skips frames that `meta.cbor` already covers, so only a rollback has to make
            // sure that the old frames are gone.
            if sync_wal_truncation {
                f.sync_data()
                    .map_err(|e| format!("FSYNC_TRUNCATED_MTC_WAL_FAILED: {e}"))?;
                self.fsync_ops.fetch_add(1, AtomicOrdering::Relaxed);
            }
        }
        Ok(())
    }
}
