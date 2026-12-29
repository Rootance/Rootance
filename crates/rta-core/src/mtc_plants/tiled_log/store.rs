use super::*;

impl MtcDualTrackTiledStore {
    pub fn new_in_memory(pen: u64) -> Self {
        let ca_a = MtcCaTrack::TrackAPublicWebPki.ca_id(pen);
        let ca_b = MtcCaTrack::TrackBSovereignAgent.ca_id(pen);
        let mut track_a_logs = Generations::default();
        track_a_logs.insert(
            TRACK_A_INITIAL_LOG_NUMBER,
            MtcTiledIssuanceLog::new(
                ca_a,
                MtcCaTrack::TrackAPublicWebPki,
                TRACK_A_INITIAL_LOG_NUMBER,
                None,
            )
            .unwrap(),
        );
        let mut track_b_logs = Generations::default();
        track_b_logs.insert(
            TRACK_B_INITIAL_LOG_NUMBER,
            MtcTiledIssuanceLog::new(
                ca_b,
                MtcCaTrack::TrackBSovereignAgent,
                TRACK_B_INITIAL_LOG_NUMBER,
                None,
            )
            .unwrap(),
        );
        Self {
            pen,
            base_dir: None,
            track_a_logs,
            track_a_current_log: TRACK_A_INITIAL_LOG_NUMBER,
            track_a_retired_ranges: Vec::new(),
            track_b_logs,
            track_b_current_log: TRACK_B_INITIAL_LOG_NUMBER,
            track_b_retired_ranges: Vec::new(),
        }
    }

    pub fn open_or_init(base_dir: impl AsRef<Path>, pen: u64) -> Result<Self, String> {
        let store = Self::open_indexed(base_dir, pen)?;
        store.sweep_retired_directories();
        Ok(store)
    }

    /// Opens the indexed generations without deleting retired directories. The index can run ahead
    /// of the durable snapshot after a crash mid-prune, so anchor reconciliation must run first.
    fn open_indexed(base_dir: impl AsRef<Path>, pen: u64) -> Result<Self, String> {
        let base_dir = base_dir.as_ref().to_path_buf();
        fs::create_dir_all(&base_dir).map_err(|e| format!("CREATE_STORE_BASE_DIR_FAILED: {e}"))?;
        let index_path = base_dir.join("store_index.cbor");
        if index_path.exists() {
            let raw = fs::read(&index_path).map_err(|e| format!("READ_STORE_INDEX_FAILED: {e}"))?;
            let idx: PersistedDualTrackIndex =
                decode_checksummed_ctrl_cbor(&raw, "DECODE_STORE_INDEX_FAILED")?;
            if idx.pen != pen {
                return Err(format!(
                    "STORE_INDEX_PEN_MISMATCH: disk {} != caller {}",
                    idx.pen, pen
                ));
            }
            if !MtcCaTrack::TrackAPublicWebPki.allows_log_number(idx.track_a_current_log)
                || !MtcCaTrack::TrackBSovereignAgent.allows_log_number(idx.track_b_current_log)
            {
                return Err("STORE_INDEX_CURRENT_LOG_TRACK_PARTITION_INVALID".into());
            }
            if !idx.track_a_active_logs.contains(&idx.track_a_current_log)
                || !idx.track_b_active_logs.contains(&idx.track_b_current_log)
            {
                return Err("CORRUPT_STORE_INDEX_MISSING_CURRENT_GENERATION".into());
            }
            let ca_a = MtcCaTrack::TrackAPublicWebPki.ca_id(pen);
            let ca_b = MtcCaTrack::TrackBSovereignAgent.ca_id(pen);
            let mut track_a_logs = Generations::default();
            for log_no in idx.track_a_active_logs {
                let dir = Self::generation_dir(&base_dir, MtcCaTrack::TrackAPublicWebPki, log_no);
                track_a_logs.insert(
                    log_no,
                    MtcTiledIssuanceLog::open_from_dir_verified(
                        dir,
                        &ca_a,
                        MtcCaTrack::TrackAPublicWebPki,
                        log_no,
                    )?,
                );
            }
            let mut track_b_logs = Generations::default();
            for log_no in idx.track_b_active_logs {
                let dir = Self::generation_dir(&base_dir, MtcCaTrack::TrackBSovereignAgent, log_no);
                track_b_logs.insert(
                    log_no,
                    MtcTiledIssuanceLog::open_from_dir_verified(
                        dir,
                        &ca_b,
                        MtcCaTrack::TrackBSovereignAgent,
                        log_no,
                    )?,
                );
            }
            let mut reopened = Self {
                pen: idx.pen,
                base_dir: Some(base_dir.clone()),
                track_a_logs,
                track_a_current_log: idx.track_a_current_log,
                track_a_retired_ranges: idx.track_a_retired_ranges,
                track_b_logs,
                track_b_current_log: idx.track_b_current_log,
                track_b_retired_ranges: idx.track_b_retired_ranges,
            };
            // Reconcile against shared dual-track commit watermark (`M07`): if crash occurred after
            // flushing Track A's WAL but before Track B & `dual_commit.cbor` committed, roll back
            // the uncommitted unilateral tail cleanly.
            let commit_marker_path = base_dir.join("dual_commit.cbor");
            if commit_marker_path.exists() {
                let raw_m = fs::read(&commit_marker_path)
                    .map_err(|e| format!("READ_DUAL_COMMIT_MARKER_FAILED: {e}"))?;
                let marker: PersistedDualTrackCommitMarker =
                    decode_checksummed_ctrl_cbor(&raw_m, "DECODE_DUAL_COMMIT_MARKER_FAILED")?;
                if let Some(la) = reopened.track_a_logs.get_mut(&marker.track_a_log) {
                    if la.tree_size() > marker.track_a_size {
                        la.truncate_to_size(marker.track_a_size)?;
                    }
                }
                if let Some(lb) = reopened.track_b_logs.get_mut(&marker.track_b_log) {
                    if lb.tree_size() > marker.track_b_size {
                        lb.truncate_to_size(marker.track_b_size)?;
                    }
                }
            }
            return Ok(reopened);
        }

        let ca_a = MtcCaTrack::TrackAPublicWebPki.ca_id(pen);
        let ca_b = MtcCaTrack::TrackBSovereignAgent.ca_id(pen);
        let dir_a1 = Self::generation_dir(
            &base_dir,
            MtcCaTrack::TrackAPublicWebPki,
            TRACK_A_INITIAL_LOG_NUMBER,
        );
        let dir_b1 = Self::generation_dir(
            &base_dir,
            MtcCaTrack::TrackBSovereignAgent,
            TRACK_B_INITIAL_LOG_NUMBER,
        );
        let mut track_a_logs = Generations::default();
        track_a_logs.insert(
            TRACK_A_INITIAL_LOG_NUMBER,
            MtcTiledIssuanceLog::new(
                ca_a,
                MtcCaTrack::TrackAPublicWebPki,
                TRACK_A_INITIAL_LOG_NUMBER,
                Some(dir_a1),
            )?,
        );
        let mut track_b_logs = Generations::default();
        track_b_logs.insert(
            TRACK_B_INITIAL_LOG_NUMBER,
            MtcTiledIssuanceLog::new(
                ca_b,
                MtcCaTrack::TrackBSovereignAgent,
                TRACK_B_INITIAL_LOG_NUMBER,
                Some(dir_b1),
            )?,
        );
        let store = Self {
            pen,
            base_dir: Some(base_dir),
            track_a_logs,
            track_a_current_log: TRACK_A_INITIAL_LOG_NUMBER,
            track_a_retired_ranges: Vec::new(),
            track_b_logs,
            track_b_current_log: TRACK_B_INITIAL_LOG_NUMBER,
            track_b_retired_ranges: Vec::new(),
        };
        store.persist_index()?;
        store.persist_dual_commit_marker()?;
        Ok(store)
    }

    #[inline]
    pub fn default_in_memory() -> Self {
        Self::new_in_memory(RTA_DEFAULT_PEN)
    }

    #[inline]
    pub fn base_dir(&self) -> Option<&Path> {
        self.base_dir.as_deref()
    }

    /// Atomically updates only `track`'s generation map, current log pointer, and retired ranges
    /// from `src` (`Arc` CoW `O(G)` clone), leaving the other track untouched (`C1`).
    pub fn sync_track_from(&mut self, track: MtcCaTrack, src: &Self) {
        match track {
            MtcCaTrack::TrackAPublicWebPki => {
                self.track_a_logs = src.track_a_logs.clone();
                self.track_a_current_log = src.track_a_current_log;
                self.track_a_retired_ranges = src.track_a_retired_ranges.clone();
            }
            MtcCaTrack::TrackBSovereignAgent => {
                self.track_b_logs = src.track_b_logs.clone();
                self.track_b_current_log = src.track_b_current_log;
                self.track_b_retired_ranges = src.track_b_retired_ranges.clone();
            }
        }
    }

    pub fn persist_dual_commit_marker(&self) -> Result<(), String> {
        let Some(ref base) = self.base_dir else {
            return Ok(());
        };
        let marker = PersistedDualTrackCommitMarker {
            track_a_log: self.track_a_current_log,
            track_a_size: self.current_log(MtcCaTrack::TrackAPublicWebPki).tree_size(),
            track_b_log: self.track_b_current_log,
            track_b_size: self.current_log(MtcCaTrack::TrackBSovereignAgent).tree_size(),
        };
        let bytes =
            encode_checksummed_ctrl_cbor(&marker, "ENCODE_DUAL_COMMIT_MARKER_FAILED")?;
        atomic_write_file(&base.join("dual_commit.cbor"), &bytes)
    }

    fn generation_dir(base: &Path, track: MtcCaTrack, log_number: u16) -> PathBuf {
        base.join(track.slug()).join(format!("log-{log_number}"))
    }

    fn persist_index(&self) -> Result<(), String> {
        let Some(ref base) = self.base_dir else {
            return Ok(());
        };
        let idx = PersistedDualTrackIndex {
            pen: self.pen,
            track_a_current_log: self.track_a_current_log,
            track_a_active_logs: self.track_a_logs.keys().copied().collect(),
            track_a_retired_ranges: self.track_a_retired_ranges.clone(),
            track_b_current_log: self.track_b_current_log,
            track_b_active_logs: self.track_b_logs.keys().copied().collect(),
            track_b_retired_ranges: self.track_b_retired_ranges.clone(),
        };
        let bytes = encode_checksummed_ctrl_cbor(&idx, "ENCODE_STORE_INDEX_FAILED")?;
        atomic_write_file(&base.join("store_index.cbor"), &bytes)
    }

    pub fn current_log_number(&self, track: MtcCaTrack) -> u16 {
        match track {
            MtcCaTrack::TrackAPublicWebPki => self.track_a_current_log,
            MtcCaTrack::TrackBSovereignAgent => self.track_b_current_log,
        }
    }

    pub fn log(&self, track: MtcCaTrack, log_number: u16) -> Option<&MtcTiledIssuanceLog> {
        match track {
            MtcCaTrack::TrackAPublicWebPki => self.track_a_logs.get(&log_number).map(Arc::as_ref),
            MtcCaTrack::TrackBSovereignAgent => self.track_b_logs.get(&log_number).map(Arc::as_ref),
        }
    }

    /// Returns a cloned `Arc<MtcTiledIssuanceLog>` so HTTP workers can build inclusion proofs and
    /// assemble Standalone DERs in parallel outside the global gateway mutex (`P1`).
    pub fn log_arc(&self, track: MtcCaTrack, log_number: u16) -> Option<Arc<MtcTiledIssuanceLog>> {
        match track {
            MtcCaTrack::TrackAPublicWebPki => self.track_a_logs.get(&log_number).cloned(),
            MtcCaTrack::TrackBSovereignAgent => self.track_b_logs.get(&log_number).cloned(),
        }
    }

    pub fn log_mut(
        &mut self,
        track: MtcCaTrack,
        log_number: u16,
    ) -> Option<&mut MtcTiledIssuanceLog> {
        match track {
            MtcCaTrack::TrackAPublicWebPki => self.track_a_logs.get_mut(&log_number),
            MtcCaTrack::TrackBSovereignAgent => self.track_b_logs.get_mut(&log_number),
        }
    }

    pub fn current_log(&self, track: MtcCaTrack) -> &MtcTiledIssuanceLog {
        let no = self.current_log_number(track);
        self.log(track, no).expect("current MTC log always present")
    }

    pub fn current_log_mut(&mut self, track: MtcCaTrack) -> &mut MtcTiledIssuanceLog {
        let no = self.current_log_number(track);
        self.log_mut(track, no)
            .expect("current MTC log always present")
    }

    /// Iterates all active + draining (non-pruned) generations on `track` in ascending `log_number` order (`C3`).
    pub fn active_logs(
        &self,
        track: MtcCaTrack,
    ) -> impl Iterator<Item = (&u16, &Arc<MtcTiledIssuanceLog>)> {
        match track {
            MtcCaTrack::TrackAPublicWebPki => self.track_a_logs.iter(),
            MtcCaTrack::TrackBSovereignAgent => self.track_b_logs.iter(),
        }
    }

    /// Smallest non-pruned `log_number` currently active or draining on `track` (`S3`).
    pub fn min_active_log_number(&self, track: MtcCaTrack) -> u16 {
        self.active_logs(track)
            .next()
            .map(|(&no, _)| no)
            .unwrap_or_else(|| self.current_log_number(track))
    }

    /// Collects all non-expired Landmark subtrees across BOTH the current active generation AND
    /// any draining historical generations on `track` (`C3`: keeps draining Landmark-Relative MTCs
    /// verifiable and emergency-revocable until `max_not_after_unix` passes).
    pub fn active_trusted_subtrees_across_generations(
        &self,
        track: MtcCaTrack,
        now_unix: u64,
    ) -> Vec<TrustedLandmarkSubtree> {
        let mut out = Vec::new();
        for (_no, log) in self.active_logs(track) {
            out.extend(log.landmarks.active_trusted_subtrees(now_unix));
        }
        out
    }

    /// Lists historical generations (`log_no < current_log_number`) whose certificates all expired
    /// more than [`MTC_LOG_PRUNE_GRACE_SECS`] before `now_unix` (`C2`).
    pub fn eligible_expired_logs(&self, track: MtcCaTrack, now_unix: u64) -> Vec<u16> {
        let cur_no = self.current_log_number(track);
        self.active_logs(track)
            .filter_map(|(&no, log)| {
                let keep_until = log.max_not_after_unix.saturating_add(MTC_LOG_PRUNE_GRACE_SECS);
                (no < cur_no && now_unix > keep_until).then_some(no)
            })
            .collect()
    }

    pub fn append_to_current_log(
        &mut self,
        track: MtcCaTrack,
        entries: &[MtcLogEntry],
    ) -> Result<(u16, u64, Vec<u64>), String> {
        let log_no = self.current_log_number(track);
        let deferred = self.current_log(track).defer_wal_sync;
        let (first_idx, serials, undo) = self
            .current_log_mut(track)
            .append_entries_reversible(entries)?;
        if !deferred {
            if let Err(e) = self.persist_dual_commit_marker() {
                if let Some(u) = undo {
                    let _ = self.current_log_mut(track).rollback_undo(u);
                }
                return Err(e);
            }
        }
        Ok((log_no, first_idx, serials))
    }

    /// Fast single-entry append for pre-validated `MTCLogEntry` wire bytes (`P5`: avoids redundant
    /// decode + track validation + re-encode in `SystemOp::AppendMtcLogEntry`).
    pub fn append_prevalidated_wire_to_current_log(
        &mut self,
        track: MtcCaTrack,
        entry_wire: &[u8],
        entry_not_after_unix: u64,
    ) -> Result<(u16, u64, u64), String> {
        let log_no = self.current_log_number(track);
        let deferred = self.current_log(track).defer_wal_sync;
        let (idx, serial, undo) = self
            .current_log_mut(track)
            .append_prevalidated_wire_reversible(entry_wire, entry_not_after_unix)?;
        if !deferred {
            if let Err(e) = self.persist_dual_commit_marker() {
                if let Some(u) = undo {
                    let _ = self.current_log_mut(track).rollback_undo(u);
                }
                return Err(e);
            }
        }
        Ok((log_no, idx, serial))
    }

    /// Begins intra-block group-commit WAL deferral so multiple `AppendMtcLogEntry` operations in
    /// one block coalesce into a single `append.wal` frame & 1 `dual_commit.cbor` sync (`P1`, `P2`).
    pub fn begin_deferred_disk_sync(&mut self) {
        if self.base_dir.is_some() {
            self.current_log_mut(MtcCaTrack::TrackAPublicWebPki)
                .begin_deferred_wal_sync();
            self.current_log_mut(MtcCaTrack::TrackBSovereignAgent)
                .begin_deferred_wal_sync();
        }
    }

    pub fn flush_deferred_disk_sync(&mut self) -> Result<(), String> {
        if self.base_dir.is_none() {
            return Ok(());
        }
        let res_a = self
            .current_log_mut(MtcCaTrack::TrackAPublicWebPki)
            .flush_deferred_wal_sync();
        let res_b = self
            .current_log_mut(MtcCaTrack::TrackBSovereignAgent)
            .flush_deferred_wal_sync();
        let flushed_a = res_a?;
        let flushed_b = res_b?;
        if flushed_a || flushed_b {
            self.persist_dual_commit_marker()?;
        }
        Ok(())
    }

    pub fn abort_deferred_disk_sync(&mut self) {
        if self.base_dir.is_some() {
            self.current_log_mut(MtcCaTrack::TrackAPublicWebPki)
                .abort_deferred_wal_sync();
            self.current_log_mut(MtcCaTrack::TrackBSovereignAgent)
                .abort_deferred_wal_sync();
        }
    }

    pub fn append_dual_track_atomic(
        &mut self,
        track_a_entries: &[MtcLogEntry],
        track_b_entries: &[MtcLogEntry],
    ) -> Result<((u16, u64, Vec<u64>), (u16, u64, Vec<u64>)), String> {
        let (res_a, res_b, _undo) =
            self.append_dual_track_atomic_reversible(track_a_entries, track_b_entries)?;
        Ok((res_a, res_b))
    }

    /// Atomically appends Track A and Track B batches across both memory and disk (`M07`) and
    /// returns an **`O(Δ)`** [`MtcDualTrackUndo`] handle (`R2-MT-01`).
    #[allow(clippy::type_complexity)]
    pub fn append_dual_track_atomic_reversible(
        &mut self,
        track_a_entries: &[MtcLogEntry],
        track_b_entries: &[MtcLogEntry],
    ) -> Result<((u16, u64, Vec<u64>), (u16, u64, Vec<u64>), MtcDualTrackUndo), String> {
        self.append_dual_inner(track_a_entries, track_b_entries, false)
    }

    /// For StorageEngine only. The caller must journal each entry before
    /// committing QMDB, and checkpoint both tails at each seal or rotation.
    pub fn append_journaled(&mut self, a: &[MtcLogEntry], b: &[MtcLogEntry]) -> Result<(), String> {
        self.append_dual_inner(a, b, true).map(|_| ())
    }

    pub fn checkpoint_journaled_tails(&self) -> Result<(), String> {
        for track in [
            MtcCaTrack::TrackAPublicWebPki,
            MtcCaTrack::TrackBSovereignAgent,
        ] {
            self.current_log(track)
                .persist_checkpoint_and_compact_wal(0, false, false)?;
        }
        self.persist_dual_commit_marker()
    }

    #[allow(clippy::type_complexity)]
    fn append_dual_inner(
        &mut self,
        track_a_entries: &[MtcLogEntry],
        track_b_entries: &[MtcLogEntry],
        journaled: bool,
    ) -> Result<((u16, u64, Vec<u64>), (u16, u64, Vec<u64>), MtcDualTrackUndo), String> {
        let log_a_no = self.track_a_current_log;
        let log_b_no = self.track_b_current_log;
        let prep_a = self
            .track_a_logs
            .get(&log_a_no)
            .ok_or("MISSING_ACTIVE_TRACK_A_GENERATION")?
            .prepare_append_batch(track_a_entries)?;
        let prep_b = self
            .track_b_logs
            .get(&log_b_no)
            .ok_or("MISSING_ACTIVE_TRACK_B_GENERATION")?
            .prepare_append_batch(track_b_entries)?;

        let undo_a = self
            .track_a_logs
            .get_mut(&log_a_no)
            .unwrap()
            .apply_prepared_append(prep_a.0, prep_a.1, prep_a.2, prep_a.3, journaled)?;

        let undo_b = match self
            .track_b_logs
            .get_mut(&log_b_no)
            .unwrap()
            .apply_prepared_append(prep_b.0, prep_b.1, prep_b.2, prep_b.3, journaled)
        {
            Ok(u) => u,
            Err(e) => {
                if let Some(ua) = undo_a {
                    let _ = self.track_a_logs.get_mut(&log_a_no).unwrap().rollback_undo(ua);
                }
                return Err(e);
            }
        };

        if !journaled && (undo_a.is_some() || undo_b.is_some()) {
            if let Err(e) = self.persist_dual_commit_marker() {
                if let Some(ub) = undo_b {
                    let _ = self.track_b_logs.get_mut(&log_b_no).unwrap().rollback_undo(ub);
                }
                if let Some(ua) = undo_a {
                    let _ = self.track_a_logs.get_mut(&log_a_no).unwrap().rollback_undo(ua);
                }
                return Err(e);
            }
        }
        Ok((
            (log_a_no, prep_a.0, prep_a.4),
            (log_b_no, prep_b.0, prep_b.4),
            MtcDualTrackUndo {
                track_a: undo_a,
                track_b: undo_b,
            },
        ))
    }

    /// Captures an `O(1)` dual-track undo checkpoint before applying `SystemOp::AppendMtcLogEntry`
    /// (`R2-MT-01`, `R2-MT-02`), working identically on `frontier_only` and full tiled stores.
    pub fn capture_dual_track_undo(&self, touch_a: bool, touch_b: bool) -> MtcDualTrackUndo {
        MtcDualTrackUndo {
            track_a: touch_a
                .then(|| self.current_log(MtcCaTrack::TrackAPublicWebPki).capture_undo()),
            track_b: touch_b
                .then(|| self.current_log(MtcCaTrack::TrackBSovereignAgent).capture_undo()),
        }
    }

    /// Reverts a dual-track append in **`O(Δ)`** time without re-reading existing tiles (`R2-MT-01`).
    pub fn rollback_dual_track_undo(&mut self, undo: MtcDualTrackUndo) -> Result<(), String> {
        let mut first_err: Option<String> = None;
        if let Some(ua) = undo.track_a {
            let log_no = ua.log_number;
            if let Some(log) = self.track_a_logs.get_mut(&log_no) {
                if let Err(e) = log.rollback_undo(ua) {
                    first_err = Some(e);
                }
            } else {
                first_err = Some(format!("MISSING_TRACK_A_UNDO_LOG: {log_no}"));
            }
        }
        if let Some(ub) = undo.track_b {
            let log_no = ub.log_number;
            if let Some(log) = self.track_b_logs.get_mut(&log_no) {
                if let Err(e) = log.rollback_undo(ub) {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            } else if first_err.is_none() {
                first_err = Some(format!("MISSING_TRACK_B_UNDO_LOG: {log_no}"));
            }
        }
        if self.base_dir.is_some() {
            if let Err(e) = self.persist_dual_commit_marker() {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub fn historical_generations_digest(&self) -> [u8; 32] {
        let has_hist_a = self.track_a_logs.len() > 1 || !self.track_a_retired_ranges.is_empty();
        let has_hist_b = self.track_b_logs.len() > 1 || !self.track_b_retired_ranges.is_empty();
        if !has_hist_a && !has_hist_b {
            return [0u8; 32];
        }
        let mut h = Sha256::new();
        h.update(b"RTA-MTC-HIST-GENS-V3|");
        h.update((self.track_a_logs.len().saturating_sub(1) as u32).to_be_bytes());
        for (&no, log) in self.track_a_logs.iter() {
            if no != self.track_a_current_log {
                h.update(no.to_be_bytes());
                h.update(log.tree_size().to_be_bytes());
                h.update(log.root_hash());
            }
        }
        h.update((self.track_a_retired_ranges.len() as u32).to_be_bytes());
        for r in &self.track_a_retired_ranges {
            h.update(r.start_inclusive.to_be_bytes());
            h.update(r.end_inclusive.to_be_bytes());
        }
        h.update((self.track_b_logs.len().saturating_sub(1) as u32).to_be_bytes());
        for (&no, log) in self.track_b_logs.iter() {
            if no != self.track_b_current_log {
                h.update(no.to_be_bytes());
                h.update(log.tree_size().to_be_bytes());
                h.update(log.root_hash());
            }
        }
        h.update((self.track_b_retired_ranges.len() as u32).to_be_bytes());
        for r in &self.track_b_retired_ranges {
            h.update(r.start_inclusive.to_be_bytes());
            h.update(r.end_inclusive.to_be_bytes());
        }
        h.finalize().into()
    }

    pub fn ct_commitment_root(&self) -> [u8; 32] {
        let la = self.current_log(MtcCaTrack::TrackAPublicWebPki);
        let lb = self.current_log(MtcCaTrack::TrackBSovereignAgent);
        let hist = self.historical_generations_digest();
        if self.track_a_current_log == TRACK_A_INITIAL_LOG_NUMBER
            && self.track_b_current_log == TRACK_B_INITIAL_LOG_NUMBER
            && la.tree_size() == 0
            && lb.tree_size() == 0
            && hist == [0u8; 32]
        {
            return [0u8; 32];
        }
        let mut h = Sha256::new();
        h.update(b"RTA-MTC-DUAL-TRACK-ROOT-V3|");
        h.update(self.pen.to_be_bytes());
        h.update(self.track_a_current_log.to_be_bytes());
        h.update(la.tree_size().to_be_bytes());
        h.update(la.root_hash());
        h.update(self.track_b_current_log.to_be_bytes());
        h.update(lb.tree_size().to_be_bytes());
        h.update(lb.root_hash());
        if hist != [0u8; 32] {
            h.update(hist);
        }
        h.finalize().into()
    }

    /// Apply the generation transitions before appending a block's leaves. The caller
    /// owns rollback and must wait for a durable anchor before sweeping retired directories.
    pub fn apply_lifecycle_ops(&mut self, ops: &[MtcLifecycleOp]) -> Result<(), String> {
        for op in ops {
            match op {
                MtcLifecycleOp::RotateLog {
                    track,
                    new_log_number,
                    post_historical_digest,
                } => {
                    if self.rotate_to_next_log(*track)? != *new_log_number
                        || self.historical_generations_digest() != **post_historical_digest
                    {
                        return Err("MTC_DELTA_ROTATE_DIGEST_MISMATCH".into());
                    }
                }
                MtcLifecycleOp::PruneExpiredLogs {
                    track,
                    cutoff_unix_secs,
                    pruned_logs,
                    post_historical_digest,
                } => {
                    if &self.stage_prune_expired_logs(*track, *cutoff_unix_secs)? != pruned_logs
                        || self.historical_generations_digest() != **post_historical_digest
                    {
                        return Err("MTC_DELTA_PRUNE_DIGEST_MISMATCH".into());
                    }
                }
            }
        }
        Ok(())
    }

    pub fn rotate_to_next_log(&mut self, track: MtcCaTrack) -> Result<u16, String> {
        let cur = self.current_log_number(track);
        let max_no = match track {
            MtcCaTrack::TrackAPublicWebPki => TRACK_A_MAX_LOG_NUMBER,
            MtcCaTrack::TrackBSovereignAgent => TRACK_B_MAX_LOG_NUMBER,
        };
        if cur >= max_no {
            return Err("MTC_LOG_NUMBER_EXHAUSTED_IN_TRACK_PARTITION".into());
        }
        let next = cur + 1;
        let ca_id = track.ca_id(self.pen);
        let was_frontier_only = self.current_log(track).is_frontier_only();
        if self.current_log(track).defer_wal_sync {
            let _ = self.current_log_mut(track).flush_deferred_wal_sync()?;
        }
        if self.base_dir.is_some() && !was_frontier_only {
            self.current_log(track)
                .persist_checkpoint_and_compact_wal(0, false, false)?;
        } else {
            self.current_log(track).close_append_handle();
        }
        let dir = if was_frontier_only {
            None
        } else {
            self.base_dir
                .as_ref()
                .map(|b| Self::generation_dir(b, track, next))
        };
        let mut new_log = MtcTiledIssuanceLog::new(ca_id, track, next, dir)?;
        if was_frontier_only {
            new_log = new_log.to_frontier_only_clone();
        }
        match track {
            MtcCaTrack::TrackAPublicWebPki => {
                self.track_a_logs.insert(next, new_log);
                self.track_a_current_log = next;
            }
            MtcCaTrack::TrackBSovereignAgent => {
                self.track_b_logs.insert(next, new_log);
                self.track_b_current_log = next;
            }
        }
        self.persist_index()?;
        self.persist_dual_commit_marker()?;
        Ok(next)
    }

    fn enqueue_retired_path_deletion(retired: PathBuf) {
        if !retired.exists() {
            return;
        }
        // One worker and a bounded set of outstanding paths across all stores.
        // If full, a later sweep retries the already-renamed generation.
        use std::sync::{mpsc, OnceLock};
        static PENDING: Mutex<std::collections::BTreeSet<PathBuf>> =
            Mutex::new(std::collections::BTreeSet::new());
        static WORKER: OnceLock<Option<mpsc::SyncSender<PathBuf>>> = OnceLock::new();
        let worker = WORKER.get_or_init(|| {
            let (tx, rx) = mpsc::sync_channel::<PathBuf>(64);
            std::thread::Builder::new()
                .name("mtc-prune".into())
                .spawn(move || {
                    while let Ok(path) = rx.recv() {
                        let _ = fs::remove_dir_all(&path);
                        PENDING.lock().unwrap().remove(&path);
                    }
                })
                .ok()
                .map(|_| tx)
        });
        if let Some(tx) = worker {
            let mut pending = PENDING.lock().unwrap();
            if pending.insert(retired.clone()) && tx.try_send(retired.clone()).is_err() {
                pending.remove(&retired);
            }
        }
    }

    // The retired index is already durable (or an uncommitted future generation is being rolled back).
    // Rename to a collision-free retired path first so serving stops immediately even if an earlier
    // `<gen>.retired` directory has not finished background deletion yet.
    fn retire_directory(dir: &Path) {
        static RETIRE_SEQ: AtomicU64 = AtomicU64::new(1);
        let default_retired = dir.with_extension("retired");
        if dir.exists() {
            let target = if !default_retired.exists() {
                default_retired.clone()
            } else {
                let seq = RETIRE_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
                dir.with_extension(format!("retired-{}-{seq}", std::process::id()))
            };
            if fs::rename(dir, &target).is_ok() {
                Self::enqueue_retired_path_deletion(target);
            } else {
                let seq = RETIRE_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
                let fallback = dir.with_extension(format!("retired-{}-{seq}", std::process::id()));
                if fs::rename(dir, &fallback).is_ok() {
                    Self::enqueue_retired_path_deletion(fallback);
                }
            }
        }
        if default_retired.exists() {
            Self::enqueue_retired_path_deletion(default_retired);
        }
    }

    pub fn sweep_retired_directories(&self) {
        let Some(ref base) = self.base_dir else {
            return;
        };
        for (track, ranges) in [
            (MtcCaTrack::TrackAPublicWebPki, &self.track_a_retired_ranges),
            (MtcCaTrack::TrackBSovereignAgent, &self.track_b_retired_ranges),
        ] {
            for r in ranges {
                let no = (r.start_inclusive >> 48) as u16;
                if r.start_inclusive == ((no as u64) << 48)
                    && r.end_inclusive == (((no as u64) << 48) | 0x0000_FFFF_FFFF_FFFF)
                {
                    let dir = Self::generation_dir(base, track, no);
                    Self::retire_directory(&dir);
                }
            }
            if let Ok(entries) = fs::read_dir(base.join(track.slug())) {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let Some(s) = name.to_str() else {
                        continue;
                    };
                    if s.starts_with("log-") && s.contains(".retired") {
                        Self::enqueue_retired_path_deletion(entry.path());
                    }
                }
            }
        }
    }

    /// Restores `self` to a pre-lifecycle `prev_full` snapshot, first rolling back any on-disk
    /// `append.wal` / sealed-tile writes on surviving generations and retiring any newly created
    /// generation directories that did not exist in `prev_full`.
    pub fn restore_full_snapshot_after_undo(
        &mut self,
        prev_full: Self,
        mtc_undo: Option<MtcDualTrackUndo>,
    ) -> Result<(), String> {
        let (ua_opt, ub_opt) = match mtc_undo {
            Some(u) => (u.track_a, u.track_b),
            None => (None, None),
        };
        let mut first_err: Option<String> = None;
        for (cur_map, prev_map, undo_opt) in [
            (&mut self.track_a_logs, &prev_full.track_a_logs, ua_opt),
            (&mut self.track_b_logs, &prev_full.track_b_logs, ub_opt),
        ] {
            let mut undo_slot = undo_opt;
            let nos: Vec<u16> = cur_map.keys().copied().collect();
            for no in nos {
                if let Some(prev_arc) = prev_map.get(&no) {
                    let prev_sz = prev_arc.tree_size();
                    let needs_mut = {
                        let cur_arc = &cur_map[&no];
                        if Arc::ptr_eq(cur_arc, prev_arc) {
                            cur_arc.close_append_handle();
                            false
                        } else if cur_arc.tree_size() > prev_sz || cur_arc.defer_wal_sync {
                            true
                        } else {
                            cur_arc.close_append_handle();
                            false
                        }
                    };
                    if needs_mut {
                        let cur_log = cur_map.get_mut(&no).unwrap();
                        cur_log.abort_deferred_wal_sync();
                        if cur_log.tree_size() > prev_sz {
                            let matched_undo = undo_slot.take_if(|u| {
                                u.log_number == no && u.prev_frontier.tree_size == prev_sz
                            });
                            let res = if let Some(u) = matched_undo {
                                cur_log.rollback_undo(u)
                            } else if cur_log.log_dir.is_some() && !cur_log.is_frontier_only() {
                                cur_log.truncate_to_size(prev_sz)
                            } else {
                                Ok(())
                            };
                            if let Err(e) = res {
                                if first_err.is_none() {
                                    first_err = Some(e);
                                }
                            }
                        } else {
                            cur_log.close_append_handle();
                        }
                    }
                } else {
                    if cur_map[&no].defer_wal_sync {
                        cur_map.get_mut(&no).unwrap().abort_deferred_wal_sync();
                    }
                    if let Some(removed) = cur_map.remove(&no) {
                        removed.close_append_handle();
                        if let Some(ref dir) = removed.log_dir {
                            Self::retire_directory(dir);
                        }
                    }
                }
            }
        }
        *self = prev_full;
        if let Err(e) = self.sync_index_and_commit_marker_if_disk_backed() {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Updates in-memory active generations and `retired_ranges` + `store_index.cbor` without yet
    /// unlinking physical directories on disk (safe across speculative `LedgerUndo` rollbacks; `C2`, `R4`).
    pub fn stage_prune_expired_logs(
        &mut self,
        track: MtcCaTrack,
        now_unix: u64,
    ) -> Result<Vec<u16>, String> {
        let candidates = self.eligible_expired_logs(track, now_unix);
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        {
            let (logs, retired) = match track {
                MtcCaTrack::TrackAPublicWebPki => {
                    (&mut self.track_a_logs, &mut self.track_a_retired_ranges)
                }
                MtcCaTrack::TrackBSovereignAgent => {
                    (&mut self.track_b_logs, &mut self.track_b_retired_ranges)
                }
            };
            for &no in &candidates {
                let start_s = (no as u64) << 48;
                let end_s = start_s | 0x0000_FFFF_FFFF_FFFF;
                let range = RevokedSerialRange::inclusive(start_s, end_s);
                if !retired.contains(&range) {
                    retired.push(range);
                }
                if let Some(removed) = logs.remove(&no) {
                    removed.close_append_handle();
                }
            }
        }
        self.persist_index()?;
        Ok(candidates)
    }

    pub fn prune_expired_logs(
        &mut self,
        track: MtcCaTrack,
        now_unix: u64,
    ) -> Result<Vec<u16>, String> {
        let candidates = self.stage_prune_expired_logs(track, now_unix)?;
        self.sweep_retired_directories();
        Ok(candidates)
    }

    /// Syncs `store_index.cbor` and `dual_commit.cbor` after a `LedgerUndo` restores a full store snapshot (`C2`).
    pub fn sync_index_and_commit_marker_if_disk_backed(&self) -> Result<(), String> {
        if self.base_dir.is_some() {
            self.persist_index()?;
            self.persist_dual_commit_marker()?;
        }
        Ok(())
    }

    #[inline]
    pub fn is_disk_backed(&self) -> bool {
        self.base_dir.is_some()
    }

    #[inline]
    pub fn is_frontier_only(&self) -> bool {
        self.track_a_logs.values().any(|l| l.is_frontier_only())
            || self.track_b_logs.values().any(|l| l.is_frontier_only())
    }

    /// Returns an `O(1)` (`~4 KiB`) frontier-only mirror of this store with identical
    /// `ct_commitment_root()`, `tree_size()`, and `frontier()`, holding zero entry wires (`R2-MT-02`).
    pub fn to_frontier_only_clone(&self) -> Self {
        Self {
            pen: self.pen,
            base_dir: None,
            track_a_logs: self
                .track_a_logs
                .iter()
                .map(|(&no, l)| (no, l.to_frontier_only_clone()))
                .collect(),
            track_a_current_log: self.track_a_current_log,
            track_a_retired_ranges: self.track_a_retired_ranges.clone(),
            track_b_logs: self
                .track_b_logs
                .iter()
                .map(|(&no, l)| (no, l.to_frontier_only_clone()))
                .collect(),
            track_b_current_log: self.track_b_current_log,
            track_b_retired_ranges: self.track_b_retired_ranges.clone(),
        }
    }

    /// Encodes a compact `b"MTFO"` frontier-only snapshot (`O(generations)`, zero entry wires; `R2-MT-02`).
    pub fn to_frontier_only_bytes(&self) -> Result<Vec<u8>, String> {
        let export_gens = |map: &Generations| -> Vec<FrontierOnlyGenCbor> {
            map.iter()
                .map(|(&no, log)| FrontierOnlyGenCbor {
                    log_number: no,
                    tree_size: log.frontier.tree_size,
                    frontier_peaks: log.frontier.peaks.to_vec(),
                    max_not_after_unix: log.max_not_after_unix,
                })
                .collect()
        };
        let snap = FrontierOnlyDualTrackStoreCbor {
            pen: self.pen,
            track_a_current_log: self.track_a_current_log,
            track_a_retired_ranges: self.track_a_retired_ranges.clone(),
            track_a_generations: export_gens(&self.track_a_logs),
            track_b_current_log: self.track_b_current_log,
            track_b_retired_ranges: self.track_b_retired_ranges.clone(),
            track_b_generations: export_gens(&self.track_b_logs),
        };
        let body = cbor2::to_canonical_vec(&snap)
            .map_err(|e| format!("ENCODE_MTC_FRONTIER_ONLY: {e}"))?;
        let mut out = Vec::with_capacity(4 + body.len());
        out.extend_from_slice(b"MTFO");
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Decodes a `b"MTFO"` frontier-only snapshot if `bytes` starts with `b"MTFO"` (`R2-MT-02`).
    pub fn from_frontier_only_bytes(bytes: &[u8]) -> Result<Option<Self>, String> {
        if !bytes.starts_with(b"MTFO") {
            return Ok(None);
        }
        let snap: FrontierOnlyDualTrackStoreCbor = cbor2::from_slice(&bytes[4..])
            .map_err(|e| format!("DECODE_MTC_FRONTIER_ONLY: {e}"))?;
        let restore_gens = |track: MtcCaTrack,
                            gens: Vec<FrontierOnlyGenCbor>,
                            cur_no: u16|
         -> Result<Generations, String> {
            let ca_id = track.ca_id(snap.pen);
            let mut out = Generations::default();
            for g in gens {
                if !track.allows_log_number(g.log_number) || g.frontier_peaks.len() != 48 {
                    return Err("INVALID_FRONTIER_ONLY_GEN".into());
                }
                let mut peaks = [ByteArray::new([0u8; 32]); 48];
                for (i, p) in g.frontier_peaks.into_iter().enumerate() {
                    peaks[i] = p;
                }
                out.insert(
                    g.log_number,
                    MtcTiledIssuanceLog {
                        ca_id: ca_id.clone(),
                        track,
                        log_number: g.log_number,
                        frontier: MtcSingleLogFrontier {
                            log_number: g.log_number,
                            tree_size: g.tree_size,
                            peaks,
                        },
                        tail_hash_tiles: core::array::from_fn(|_| Vec::new()),
                        tail_entries: Vec::new(),
                        mem_hash_tiles: Default::default(),
                        mem_entry_tiles: Default::default(),
                        disk_cache: Arc::new(ShardedTileCache::default()),
                        fsync_ops: Arc::new(AtomicU64::new(0)),
                        max_not_after_unix: g.max_not_after_unix,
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
                        landmarks: Arc::new(MtcLandmarkBundle::new(g.log_number)),
                        log_dir: None,
                        frontier_only: true,
                    },
                );
            }
            if !out.contains_key(&cur_no) {
                return Err("FRONTIER_ONLY_MISSING_CURRENT_GEN".into());
            }
            Ok(out)
        };
        Ok(Some(Self {
            pen: snap.pen,
            base_dir: None,
            track_a_logs: restore_gens(
                MtcCaTrack::TrackAPublicWebPki,
                snap.track_a_generations,
                snap.track_a_current_log,
            )?,
            track_a_current_log: snap.track_a_current_log,
            track_a_retired_ranges: snap.track_a_retired_ranges,
            track_b_logs: restore_gens(
                MtcCaTrack::TrackBSovereignAgent,
                snap.track_b_generations,
                snap.track_b_current_log,
            )?,
            track_b_current_log: snap.track_b_current_log,
            track_b_retired_ranges: snap.track_b_retired_ranges,
        }))
    }

    /// Inspects a `b"MTDA"` disk-anchor payload without requiring a tile directory, returning
    /// `(track_a_current_log, track_b_current_log, track_a_retired, track_b_retired)` so in-memory
    /// journal replay can skip pruned generations and align rotations before applying metadata (`M08`).
    #[allow(clippy::type_complexity)]
    pub fn inspect_disk_anchor_layout(
        anchor_bytes: &[u8],
    ) -> Result<Option<(u16, u16, Vec<RevokedSerialRange>, Vec<RevokedSerialRange>)>, String> {
        if !anchor_bytes.starts_with(b"MTDA") {
            return Ok(None);
        }
        let anchor: DiskDualTrackStoreAnchorCbor = cbor2::from_slice(&anchor_bytes[4..])
            .map_err(|e| format!("DECODE_MTC_DISK_ANCHOR: {e}"))?;
        Ok(Some((
            anchor.track_a_current_log,
            anchor.track_b_current_log,
            anchor.track_a_retired_ranges,
            anchor.track_b_retired_ranges,
        )))
    }

    /// Removes a retired/pruned log generation in memory (used during journal replay when an
    /// in-memory store skips previously pruned generations; `M08`).
    pub fn drop_retired_generation_in_memory(
        &mut self,
        track: MtcCaTrack,
        log_number: u16,
        range: RevokedSerialRange,
    ) {
        let (logs, retired) = match track {
            MtcCaTrack::TrackAPublicWebPki => {
                (&mut self.track_a_logs, &mut self.track_a_retired_ranges)
            }
            MtcCaTrack::TrackBSovereignAgent => {
                (&mut self.track_b_logs, &mut self.track_b_retired_ranges)
            }
        };
        logs.remove(&log_number);
        if !retired.contains(&range) {
            retired.push(range);
        }
    }

    /// Exports the ledger's reference to this store: under 100 bytes per generation when the tiles,
    /// checkpoints and landmarks live in an on-disk `mtc_tiles` directory (`MT-02`).
    pub fn to_disk_anchor_bytes(&self) -> Result<Vec<u8>, String> {
        let export_gens = |map: &Generations| -> Vec<DiskGenerationAnchorCbor> {
            map.iter()
                .map(|(&no, log)| DiskGenerationAnchorCbor {
                    log_number: no,
                    tree_size: log.tree_size(),
                    root_hash: ByteArray::new(log.root_hash()),
                    max_not_after_unix: log.max_not_after_unix,
                    landmark_count: log.landmarks.records.len() as u64,
                    publication: log.log_dir.is_none().then(|| GenerationPublicationCbor {
                        latest_checkpoint: log.latest_checkpoint.clone(),
                        landmarks: (*log.landmarks).clone(),
                        recent_checkpoints: log
                            .recent_checkpoints
                            .iter()
                            .map(|cp| (**cp).clone())
                            .collect(),
                    }),
                })
                .collect()
        };
        let anchor = DiskDualTrackStoreAnchorCbor {
            pen: self.pen,
            track_a_current_log: self.track_a_current_log,
            track_a_retired_ranges: self.track_a_retired_ranges.clone(),
            track_a_generations: export_gens(&self.track_a_logs),
            track_b_current_log: self.track_b_current_log,
            track_b_retired_ranges: self.track_b_retired_ranges.clone(),
            track_b_generations: export_gens(&self.track_b_logs),
        };
        let body = cbor2::to_canonical_vec(&anchor)
            .map_err(|e| format!("ENCODE_MTC_DISK_ANCHOR: {e}"))?;
        let mut out = Vec::with_capacity(4 + body.len());
        out.extend_from_slice(b"MTDA");
        out.extend_from_slice(&body);
        Ok(out)
    }

    #[cfg(any(test, feature = "standalone-gateway"))]
    fn all_logs(&self) -> impl Iterator<Item = (u16, &MtcTiledIssuanceLog)> {
        self.track_a_logs
            .iter()
            .chain(self.track_b_logs.iter())
            .map(|(&no, log)| (no, &**log))
    }

    #[cfg(any(test, feature = "standalone-gateway"))]
    pub(crate) fn publication_mark(&self) -> MtcPublicationMark {
        MtcPublicationMark(
            self.all_logs()
                .map(|(no, log)| {
                    let checkpoint = log.latest_checkpoint.as_ref().map(|cp| {
                        (
                            cp.tree_size,
                            cp.timestamp_unix,
                            checkpoint_publication_digest(cp),
                        )
                    });
                    (no, (log.landmarks.records.len(), checkpoint))
                })
                .collect(),
        )
    }

    /// Landmarks and checkpoints published since `mark`. A ledger WAL has to carry them: reopening
    /// the ledger rolls the logs back to its last full snapshot, which drops everything that was
    /// published for later entries, and then grows them again.
    #[cfg(any(test, feature = "standalone-gateway"))]
    pub(crate) fn published_since(&self, mark: &MtcPublicationMark) -> Vec<MtcPublicationDelta> {
        self.all_logs()
            .filter_map(|(no, log)| {
                // Every log starts with landmark zero.
                let (landmarks, checkpoint) = mark.0.get(&no).copied().unwrap_or((1, None));
                let new_landmarks = log.landmarks.records.get(landmarks..).unwrap_or_default();
                let new_checkpoint = log.latest_checkpoint.as_ref().filter(|cp| {
                    checkpoint
                        != Some((
                            cp.tree_size,
                            cp.timestamp_unix,
                            checkpoint_publication_digest(cp),
                        ))
                });
                (new_checkpoint.is_some() || !new_landmarks.is_empty()).then(|| {
                    MtcPublicationDelta {
                        log_number: no,
                        latest_checkpoint: new_checkpoint.cloned(),
                        landmarks: new_landmarks.to_vec(),
                    }
                })
            })
            .collect()
    }

    /// Publishes `published` (oldest first) again once the logs hold their entries again. What is
    /// still there is skipped.
    #[cfg(any(test, feature = "standalone-gateway"))]
    pub(crate) fn restore_publications(
        &mut self,
        published: Vec<MtcPublicationDelta>,
    ) -> Result<(), String> {
        let mut restored = std::collections::BTreeSet::new();
        for p in published {
            let track = if MtcCaTrack::TrackAPublicWebPki.allows_log_number(p.log_number) {
                MtcCaTrack::TrackAPublicWebPki
            } else {
                MtcCaTrack::TrackBSovereignAgent
            };
            let Some(log) = self.log_mut(track, p.log_number) else {
                continue; // Retired since.
            };
            let known = log.landmarks.records.len() as u64;
            Arc::make_mut(&mut log.landmarks).records.extend(
                p.landmarks
                    .into_iter()
                    .filter(|lm| lm.landmark_number >= known),
            );
            if let Some(cp) = p.latest_checkpoint {
                let newest = log.latest_checkpoint.as_ref();
                if newest.map_or(true, |old| {
                    (old.tree_size, old.timestamp_unix) <= (cp.tree_size, cp.timestamp_unix)
                }) {
                    log.record_published_checkpoint(cp);
                }
            }
            log.checkpoint_bodies = Default::default();
            log.landmarks_body = Default::default();
            restored.insert((track, p.log_number));
        }
        for (track, log_number) in restored {
            if let Some(log) = self.log(track, log_number) {
                log.validate_landmarks_and_checkpoint_integrity()?;
                log.persist_checkpoint_and_compact_wal(0, false, true)?;
            }
        }
        Ok(())
    }

    /// Snapshots any durable `meta.cbor` landmarks and checkpoints currently on disk under
    /// `base_dir` BEFORE an older ledger snapshot temporarily truncates the logs prior to WAL /
    /// journal replay. Call [`Self::salvage_valid_publications`] once replay completes so no
    /// already-published Landmark or checkpoint over committed leaves can be lost or equivocated.
    pub fn read_disk_publications(base_dir: &Path) -> Vec<MtcPublicationDelta> {
        let mut out = Vec::new();
        for track in [
            MtcCaTrack::TrackAPublicWebPki,
            MtcCaTrack::TrackBSovereignAgent,
        ] {
            let Ok(entries) = fs::read_dir(base_dir.join(track.slug())) else {
                continue;
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(s) = name.to_str() else {
                    continue;
                };
                let Some(no_str) = s.strip_prefix("log-") else {
                    continue;
                };
                if no_str.contains('.') {
                    continue;
                }
                let Ok(no) = no_str.parse::<u16>() else {
                    continue;
                };
                if !track.allows_log_number(no) {
                    continue;
                }
                let Ok(raw) = fs::read(entry.path().join("meta.cbor")) else {
                    continue;
                };
                let Ok(meta) = decode_checksummed_ctrl_cbor::<PersistedGenerationMeta>(
                    &raw,
                    "DECODE_PUBLICATION_META",
                ) else {
                    continue;
                };
                if meta.track != track || meta.log_number != no {
                    continue;
                }
                let landmarks = meta
                    .landmarks
                    .records
                    .get(1..)
                    .unwrap_or_default()
                    .to_vec();
                if meta.latest_checkpoint.is_some() || !landmarks.is_empty() {
                    out.push(MtcPublicationDelta {
                        log_number: no,
                        latest_checkpoint: meta.latest_checkpoint,
                        landmarks,
                    });
                }
            }
        }
        out.sort_by_key(|p| p.log_number);
        out
    }

    /// Re-attaches any pre-truncation `meta.cbor` landmarks and checkpoints captured by
    /// [`Self::read_disk_publications`] whose covered leaves and RFC 9162 subtree hashes match the
    /// post-replay committed log state, discarding anything that belonged to uncommitted tail leaves.
    pub fn salvage_valid_publications(
        &mut self,
        candidates: Vec<MtcPublicationDelta>,
    ) -> Result<(), String> {
        let mut touched = std::collections::BTreeSet::new();
        for p in candidates {
            let track = if MtcCaTrack::TrackAPublicWebPki.allows_log_number(p.log_number) {
                MtcCaTrack::TrackAPublicWebPki
            } else if MtcCaTrack::TrackBSovereignAgent.allows_log_number(p.log_number) {
                MtcCaTrack::TrackBSovereignAgent
            } else {
                continue;
            };
            let Some(log) = self.log_mut(track, p.log_number) else {
                continue;
            };
            if log.is_frontier_only() {
                continue;
            }
            let cur_n = log.tree_size();
            let mut changed = false;

            for lm in p.landmarks {
                let expected_no = log.landmarks.records.len() as u64;
                if lm.landmark_number < expected_no {
                    continue;
                }
                if lm.landmark_number != expected_no {
                    break;
                }
                let prev = log.landmarks.records.last().unwrap();
                if lm.tree_size <= prev.tree_size
                    || lm.tree_size > cur_n
                    || lm.expiry_unix < prev.expiry_unix
                {
                    break;
                }
                let Ok(((ls, le), (rs, re))) =
                    find_covering_subtrees(prev.tree_size, lm.tree_size)
                else {
                    break;
                };
                if (lm.left_subtree.start, lm.left_subtree.end) != (ls, le)
                    || (lm.right_subtree.start, lm.right_subtree.end) != (rs, re)
                {
                    break;
                }
                let subtrees_match = [lm.left_subtree, lm.right_subtree].iter().all(|sub| {
                    if sub.start < sub.end {
                        log.subtree_hash(sub.start, sub.end)
                            .is_ok_and(|h| ct_eq_bytes(&h, &*sub.subtree_hash))
                    } else {
                        sub.start == sub.end && *sub.subtree_hash == EMPTY_TREE_SHA256
                    }
                });
                if !subtrees_match {
                    break;
                }
                Arc::make_mut(&mut log.landmarks).records.push(lm);
                changed = true;
            }

            if let Some(cp) = p.latest_checkpoint {
                // meta.cbor is synced before the WAL records a publication. On a tie,
                // disk can already hold a different targeted covering from the same second.
                let should_restore = log.latest_checkpoint.as_ref().is_none_or(|old| {
                    old != &cp
                        && (old.tree_size, old.timestamp_unix) <= (cp.tree_size, cp.timestamp_unix)
                });
                if should_restore
                    && cp.ca_id == log.ca_id
                    && cp.log_number == log.log_number
                    && cp.tree_size <= cur_n
                    && cp.tree_size >= log.landmarks.latest_tree_size()
                    && cp.validate_covering_ranges().is_ok()
                {
                    let root_ok = if cp.tree_size == cur_n {
                        ct_eq_bytes(&*cp.root_hash, &log.root_hash())
                    } else {
                        log.subtree_hash(0, cp.tree_size)
                            .is_ok_and(|h| ct_eq_bytes(&*cp.root_hash, &h))
                    };
                    let coverings_ok = [cp.left_covering, cp.right_covering].iter().all(|sub| {
                        if sub.start < sub.end {
                            log.subtree_hash(sub.start, sub.end)
                                .is_ok_and(|h| ct_eq_bytes(&h, &*sub.subtree_hash))
                        } else {
                            sub.start == sub.end && *sub.subtree_hash == EMPTY_TREE_SHA256
                        }
                    });
                    if root_ok && coverings_ok {
                        log.record_published_checkpoint(cp);
                        changed = true;
                    }
                }
            }

            if changed {
                log.checkpoint_bodies = Default::default();
                log.landmarks_body = Default::default();
                touched.insert((track, p.log_number));
            }
        }
        for (track, log_number) in touched {
            if let Some(log) = self.log(track, log_number) {
                log.validate_landmarks_and_checkpoint_integrity()?;
                log.persist_checkpoint_and_compact_wal(0, false, true)?;
            }
        }
        Ok(())
    }

    /// Opens `base_dir` in `O(log N + Δ_wal)` and reconciles any crash-tail entries / checkpoints
    /// against `anchor_bytes` if `anchor_bytes` is a `b"MTDA"` disk-anchor reference (`MT-02`).
    /// Returns `Ok(None)` if `anchor_bytes` is a portable in-memory snapshot instead.
    pub fn open_and_reconcile_disk_anchor(
        base_dir: PathBuf,
        anchor_bytes: &[u8],
    ) -> Result<Option<Self>, String> {
        if !anchor_bytes.starts_with(b"MTDA") {
            return Ok(None);
        }
        let anchor: DiskDualTrackStoreAnchorCbor = cbor2::from_slice(&anchor_bytes[4..])
            .map_err(|e| format!("DECODE_MTC_DISK_ANCHOR: {e}"))?;
        let mut store = Self::open_indexed(base_dir, anchor.pen)?;
        store.apply_disk_anchor_reconcile(anchor, true)?;
        store.sweep_retired_directories();
        Ok(Some(store))
    }

    /// Re-applies checkpoint / landmark / retired-range metadata from a `b"MTDA"` disk anchor
    /// onto an already-replayed disk store (`MT-02`).
    pub fn apply_disk_anchor_meta(&mut self, anchor_bytes: &[u8]) -> Result<(), String> {
        if !anchor_bytes.starts_with(b"MTDA") {
            return Ok(());
        }
        let anchor: DiskDualTrackStoreAnchorCbor = cbor2::from_slice(&anchor_bytes[4..])
            .map_err(|e| format!("DECODE_MTC_DISK_ANCHOR: {e}"))?;
        self.apply_disk_anchor_reconcile(anchor, false)
    }

    fn apply_disk_anchor_reconcile(
        &mut self,
        anchor: DiskDualTrackStoreAnchorCbor,
        allow_truncate: bool,
    ) -> Result<(), String> {
        if anchor.pen != self.pen {
            return Err("MTC_DISK_ANCHOR_PEN_MISMATCH".into());
        }
        self.track_a_current_log = anchor.track_a_current_log;
        self.track_a_retired_ranges = anchor.track_a_retired_ranges;
        self.track_b_current_log = anchor.track_b_current_log;
        self.track_b_retired_ranges = anchor.track_b_retired_ranges;

        for (track, gens) in [
            (MtcCaTrack::TrackAPublicWebPki, anchor.track_a_generations),
            (MtcCaTrack::TrackBSovereignAgent, anchor.track_b_generations),
        ] {
            let map = match track {
                MtcCaTrack::TrackAPublicWebPki => &mut self.track_a_logs,
                MtcCaTrack::TrackBSovereignAgent => &mut self.track_b_logs,
            };
            if allow_truncate {
                let expected_nos: std::collections::BTreeSet<u16> =
                    gens.iter().map(|g| g.log_number).collect();
                let extra_nos: Vec<u16> = map
                    .keys()
                    .copied()
                    .filter(|no| !expected_nos.contains(no))
                    .collect();
                for no in extra_nos {
                    if let Some(removed) = map.remove(&no) {
                        removed.close_append_handle();
                        if let Some(ref dir) = removed.log_dir {
                            Self::retire_directory(dir);
                        }
                    }
                }
            }
            for g in gens {
                // A prune that never reached the snapshot has already left the index.
                if allow_truncate && !map.contains_key(&g.log_number) {
                    if let Some(base) = &self.base_dir {
                        let dir = Self::generation_dir(base, track, g.log_number);
                        if dir.join("meta.cbor").exists() {
                            let log = MtcTiledIssuanceLog::open_from_dir_verified(
                                dir,
                                &track.ca_id(self.pen),
                                track,
                                g.log_number,
                            )?;
                            map.insert(g.log_number, log);
                        }
                    }
                }
                let Some(log) = map.get_mut(&g.log_number) else {
                    return Err(format!(
                        "MTC_DISK_ANCHOR_MISSING_ON_DISK_GENERATION: track={} log={}",
                        track.slug(),
                        g.log_number
                    ));
                };
                if log.tree_size() > g.tree_size {
                    if !allow_truncate {
                        return Err("MTC_DISK_ANCHOR_UNEXPECTED_EXTRA_ENTRIES".into());
                    }
                    // Crash occurred after `mtc_tiles/append.wal` flush before `state.cbor`/`gateway.wal`:
                    // roll back uncommitted tail entries before replaying `gateway.wal`.
                    if log.landmarks.latest_tree_size() > g.tree_size {
                        Arc::make_mut(&mut log.landmarks)
                            .records
                            .retain(|lm| lm.tree_size <= g.tree_size);
                    }
                    log.truncate_to_size(g.tree_size)?;
                } else if log.tree_size() < g.tree_size {
                    return Err(format!(
                        "MTC_DISK_ANCHOR_TRUNCATED_ON_DISK_GENERATION: expected {}, found {}",
                        g.tree_size,
                        log.tree_size()
                    ));
                }
                if log.root_hash() != *g.root_hash {
                    return Err("MTC_DISK_ANCHOR_ROOT_HASH_MISMATCH".into());
                }
                log.max_not_after_unix = g.max_not_after_unix.max(log.max_not_after_unix);
                match g.publication {
                    Some(p) => {
                        log.latest_checkpoint = p.latest_checkpoint;
                        log.recent_checkpoints =
                            p.recent_checkpoints.into_iter().map(Arc::new).collect();
                        log.landmarks = Arc::new(p.landmarks);
                    }
                    None if log.log_dir.is_none() => {
                        return Err("MTC_DISK_ANCHOR_REQUIRES_TILE_DIRECTORY".into());
                    }
                    None if (log.landmarks.records.len() as u64) < g.landmark_count => {
                        return Err(format!(
                            "MTC_DISK_ANCHOR_LANDMARKS_LOST: expected {}, found {}",
                            g.landmark_count,
                            log.landmarks.records.len()
                        ));
                    }
                    // Checkpoints and landmarks published after the anchor cover this same tree.
                    None => {}
                }
                log.latest_checkpoint_verified_trust = None;
                log.checkpoint_bodies = Default::default();
                log.landmarks_body = Default::default();
                log.validate_landmarks_and_checkpoint_integrity()?;
                if log.log_dir.is_some() {
                    log.persist_checkpoint_and_compact_wal(0, false, true)?;
                }
            }
        }
        self.persist_index()?;
        self.persist_dual_commit_marker()?;
        Ok(())
    }

    pub fn to_portable_snapshot_bytes(&self) -> Result<Vec<u8>, String> {
        let export_gens = |map: &Generations| -> Result<Vec<PortableGenerationSnapshot>, String> {
            let mut out = Vec::with_capacity(map.len());
            for (&no, log) in map.iter() {
                let all_wires = log.collect_all_entry_wires_up_to(log.tree_size())?;
                out.push(PortableGenerationSnapshot {
                    log_number: no,
                    encoded_entries: all_wires.into_iter().map(ByteBuf::from).collect(),
                    max_not_after_unix: log.max_not_after_unix,
                    latest_checkpoint: log.latest_checkpoint.clone(),
                    landmarks: (*log.landmarks).clone(),
                    recent_checkpoints: log
                        .recent_checkpoints
                        .iter()
                        .map(|cp| (**cp).clone())
                        .collect(),
                });
            }
            Ok(out)
        };
        let snap = PortableDualTrackStoreSnapshot {
            pen: self.pen,
            track_a_current_log: self.track_a_current_log,
            track_a_retired_ranges: self.track_a_retired_ranges.clone(),
            track_a_generations: export_gens(&self.track_a_logs)?,
            track_b_current_log: self.track_b_current_log,
            track_b_retired_ranges: self.track_b_retired_ranges.clone(),
            track_b_generations: export_gens(&self.track_b_logs)?,
        };
        cbor2::to_canonical_vec(&snap).map_err(|e| format!("ENCODE_MTC_STORE_SNAPSHOT: {e}"))
    }

    pub fn from_portable_snapshot_bytes(bytes: &[u8]) -> Result<Self, String> {
        let snap: PortableDualTrackStoreSnapshot =
            cbor2::from_slice(bytes).map_err(|e| format!("DECODE_MTC_STORE_SNAPSHOT: {e}"))?;
        if !MtcCaTrack::TrackAPublicWebPki.allows_log_number(snap.track_a_current_log)
            || !MtcCaTrack::TrackBSovereignAgent.allows_log_number(snap.track_b_current_log)
        {
            return Err("MTC_STORE_SNAPSHOT_INVALID_CURRENT_LOG_PARTITION".into());
        }
        let restore_gens = |track: MtcCaTrack,
                            gens: Vec<PortableGenerationSnapshot>,
                            current_no: u16|
         -> Result<Generations, String> {
            let ca_id = track.ca_id(snap.pen);
            let mut out = Generations::default();
            for g in gens {
                if !track.allows_log_number(g.log_number) || out.contains_key(&g.log_number) {
                    return Err("MTC_STORE_SNAPSHOT_INVALID_OR_DUPLICATE_GENERATION".into());
                }
                let mut log = MtcTiledIssuanceLog::new(ca_id.clone(), track, g.log_number, None)?;
                let mut wires = Vec::with_capacity(g.encoded_entries.len());
                let mut leaves = Vec::with_capacity(g.encoded_entries.len());
                let mut recomputed_max_na = 0u64;
                for raw in g.encoded_entries {
                    let v = raw.into_vec();
                    let entry = MtcLogEntry::decode(&v)?;
                    if let MtcLogEntryPayload::TbsCertEntry(ref tbs) = entry.payload {
                        if tbs.issuer_ca_id()? != ca_id {
                            return Err("MTC_STORE_SNAPSHOT_ENTRY_CA_ID_MISMATCH".into());
                        }
                        let (_, na) = tbs.validity_unix()?;
                        recomputed_max_na = recomputed_max_na.max(na);
                    }
                    leaves.push(mtc_leaf_hash(&v));
                    wires.push(v);
                }
                if !wires.is_empty() {
                    let _ = log.ingest_validated_batch_in_memory(
                        &wires,
                        &leaves,
                        g.max_not_after_unix.max(recomputed_max_na),
                        false,
                    )?;
                } else {
                    log.max_not_after_unix = g.max_not_after_unix;
                }
                log.latest_checkpoint = g.latest_checkpoint;
                log.latest_checkpoint_verified_trust = None;
                log.checkpoint_bodies = Default::default();
                log.landmarks_body = Default::default();
                log.recent_checkpoints = g.recent_checkpoints.into_iter().map(Arc::new).collect();
                log.landmarks = Arc::new(g.landmarks);
                log.validate_landmarks_and_checkpoint_integrity()?;
                out.insert(g.log_number, log);
            }
            if !out.contains_key(&current_no) {
                return Err("MTC_STORE_SNAPSHOT_MISSING_CURRENT_GENERATION".into());
            }
            Ok(out)
        };
        let track_a_logs = restore_gens(
            MtcCaTrack::TrackAPublicWebPki,
            snap.track_a_generations,
            snap.track_a_current_log,
        )?;
        let track_b_logs = restore_gens(
            MtcCaTrack::TrackBSovereignAgent,
            snap.track_b_generations,
            snap.track_b_current_log,
        )?;
        Ok(Self {
            pen: snap.pen,
            base_dir: None,
            track_a_logs,
            track_a_current_log: snap.track_a_current_log,
            track_a_retired_ranges: snap.track_a_retired_ranges,
            track_b_logs,
            track_b_current_log: snap.track_b_current_log,
            track_b_retired_ranges: snap.track_b_retired_ranges,
        })
    }

    pub fn frontier(&self) -> MtcDualTrackFrontier {
        MtcDualTrackFrontier {
            pen: self.pen,
            track_a: self.current_log(MtcCaTrack::TrackAPublicWebPki).frontier(),
            track_b: self.current_log(MtcCaTrack::TrackBSovereignAgent).frontier(),
            historical_generations_digest: self.historical_generations_digest(),
        }
    }

    #[inline]
    pub fn total_active_entries(&self) -> u64 {
        self.current_log(MtcCaTrack::TrackAPublicWebPki).tree_size()
            + self.current_log(MtcCaTrack::TrackBSovereignAgent).tree_size()
    }
}
