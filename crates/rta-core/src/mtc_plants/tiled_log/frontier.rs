use super::*;

/// Compact `Copy` (`1,546 B`) RFC 9162 binary-carry peak accumulator for one MTC issuance log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MtcSingleLogFrontier {
    pub log_number: u16,
    pub tree_size: u64,
    pub peaks: [ByteArray<32>; 48],
}

impl MtcSingleLogFrontier {
    pub const fn new(log_number: u16) -> Self {
        Self {
            log_number,
            tree_size: 0,
            peaks: [ByteArray::new([0u8; 32]); 48],
        }
    }

    pub fn append_leaf_hash(&mut self, leaf_hash: [u8; 32]) -> Result<(u16, u64, u64), String> {
        if self.tree_size >= MTC_MAX_TREE_SIZE {
            return Err("MTC_LOG_EXCEEDS_UINT48_CAPACITY".into());
        }
        let index = self.tree_size;
        let serial = encode_mtc_serial(self.log_number, index)?;
        let mut cur = leaf_hash;
        let mut m = self.tree_size;
        let mut h = 0usize;
        while (m & 1) == 1 {
            cur = mtc_node_hash(&self.peaks[h], &cur);
            self.peaks[h] = ByteArray::new([0u8; 32]);
            m >>= 1;
            h += 1;
        }
        self.peaks[h] = ByteArray::new(cur);
        self.tree_size += 1;
        Ok((self.log_number, index, serial))
    }

    pub fn append_entry(
        &mut self,
        expected_ca_id: &TrustAnchorId,
        entry: &MtcLogEntry,
    ) -> Result<(u16, u64, u64), String> {
        if let MtcLogEntryPayload::TbsCertEntry(ref tbs) = entry.payload {
            if &tbs.issuer_ca_id()? != expected_ca_id {
                return Err("LOG_ENTRY_ISSUER_DOES_NOT_MATCH_CA_ID".into());
            }
        }
        let wire = entry.encode()?;
        self.append_leaf_hash(mtc_leaf_hash(&wire))
    }

    pub fn root_hash(&self) -> [u8; 32] {
        if self.tree_size == 0 {
            return EMPTY_TREE_SHA256;
        }
        let mut acc: Option<[u8; 32]> = None;
        let mut mask = self.tree_size;
        while mask != 0 {
            let h = mask.trailing_zeros() as usize;
            let peak = *self.peaks[h];
            acc = Some(match acc {
                None => peak,
                Some(right) => mtc_node_hash(&peak, &right),
            });
            mask &= mask - 1;
        }
        acc.unwrap_or(EMPTY_TREE_SHA256)
    }

    /// Exports the `popcount(self.tree_size)` active peak hashes in ascending bit-height order.
    pub fn active_peaks(&self) -> Vec<ByteArray<32>> {
        let mut out = Vec::with_capacity(self.tree_size.count_ones() as usize);
        let mut mask = self.tree_size;
        while mask != 0 {
            let h = mask.trailing_zeros() as usize;
            out.push(self.peaks[h]);
            mask &= mask - 1;
        }
        out
    }

    /// Reconstructs a frontier at `tree_size` from its `popcount(tree_size)` ascending active peaks.
    pub fn from_active_peaks(
        log_number: u16,
        tree_size: u64,
        active_peaks: &[ByteArray<32>],
    ) -> Result<Self, String> {
        if tree_size > MTC_MAX_TREE_SIZE {
            return Err("MTC_LOG_EXCEEDS_UINT48_CAPACITY".into());
        }
        if active_peaks.len() != tree_size.count_ones() as usize {
            return Err("MTC_FRONTIER_ACTIVE_PEAKS_COUNT_MISMATCH".into());
        }
        let mut peaks = [ByteArray::new([0u8; 32]); 48];
        let mut mask = tree_size;
        for &p in active_peaks {
            let h = mask.trailing_zeros() as usize;
            if h >= peaks.len() {
                return Err("MTC_FRONTIER_PEAK_HEIGHT_OUT_OF_RANGE".into());
            }
            peaks[h] = p;
            mask &= mask - 1;
        }
        Ok(Self {
            log_number,
            tree_size,
            peaks,
        })
    }
}

/// Compact `Copy` (`3,104 B`) Dual-Track (`Track A <PEN>.1` + `Track B <PEN>.2`) speculative frontier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MtcDualTrackFrontier {
    pub pen: u64,
    pub track_a: MtcSingleLogFrontier,
    pub track_b: MtcSingleLogFrontier,
    pub historical_generations_digest: [u8; 32],
}

impl MtcDualTrackFrontier {
    pub const fn new(pen: u64) -> Self {
        Self {
            pen,
            track_a: MtcSingleLogFrontier::new(TRACK_A_INITIAL_LOG_NUMBER),
            track_b: MtcSingleLogFrontier::new(TRACK_B_INITIAL_LOG_NUMBER),
            historical_generations_digest: [0u8; 32],
        }
    }

    #[inline]
    pub const fn default_qtn() -> Self {
        Self::new(QTN_DEFAULT_PEN)
    }

    #[inline]
    pub const fn total_leaves(&self) -> u64 {
        self.track_a.tree_size + self.track_b.tree_size
    }

    pub fn append_entry(
        &mut self,
        track: MtcCaTrack,
        entry: &MtcLogEntry,
    ) -> Result<(u16, u64, u64), String> {
        let ca_id = track.ca_id(self.pen);
        match track {
            MtcCaTrack::TrackAPublicWebPki => self.track_a.append_entry(&ca_id, entry),
            MtcCaTrack::TrackBSovereignAgent => self.track_b.append_entry(&ca_id, entry),
        }
    }

    /// Applies a deterministic multi-generation lifecycle transition (`RotateLog` or
    /// `PruneExpiredLogs`) onto this speculative `Copy` frontier (`C2`).
    pub fn apply_lifecycle_op(&mut self, op: &MtcLifecycleOp) -> Result<(), String> {
        match op {
            MtcLifecycleOp::RotateLog {
                track,
                new_log_number,
                post_historical_digest,
            } => {
                if !track.allows_log_number(*new_log_number) {
                    return Err("MTC_LIFECYCLE_LOG_NUMBER_TRACK_MISMATCH".into());
                }
                let slot = match track {
                    MtcCaTrack::TrackAPublicWebPki => &mut self.track_a,
                    MtcCaTrack::TrackBSovereignAgent => &mut self.track_b,
                };
                if slot.log_number.checked_add(1) != Some(*new_log_number) {
                    return Err(format!(
                        "MTC_LIFECYCLE_ROTATE_SEQUENCE_MISMATCH: current {} -> {}",
                        slot.log_number, new_log_number
                    ));
                }
                *slot = MtcSingleLogFrontier::new(*new_log_number);
                self.historical_generations_digest = **post_historical_digest;
                Ok(())
            }
            MtcLifecycleOp::PruneExpiredLogs {
                track,
                pruned_logs,
                post_historical_digest,
                ..
            } => {
                let cur_no = match track {
                    MtcCaTrack::TrackAPublicWebPki => self.track_a.log_number,
                    MtcCaTrack::TrackBSovereignAgent => self.track_b.log_number,
                };
                if pruned_logs
                    .iter()
                    .any(|&no| !track.allows_log_number(no) || no >= cur_no)
                {
                    return Err("MTC_LIFECYCLE_PRUNE_INVALID_LOG_NUMBER".into());
                }
                self.historical_generations_digest = **post_historical_digest;
                Ok(())
            }
        }
    }

    pub fn ct_commitment_root(&self) -> [u8; 32] {
        if self.track_a.log_number == TRACK_A_INITIAL_LOG_NUMBER
            && self.track_b.log_number == TRACK_B_INITIAL_LOG_NUMBER
            && self.track_a.tree_size == 0
            && self.track_b.tree_size == 0
            && self.historical_generations_digest == [0u8; 32]
        {
            return [0u8; 32];
        }
        let mut h = Sha256::new();
        h.update(b"QTN-MTC-DUAL-TRACK-ROOT-V3|");
        h.update(self.pen.to_be_bytes());
        h.update(self.track_a.log_number.to_be_bytes());
        h.update(self.track_a.tree_size.to_be_bytes());
        h.update(self.track_a.root_hash());
        h.update(self.track_b.log_number.to_be_bytes());
        h.update(self.track_b.tree_size.to_be_bytes());
        h.update(self.track_b.root_hash());
        if self.historical_generations_digest != [0u8; 32] {
            h.update(self.historical_generations_digest);
        }
        h.finalize().into()
    }
}

/// Deterministic multi-generation MTC lifecycle transition streamed in [`crate::state_delta::StateDelta`] (`C2`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum MtcLifecycleOp {
    RotateLog {
        #[cbor(key = 1)]
        track: MtcCaTrack,
        #[cbor(key = 2)]
        new_log_number: u16,
        #[cbor(key = 3)]
        post_historical_digest: ByteArray<32>,
    },
    PruneExpiredLogs {
        #[cbor(key = 1)]
        track: MtcCaTrack,
        #[cbor(key = 4)]
        cutoff_unix_secs: u64,
        #[cbor(key = 5)]
        pruned_logs: Vec<u16>,
        #[cbor(key = 3)]
        post_historical_digest: ByteArray<32>,
    },
}
