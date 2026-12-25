use super::*;

impl<E: StorageContext + Spawner + Supervisor, S: Strategy> StorageEngine<E, S> {
    /// Borrows the unified RFC 9162 `L1HeaderTiledLog` (`RFC-004` §3.1).
    pub fn header_log(&self) -> &L1HeaderTiledLog {
        &self.header_log
    }

    /// Highest block height covered by any durably persisted `L1LandmarkRecord` (`0` if none).
    pub fn max_landmark_covered_height(&self) -> u64 {
        self.landmarks.values().map(|r| r.tree_size).max().unwrap_or(0)
    }

    /// Lowest block height whose per-block `MlDsa65Certificate` and `DetachedWitnessBundle` remain
    /// in `PrunableAuthArchive` (`0` if nothing has been pruned yet).
    pub fn hot_pruned_below_height(&self) -> u64 {
        self.hot_pruned_below_height
    }

    /// Returns all permanently retained `L1LandmarkRecord`s in ascending `landmark_id` order.
    pub fn landmarks_list(&self) -> Vec<L1LandmarkRecord> {
        self.landmarks.values().cloned().collect()
    }

    pub(crate) fn latest_landmark(&self) -> Option<&L1LandmarkRecord> {
        self.landmarks.values().next_back()
    }

    /// Looks up a permanently retained `L1LandmarkRecord` by `landmark_id`.
    pub fn landmark_by_id(&self, landmark_id: u64) -> Option<&L1LandmarkRecord> {
        self.landmarks.get(&landmark_id)
    }

    /// Returns the earliest permanently retained `L1LandmarkRecord` covering `height`
    /// (`record.tree_size >= height`), enabling zero-deadlock `LandmarkAnchored` catch-up (`RFC-004` §4.3).
    pub fn covering_landmark_for_height(&self, height: u64) -> Option<&L1LandmarkRecord> {
        self.landmarks.values().find(|r| r.tree_size >= height)
    }

    /// Returns the earliest permanently retained `L1LandmarkRecord` covering both `height` and
    /// `min_beacon_round` (`record.tree_size >= height && record.header.latest_strong_beacon_round >= min_beacon_round`).
    pub fn covering_landmark_for_height_and_round(
        &self,
        height: u64,
        min_beacon_round: u64,
    ) -> Option<&L1LandmarkRecord> {
        self.landmarks.values().find(|r| {
            r.tree_size >= height && r.header.latest_strong_beacon_round >= min_beacon_round
        })
    }

    fn write_landmark_meta_to_head(&mut self) -> Result<(), String> {
        let meta_obj = PersistedLandmarkStoreMeta {
            latest_landmark_id: 0,
            hot_pruned_below_height: self.hot_pruned_below_height,
        };
        let bytes = cbor2::to_canonical_vec(&meta_obj)
            .map_err(|e| format!("encode PersistedLandmarkStoreMeta: {e}"))?;
        if let Some(ref mut hm) = self.head_meta {
            hm.put(meta_landmark_index_key(), bytes);
        }
        Ok(())
    }

    fn take_landmark_journal(&mut self) -> Result<VariableJournal<E, Vec<u8>>, String> {
        self.check_not_poisoned()?;
        self.landmark_journal
            .take()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: LandmarkAnchorStore journal handle missing".into())
    }

    /// Durably appends an [`L1LandmarkRecord`] to the permanent `LandmarkAnchorStore` journal.
    pub async fn persist_l1_landmark(&mut self, record: L1LandmarkRecord) -> Result<(), String> {
        self.check_not_poisoned()?;
        let committed = self.committed_height();
        if record.landmark_id == 0 || record.tree_size == 0 || record.tree_size > committed {
            return Err("L1_LANDMARK_OUT_OF_COMMITTED_RANGE".into());
        }
        record.verify_frontier_step()?;
        let expected_post_root = self.header_log.historical_root(record.tree_size)?;
        if expected_post_root != *record.post_header_log_root {
            return Err("L1_LANDMARK_POST_ROOT_DISAGREES_WITH_HEADER_LOG".into());
        }
        let rec_bytes = cbor2::to_canonical_vec(&record)
            .map_err(|e| format!("encode L1LandmarkRecord: {e}"))?;
        if rec_bytes.len() > MAX_MTC_AUX_BYTES {
            return Err("L1_LANDMARK_RECORD_TOO_LARGE".into());
        }

        let journal = self.take_landmark_journal()?;
        let (journal, pos) = match journal.append(&rec_bytes).await {
            Ok(res) => res,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("LandmarkAnchorStore journal append failed: {e}"));
            }
        };
        match journal.sync().await {
            Ok(synced) => self.landmark_journal = Some(synced),
            Err(e) => {
                self.poisoned = true;
                return Err(format!("LandmarkAnchorStore journal sync failed: {e}"));
            }
        }
        self.landmark_positions.insert(record.landmark_id, pos);
        self.landmarks.insert(record.landmark_id, record);
        self.checkpoint_bodies = Default::default();
        self.landmark_bodies = Default::default();
        Ok(())
    }

    /// Reclaims superseded `~143 KB` `QuorumCert` journal blobs once dead frames exceed at least
    /// one section (`>= 16` frames) by copying active records out of the oldest section, syncing
    /// the new tail, and pruning whole superseded blobs.
    pub(crate) async fn compact_landmark_journal_if_needed(&mut self) -> Result<bool, String> {
        self.check_not_poisoned()?;
        let threshold: u64 = match self.profile {
            StorageProfile::Production { .. } => 16_384,
            StorageProfile::Simulation { .. } => 16,
        };
        let bounds = self
            .landmark_journal
            .as_ref()
            .ok_or("LandmarkAnchorStore journal missing")?
            .bounds();
        let total_frames = bounds.end.saturating_sub(bounds.start);
        let active_frames = self.landmarks.len() as u64;
        if total_frames < active_frames.saturating_add(threshold) {
            return Ok(false);
        }
        let target_cutoff = bounds
            .start
            .saturating_add(threshold)
            .min(bounds.end);
        let to_relocate: Vec<u64> = self
            .landmark_positions
            .iter()
            .filter_map(|(&id, &pos)| (pos < target_cutoff).then_some(id))
            .collect();
        let mut journal = self.take_landmark_journal()?;
        for id in to_relocate {
            if let Some(rec) = self.landmarks.get(&id) {
                let raw = cbor2::to_canonical_vec(rec)
                    .map_err(|e| format!("encode L1LandmarkRecord during compaction: {e}"))?;
                match journal.append(&raw).await {
                    Ok((j, new_pos)) => {
                        journal = j;
                        self.landmark_positions.insert(id, new_pos);
                    }
                    Err(e) => {
                        self.poisoned = true;
                        return Err(format!("LandmarkAnchorStore compaction append failed: {e}"));
                    }
                }
            }
        }
        let journal = match journal.sync().await {
            Ok(j) => j,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("LandmarkAnchorStore compaction sync failed: {e}"));
            }
        };
        let min_active = self
            .landmark_positions
            .values()
            .copied()
            .min()
            .unwrap_or(journal.bounds().end);
        match journal.prune(min_active).await {
            Ok((pruned_journal, did_prune)) => {
                self.landmark_journal = Some(pruned_journal);
                Ok(did_prune)
            }
            Err(e) => {
                self.poisoned = true;
                Err(format!("LandmarkAnchorStore compaction prune failed: {e}"))
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn landmark_journal_len(&self) -> u64 {
        self.landmark_journal
            .as_ref()
            .map_or(0, |j| j.bounds().end.saturating_sub(j.bounds().start))
    }

    /// Upgrades an existing `L1LandmarkRecord`'s authentication proof from `QuorumCert` to a
    /// 58-query Proven Johnson-Bound `FinalityAggregateAir` `Stark` proof (`RFC-004` §4.1).
    ///
    /// Strictly idempotent (write-once per `landmark_id`): once a record already carries a valid
    /// `Stark` proof, duplicate upgrades return `Ok(false)` in `O(1)` without re-verifying the
    /// STARK or appending duplicate frames to `landmark_journal`.
    pub async fn upgrade_l1_landmark_stark(
        &mut self,
        landmark_id: u64,
        statement: rta_zk::FinalityCheckpointStatement,
        stark_proof: Vec<u8>,
        validator_pks: &[[u8; rta_core::ring::PK_BYTES]],
        pinned_root: &[u8; 32],
    ) -> Result<bool, String> {
        self.check_not_poisoned()?;
        let Some(mut existing) = self.landmarks.get(&landmark_id).cloned() else {
            return Ok(false);
        };
        if matches!(existing.auth, L1LandmarkAuthProof::Stark { .. }) {
            return Ok(false);
        }
        existing.auth = L1LandmarkAuthProof::Stark {
            statement,
            stark_proof: ByteBuf::from(stark_proof),
        };
        rta_core::light_client::verify_l1_landmark_record(
            &existing,
            Some(validator_pks),
            Some(pinned_root),
        )?;
        self.persist_l1_landmark(existing).await?;
        let _ = self.compact_landmark_journal_if_needed().await?;
        Ok(true)
    }

    pub(super) async fn prune_hot_auth_up_to_nosync(&mut self, requested_min_height: u64) -> Result<u64, String> {
        let max_covered = self.max_landmark_covered_height();
        if max_covered == 0 {
            return Ok(self.hot_pruned_below_height);
        }
        // Never prune per-block `MlDsa65Certificate`s above `max_covered`: every pruned block MUST
        // be covered by at least one permanent `L1LandmarkRecord` so catch-up never deadlocks!
        let safe_cutoff = requested_min_height.min(max_covered + 1);
        if safe_cutoff <= self.hot_pruned_below_height {
            return Ok(self.hot_pruned_below_height);
        }
        // Keep a round on one side of the hot/cold boundary. A hot settlement
        // must be able to check all seed ciphertexts, including after restart.
        let mut safe_cutoff = safe_cutoff;
        let global = self.get_global_economics().await?;
        let mut h = safe_cutoff.saturating_sub(1);
        while h >= self.hot_pruned_below_height.max(1) {
            let Some(rec) = self.get_cold_block_record(h).await? else {
                break;
            };
            let Ok(block) =
                cbor2::from_slice::<crate::consensus_node::SimplexBlock>(&rec.simplex_block)
            else {
                break;
            };
            if block.settled_strong_beacon.is_some() {
                break;
            }
            let round = block.latest_strong_beacon_round;
            if global.as_ref().is_some_and(|g| {
                g.latest_strong_beacon_round == round
                    && (g.active_beacon_round_start_height >= h
                        || (g.beacon_window_blocks == 0 && g.beacon_window_slots == 0))
            }) {
                // Empty windows slide forward while L2 is offline. Avoid pinning
                // unrelated witnesses back to the last settlement in that case.
                break;
            }
            if round != 0 {
                let key = rta_core::state_delta::beacon_round_state_key(round);
                if let Some(raw) = self.get_raw_state(&key).await? {
                    if let DecodedStateEntry::BeaconEntry(
                        rta_core::state_delta::BeaconNamespaceEntry::StrongBeacon { strong_beacon },
                    ) = decode_state_db_entry(&key, &raw)?
                    {
                        safe_cutoff = strong_beacon
                            .resolved_height
                            .saturating_add(1)
                            .min(safe_cutoff);
                        break;
                    }
                }
            }
            if block.canonical_sys_ops.iter().any(|op| {
                matches!(
                    op,
                    rta_core::block::CanonicalSysOpEntry::SubmitBeaconSeed { .. }
                )
            }) || block.canonical_txs.iter().any(|tx| {
                matches!(
                    tx.payload,
                    rta_core::block::CanonicalTxPayload::SubmitBeaconSeed { .. }
                )
            }) {
                safe_cutoff = h;
            }
            h -= 1;
        }
        if safe_cutoff <= self.hot_pruned_below_height {
            return Ok(self.hot_pruned_below_height);
        }
        let auth_arch = self.take_auth_archive()?;
        match auth_arch.prune(safe_cutoff).await {
            Ok(a) => self.auth_archive = Some(a),
            Err(e) => {
                self.poisoned = true;
                return Err(format!("PrunableAuthArchive prune({safe_cutoff}) failed: {e}"));
            }
        }
        self.hot_pruned_below_height = safe_cutoff;
        self.checkpoint_bodies = Default::default();
        self.write_landmark_meta_to_head()?;
        Ok(safe_cutoff)
    }

    /// Physically prunes per-block `MlDsa65Certificate`s and `DetachedWitnessBundle`s below
    /// `min(requested_min_height, max_landmark_covered_height + 1)` from `PrunableAuthArchive` and
    /// durably syncs the updated pruning watermark into `HeadMeta` (`RFC-004` §4.3).
    pub async fn prune_hot_auth_up_to(&mut self, requested_min_height: u64) -> Result<u64, String> {
        self.check_not_poisoned()?;
        let prev = self.hot_pruned_below_height;
        let cutoff = self.prune_hot_auth_up_to_nosync(requested_min_height).await?;
        if cutoff > prev {
            let hm = self.take_head_meta()?;
            match hm.sync().await {
                Ok(synced) => self.head_meta = Some(synced),
                Err(e) => {
                    self.poisoned = true;
                    return Err(format!("HeadMeta sync after hot_auth prune failed: {e}"));
                }
            }
        }
        Ok(cutoff)
    }

    /// Serves `/chain/tlog/{checkpoint,landmarks,tile/*}` directly from `L1HeaderTiledLog` and
    /// `LandmarkAnchorStore` (`RFC-004` §4.2).
    pub fn serve_l1_header_tlog(
        &self,
        subpath: &str,
        want_cbor: bool,
    ) -> crate::mtc_tiled_store::TlogReply {
        self.check_not_poisoned()?;
        let clean = subpath.split('?').next().unwrap_or(subpath);
        // Keep one current page per encoding. Cursor pages are never retained.
        let cell = match clean {
            "checkpoint" => Some(&self.checkpoint_bodies[want_cbor as usize]),
            "landmarks" if !subpath.contains("after=") => {
                Some(&self.landmark_bodies[want_cbor as usize])
            }
            _ => None,
        };
        if let Some(bytes) = cell.and_then(|c| c.get()) {
            return Ok((
                if want_cbor {
                    "application/cbor"
                } else {
                    "application/json"
                },
                false,
                bytes.clone(),
            ));
        }
        let (ct, immutable, bytes): (&'static str, bool, Arc<[u8]>) = match clean {
            "checkpoint" => {
                let sz = self.header_log.tree_size();
                let root = self.header_log.root_hash();
                let latest_lm = self.landmarks.keys().next_back().copied().unwrap_or(0);
                if want_cbor {
                    let bytes = cbor2::to_canonical_vec(&(sz, ByteArray::new(root), latest_lm))
                        .map_err(|e| e.to_string())?;
                    Ok(("application/cbor", false, bytes.into()))
                } else {
                    let body = serde_json::to_vec(&serde_json::json!({
                        "tree_size": sz,
                        "root_hash_hex": hex::encode(root),
                        "latest_landmark_id": latest_lm,
                        "hot_pruned_below_height": self.hot_pruned_below_height,
                    }))
                    .unwrap_or_default();
                    Ok(("application/json", false, body.into()))
                }
            }
            "landmarks" => {
                // A 64-validator quorum certificate alone takes ~142 KB. Page
                // records before serialization to stay below the proxy's 16 MiB limit.
                let after = subpath.split_once('?').and_then(|(_, query)| {
                    query.split('&').find_map(|kv| kv.strip_prefix("after="))
                });
                let mut list: Vec<_> = if let Some(raw) = after {
                    let id = raw.parse::<u64>().map_err(|_| "INVALID_LANDMARK_CURSOR")?;
                    self.landmarks
                        .range((std::ops::Bound::Excluded(id), std::ops::Bound::Unbounded))
                        .take(8)
                        .map(|(_, record)| record)
                        .collect()
                } else {
                    self.landmarks.values().rev().take(8).collect()
                };
                if after.is_none() {
                    list.reverse();
                }
                if want_cbor {
                    let bytes = cbor2::to_canonical_vec(&list).map_err(|e| e.to_string())?;
                    Ok(("application/cbor", false, bytes.into()))
                } else {
                    let items: Vec<serde_json::Value> = list
                        .iter()
                        .map(|r| {
                            let auth_kind = match &r.auth {
                                L1LandmarkAuthProof::Stark { .. } => "simplex-stark",
                                L1LandmarkAuthProof::QuorumCert { .. } => "simplex-mldsa65",
                            };
                            serde_json::json!({
                                "landmark_id": r.landmark_id,
                                "epoch": r.epoch,
                                "epoch_landmark_idx": r.epoch_landmark_idx,
                                "tree_size": r.tree_size,
                                "post_header_log_root_hex": hex::encode(*r.post_header_log_root),
                                "auth_kind": auth_kind,
                                "landmark_cbor_hex": cbor2::to_canonical_vec(r).map(hex::encode).unwrap_or_default(),
                            })
                        })
                        .collect();
                    let body = serde_json::to_vec(&serde_json::json!({
                        "count": items.len(),
                        "landmarks": items,
                    }))
                    .unwrap_or_default();
                    Ok(("application/json", false, body.into()))
                }
            }
            p if p.starts_with("tile/") => {
                let (is_immutable, bytes) = self.header_log.serve_c2sp_hash_tile_path(p)?;
                Ok(("application/octet-stream", is_immutable, bytes))
            }
            other => Err(format!("UNKNOWN_C2SP_RESOURCE: {other}")),
        }?;
        if let Some(cell) = cell {
            let _ = cell.set(bytes.clone());
        }
        Ok((ct, immutable, bytes))
    }
}
