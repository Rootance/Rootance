use super::*;

/// Keep only the current index chunk and its encoding in memory. Both indexes share
/// the journal's read limit and can discard an incomplete snapshot during replay.
pub(super) async fn append_index_frame<E: StorageContext>(
    journal: VariableJournal<E, Vec<u8>>,
    frame: impl serde::Serialize,
) -> Result<VariableJournal<E, Vec<u8>>, String> {
    let raw = cbor2::to_canonical_vec(&frame).map_err(|e| format!("encode index snapshot: {e}"))?;
    if raw.len() > MAX_MTC_AUX_BYTES {
        return Err(format!(
            "index snapshot frame exceeds MAX_MTC_AUX_BYTES: {}",
            raw.len()
        ));
    }
    let (journal, _) = journal
        .append(&raw)
        .await
        .map_err(|e| format!("index snapshot append failed: {e}"))?;
    Ok(journal)
}

impl<E: StorageContext + Spawner + Supervisor, S: Strategy> StorageEngine<E, S> {
    pub(super) fn take_header_journal(&mut self) -> Result<FixedJournal<E, FixedBytes<32>>, String> {
        self.check_not_poisoned()?;
        self.header_journal
            .take()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: L1HeaderTiledLog journal handle missing".into())
    }

    pub(super) async fn append_header_digest(
        &mut self,
        simplex_digest: &[u8; 32],
        sync: bool,
    ) -> Result<u64, String> {
        let expected_pos = self.header_log.tree_size();
        let journal = self.take_header_journal()?;
        let (journal, pos) = match journal.append(&FixedBytes::new(*simplex_digest)).await {
            Ok(res) => res,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("L1HeaderTiledLog journal append failed: {e}"));
            }
        };
        if pos != expected_pos {
            self.poisoned = true;
            return Err(format!(
                "L1HeaderTiledLog physical journal position {pos} != expected {expected_pos}"
            ));
        }
        let journal = if sync {
            match journal.sync().await {
                Ok(j) => j,
                Err(e) => {
                    self.poisoned = true;
                    return Err(format!("L1HeaderTiledLog journal sync failed: {e}"));
                }
            }
        } else {
            journal
        };
        self.header_journal = Some(journal);
        if let Err(e) = self.header_log.append_header_digest(simplex_digest) {
            self.poisoned = true;
            return Err(e);
        }
        Ok(expected_pos)
    }

    pub(super) fn take_mtc_journal(&mut self) -> Result<VariableJournal<E, Vec<u8>>, String> {
        self.check_not_poisoned()?;
        self.mtc_journal
            .take()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: MtcTiledLogStore journal handle missing".into())
    }

    pub(super) async fn append_mtc_entries_durable(
        &mut self,
        entries: &[(MtcCaTrack, MtcLogEntry)],
    ) -> Result<(), String> {
        self.append_mtc_entries(entries, true).await
    }

    pub(super) async fn append_mtc_entries(
        &mut self,
        entries: &[(MtcCaTrack, MtcLogEntry)],
        sync: bool,
    ) -> Result<(), String> {
        if entries.is_empty() {
            return Ok(());
        }
        let base_ord = self.mtc_journal_ordinals;
        let log_a_no = self.mtc_store.current_log_number(MtcCaTrack::TrackAPublicWebPki);
        let log_b_no = self.mtc_store.current_log_number(MtcCaTrack::TrackBSovereignAgent);
        let mut frames = Vec::with_capacity(entries.len());
        let mut batch = MtcPendingLogBatch::new();
        for (i, (track, entry)) in entries.iter().enumerate() {
            let log_no = match track {
                MtcCaTrack::TrackAPublicWebPki => log_a_no,
                MtcCaTrack::TrackBSovereignAgent => log_b_no,
            };
            frames.push(encode_mtc_journal_frame(
                base_ord + (i as u64),
                *track,
                log_no,
                entry,
            )?);
            batch.push(*track, entry.clone());
        }
        // Pre-validate the entire dual-track batch BEFORE writing or syncing `mtc_journal` (`S08`):
        self.mtc_store
            .inner()
            .current_log(MtcCaTrack::TrackAPublicWebPki)
            .validate_append_batch(&batch.track_a_entries)?;
        self.mtc_store
            .inner()
            .current_log(MtcCaTrack::TrackBSovereignAgent)
            .validate_append_batch(&batch.track_b_entries)?;

        let mut journal = self.take_mtc_journal()?;
        for (i, frame) in frames.iter().enumerate() {
            match journal.append(frame).await {
                Ok((j, pos)) if pos == base_ord + i as u64 => journal = j,
                Ok(_) => {
                    self.poisoned = true;
                    return Err("MTC physical journal position differs from ordinal".into());
                }
                Err(e) => {
                    self.poisoned = true;
                    return Err(format!("MtcTiledLogStore journal append failed: {e}"));
                }
            }
        }
        let journal = if sync {
            match journal.sync().await {
                Ok(j) => j,
                Err(e) => {
                    self.poisoned = true;
                    return Err(format!("MtcTiledLogStore journal sync failed: {e}"));
                }
            }
        } else {
            journal
        };
        self.mtc_journal = Some(journal);
        if let Err(e) = self
            .mtc_store
            .inner_mut()
            .append_journaled(&batch.track_a_entries, &batch.track_b_entries)
        {
            self.poisoned = true;
            return Err(e);
        }
        self.mtc_journal_ordinals = base_ord + (entries.len() as u64);
        Ok(())
    }

    /// Persist the frontiers and publication history in the same Metadata sync as the anchor,
    /// clearing any stale `meta_pending_mtc_key()` unless explicitly staging transitions.
    pub(super) async fn persist_mtc_aux_metadata(&mut self) -> Result<(), String> {
        self.persist_mtc_aux_metadata_with_pending(None).await
    }

    pub(super) async fn persist_mtc_aux_metadata_with_pending(
        &mut self,
        pending_mtc: Option<Vec<u8>>,
    ) -> Result<(), String> {
        self.check_not_poisoned()?;
        self.mtc_store.inner().checkpoint_journaled_tails()?;
        let compact_anchor = self.mtc_store.inner().to_disk_anchor_bytes()?;
        let ct_root = self.mtc_store.ct_mmb_root();
        let ct_leaves = self.mtc_store.inner().total_active_entries();
        let cur_h = self.committed_height();
        let aux = PersistedEngineMtcAux {
            committed_height: cur_h,
            journal_ordinals: self.mtc_journal_ordinals,
            post_ct_mmb_leaves: ct_leaves,
            post_ct_mmb_root: ByteArray::new(ct_root),
            portable_store_bytes: ByteBuf::from(compact_anchor),
        };
        let aux_bytes = cbor2::to_canonical_vec(&aux)
            .map_err(|e| format!("encode PersistedEngineMtcAux: {e}"))?;
        {
            let meta_ref = self.head_meta.as_mut().ok_or("missing HeadMeta")?;
            match pending_mtc {
                Some(pending) => {
                    meta_ref.put(meta_pending_mtc_key(), pending);
                }
                None => {
                    meta_ref.remove(&meta_pending_mtc_key());
                }
            }
            write_mtc_aux(meta_ref, aux_bytes)?;
        }
        let mut meta = self.take_head_meta()?;
        if let Some(ref mut anchor) = self.commit_anchor {
            anchor.ct_mmb_leaves = ct_leaves;
            anchor.ct_mmb_root = ByteArray::new(ct_root);
            let anchor_bytes = cbor2::to_canonical_vec(anchor)
                .map_err(|e| format!("encode updated CommitAnchor: {e}"))?;
            meta.put(meta_commit_anchor_key(), anchor_bytes);
        }
        match meta.sync().await {
            Ok(m) => {
                self.head_meta = Some(m);
                self.head_dirty = false;
                self.mtc_aux_dirty = false;
                Ok(())
            }
            Err(e) => {
                self.poisoned = true;
                Err(format!("HeadMeta sync for PersistedEngineMtcAux failed: {e}"))
            }
        }
    }

    /// Mints and durably persists a cosigned `MtcCheckpoint` on `track`'s current active generation (`M08`, `S05`).
    pub async fn mint_mtc_checkpoint_durable<F>(
        &mut self,
        track: MtcCaTrack,
        timestamp_unix: u64,
        sign_fn: F,
    ) -> Result<rta_core::mtc_plants::tiled_log::MtcCheckpoint, String>
    where
        F: FnMut(
            &rta_core::mtc_plants::CosignedSubtree,
        ) -> Result<Vec<rta_core::mtc_plants::MtcCosignature>, String>,
    {
        self.check_not_poisoned()?;
        let cp = self
            .mtc_store
            .current_log_mut(track)
            .mint_checkpoint(timestamp_unix, sign_fn)?;
        self.persist_mtc_aux_metadata().await?;
        Ok(cp)
    }

    /// Local operator trust only. Never accept public keys from a checkpoint RPC.
    pub fn pin_mtc_cosigners(&mut self, ctx: rta_core::mtc_plants::MtcVerifierContext) {
        self.pin_mtc_cosigners_with_policy(ctx, MtcValidatorLandmarkPolicy::default());
    }

    /// Pins local MTC cosigner trust together with external Landmark allocation policy (`S2`).
    pub fn pin_mtc_cosigners_with_policy(
        &mut self,
        ctx: rta_core::mtc_plants::MtcVerifierContext,
        policy: MtcValidatorLandmarkPolicy,
    ) {
        let track = ctx.track;
        self.mtc_trust.insert(track, ctx);
        self.mtc_landmark_policies.insert(track, policy);
    }

    /// Authorizes an external `?landmark=1` request on `POST /rpc/mtc/{track}/publish-checkpoint`
    /// via either a CA Cosigner signature (`X-RTA-MTC-Landmark-Sig`) or a configured operator
    /// bearer token, and enforces `min_landmark_interval_secs` (`S2`).
    pub fn authorize_external_mtc_landmark_alloc(
        &self,
        track: MtcCaTrack,
        cp: &rta_core::mtc_plants::tiled_log::MtcCheckpoint,
        now_unix: u64,
        operator_token: Option<&str>,
        ca_sig_bytes: Option<&[u8]>,
    ) -> Result<(), String> {
        fn ct_eq_bytes_local(a: &[u8], b: &[u8]) -> bool {
            if a.len() != b.len() {
                return false;
            }
            let mut diff = 0u8;
            for (&x, &y) in a.iter().zip(b.iter()) {
                diff |= x ^ y;
            }
            diff == 0
        }

        let trust = self
            .mtc_trust
            .get(&track)
            .ok_or("MTC_COSIGNERS_NOT_PINNED")?;
        let policy = self.mtc_landmark_policies.get(&track);
        if let Some(sig) = ca_sig_bytes {
            trust.verify_ca_landmark_alloc_signature(
                cp.log_number,
                cp.tree_size,
                cp.timestamp_unix,
                sig,
            )?;
        } else if let Some(provided) = operator_token {
            let Some(expected) = policy.and_then(|p| p.operator_token.as_deref()) else {
                return Err(
                    "MTC_LANDMARK_OPERATOR_TOKEN_NOT_CONFIGURED: pass X-RTA-MTC-Landmark-Sig or configure operatorToken"
                        .into(),
                );
            };
            if expected.is_empty() || !ct_eq_bytes_local(provided.as_bytes(), expected.as_bytes()) {
                return Err("MTC_LANDMARK_AUTH_FORBIDDEN: invalid operator token".into());
            }
        } else {
            return Err(
                "MTC_LANDMARK_AUTH_REQUIRED: external ?landmark=1 requires X-RTA-MTC-Landmark-Sig or operator bearer token"
                    .into(),
            );
        }

        let min_interval = policy.map_or(0, |p| p.min_landmark_interval_secs);
        if min_interval > 0 {
            if let Some(&last_ts) = self.mtc_last_external_landmark_unix.get(&track) {
                if now_unix < last_ts.saturating_add(min_interval) {
                    return Err(
                        "MTC_LANDMARK_RATE_LIMITED: minimum landmark promotion interval not elapsed"
                            .into(),
                    );
                }
            }
        }
        Ok(())
    }

    pub fn note_external_mtc_landmark_allocated(&mut self, track: MtcCaTrack, now_unix: u64) {
        self.mtc_last_external_landmark_unix
            .insert(track, now_unix.max(1));
    }

    /// Installs an externally assembled & verified `MtcCheckpoint` on `(track, cp.log_number)` and
    /// durably persists it in `HeadMeta` (`M08`, `S2`).
    ///
    /// Idempotent replay of the exact active `latest_checkpoint` succeeds in `O(1)` (`0` signature
    /// verifications and `0` `fsync`s once clean) so `?landmark=1` retries remain safe without
    /// amplifying disk I/O.
    pub async fn publish_mtc_checkpoint_durable(
        &mut self,
        track: MtcCaTrack,
        cp: rta_core::mtc_plants::tiled_log::MtcCheckpoint,
    ) -> Result<(), String> {
        self.check_not_poisoned()?;
        let log = self
            .mtc_store
            .log_mut(track, cp.log_number)
            .ok_or_else(|| format!("UNKNOWN_MTC_LOG: {}/{}", track.slug(), cp.log_number))?;
        if cp.ca_id != log.ca_id || cp.tree_size > log.tree_size() {
            return Err("PUBLISHED_CHECKPOINT_EXCEEDS_LOG_TREE_SIZE".into());
        }
        let trust = self
            .mtc_trust
            .get(&track)
            .ok_or("MTC_COSIGNERS_NOT_PINNED")?;
        if log.is_checkpoint_verified_under(&cp, trust) {
            return if self.mtc_aux_dirty {
                self.persist_mtc_aux_metadata().await
            } else {
                Ok(())
            };
        }
        if let Some(ref prev) = log.latest_checkpoint {
            if cp.tree_size < prev.tree_size {
                return Err("CHECKPOINT_TREE_SIZE_REGRESSION".into());
            }
            if log.has_quorum_verified_checkpoint_under(trust) && cp.tree_size == prev.tree_size {
                return Err("CHECKPOINT_DOES_NOT_ADVANCE_TREE_SIZE".into());
            }
        }
        let now = cp.timestamp_unix;
        log.install_checkpoint(cp, now, trust)?;
        self.mtc_aux_dirty = true;
        self.persist_mtc_aux_metadata().await
    }

    /// Allocates a new Landmark strictly up to `track`'s latest cosigned checkpoint and durably
    /// persists it (`M06`, `M08`, `S05`, `S2`).
    pub async fn allocate_mtc_landmark_durable(
        &mut self,
        track: MtcCaTrack,
        now_unix: u64,
        max_cert_lifetime_secs: u64,
    ) -> Result<Option<rta_core::mtc_plants::tiled_log::MtcLandmarkRecord>, String> {
        let log_number = self.mtc_store.current_log_number(track);
        self.allocate_mtc_landmark_for_log_durable(
            track,
            log_number,
            now_unix,
            max_cert_lifetime_secs,
        )
        .await
    }

    /// Promote the exact generation targeted by the published checkpoint, even after rotation.
    pub(crate) async fn allocate_mtc_landmark_for_log_durable(
        &mut self,
        track: MtcCaTrack,
        log_number: u16,
        now_unix: u64,
        max_cert_lifetime_secs: u64,
    ) -> Result<Option<rta_core::mtc_plants::tiled_log::MtcLandmarkRecord>, String> {
        self.check_not_poisoned()?;
        let log = self
            .mtc_store
            .log_mut(track, log_number)
            .ok_or_else(|| format!("UNKNOWN_MTC_LOG: {}/{log_number}", track.slug()))?;
        let rec = log.allocate_landmark(
            now_unix,
            max_cert_lifetime_secs,
            self.mtc_trust
                .get(&track)
                .ok_or("MTC_COSIGNERS_NOT_PINNED")?,
        )?;
        if rec.is_some() {
            self.mtc_aux_dirty = true;
            self.persist_mtc_aux_metadata().await?;
        } else if self.mtc_aux_dirty {
            // Repair an interrupted prior HeadMeta sync if dirty.
            self.persist_mtc_aux_metadata().await?;
        }
        Ok(rec)
    }

    /// Rotates `track` to `current_log_number + 1` and durably persists the generation boundary (`S05`).
    pub async fn rotate_mtc_log_durable(&mut self, track: MtcCaTrack) -> Result<u16, String> {
        self.check_not_poisoned()?;
        let next = self.mtc_store.rotate_to_next_log(track)?;
        self.persist_mtc_aux_metadata().await?;
        Ok(next)
    }

    /// Prunes expired non-current generations (`now_unix > max_not_after_unix`) and durably persists
    /// their retired serial ranges (`S05`, `S06`).
    pub async fn prune_expired_mtc_logs_durable(
        &mut self,
        track: MtcCaTrack,
        now_unix: u64,
    ) -> Result<Vec<u16>, String> {
        self.check_not_poisoned()?;
        let pruned = self
            .mtc_store
            .inner_mut()
            .stage_prune_expired_logs(track, now_unix)?;
        if !pruned.is_empty() {
            self.persist_mtc_aux_metadata().await?;
            // Delete retired tiles only once the anchor that retires them is durable.
            self.mtc_store.inner().sweep_retired_directories();
        }
        Ok(pruned)
    }
}
