use super::*;

#[inline]
const fn mtc_track_idx(track: MtcCaTrack) -> usize {
    match track {
        MtcCaTrack::TrackAPublicWebPki => 0,
        MtcCaTrack::TrackBSovereignAgent => 1,
    }
}

/// How long a landmark of `track` stays trusted.
fn mtc_landmark_lifetime_secs(track: MtcCaTrack) -> u64 {
    match track {
        MtcCaTrack::TrackAPublicWebPki => 47 * 86_400,
        MtcCaTrack::TrackBSovereignAgent => 90 * 86_400,
    }
}

/// Checkpoint collection state of one track. At most one round runs at a time.
#[derive(Default)]
pub(super) struct CheckpointFlight {
    busy: bool,
    round: u64,
    log_number: u16,
    /// Highest round whose checkpoint was verified and installed in memory / `meta.cbor`.
    last_ok_round: u64,
    /// Last round whose cosignature collection or installation failed, as `(round, log_number, error)`.
    failed: Option<(u64, u16, String)>,
}

impl AcmeGatewayState {
    pub fn sync_mtc_http_view(&self) {
        // A mirror must see the same staged checkpoint on its track for its whole audit (`C1`).
        let in_flight = {
            let flights = self.mtc_checkpoint_singleflight.0.lock().unwrap();
            [flights[0].busy, flights[1].busy]
        };
        let mut view = self.mtc_http_view.write().unwrap();
        if !in_flight[0] {
            view.sync_track_from(
                MtcCaTrack::TrackAPublicWebPki,
                &self.chain.cert_registry.mtc_logs,
            );
        }
        if !in_flight[1] {
            view.sync_track_from(
                MtcCaTrack::TrackBSovereignAgent,
                &self.chain.cert_registry.mtc_logs,
            );
        }
    }

    /// Rebuilds the incremental per-track revoked MTC serial index from `cert_registry` (used once
    /// on startup / cold restore) and bumps `mtc_status_revision` (`M12`).
    pub fn rebuild_mtc_revoked_index(&mut self) {
        let mut by_track: BTreeMap<MtcCaTrack, BTreeSet<u64>> = BTreeMap::new();
        by_track.insert(MtcCaTrack::TrackAPublicWebPki, BTreeSet::new());
        by_track.insert(MtcCaTrack::TrackBSovereignAgent, BTreeSet::new());
        for rec in self.chain.cert_registry.records.values() {
            if matches!(rec.status, CertLifecycleStatus::Revoked { .. })
                && rec.serial_bytes.len() == 8
            {
                let s = u64::from_be_bytes(rec.serial_bytes.as_slice().try_into().unwrap());
                if s >= MTC_MIN_SERIAL {
                    let log_no = (s >> 48) as u16;
                    if MtcCaTrack::TrackAPublicWebPki.allows_log_number(log_no) {
                        by_track
                            .entry(MtcCaTrack::TrackAPublicWebPki)
                            .or_default()
                            .insert(s);
                    } else if MtcCaTrack::TrackBSovereignAgent.allows_log_number(log_no) {
                        by_track
                            .entry(MtcCaTrack::TrackBSovereignAgent)
                            .or_default()
                            .insert(s);
                    }
                }
            }
        }
        self.mtc_revoked_serials = by_track;
        self.invalidate_mtc_status_cache();
    }

    /// Records a newly revoked MTC serial in `O(log R)` and invalidates cached status (`M12`).
    pub fn note_revoked_cert_serial(&mut self, serial_be: &[u8]) {
        if serial_be.len() == 8 {
            let s = u64::from_be_bytes(serial_be.try_into().unwrap());
            if s >= MTC_MIN_SERIAL {
                let log_no = (s >> 48) as u16;
                if MtcCaTrack::TrackAPublicWebPki.allows_log_number(log_no) {
                    self.mtc_revoked_serials
                        .entry(MtcCaTrack::TrackAPublicWebPki)
                        .or_default()
                        .insert(s);
                    self.invalidate_mtc_status_cache();
                } else if MtcCaTrack::TrackBSovereignAgent.allows_log_number(log_no) {
                    self.mtc_revoked_serials
                        .entry(MtcCaTrack::TrackBSovereignAgent)
                        .or_default()
                        .insert(s);
                    self.invalidate_mtc_status_cache();
                }
            }
        }
    }

    pub fn invalidate_mtc_status_cache(&mut self) {
        self.mtc_status_revision = self.mtc_status_revision.saturating_add(1);
        self.mtc_cosigners_cache.lock().unwrap().clear();
    }

    /// Runs the CA Cosigner (`CA Cosigner ID == CA ID`) + independent external TCP/HTTP Mirror
    /// Cosigner services (`M02`, `M03`).
    pub fn mint_mtc_checkpoint_for_track(
        &mut self,
        track: MtcCaTrack,
        now_unix: u64,
    ) -> Result<crate::mtc_plants::tiled_log::MtcCheckpoint, String> {
        let log_no = self.chain.cert_registry.mtc_logs.current_log_number(track);
        self.mint_mtc_checkpoint_for_log_inner(track, log_no, now_unix, None)
    }

    /// Mints a policy-cosigned checkpoint on `(track, log_no)` whose covering subtrees are
    /// guaranteed to cover `prev_size_override` when set (`M10`).
    fn mint_mtc_checkpoint_for_log_inner(
        &mut self,
        track: MtcCaTrack,
        log_no: u16,
        now_unix: u64,
        prev_size_override: Option<u64>,
    ) -> Result<crate::mtc_plants::tiled_log::MtcCheckpoint, String> {
        let collect = self.prepare_checkpoint(track, log_no, now_unix, prev_size_override)?;
        self.finish_checkpoint(track, collect())
    }

    fn prepare_checkpoint(
        &mut self,
        track: MtcCaTrack,
        log_no: u16,
        now_unix: u64,
        prev_size_override: Option<u64>,
    ) -> Result<
        impl FnOnce() -> Result<crate::mtc_plants::tiled_log::MtcCheckpoint, String> + use<>,
        String,
    > {
        let track_idx = mtc_track_idx(track);
        if self.mtc_checkpoint_singleflight.0.lock().unwrap()[track_idx].busy {
            return Err("MTC_CHECKPOINT_BUSY".into());
        }
        // A signature over leaves that a crash can still erase would fork this log for good:
        // mirrors never cosign the shorter tree the gateway restarts with.
        self.ensure_ledger_durable()?;
        let now_unix = now_unix.max(1);
        let ca_id = track.ca_id(QTN_DEFAULT_PEN);
        let (ca_pk_bytes, ca_sk) = match track {
            MtcCaTrack::TrackAPublicWebPki => {
                (self.mtc_track_a_ca_pk, self.mtc_track_a_ca_sk.clone())
            }
            MtcCaTrack::TrackBSovereignAgent => {
                (self.mtc_track_b_ca_pk, self.mtc_track_b_ca_sk.clone())
            }
        };

        // Stage a CA-only signed checkpoint in memory on a cloned store and publish it to
        // `mtc_http_view` (without writing `meta.cbor` to disk before mirror quorum succeeds; `MT-02`, `M03`):
        let mut staged_store = self.chain.cert_registry.mtc_logs.clone();
        let mut staged_cp = {
            let staged_log = staged_store
                .log_mut(track, log_no)
                .ok_or_else(|| format!("MTC_LOG_GENERATION_NOT_FOUND: {}/{log_no}", track.slug()))?;
            let sign_ca = |sub: &CosignedSubtree| {
                let mut ca_sub = sub.clone();
                ca_sub.cosigner_id = ca_id.clone();
                let ca_sig = sign_cosigned_subtree_mldsa44(&ca_sk, &ca_sub)?;
                Ok(vec![MtcCosignature {
                    cosigner_id: ca_id.clone(),
                    signature: ByteBuf::from(ca_sig),
                }])
            };
            match prev_size_override {
                Some(prev_sz) => {
                    staged_log.mint_checkpoint_in_memory_with_prev_size(now_unix, prev_sz, sign_ca)?
                }
                None => staged_log.mint_checkpoint_in_memory_only(now_unix, sign_ca)?,
            }
        };
        staged_cp.record_cosigner_note_meta(
            ca_id.clone(),
            MtcCosignerSigAlg::MlDsa44,
            &ca_pk_bytes,
            staged_cp.timestamp_unix,
        )?;
        staged_store
            .log_mut(track, log_no)
            .unwrap()
            .record_published_checkpoint(staged_cp.clone());

        let req_unix = unix_now_secs().max(1);
        let mut req_nonce = [0u8; 16];
        self.rng.fill(&mut req_nonce);
        let auth_msg = encode_mirror_cosign_auth_msg(track, log_no, req_unix, &req_nonce);
        let ca_auth_sig = ca_sk
            .try_sign(&auth_msg, b"")
            .map_err(|_| "MTC_CA_MIRROR_AUTH_SIGN_FAILED".to_string())?;
        let rpc_req = cbor2::to_canonical_vec(&MirrorCosignRpcRequest {
            track,
            log_no,
            request_unix_secs: req_unix,
            request_nonce: ByteArray::new(req_nonce),
            ca_auth_sig: ByteBuf::from(ca_auth_sig.to_vec()),
        })
        .map_err(|e| format!("encode MirrorCosignRpcRequest: {e}"))?;

        let log_id = ca_id.issuance_log_id(log_no)?;
        let left_needed = staged_cp.left_covering.start < staged_cp.left_covering.end;
        let right_needed = staged_cp.right_covering.start < staged_cp.right_covering.end
            && !(staged_cp.left_covering.start == 0
                && staged_cp.left_covering.end == staged_cp.tree_size
                && staged_cp.right_covering.start == staged_cp.right_covering.end);

        let mirrors = self.mtc_mirrors.clone();
        let in_flight = self.mirror_in_flight.clone();
        let trust = self.mtc_checkpoint_trust[&track].clone();
        {
            let mut flights = self.mtc_checkpoint_singleflight.0.lock().unwrap();
            let flight = &mut flights[track_idx];
            flight.busy = true;
            flight.round += 1;
            flight.log_number = log_no;
        }
        self.mtc_http_view
            .write()
            .unwrap()
            .sync_track_from(track, &staged_store);
        Ok(move || {
            let mut mirror_bundles: Vec<(ExternalMirrorCosignerEndpoint, MirrorCosignBundle)> =
                Vec::new();
            let mut mirror_errors: Vec<String> = Vec::new();
            let policy = match track {
                MtcCaTrack::TrackAPublicWebPki => MtcCosignerPolicy::track_a_cqrp(),
                MtcCaTrack::TrackBSovereignAgent => MtcCosignerPolicy::track_b_default(),
            };
            let mut distinct_mirror_orgs = BTreeSet::new();
            let (sender, replies) = std::sync::mpsc::channel();
            let request = Arc::new(rpc_req);
            for endpoint in mirrors {
                // Limit slow mirrors independently on each track. Both tracks share endpoints.
                let key = (track, endpoint.rpc_addr);
                if !in_flight.lock().unwrap().insert(key) {
                    continue;
                }
                let active = in_flight.clone();
                let tx = sender.clone();
                let req = request.clone();
                if let Err(e) =
                    std::thread::Builder::new()
                        .name("mtc-cosign".into())
                        .spawn(move || {
                            let result = call_external_mirror_cosigner(&endpoint, &req);
                            active.lock().unwrap().remove(&key);
                            let _ = tx.send((endpoint, result));
                        })
                {
                    in_flight.lock().unwrap().remove(&key);
                    mirror_errors.push(e.to_string());
                }
            }
            drop(sender);
            let mut deadline = Instant::now() + MIRROR_HTTP_DEADLINE;
            let mut reached = false;
            while let Ok((endpoint, result)) =
                replies.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            {
                match result {
                    Ok(bundle) => {
                        if bundle.witness_timestamp_unix == 0
                            || bundle
                                .witness_timestamp_unix
                                .abs_diff(staged_cp.timestamp_unix)
                                > MIRROR_MAX_CLOCK_SKEW_SECS
                        {
                            mirror_errors.push(format!(
                                "{}: invalid witness_timestamp_unix {}",
                                endpoint.operator_org, bundle.witness_timestamp_unix
                            ));
                            continue;
                        }
                        let cp_sub = CosignedSubtree {
                            cosigner_id: ca_id.clone(),
                            timestamp: bundle.witness_timestamp_unix,
                            log_id: log_id.clone(),
                            start: 0,
                            end: staged_cp.tree_size,
                            subtree_hash: *staged_cp.root_hash,
                        };
                        if let Err(e) = verify_mirror_cosig_for_subtree(
                            &endpoint.cosigner_id,
                            &trust,
                            &cp_sub,
                            &bundle.checkpoint_sig,
                        ) {
                            mirror_errors.push(format!("{}: {e}", endpoint.operator_org));
                            continue;
                        }
                        if left_needed {
                            let Some(ref lsig) = bundle.left_covering_sig else {
                                mirror_errors.push(format!(
                                    "{}: missing left_covering_sig",
                                    endpoint.operator_org
                                ));
                                continue;
                            };
                            let lsub = CosignedSubtree {
                                cosigner_id: ca_id.clone(),
                                timestamp: 0,
                                log_id: log_id.clone(),
                                start: staged_cp.left_covering.start,
                                end: staged_cp.left_covering.end,
                                subtree_hash: *staged_cp.left_covering.subtree_hash,
                            };
                            if let Err(e) = verify_mirror_cosig_for_subtree(
                                &endpoint.cosigner_id,
                                &trust,
                                &lsub,
                                lsig,
                            ) {
                                mirror_errors.push(format!("{}: {e}", endpoint.operator_org));
                                continue;
                            }
                        }
                        if right_needed {
                            let Some(ref rsig) = bundle.right_covering_sig else {
                                mirror_errors.push(format!(
                                    "{}: missing right_covering_sig",
                                    endpoint.operator_org
                                ));
                                continue;
                            };
                            let rsub = CosignedSubtree {
                                cosigner_id: ca_id.clone(),
                                timestamp: 0,
                                log_id: log_id.clone(),
                                start: staged_cp.right_covering.start,
                                end: staged_cp.right_covering.end,
                                subtree_hash: *staged_cp.right_covering.subtree_hash,
                            };
                            if let Err(e) = verify_mirror_cosig_for_subtree(
                                &endpoint.cosigner_id,
                                &trust,
                                &rsub,
                                rsig,
                            ) {
                                mirror_errors.push(format!("{}: {e}", endpoint.operator_org));
                                continue;
                            }
                        }
                        let org = endpoint.operator_org.trim().to_ascii_lowercase();
                        if !org.is_empty() {
                            distinct_mirror_orgs.insert(org);
                        }
                        mirror_bundles.push((endpoint, bundle));
                    }
                    Err(e) => mirror_errors.push(e),
                }
                if !reached && distinct_mirror_orgs.len() >= policy.min_independent_mirror_orgs {
                    reached = true;
                    deadline = deadline.min(Instant::now() + Duration::from_millis(15));
                }
            }

            if distinct_mirror_orgs.len() < policy.min_independent_mirror_orgs {
                return Err(format!(
                "MTC_INSUFFICIENT_MIRROR_COSIGNER_QUORUM: track={} requires >= {} distinct independent mirrors, got {} (errors: [{}])",
                track.slug(),
                policy.min_independent_mirror_orgs,
                distinct_mirror_orgs.len(),
                mirror_errors.join("; ")
            ));
            }

            let mut cp = staged_cp;
            for (ep, bundle) in mirror_bundles {
                cp.record_cosigner_note_meta(
                    ep.cosigner_id,
                    MtcCosignerSigAlg::MlDsa44,
                    &ep.pk_bytes,
                    bundle.witness_timestamp_unix,
                )?;
                cp.checkpoint_signatures.push(bundle.checkpoint_sig);
                if left_needed {
                    cp.left_subtree_signatures
                        .push(bundle.left_covering_sig.ok_or("missing left signature")?);
                }
                if right_needed {
                    cp.right_subtree_signatures
                        .push(bundle.right_covering_sig.ok_or("missing right signature")?);
                }
            }
            for sigs in [
                &mut cp.checkpoint_signatures,
                &mut cp.left_subtree_signatures,
                &mut cp.right_subtree_signatures,
            ] {
                crate::mtc_plants::tiled_log::canonicalize_cosigs(sigs)?;
            }
            Ok(cp)
        })
    }

    fn finish_checkpoint(
        &mut self,
        track: MtcCaTrack,
        result: Result<crate::mtc_plants::tiled_log::MtcCheckpoint, String>,
    ) -> Result<crate::mtc_plants::tiled_log::MtcCheckpoint, String> {
        let published = result.and_then(|cp| {
            let log = self
                .chain
                .cert_registry
                .mtc_logs
                .log_mut(track, cp.log_number)
                .ok_or("MTC_LOG_GENERATION_NOT_FOUND")?;
            if cp.tree_size > log.tree_size() {
                return Err("MTC_CHECKPOINT_EXCEEDS_LOG_TREE_SIZE".into());
            }
            let expected_root = log.subtree_hash(0, cp.tree_size)?;
            if expected_root != *cp.root_hash {
                return Err("MTC_CHECKPOINT_TREE_CHANGED".into());
            }
            log.install_checkpoint(
                cp.clone(),
                cp.timestamp_unix,
                &self.mtc_checkpoint_trust[&track],
            )?;
            self.mtc_window_id = self.mtc_window_id.saturating_add(1);
            Ok(cp)
        });
        {
            let mut flights = self.mtc_checkpoint_singleflight.0.lock().unwrap();
            let flight = &mut flights[mtc_track_idx(track)];
            flight.busy = false;
            match &published {
                Ok(_) => flight.last_ok_round = flight.round,
                Err(e) => flight.failed = Some((flight.round, flight.log_number, e.clone())),
            }
            self.mtc_checkpoint_singleflight.1.notify_all();
        }
        self.sync_mtc_http_view();
        published
    }

    /// Advances `track`'s active issuance log Landmark sequence strictly up to the latest
    /// policy-cosigned checkpoint (`draft-09` §6.4.2, `M06`).
    pub fn advance_mtc_landmark(
        &mut self,
        track: MtcCaTrack,
        now_unix: u64,
    ) -> Result<Option<crate::mtc_plants::tiled_log::MtcLandmarkRecord>, String> {
        let log_no = self.chain.cert_registry.mtc_logs.current_log_number(track);
        self.advance_mtc_landmark_for_log(track, log_no, now_unix)
    }

    /// Promotes `log_number`'s Landmark sequence up to an ALREADY-installed policy-cosigned
    /// checkpoint without ever performing mirror network I/O under the global gateway mutex.
    pub(crate) fn promote_checkpointed_mtc_landmark_for_log(
        &mut self,
        track: MtcCaTrack,
        log_number: u16,
        now_unix: u64,
    ) -> Result<Option<crate::mtc_plants::tiled_log::MtcLandmarkRecord>, String> {
        let can_promote = {
            let log = self
                .chain
                .cert_registry
                .mtc_logs
                .log(track, log_number)
                .ok_or_else(|| format!("MTC log generation ({track:?}, {log_number}) not found"))?;
            let cp_sz = log.latest_checkpoint.as_ref().map_or(0, |c| c.tree_size);
            cp_sz > log.landmarks.latest_tree_size()
        };
        if !can_promote {
            return Ok(None);
        }
        self.ensure_ledger_durable()?;
        let max_life = mtc_landmark_lifetime_secs(track);
        let rec = self
            .chain
            .cert_registry
            .mtc_logs
            .log_mut(track, log_number)
            .ok_or_else(|| format!("MTC log generation ({track:?}, {log_number}) not found"))?
            .allocate_landmark(now_unix, max_life, &self.mtc_checkpoint_trust[&track])?;
        if rec.is_some() {
            self.mtc_last_landmark_unix.insert(track, now_unix);
            self.invalidate_mtc_status_cache();
            self.sync_mtc_http_view();
        }
        Ok(rec)
    }

    /// Advances a specific active or draining `log_number` generation's Landmark sequence up to
    /// its latest policy-cosigned checkpoint (`draft-09` §6.4.2, `C2`, `C3`).
    pub fn advance_mtc_landmark_for_log(
        &mut self,
        track: MtcCaTrack,
        log_number: u16,
        now_unix: u64,
    ) -> Result<Option<crate::mtc_plants::tiled_log::MtcLandmarkRecord>, String> {
        let needs_cp = {
            let log = self
                .chain
                .cert_registry
                .mtc_logs
                .log(track, log_number)
                .ok_or_else(|| format!("MTC log generation ({track:?}, {log_number}) not found"))?;
            let cp_sz = log.latest_checkpoint.as_ref().map_or(0, |c| c.tree_size);
            let lm_sz = log.landmarks.latest_tree_size();
            cp_sz <= lm_sz && log.tree_size() > cp_sz
        };
        if needs_cp {
            self.mint_mtc_checkpoint_for_log_inner(track, log_number, now_unix, None)?;
        }
        self.promote_checkpointed_mtc_landmark_for_log(track, log_number, now_unix)
    }

    /// `true` when `track`'s current log reached its size or age limit and every leaf already has
    /// a landmark. The age counts from the first landmark, whose expiry records when it was made.
    pub(super) fn mtc_log_rotation_due(&self, track: MtcCaTrack, now_unix: u64) -> bool {
        let log = self.chain.cert_registry.mtc_logs.current_log(track);
        if log.tree_size() == 0 || log.landmarks.latest_tree_size() < log.tree_size() {
            return false;
        }
        let first_landmark_unix = log.landmarks.records.get(1).map_or(now_unix, |lm| {
            lm.expiry_unix
                .saturating_sub(mtc_landmark_lifetime_secs(track))
        });
        let (max_entries, max_age) = (
            self.config.mtc_max_entries_per_generation,
            self.config.mtc_max_generation_age_secs,
        );
        (max_entries > 0 && log.tree_size() >= max_entries)
            || (max_age > 0 && now_unix.saturating_sub(first_landmark_unix) >= max_age)
    }

    /// Seconds remaining until the next Landmark promotion window (`>= 1`).
    pub fn seconds_until_next_landmark(&self, track: MtcCaTrack, now_unix: u64) -> u64 {
        let interval = if self.config.mtc_landmark_interval_secs > 0 {
            self.config.mtc_landmark_interval_secs
        } else {
            DEFAULT_MTC_LANDMARK_INTERVAL_SECS
        };
        let last = self.mtc_last_landmark_unix.get(&track).copied().unwrap_or(now_unix);
        let next = last.saturating_add(interval);
        next.saturating_sub(now_unix).max(1)
    }

    /// Builds a complete 12-step [`MtcVerifierContext`] for `track` at `now_unix` (including
    /// active Landmarks across all live + draining generations, CA Cosigner + Mirror Cosigners,
    /// and `O(R_revoked)` revoked serials; `C3`).
    pub fn build_mtc_verifier_context(
        &self,
        track: MtcCaTrack,
        now_unix: u64,
    ) -> Result<MtcVerifierContext, String> {
        let mut ctx = (*self.mtc_checkpoint_trust[&track]).clone();
        let landmarks = self
            .chain
            .cert_registry
            .mtc_logs
            .active_trusted_subtrees_across_generations(track, now_unix);
        let retired = match track {
            MtcCaTrack::TrackAPublicWebPki => {
                &self.chain.cert_registry.mtc_logs.track_a_retired_ranges
            }
            MtcCaTrack::TrackBSovereignAgent => {
                &self.chain.cert_registry.mtc_logs.track_b_retired_ranges
            }
        };
        let rev_set = self.mtc_revoked_serials.get(&track);
        let mut revoked_ranges: Vec<RevokedSerialRange> =
            Vec::with_capacity(retired.len() + rev_set.map_or(0, BTreeSet::len));
        revoked_ranges.extend_from_slice(retired);
        if let Some(set) = rev_set {
            revoked_ranges.extend(set.iter().copied().map(RevokedSerialRange::single));
        }
        for lm in landmarks {
            ctx.upsert_trusted_landmark_subtree(lm)?;
        }
        ctx.add_revoked_ranges_batch(revoked_ranges);
        Ok(ctx)
    }

    /// Completes checkpoint cosigning, RFC 9162 inclusion proof, Standalone MTC DER assembly, and
    /// ARI registration for an already-settled MTC order (`M13`: idempotent across post-settlement
    /// errors and cold restarts — zero duplicate leaf append and zero duplicate Gas deduction).
    pub fn complete_settled_mtc_order(
        &mut self,
        order_id: &str,
        now_unix: u64,
    ) -> Result<(AcmeOrder, Value), String> {
        let prog = self
            .pending_settled_mtc_orders
            .get(order_id)
            .cloned()
            .ok_or_else(|| format!("missing pending_settled_mtc_orders entry for '{order_id}'"))?;

        if self
            .fail_next_mtc_post_settle_step
            .take_if(|s| *s == "checkpoint")
            .is_some()
        {
            return Err("INJECTED_POST_SETTLEMENT_CHECKPOINT_FAILURE".into());
        }

        // First search `latest_checkpoint` AND bounded `recent_checkpoints` on `prog.log_number` (`M10`).
        // If no cached checkpoint covers `prog.index`, mint a new checkpoint covering `[prog.index, tree_size)`
        // (using normal progression if `latest_checkpoint` has not passed `prog.index`, or targeted
        // `prev_size_override = prog.index` if later checkpoints already advanced past `prog.index`).
        let existing_cp = self
            .chain
            .cert_registry
            .mtc_logs
            .log(prog.track, prog.log_number)
            .and_then(|l| l.find_covering_checkpoint_for_index(prog.index));
        let cp = match existing_cp {
            Some(c) => c,
            None => {
                let latest_sz = self
                    .chain
                    .cert_registry
                    .mtc_logs
                    .log(prog.track, prog.log_number)
                    .and_then(|l| l.latest_checkpoint.as_ref().map(|c| c.tree_size))
                    .unwrap_or(0);
                let prev_override = if latest_sz > prog.index {
                    Some(prog.index)
                } else {
                    None
                };
                self.mint_mtc_checkpoint_for_log_inner(
                    prog.track,
                    prog.log_number,
                    now_unix,
                    prev_override,
                )?
            }
        };
        let (cov_sub, cov_sigs) = cp
            .covering_for_index(prog.index)
            .ok_or("MTC checkpoint covering subtree missing settled index")?;
        let inc_proof = self
            .chain
            .cert_registry
            .mtc_logs
            .log(prog.track, prog.log_number)
            .ok_or("settled MTC log generation not found")?
            .build_inclusion_proof(cov_sub.start, cov_sub.end, prog.index)?;

        if self
            .fail_next_mtc_post_settle_step
            .take_if(|s| *s == "assemble")
            .is_some()
        {
            return Err("INJECTED_POST_SETTLEMENT_ASSEMBLE_FAILURE".into());
        }

        let tbs_entry = TbsCertificateLogEntry::from_full_der(&prog.tbs_entry_der)?;
        let standalone_der = assemble_standalone_mtc_x509_der(
            &tbs_entry,
            Vec::new(),
            prog.log_number,
            prog.index,
            &prog.spki_der,
            cov_sub.start,
            cov_sub.end,
            inc_proof,
            cov_sigs.to_vec(),
        )?;

        let serial_be = prog.serial_u64.to_be_bytes().to_vec();
        let serial_hex = hex::encode(&serial_be);
        let ari_cert_id = compute_rfc9773_cert_id_from_der(&standalone_der)?;
        let cert_id = prog.cert_id.clone();
        let account_id = self
            .orders
            .get(order_id)
            .map(|o| o.account_id)
            .ok_or("settled ACME order missing")?;
        let profile_name = self.orders[order_id].profile_name.clone();

        // Offload `standalone_der` to `<data_dir>/certs/{cert_id}.der` when disk-backed, and never
        // duplicate MTC certificates in `issued_certs_pem_chain` or `subject_pk` (`MT-02`, `P2`).
        let offloaded = self.persist_offloaded_cert_der(&cert_id, &standalone_der)?;
        let tiled = offloaded && self.chain.cert_registry.mtc_logs.is_disk_backed();
        let mem_standalone_der = if offloaded {
            ByteBuf::new()
        } else {
            ByteBuf::from(standalone_der)
        };
        let mem_subject_pk = if offloaded {
            ByteBuf::new()
        } else {
            ByteBuf::from(prog.subject_pk.to_vec())
        };
        self.issued_mtc_certs.insert(
            cert_id.clone(),
            IssuedMtcCertMeta {
                cert_id: cert_id.clone(),
                track: prog.track,
                log_number: prog.log_number,
                index: prog.index,
                serial_u64: prog.serial_u64,
                tbs_entry_der: if tiled {
                    ByteBuf::new()
                } else {
                    prog.tbs_entry_der
                },
                spki_der: if tiled { ByteBuf::new() } else { prog.spki_der },
                standalone_cert_der: mem_standalone_der,
                issued_unix: now_unix,
                not_after_unix: prog.not_after_unix,
                subject_pk: mem_subject_pk,
            },
        );
        self.cert_id_to_account.insert(cert_id.clone(), account_id);
        self.cert_ari_by_serial
            .insert(serial_be.clone(), ari_cert_id.clone());
        self.cert_ari_by_id.insert(
            ari_cert_id.clone(),
            CertAriMeta {
                serial_be: ByteBuf::from(serial_be),
                cert_id: cert_id.clone(),
                ari_cert_id: ari_cert_id.clone(),
                profile_name,
                not_before_unix: prog.not_before_unix,
                not_after_unix: prog.not_after_unix,
                revoked: false,
            },
        );
        let ord_mut = self.orders.get_mut(order_id).unwrap();
        ord_mut.status = "valid".into();
        ord_mut.cert_id = Some(cert_id.clone());
        ord_mut.cert_serial_hex = Some(serial_hex);
        ord_mut.ari_cert_id = Some(ari_cert_id.clone());
        let ord_clone = ord_mut.clone();
        self.pending_settled_mtc_orders.remove(order_id);
        self.mark_wal_mtc_cert(&cert_id);
        self.mark_wal_cert_owner(&cert_id);
        self.mark_wal_ari(&ari_cert_id);
        self.mark_wal_order(order_id);
        self.mark_wal_pending_mtc_remove(order_id);
        self.metrics_certs_issued += 1;
        self.prune_ephemeral_acme_state_if_due(now_unix);
        self.sync_mtc_http_view();
        self.persist_snapshot();

        let fee_json: Value =
            serde_json::from_str(&prog.fee_receipt_json).unwrap_or_else(|_| json!({}));
        Ok((ord_clone, fee_json))
    }

    pub fn roll_mtc_tree_head(&mut self) {
        let now = unix_now_secs();
        for track in [
            MtcCaTrack::TrackAPublicWebPki,
            MtcCaTrack::TrackBSovereignAgent,
        ] {
            let size = self.chain.cert_registry.mtc_logs.current_log(track).tree_size();
            let prev = self
                .chain
                .cert_registry
                .mtc_logs
                .current_log(track)
                .latest_checkpoint
                .as_ref()
                .map_or(0, |c| c.tree_size);
            if size > prev {
                let _ = self.mint_mtc_checkpoint_for_track(track, now);
            }
        }
    }
}

// The caller has already authenticated the request and, for issuance, persisted
// its settled leaf. Only the mirror I/O runs with the gateway mutex released.
// Concurrent callers on the same track coalesce via per-track Singleflight Condvar (`C1`).
struct SingleflightResetGuard {
    sf: Arc<(Mutex<[CheckpointFlight; 2]>, std::sync::Condvar)>,
    track_idx: usize,
    armed: bool,
}

impl Drop for SingleflightResetGuard {
    fn drop(&mut self) {
        if self.armed {
            if let Ok(mut flights) = self.sf.0.lock() {
                let flight = &mut flights[self.track_idx];
                flight.busy = false;
                flight.failed = Some((
                    flight.round,
                    flight.log_number,
                    "MTC_CHECKPOINT_ROUND_ABORTED".into(),
                ));
                self.sf.1.notify_all();
            }
        }
    }
}

#[test]
fn mtc_checkpoint_can_use_mirrors_busy_on_the_other_track() {
    let (_, shared) = start_cached_test_qtn_acme_cluster("127.0.0.1:0", 19999, 0, false);
    let mut st = shared.lock().unwrap();
    let track = MtcCaTrack::TrackBSovereignAgent;
    st.chain
        .cert_registry
        .mtc_logs
        .append_to_current_log(track, &[MtcLogEntry::null_entry()])
        .unwrap();
    let busy = Arc::clone(&st.mirror_in_flight);
    for mirror in &st.mtc_mirrors {
        busy.lock()
            .unwrap()
            .insert((MtcCaTrack::TrackAPublicWebPki, mirror.rpc_addr));
    }
    let (st, result) =
        ensure_checkpoint(&shared, st, CheckpointFor::Landmark(track), unix_now_secs());
    result.unwrap();
    assert_eq!(busy.lock().unwrap().len(), st.mtc_mirrors.len());
    assert_eq!(
        st.chain
            .cert_registry
            .mtc_logs
            .current_log(track)
            .latest_checkpoint
            .as_ref()
            .unwrap()
            .tree_size,
        1
    );
}

#[test]
fn checkpoint_waiters_share_a_failed_round() {
    let (_, shared) = start_cached_test_qtn_acme_cluster("127.0.0.1:0", 19999, 0, false);
    let track = MtcCaTrack::TrackAPublicWebPki;
    let idx = mtc_track_idx(track);
    let sf = {
        let mut st = shared.lock().unwrap();
        st.chain
            .cert_registry
            .mtc_logs
            .append_to_current_log(track, &[MtcLogEntry::null_entry()])
            .unwrap();
        let sf = Arc::clone(&st.mtc_checkpoint_singleflight);
        let mut flights = sf.0.lock().unwrap();
        flights[idx] = CheckpointFlight {
            busy: true,
            round: 7,
            log_number: 1,
            last_ok_round: 0,
            failed: None,
        };
        drop(flights);
        sf
    };
    std::thread::scope(|scope| {
        let waiters: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    let st = shared.lock().unwrap();
                    let target = CheckpointFor::Landmark(track);
                    ensure_checkpoint(&shared, st, target, unix_now_secs()).1
                })
            })
            .collect();
        thread::sleep(Duration::from_millis(100));
        {
            let mut flights = sf.0.lock().unwrap();
            flights[idx].busy = false;
            flights[idx].failed = Some((7, 1, "mirrors unreachable".into()));
        }
        sf.1.notify_all();
        for waiter in waiters {
            assert_eq!(waiter.join().unwrap().unwrap_err(), "mirrors unreachable");
        }
    });
    assert_eq!(sf.0.lock().unwrap()[idx].round, 7, "no waiter may start its own round");
    // A later caller is not bound by the old failure.
    let st = shared.lock().unwrap();
    ensure_checkpoint(&shared, st, CheckpointFor::Landmark(track), unix_now_secs())
        .1
        .unwrap();
}

#[test]
fn log_rotation_waits_for_landmarks_and_follows_age_or_size() {
    use crate::mtc_plants::tiled_log::MtcLandmarkRecord;
    let (_, shared) = start_cached_test_qtn_acme_cluster("127.0.0.1:0", 19999, 0, false);
    let mut st = shared.lock().unwrap();
    let track = MtcCaTrack::TrackAPublicWebPki;
    let (t0, month) = (1_780_000_000, DEFAULT_MTC_MAX_GENERATION_AGE_SECS);
    assert_eq!(st.config.mtc_max_generation_age_secs, month);
    assert!(!st.mtc_log_rotation_due(track, t0 + 10 * month), "empty log");
    let log = st.chain.cert_registry.mtc_logs.current_log_mut(track);
    log.append_entries(&[MtcLogEntry::null_entry()]).unwrap();
    assert!(!st.mtc_log_rotation_due(track, t0 + 10 * month), "no landmark");
    let log = st.chain.cert_registry.mtc_logs.current_log_mut(track);
    Arc::make_mut(&mut log.landmarks).records.push(MtcLandmarkRecord {
        landmark_number: 1,
        tree_size: 1,
        expiry_unix: t0 + mtc_landmark_lifetime_secs(track),
        ..MtcLandmarkRecord::landmark_zero()
    });
    assert!(!st.mtc_log_rotation_due(track, t0 + month - 1));
    assert!(st.mtc_log_rotation_due(track, t0 + month));
    st.config.mtc_max_generation_age_secs = 0;
    assert!(!st.mtc_log_rotation_due(track, t0 + 10 * month));
    st.config.mtc_max_entries_per_generation = 1;
    assert!(st.mtc_log_rotation_due(track, t0));
    let log = st.chain.cert_registry.mtc_logs.current_log_mut(track);
    log.append_entries(&[MtcLogEntry::null_entry()]).unwrap();
    assert!(!st.mtc_log_rotation_due(track, t0), "leaf without a landmark");
}

#[cfg(unix)]
#[test]
fn checkpoint_is_never_signed_before_the_ledger_is_durable() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("qtn-mtc-durable-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    super::bootstrap::seed_cached_test_data_dir(&dir).unwrap();
    let (_, shared, handle) = start_gateway_with_config(GatewayConfig {
        bind_addr: "127.0.0.1:0".into(),
        data_dir: Some(dir.clone()),
        initial_presig_bundles: 0,
        vetkd_pool_slots: 16,
        eager_initial_crls: false,
        mtc_landmark_interval_secs: 0,
        ..GatewayConfig::devnet_local()
    })
    .unwrap();
    let track = MtcCaTrack::TrackAPublicWebPki;
    let mut st = shared.lock().unwrap();
    st.chain
        .cert_registry
        .mtc_logs
        .append_to_current_log(track, &[MtcLogEntry::null_entry()])
        .unwrap();
    st.chain
        .produce_and_finalize_block(GATEWAY_PROPOSER_ACCOUNT, vec![])
        .unwrap();
    // The small tile append succeeded, the ledger frame cannot be written.
    st.mark_wal_force_compact();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
    let round = |st: &AcmeGatewayState| {
        st.mtc_checkpoint_singleflight.0.lock().unwrap()[mtc_track_idx(track)].round
    };
    let before = round(&st);
    let err = st
        .mint_mtc_checkpoint_for_track(track, unix_now_secs())
        .unwrap_err();
    assert!(err.contains("MTC_LEDGER_NOT_DURABLE"), "{err}");
    assert_eq!(round(&st), before);
    let (mut st, saved) = persist_unlocked(&shared, st);
    assert_eq!(gateway_op_problem(&saved.unwrap_err()).0, 503);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    st.mint_mtc_checkpoint_for_track(track, unix_now_secs()).unwrap();
    st.persist_full_compacted_snapshot();
    let cfg = st.config.clone();
    drop(st);
    handle.stop();
    drop(shared);

    // With no WAL to replay, only the summary of the last sealed block survives.
    let (_, shared, handle) = start_gateway_with_config(cfg).unwrap();
    let mut st = shared.lock().unwrap();
    assert!(st.chain.finalized_chain.is_empty());
    st.try_persist_snapshot().unwrap();
    assert!(fs::metadata(dir.join("gateway.wal")).unwrap().len() > 0);
    st.chain
        .cert_registry
        .mtc_logs
        .append_to_current_log(track, &[MtcLogEntry::null_entry()])
        .unwrap();
    st.try_persist_snapshot().unwrap();
    assert_eq!(fs::metadata(dir.join("gateway.wal")).unwrap().len(), 0);
    drop(st);
    handle.stop();
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn completed_round_waiter_ignores_later_round_failure_and_install_error_is_shared() {
    let (_, shared) = start_cached_test_qtn_acme_cluster("127.0.0.1:0", 19999, 0, false);
    let track = MtcCaTrack::TrackAPublicWebPki;
    let idx = mtc_track_idx(track);
    let now = unix_now_secs();
    {
        let mut st = shared.lock().unwrap();
        st.chain
            .cert_registry
            .mtc_logs
            .append_to_current_log(track, &[MtcLogEntry::null_entry()])
            .unwrap();
        // Mint a real checkpoint at tree_size = 1, then simulate a waiter that joined round 7
        // right before round 7 succeeded and round 8 failed.
        st.mint_mtc_checkpoint_for_track(track, now).unwrap();
        let mut flights = st.mtc_checkpoint_singleflight.0.lock().unwrap();
        flights[idx] = CheckpointFlight {
            busy: true,
            round: 7,
            log_number: 1,
            last_ok_round: 0,
            failed: None,
        };
        // Temporarily clear `latest_checkpoint` until round 7 "finishes" while waiter sleeps.
    }
    let saved_cp = {
        let mut st = shared.lock().unwrap();
        let log = st.chain.cert_registry.mtc_logs.current_log_mut(track);
        log.recent_checkpoints.clear();
        log.latest_checkpoint.take().unwrap()
    };
    let sf = Arc::clone(&shared.lock().unwrap().mtc_checkpoint_singleflight);
    std::thread::scope(|scope| {
        let waiter = scope.spawn(|| {
            let st = shared.lock().unwrap();
            ensure_checkpoint(&shared, st, CheckpointFor::Landmark(track), now).1
        });
        thread::sleep(Duration::from_millis(80));
        {
            let mut st = shared.lock().unwrap();
            st.chain
                .cert_registry
                .mtc_logs
                .current_log_mut(track)
                .record_published_checkpoint(saved_cp.clone());
            let mut flights = sf.0.lock().unwrap();
            // Round 7 succeeded (`last_ok_round = 7`), then round 8 ran and failed before
            // the waiter woke up from the condvar.
            flights[idx].busy = false;
            flights[idx].round = 8;
            flights[idx].last_ok_round = 7;
            flights[idx].failed = Some((8, 1, "later round failed".into()));
        }
        sf.1.notify_all();
        waiter
            .join()
            .unwrap()
            .expect("waiter whose round succeeded must not be failed by round 8");
    });

    // Also verify `finish_checkpoint` records `flight.failed` when post-collect installation fails.
    {
        let mut st = shared.lock().unwrap();
        {
            let mut flights = st.mtc_checkpoint_singleflight.0.lock().unwrap();
            flights[idx] = CheckpointFlight {
                busy: true,
                round: 9,
                log_number: 1,
                last_ok_round: 7,
                failed: None,
            };
        }
        let mut bad_cp = saved_cp;
        bad_cp.tree_size = 99;
        let err = st.finish_checkpoint(track, Ok(bad_cp)).unwrap_err();
        assert!(err.contains("MTC_CHECKPOINT_EXCEEDS_LOG_TREE_SIZE"), "{err}");
        let flights = st.mtc_checkpoint_singleflight.0.lock().unwrap();
        assert!(!flights[idx].busy);
        assert_eq!(flights[idx].last_ok_round, 7);
        assert_eq!(
            flights[idx].failed.as_ref().map(|(r, l, _)| (*r, *l)),
            Some((9, 1))
        );
    }
}

#[cfg(unix)]
#[test]
fn unsealed_mtc_append_fails_closed_and_crash_salvages_landmark_and_same_sec_checkpoint() {
    use crate::mtc_plants::{
        encode_mtc_serial, leaf_or_mtc_cert_smt_key, DER_ALG_ID_ML_DSA_65, TbsCertLogEntryParams,
        QTN_DEFAULT_PEN,
    };

    let dir = std::env::temp_dir().join(format!(
        "qtn-mtc-salvage-{}-{}",
        std::process::id(),
        unix_now_ms()
    ));
    let _ = fs::remove_dir_all(&dir);
    super::bootstrap::seed_cached_test_data_dir(&dir).unwrap();
    let cfg = GatewayConfig {
        bind_addr: "127.0.0.1:0".into(),
        data_dir: Some(dir.clone()),
        initial_presig_bundles: 0,
        vetkd_pool_slots: 16,
        eager_initial_crls: false,
        mtc_landmark_interval_secs: 0,
        ..GatewayConfig::devnet_local()
    };
    let (_, shared, handle) = start_gateway_with_config(cfg.clone()).unwrap();
    let track = MtcCaTrack::TrackAPublicWebPki;
    let t0 = unix_now_secs().max(1_780_000_000);
    let user_owner = AccountId::from_bytes([0x55; 16]);

    let make_append_op = |ica_ski: &[u8; 20], idx: u64, h: u64, nb: u64| -> SystemOp {
        let na = nb + 3_599; // inclusive validity = 3,600 s => 1,800 blocks
        let spki_sha256 = [idx as u8 + 0x21; 32];
        let tbs = (TbsCertLogEntryParams {
            issuer_ca_id: track.ca_id(QTN_DEFAULT_PEN),
            track,
            not_before_unix: nb,
            not_after_unix: na,
            common_name: format!("leaf{idx}.example"),
            dns_sans: vec![format!("leaf{idx}.example")],
            ip_sans: vec![],
            uri_sans: vec![],
            email_sans: vec![],
            spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
            spki_sha256,
            subject_key_id: None,
            authority_key_id: None,
            aia_ca_issuers_url: None,
        })
        .encode_entry()
        .unwrap();
        let entry_tls = MtcLogEntry::new_tbs_cert(tbs).encode().unwrap();
        let serial_be = encode_mtc_serial(1, idx).unwrap().to_be_bytes().to_vec();
        let smt_key = leaf_or_mtc_cert_smt_key(ica_ski, QTN_DEFAULT_PEN, &serial_be);
        SystemOp::AppendMtcLogEntry {
            track,
            expected_log_number: 1,
            expected_index: idx,
            entry_tls: ByteBuf::from(entry_tls),
            record_key: ByteArray::new(smt_key),
            height: h,
            record: CtCertRecord {
                serial_bytes: ByteBuf::from(serial_be),
                subject_dn: format!("CN=leaf{idx}.example"),
                spki_sha256: ByteArray::new(spki_sha256),
                logged_at_height: h,
                updated_at_height: h,
                expires_at_height: h + 1_800,
                status: CertLifecycleStatus::Active,
                expires_at_unix_secs: na,
            },
            owner: user_owner,
        }
    };

    // 1. Compact baseline snapshot at `tree_size = 1`, Landmark #1 at `tree_size = 1`.
    {
        let mut st = shared.lock().unwrap();
        let h = st.chain.next_block_height().unwrap();
        let op0 = make_append_op(&st.chain.ica_ski, 0, h, t0);
        st.chain
            .settle_system_ops_block(GATEWAY_PROPOSER_ACCOUNT, vec![op0], Some(h))
            .unwrap();
        st.try_persist_snapshot().unwrap();
        st.mint_mtc_checkpoint_for_track(track, t0).unwrap();
        let lm1 = st
            .promote_checkpointed_mtc_landmark_for_log(track, 1, t0)
            .unwrap()
            .expect("landmark #1");
        assert_eq!((lm1.landmark_number, lm1.tree_size), (1, 1));
        st.persist_full_compacted_snapshot();
    }

    // 2. Grow log via sealed blocks in `GWL2` WAL frames (`tree_size = 1 -> 3`) WITHOUT compacting
    //    `state.cbor`, mint two checkpoints at the SAME `t1` second (the second with `prev_size_override = 0`),
    //    persist only A in the WAL, then crash after B and Landmark #2 reach `meta.cbor`.
    let t1 = t0 + 10;
    let (expected_cp, expected_lm2) = {
        let mut st = shared.lock().unwrap();
        for expected_idx in [1u64, 2u64] {
            let h = st.chain.next_block_height().unwrap();
            let op = make_append_op(&st.chain.ica_ski, expected_idx, h, t1);
            st.chain
                .settle_system_ops_block(GATEWAY_PROPOSER_ACCOUNT, vec![op], Some(h))
                .unwrap();
        }
        st.try_persist_snapshot().unwrap();

        // Checkpoint A at `(tree_size = 3, ts = t1)` with default `prev_tree_size = 1`:
        let cp_a = st.mint_mtc_checkpoint_for_log_inner(track, 1, t1, None).unwrap();
        assert_eq!((cp_a.tree_size, cp_a.prev_tree_size, cp_a.timestamp_unix), (3, 1, t1));
        st.try_persist_snapshot().unwrap();
        let mark = st.chain.cert_registry.mtc_logs.publication_mark();

        // Same-second targeted Checkpoint B at `(tree_size = 3, ts = t1)` with `prev_size_override = Some(0)`:
        let cp_b = st
            .mint_mtc_checkpoint_for_log_inner(track, 1, t1, Some(0))
            .unwrap();
        assert_eq!((cp_b.tree_size, cp_b.prev_tree_size, cp_b.timestamp_unix), (3, 0, t1));
        assert_ne!(cp_a.left_covering, cp_b.left_covering);
        let delta = st.chain.cert_registry.mtc_logs.published_since(&mark);
        assert_eq!(delta[0].latest_checkpoint.as_ref(), Some(&cp_b));

        // Allocate Landmark #2 (`tree_size = 3`) in `meta.cbor` and simulate abrupt crash BEFORE
        // `gateway.wal` records Landmark #2!
        let trust = Arc::clone(&st.mtc_checkpoint_trust[&track]);
        let lm2 = st
            .chain
            .cert_registry
            .mtc_logs
            .log_mut(track, 1)
            .unwrap()
            .allocate_landmark(t1, mtc_landmark_lifetime_secs(track), &trust)
            .unwrap()
            .expect("landmark #2");
        assert_eq!((lm2.landmark_number, lm2.tree_size), (2, 3));
        assert!(
            fs::metadata(dir.join("gateway.wal")).unwrap().len() > 0,
            "must recover through non-empty GWL2 WAL on top of older state.cbor"
        );
        (cp_b, lm2)
    };
    handle.stop();
    drop(shared);

    // 3. Cold restart MUST preserve BOTH same-second Checkpoint B (`prev_tree_size == 0`) AND
    //    salvaged Landmark #2 (`landmark_number == 2, tree_size == 3`), and the next landmark must
    //    advance to `#3` (never equivocating `#2`).
    let (_, shared2, handle2) = start_gateway_with_config(cfg).unwrap();
    {
        let mut st2 = shared2.lock().unwrap();
        let log = st2.chain.cert_registry.mtc_logs.current_log(track);
        assert_eq!(log.tree_size(), 3);
        assert_eq!(log.latest_checkpoint.as_ref().unwrap().prev_tree_size, 0);
        assert_eq!(log.latest_checkpoint.as_ref(), Some(&expected_cp));
        assert_eq!(log.landmarks.records.len(), 3);
        assert_eq!(log.landmarks.records[2], expected_lm2);

        let h = st2.chain.next_block_height().unwrap();
        let op3 = make_append_op(&st2.chain.ica_ski, 3, h, t1);
        st2.chain
            .settle_system_ops_block(GATEWAY_PROPOSER_ACCOUNT, vec![op3], Some(h))
            .unwrap();
        st2.try_persist_snapshot().unwrap();
        let lm3 = st2
            .advance_mtc_landmark_for_log(track, 1, t1 + 60)
            .unwrap()
            .expect("landmark #3");
        assert_eq!((lm3.landmark_number, lm3.tree_size), (3, 4));

        // 4a. Pending MTC `SystemOp` (`RotateMtcLog`) MUST fail closed even when `data_dir` is writable.
        let next_h = st2.chain.next_block_height().unwrap();
        st2.chain.pending_system_ops.push(SystemOp::RotateMtcLog {
            track,
            expected_new_log_number: 2,
            height: next_h,
        });
        let pending_err = st2.mint_mtc_checkpoint_for_track(track, t1 + 80).unwrap_err();
        assert!(pending_err.contains("MTC_LEDGER_NOT_DURABLE"), "{pending_err}");
        st2.chain.pending_system_ops.clear();

        // 4b. Direct unsealed `mtc_logs` append (without advancing `chain.height`, after `gateway.wal`
        //     was already fsynced!) MUST NOT be treated as durable via stale `last_persisted_chain_height`:
        //     it fails closed when `data_dir` is unwritable, and forces full `state.cbor` compaction
        //     (`gateway.wal` truncated to 0) when `data_dir` is writable.
        {
            use std::os::unix::fs::PermissionsExt;
            st2.chain
                .cert_registry
                .mtc_logs
                .append_to_current_log(track, &[MtcLogEntry::null_entry()])
                .unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
            let err = st2.mint_mtc_checkpoint_for_track(track, t1 + 90).unwrap_err();
            assert!(err.contains("MTC_LEDGER_NOT_DURABLE"), "{err}");
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            let cp5 = st2.mint_mtc_checkpoint_for_track(track, t1 + 90).unwrap();
            assert_eq!(cp5.tree_size, 5);
            assert_eq!(
                fs::metadata(dir.join("gateway.wal")).unwrap().len(),
                0,
                "unsealed mtc_logs mutation must force full state.cbor compaction instead of delta GWL2"
            );
        }
    }
    handle2.stop();
    drop(shared2);
    fs::remove_dir_all(&dir).unwrap();
}

pub(super) enum CheckpointFor<'a> {
    Order(&'a str),
    Landmark(MtcCaTrack),
    LandmarkLog { track: MtcCaTrack, log_number: u16 },
    LeafIndex {
        track: MtcCaTrack,
        log_number: u16,
        index: u64,
    },
}
pub(super) fn ensure_checkpoint<'a>(
    shared: &'a Mutex<AcmeGatewayState>,
    mut st: std::sync::MutexGuard<'a, AcmeGatewayState>,
    target: CheckpointFor<'_>,
    now: u64,
) -> (
    std::sync::MutexGuard<'a, AcmeGatewayState>,
    Result<(), String>,
) {
    // Landmark targets only need the tree as it stood on entry. Chasing the newest leaf would
    // never converge while issuance keeps appending during mirror I/O.
    let goal = match target {
        CheckpointFor::Landmark(track) => {
            let log = st.chain.cert_registry.mtc_logs.current_log(track);
            Some((track, log.log_number, log.tree_size()))
        }
        CheckpointFor::LandmarkLog { track, log_number } => st
            .chain
            .cert_registry
            .mtc_logs
            .log(track, log_number)
            .map(|log| (track, log_number, log.tree_size())),
        CheckpointFor::Order(_) | CheckpointFor::LeafIndex { .. } => None,
    };
    loop {
        let (track, log_no, previous) = match target {
            CheckpointFor::Order(id) => {
                // A concurrent finalize or poll can finish the order while we wait for the track.
                if st.orders.get(id).is_some_and(|o| o.status == "valid") {
                    return (st, Ok(()));
                }
                let Some(p) = st.pending_settled_mtc_orders.get(id) else {
                    return (st, Err("missing settled order".into()));
                };
                let Some(log) = st.chain.cert_registry.mtc_logs.log(p.track, p.log_number) else {
                    return (st, Err("missing settled generation".into()));
                };
                if log.find_covering_checkpoint_for_index(p.index).is_some() {
                    return (st, Ok(()));
                }
                (
                    p.track,
                    p.log_number,
                    log.latest_checkpoint
                        .as_ref()
                        .filter(|cp| cp.tree_size > p.index)
                        .map(|_| p.index),
                )
            }
            CheckpointFor::Landmark(_) | CheckpointFor::LandmarkLog { .. } => {
                let Some((track, log_number, size)) = goal else {
                    return (st, Err("missing MTC log generation".into()));
                };
                let Some(log) = st.chain.cert_registry.mtc_logs.log(track, log_number) else {
                    return (st, Err("missing MTC log generation".into()));
                };
                if log.latest_checkpoint.as_ref().map_or(0, |cp| cp.tree_size) >= size {
                    return (st, Ok(()));
                }
                (track, log_number, None)
            }
            CheckpointFor::LeafIndex {
                track,
                log_number,
                index,
            } => {
                let Some(log) = st.chain.cert_registry.mtc_logs.log(track, log_number) else {
                    return (st, Err("missing MTC log generation".into()));
                };
                if log.find_covering_checkpoint_for_index(index).is_some() {
                    return (st, Ok(()));
                }
                (
                    track,
                    log_number,
                    log.latest_checkpoint
                        .as_ref()
                        .filter(|cp| cp.tree_size > index)
                        .map(|_| index),
                )
            }
        };
        let track_idx = mtc_track_idx(track);
        let joined = {
            let flights = st.mtc_checkpoint_singleflight.0.lock().unwrap();
            flights[track_idx].busy.then_some(flights[track_idx].round)
        };
        if let Some(round) = joined {
            let sf = Arc::clone(&st.mtc_checkpoint_singleflight);
            drop(st);
            // Share a failed round instead of letting every waiter repeat it in turn, unless that
            // round actually succeeded before a later round failed.
            let failure = {
                let mut flights = sf.0.lock().unwrap();
                while flights[track_idx].busy && flights[track_idx].round == round {
                    flights = sf.1.wait(flights).unwrap();
                }
                let flight = &flights[track_idx];
                (flight.last_ok_round < round)
                    .then(|| {
                        flight
                            .failed
                            .as_ref()
                            .filter(|(failed, log, _)| *failed >= round && *log == log_no)
                            .map(|(_, _, e)| e.clone())
                    })
                    .flatten()
            };
            st = shared.lock().unwrap();
            if let Some(e) = failure {
                let already_satisfied = match target {
                    CheckpointFor::Order(id) => {
                        st.orders.get(id).is_some_and(|o| o.status == "valid")
                            || st.pending_settled_mtc_orders.get(id).is_some_and(|p| {
                                st.chain
                                    .cert_registry
                                    .mtc_logs
                                    .log(p.track, p.log_number)
                                    .and_then(|l| l.find_covering_checkpoint_for_index(p.index))
                                    .is_some()
                            })
                    }
                    CheckpointFor::Landmark(_) | CheckpointFor::LandmarkLog { .. } => {
                        goal.is_some_and(|(t, lno, sz)| {
                            st.chain
                                .cert_registry
                                .mtc_logs
                                .log(t, lno)
                                .and_then(|l| l.latest_checkpoint.as_ref())
                                .is_some_and(|cp| cp.tree_size >= sz)
                        })
                    }
                    CheckpointFor::LeafIndex {
                        track: t,
                        log_number: lno,
                        index,
                    } => st
                        .chain
                        .cert_registry
                        .mtc_logs
                        .log(t, lno)
                        .and_then(|l| l.find_covering_checkpoint_for_index(index))
                        .is_some(),
                };
                if already_satisfied {
                    return (st, Ok(()));
                }
                return (st, Err(e));
            }
            continue;
        }
        let collect = match st.prepare_checkpoint(track, log_no, now, previous) {
            Ok(job) => job,
            Err(e) => return (st, Err(e)),
        };
        let mut guard = SingleflightResetGuard {
            sf: Arc::clone(&st.mtc_checkpoint_singleflight),
            track_idx,
            armed: true,
        };
        drop(st);
        let result = collect();
        st = shared.lock().unwrap();
        let done = st.finish_checkpoint(track, result);
        guard.armed = false;
        if let Err(e) = done {
            return (st, Err(e));
        }
    }
}

/// Lock-releasing parallel Standalone MTC completion (`P1`): builds the RFC 9162 inclusion proof,
/// assembles the `id-alg-mtcProof` X.509 DER, computes RFC 9773 `ari_cert_id`, and writes/fsyncs
/// `<data_dir>/certs/{cert_id}.der` completely OUTSIDE the global gateway mutex!
pub(super) fn complete_settled_mtc_order_parallel<'a>(
    shared: &'a Mutex<AcmeGatewayState>,
    mut st: std::sync::MutexGuard<'a, AcmeGatewayState>,
    order_id: &str,
    now_unix: u64,
) -> (
    std::sync::MutexGuard<'a, AcmeGatewayState>,
    Result<(AcmeOrder, Value), String>,
) {
    if let Some(ord) = st.orders.get(order_id).filter(|o| o.status == "valid").cloned() {
        return (st, Ok((ord, json!({}))));
    }
    let Some(prog) = st.pending_settled_mtc_orders.get(order_id).cloned() else {
        return (
            st,
            Err(format!("missing pending_settled_mtc_orders entry for '{order_id}'")),
        );
    };
    if st
        .fail_next_mtc_post_settle_step
        .take_if(|s| *s == "checkpoint")
        .is_some()
    {
        return (
            st,
            Err("INJECTED_POST_SETTLEMENT_CHECKPOINT_FAILURE".into()),
        );
    }
    let cp_opt = st
        .chain
        .cert_registry
        .mtc_logs
        .log(prog.track, prog.log_number)
        .and_then(|l| l.find_covering_checkpoint_for_index(prog.index));
    let Some(cp) = cp_opt else {
        let res = st.complete_settled_mtc_order(order_id, now_unix);
        return (st, res);
    };
    if st
        .fail_next_mtc_post_settle_step
        .take_if(|s| *s == "assemble")
        .is_some()
    {
        return (st, Err("INJECTED_POST_SETTLEMENT_ASSEMBLE_FAILURE".into()));
    }
    let Some(log_arc) = st
        .chain
        .cert_registry
        .mtc_logs
        .log_arc(prog.track, prog.log_number)
    else {
        return (st, Err("settled MTC log generation not found".into()));
    };
    let data_dir = st.config.data_dir.clone();
    let is_disk_tiled = st.chain.cert_registry.mtc_logs.is_disk_backed();
    drop(st);

    // Parallel CPU + disk work outside `shared_state` lock:
    let built = (|| -> Result<(Vec<u8>, String, bool), String> {
        let (cov_sub, cov_sigs) = cp
            .covering_for_index(prog.index)
            .ok_or("MTC checkpoint covering subtree missing settled index")?;
        let inc_proof = log_arc.build_inclusion_proof(cov_sub.start, cov_sub.end, prog.index)?;
        let tbs_entry = TbsCertificateLogEntry::from_full_der(&prog.tbs_entry_der)?;
        let standalone_der = assemble_standalone_mtc_x509_der(
            &tbs_entry,
            Vec::new(),
            prog.log_number,
            prog.index,
            &prog.spki_der,
            cov_sub.start,
            cov_sub.end,
            inc_proof,
            cov_sigs.to_vec(),
        )?;
        let ari_cert_id = compute_rfc9773_cert_id_from_der(&standalone_der)?;
        let offloaded = AcmeGatewayState::persist_offloaded_cert_der_to_dir(
            data_dir.as_deref(),
            &prog.cert_id,
            &standalone_der,
        )?;
        Ok((standalone_der, ari_cert_id, offloaded))
    })();

    st = shared.lock().unwrap();
    let (standalone_der, ari_cert_id, offloaded) = match built {
        Ok(v) => v,
        Err(e) => return (st, Err(e)),
    };
    if let Some(ord) = st.orders.get(order_id).filter(|o| o.status == "valid").cloned() {
        let fee_json: Value =
            serde_json::from_str(&prog.fee_receipt_json).unwrap_or_else(|_| json!({}));
        return (st, Ok((ord, fee_json)));
    }
    let Some(account_id) = st.orders.get(order_id).map(|o| o.account_id) else {
        return (st, Err("settled ACME order missing".into()));
    };
    let profile_name = st.orders[order_id].profile_name.clone();
    let serial_be = prog.serial_u64.to_be_bytes().to_vec();
    let serial_hex = hex::encode(&serial_be);
    let cert_id = prog.cert_id.clone();
    let tiled = offloaded && is_disk_tiled;
    let mem_standalone_der = if offloaded {
        ByteBuf::new()
    } else {
        ByteBuf::from(standalone_der)
    };
    let mem_subject_pk = if offloaded {
        ByteBuf::new()
    } else {
        ByteBuf::from(prog.subject_pk.to_vec())
    };
    st.issued_mtc_certs.insert(
        cert_id.clone(),
        IssuedMtcCertMeta {
            cert_id: cert_id.clone(),
            track: prog.track,
            log_number: prog.log_number,
            index: prog.index,
            serial_u64: prog.serial_u64,
            tbs_entry_der: if tiled {
                ByteBuf::new()
            } else {
                prog.tbs_entry_der
            },
            spki_der: if tiled { ByteBuf::new() } else { prog.spki_der },
            standalone_cert_der: mem_standalone_der,
            issued_unix: now_unix,
            not_after_unix: prog.not_after_unix,
            subject_pk: mem_subject_pk,
        },
    );
    st.cert_id_to_account.insert(cert_id.clone(), account_id);
    st.cert_ari_by_serial
        .insert(serial_be.clone(), ari_cert_id.clone());
    st.cert_ari_by_id.insert(
        ari_cert_id.clone(),
        CertAriMeta {
            serial_be: ByteBuf::from(serial_be),
            cert_id: cert_id.clone(),
            ari_cert_id: ari_cert_id.clone(),
            profile_name,
            not_before_unix: prog.not_before_unix,
            not_after_unix: prog.not_after_unix,
            revoked: false,
        },
    );
    let ord_mut = st.orders.get_mut(order_id).unwrap();
    ord_mut.status = "valid".into();
    ord_mut.cert_id = Some(cert_id.clone());
    ord_mut.cert_serial_hex = Some(serial_hex);
    ord_mut.ari_cert_id = Some(ari_cert_id.clone());
    let ord_clone = ord_mut.clone();
    st.pending_settled_mtc_orders.remove(order_id);
    st.mark_wal_mtc_cert(&cert_id);
    st.mark_wal_cert_owner(&cert_id);
    st.mark_wal_ari(&ari_cert_id);
    st.mark_wal_order(order_id);
    st.mark_wal_pending_mtc_remove(order_id);
    st.metrics_certs_issued += 1;
    st.prune_ephemeral_acme_state_if_due(now_unix);
    let (st, saved) = persist_unlocked(shared, st);

    let fee_json: Value =
        serde_json::from_str(&prog.fee_receipt_json).unwrap_or_else(|_| json!({}));
    (st, saved.map(|()| (ord_clone, fee_json)))
}
