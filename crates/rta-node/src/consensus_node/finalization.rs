use super::*;

impl ConsensusState {
    /// Drops cached snapshots / blocks at or below the finalized tip (keeping the tip itself as
    /// the parent of the next proposals), verify requests Simplex has abandoned, and finalized
    /// entries beyond the in-memory window.
    fn prune_after_finalization(&mut self, tip_digest: Sha256Digest, tip_height: u64) {
        self.prune_stale_beacon_ops();
        self.snapshots
            .retain(|d, s| *d == tip_digest || s.height > tip_height);
        self.parent_received_instant
            .retain(|d, _| self.snapshots.contains_key(d));
        self.verified_blocks
            .retain(|d, c| *d == tip_digest || c.ledger_block.height > tip_height);
        self.received_raw.retain(|_, b| b.height > tip_height);
        self.pending_verifies.retain(|_, waiters| {
            waiters.retain(|(_, tx)| !tx.is_closed());
            !waiters.is_empty()
        });
        self.waiting_on_parent.retain(|_, waiters| {
            waiters.retain(|(_, (_, tx))| !tx.is_closed());
            !waiters.is_empty()
        });
        self.pending_certifies.retain(|_, waiters| {
            waiters.retain(|(_, tx)| !tx.is_closed());
            !waiters.is_empty()
        });
        self.waiting_certifies_on_parent.retain(|_, waiters| {
            waiters.retain(|(_, (_, tx))| !tx.is_closed());
            !waiters.is_empty()
        });
        self.finalized_log.trim();
        // Keep `finalized_digests` bounded to the retained window plus `tip_digest`.
        self.finalized_digests.clear();
        self.finalized_digests.insert(tip_digest);
        for e in self.finalized_log.iter() {
            self.finalized_digests.insert(e.digest);
        }
    }

    /// Keeps a finalization whose blocks are still backfilling (bounded; a newer finalization
    /// also commits all older ones as ancestors).
    pub(super) fn defer_finalization(
        &mut self,
        epoch: u64,
        view: u64,
        digest: Sha256Digest,
        certificate: MlDsa65Certificate,
    ) {
        if self
            .deferred_finalizations
            .iter()
            .any(|(_, _, d, _)| *d == digest)
        {
            return;
        }
        if self.deferred_finalizations.len() >= MAX_DEFERRED_FINALIZATIONS {
            self.deferred_finalizations.pop_front();
        }
        self.deferred_finalizations
            .push_back((epoch, view, digest, certificate));
    }

    /// Commits every deferred finalization whose ancestor chain is now verified.
    pub(super) fn retry_deferred_finalizations(&mut self) -> Vec<(FinalizedSimplexEntry, StateDelta)> {
        let mut committed = Vec::new();
        for (ep, vw, d, cert) in std::mem::take(&mut self.deferred_finalizations) {
            match self.try_commit_finalization(ep, vw, d, cert.clone()) {
                Some(entries) => committed.extend(entries),
                None => self.deferred_finalizations.push_back((ep, vw, d, cert)),
            }
        }
        committed
    }

    /// Returns the height to send a forward `RequestFinalized` from, or `None` while an identical
    /// request is outstanding (it is re-sent after [`SYNC_RETRY_AFTER`] suppressed triggers).
    pub(super) fn next_sync_request(&mut self) -> Option<u64> {
        let from_height = self.canonical_chain.height.saturating_add(1);
        if self.sync_requested == Some(from_height) && self.sync_suppressed < SYNC_RETRY_AFTER {
            self.sync_suppressed += 1;
            return None;
        }
        self.sync_requested = Some(from_height);
        self.sync_suppressed = 0;
        Some(from_height)
    }

    /// Selects up to 3 distinct validator committee peers (rotating cursor, excluding self) for
    /// `RequestFinalized`, optionally including `preferred` when it is not self. That prevents a
    /// single unresponsive or Byzantine peer from starving catch-up.
    pub(super) fn pick_sync_peers(&mut self, preferred: Option<&MlDsa65PublicKey>) -> Vec<MlDsa65PublicKey> {
        let own_pk = self.scheme.signing_key().map(|sk| sk.public_key());
        let peers: Vec<MlDsa65PublicKey> = self
            .scheme
            .participants()
            .iter()
            .filter(|pk| own_pk.as_ref() != Some(*pk))
            .cloned()
            .collect();
        if peers.is_empty() {
            return Vec::new();
        }
        let mut chosen = Vec::with_capacity(3);
        if let Some(p) = preferred {
            if own_pk.as_ref() != Some(p) && peers.iter().any(|x| x == p) {
                chosen.push(p.clone());
            }
        }
        let n = peers.len();
        let start = self.sync_peer_cursor % n;
        self.sync_peer_cursor = self.sync_peer_cursor.wrapping_add(1);
        for offset in 0..n {
            if chosen.len() >= 3 {
                break;
            }
            let cand = &peers[(start + offset) % n];
            if !chosen.iter().any(|x| x == cand) {
                chosen.push(cand.clone());
            }
        }
        chosen
    }

    /// Forces an immediate retry height after receiving an invalid/forged `FinalizedBatch` from
    /// a Byzantine peer (clears suppression so the rotated honest peers are queried immediately).
    pub(super) fn retry_sync_after_bad_batch(&mut self) -> Option<u64> {
        self.sync_requested = None;
        self.sync_suppressed = 0;
        if self.highest_announced_height > self.canonical_chain.height
            || !self.deferred_finalizations.is_empty()
        {
            self.next_sync_request()
        } else {
            None
        }
    }

    pub(crate) fn verify_landmark_batch_auth(
        &self,
        landmark: &L1LandmarkRecord,
        last_block: &SimplexBlock,
        inclusion_proof: &[u8],
    ) -> Result<(), String> {
        if landmark.header.chain_id != self.template.chain_id {
            return Err("SIMPLEX_SYNC: Landmark chain_id mismatch".into());
        }
        // A descendant can certify a boundary from the preceding epoch. A STARK
        // belongs to the boundary itself, even after a roster change.
        let signing_epoch = match &landmark.auth {
            L1LandmarkAuthProof::QuorumCert {
                certified_epoch, ..
            } => *certified_epoch,
            L1LandmarkAuthProof::Stark { .. } => landmark.epoch,
        };
        let (pks, wots_root) = self.landmark_verifiers_for_epoch(signing_epoch);
        if matches!(landmark.auth, L1LandmarkAuthProof::Stark { .. }) && wots_root.is_none() {
            return Err(
                "SIMPLEX_SYNC: Stark landmark rejected because no wots_validator_set_root is pinned"
                    .into(),
            );
        }
        let trusted = rta_core::light_client::verify_l1_landmark_record(
            landmark,
            Some(&pks),
            wots_root.as_ref(),
        )
        .map_err(|e| format!("SIMPLEX_SYNC: invalid Landmark record: {e}"))?;
        trusted
            .verify_target_header(&last_block.effective_simplex_header(), inclusion_proof)
            .map_err(|e| format!("SIMPLEX_SYNC: Landmark header inclusion failed: {e}"))
    }

    /// Validates a `BatchFinalityAuth::LandmarkAnchored` cold catch-up batch before replaying its
    /// blocks without witnesses:
    /// 1. Authenticates `landmark` and `last_block`'s RFC 9162 header inclusion path;
    /// 2. Rejects witness-stripped MP12 `SubmitBeaconSeed`s whose `StrongBeacon` round has not yet
    ///    settled or expired by `landmark.tree_size` (`round > landmark.header.latest_strong_beacon_round`),
    ///    preserving `StorageEngine::prune_hot_auth_up_to_nosync`'s invariant so a Byzantine peer
    ///    cannot wedge a catching-up validator on live `BEACON_SEED_WITNESS_MISSING` settlement;
    /// 3. For `QuorumCert` landmarks (where any finalized header has a public quorum certificate),
    ///    enforces the 30-slot landmark boundary rule upfront before committing witness-free blocks.
    pub(crate) fn verify_landmark_batch_auth_for_blocks(
        &self,
        landmark: &L1LandmarkRecord,
        blocks: &[SimplexBlock],
        inclusion_proof: &[u8],
    ) -> Result<(), String> {
        let last_block = blocks
            .last()
            .ok_or("SIMPLEX_SYNC: empty LandmarkAnchored batch")?;
        self.verify_landmark_batch_auth(landmark, last_block, inclusion_proof)?;

        let settled_round = landmark.header.latest_strong_beacon_round;
        for b in blocks {
            for op in &b.canonical_sys_ops {
                if let rta_core::block::CanonicalSysOpEntry::SubmitBeaconSeed { round, .. } = op {
                    if *round > settled_round {
                        return Err(format!(
                            "SIMPLEX_SYNC: LandmarkAnchored batch strips witnesses for unsettled StrongBeacon round {} (landmark settled round {})",
                            round, settled_round
                        ));
                    }
                }
            }
            for tx in &b.canonical_txs {
                if let rta_core::block::CanonicalTxPayload::SubmitBeaconSeed {
                    beacon_round, ..
                } = &tx.payload
                {
                    if *beacon_round > settled_round {
                        return Err(format!(
                            "SIMPLEX_SYNC: LandmarkAnchored batch strips tx witness for unsettled StrongBeacon round {} (landmark settled round {})",
                            beacon_round, settled_round
                        ));
                    }
                }
            }
        }

        if matches!(landmark.auth, L1LandmarkAuthProof::QuorumCert { .. }) {
            let genesis_ms = self.canonical_chain.genesis_unix_ms;
            if genesis_ms == 0 {
                if !is_l1_landmark_boundary(
                    0,
                    landmark.tree_size,
                    landmark.header.timestamp_unix_ms,
                    0,
                ) {
                    return Err(
                        "SIMPLEX_SYNC: QuorumCert landmark is not at a 30-slot boundary".into(),
                    );
                }
            } else if last_block.height == landmark.tree_size {
                let prev_ts = if blocks.len() >= 2 {
                    blocks[blocks.len() - 2].timestamp_unix_ms
                } else {
                    self.canonical_chain.last_block_timestamp_ms
                };
                if landmark.header.timestamp_unix_ms <= prev_ts {
                    return Err("SIMPLEX_SYNC: non-monotonic QuorumCert landmark timestamp".into());
                }
                let emission_slots = rta_core::clock::wall_slot_emission_slots(
                    genesis_ms,
                    prev_ts,
                    landmark.header.timestamp_unix_ms,
                );
                if !is_l1_landmark_boundary(
                    genesis_ms,
                    landmark.tree_size,
                    landmark.header.timestamp_unix_ms,
                    emission_slots,
                ) {
                    return Err(
                        "SIMPLEX_SYNC: QuorumCert landmark is not at a 30-slot boundary".into(),
                    );
                }
            } else {
                let window = rta_core::chain_kernel::DEFAULT_STRONG_BEACON_WINDOW_SLOTS;
                let last_slot =
                    rta_core::clock::wall_slot(genesis_ms, last_block.timestamp_unix_ms);
                let lm_slot =
                    rta_core::clock::wall_slot(genesis_ms, landmark.header.timestamp_unix_ms);
                if landmark.header.timestamp_unix_ms <= last_block.timestamp_unix_ms
                    || lm_slot / window <= last_slot / window
                {
                    return Err(
                        "SIMPLEX_SYNC: QuorumCert landmark does not cross a 30-slot boundary above batch"
                            .into(),
                    );
                }
            }
        }
        Ok(())
    }

    /// Deterministic round + standalone block check for `CertifiableAutomaton::certify` (never
    /// consults local wall-clock skew, ensuring identical verdicts across all honest validators
    /// and post-crash restarts).
    pub(super) fn verify_block_for_certification_with_mode(
        &mut self,
        round: Round,
        digest: Sha256Digest,
        block: &SimplexBlock,
        witness_free: bool,
    ) -> Result<(), String> {
        if block.digest() != digest {
            return Err("SIMPLEX_CERTIFY: block digest mismatch".into());
        }
        if block.epoch != round.epoch().get() || block.view != round.view().get() {
            return Err("SIMPLEX_CERTIFY: round (epoch, view) mismatch".into());
        }
        if block.view <= block.parent_view {
            return Err("SIMPLEX_CERTIFY: block view <= parent_view".into());
        }
        let proposer_pk = MlDsa65PublicKey::from_bytes(*block.proposer_pk)
            .map_err(|_| "SIMPLEX_CERTIFY: invalid proposer public key".to_string())?;
        if !self.scheme.participants().iter().any(|p| p == &proposer_pk) {
            return Err("SIMPLEX_CERTIFY: proposer not in participant set".into());
        }
        if block.proposer_account != self.proposer_account_for(&proposer_pk) {
            return Err("SIMPLEX_CERTIFY: proposer account mismatch".into());
        }
        self.verify_standalone_block_with_mode(block, witness_free)?;
        Ok(())
    }

    pub(super) fn verify_block_against_context(
        &mut self,
        context: &SimplexContext<Sha256Digest, MlDsa65PublicKey>,
        digest: Sha256Digest,
        block: &SimplexBlock,
    ) -> Result<(), String> {
        if block.digest() != digest {
            return Err("SIMPLEX_VERIFY: block digest mismatch".into());
        }
        if block.epoch != context.round.epoch().get() || block.view != context.round.view().get() {
            return Err("SIMPLEX_VERIFY: round (epoch, view) mismatch".into());
        }
        if block.parent_view != context.parent.0.get()
            || block.parent_digest.as_ref() != context.parent.1.as_ref()
        {
            return Err("SIMPLEX_VERIFY: parent mismatch".into());
        }
        if block.proposer_pk.as_ref() != context.leader.as_ref() {
            return Err("SIMPLEX_VERIFY: leader public key mismatch".into());
        }
        let expected_proposer = self.proposer_account_for(&context.leader);
        if block.proposer_account != expected_proposer {
            return Err("SIMPLEX_VERIFY: proposer account mismatch".into());
        }
        if let Some(clock) = &self.wall_clock_ms {
            let local_now = clock();
            let max_allowed = local_now.saturating_add(MAX_FUTURE_CLOCK_SKEW_MS);
            if block.timestamp_unix_ms > max_allowed {
                return Err(format!(
                    "SIMPLEX_VERIFY: proposal timestamp {} exceeds MAX_FUTURE_CLOCK_SKEW_MS (+5s) above local clock (max {})",
                    block.timestamp_unix_ms, max_allowed
                ));
            }
            // `R2-TB-07` & `B07`: Emit an operational lag warning when a live block timestamp trails
            // local wall clock by more than 60s (never rejects historical recovery blocks).
            if local_now.saturating_sub(block.timestamp_unix_ms) > 60_000 {
                self.proposal_lag_warnings_total
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if self.last_lag_warning.is_none_or(|last| {
                    last.elapsed()
                        >= Duration::from_millis(rta_core::clock::CLOCK_WARNING_INTERVAL_MS)
                }) {
                    self.last_lag_warning = Some(std::time::Instant::now());
                    eprintln!(
                        "[rta-node] WARNING: live Simplex proposal #{} trails local clock by {} ms",
                        block.height,
                        local_now.saturating_sub(block.timestamp_unix_ms)
                    );
                }
            }
        }
        self.verify_standalone_block(block)?;
        Ok(())
    }

    /// Ingests a block received on `CH_BACKFILL`, resolves any waiting `verify` / parent chains,
    /// and returns the follow-up requests plus newly committed finalizations.
    pub(super) fn ingest_received_block(&mut self, block: SimplexBlock) -> BackfillActions {
        let digest = block.digest();
        let tip_height = self.canonical_chain.height;
        // Blocks at or below the finalized tip are either already finalized or dead forks.
        if block.height <= tip_height {
            return BackfillActions::default();
        }
        // Too far ahead to walk back one parent at a time: catch up with finalized batches.
        if !self.within_backfill_window(block.height, &block.parent_digest) {
            return BackfillActions {
                request_finalized_from: self.sync_if_far_behind(block.height, &block.parent_digest),
                ..BackfillActions::default()
            };
        }
        match self.received_raw.entry(digest) {
            std::collections::btree_map::Entry::Vacant(e) => {
                e.insert(block);
            }
            std::collections::btree_map::Entry::Occupied(mut e) => {
                // Allow a well-formed envelope preimage to replace an earlier malformed peer body.
                if e.get()
                    .verify_envelope(&self.scheme, &self.template.chain_id, false)
                    .is_err()
                    && block
                        .verify_envelope(&self.scheme, &self.template.chain_id, false)
                        .is_ok()
                {
                    e.insert(block);
                }
            }
        }
        BackfillActions {
            request_blocks: self.cascade(VecDeque::from([digest])),
            request_finalized_from: None,
            committed: self.retry_deferred_finalizations(),
            landmarks_to_persist: Vec::new(),
        }
    }

    /// Ingests a block just assembled and subtree-verified by [`CompactProposal::try_assemble_block`],
    /// replacing any unverified raw body under `digest` so a racing malformed `AnnounceBlock` with
    /// the same header digest can never shadow the verified compact assembly.
    pub(super) fn ingest_verified_compact_block(&mut self, block: SimplexBlock) -> BackfillActions {
        let digest = block.digest();
        let tip_height = self.canonical_chain.height;
        if block.height <= tip_height {
            return BackfillActions::default();
        }
        if !self.within_backfill_window(block.height, &block.parent_digest) {
            return BackfillActions {
                request_finalized_from: self.sync_if_far_behind(block.height, &block.parent_digest),
                ..BackfillActions::default()
            };
        }
        self.received_raw.insert(digest, block);
        BackfillActions {
            request_blocks: self.cascade(VecDeque::from([digest])),
            request_finalized_from: None,
            committed: self.retry_deferred_finalizations(),
            landmarks_to_persist: Vec::new(),
        }
    }

    /// Queues verify/certify requests and buffered blocks that were waiting on the verified block `d`.
    fn enqueue_ready_children(&mut self, d: Sha256Digest, queue: &mut VecDeque<Sha256Digest>) {
        if let Some(children) = self.waiting_on_parent.remove(&d) {
            for (child_d, pv) in children {
                self.pending_verifies.entry(child_d).or_default().push(pv);
                queue.push_back(child_d);
            }
        }
        if let Some(children) = self.waiting_certifies_on_parent.remove(&d) {
            for (child_d, pc) in children {
                self.pending_certifies.entry(child_d).or_default().push(pc);
                queue.push_back(child_d);
            }
        }
        let ready_children: Vec<Sha256Digest> = self
            .received_raw
            .iter()
            .filter(|(cd, b)| {
                Sha256Digest::from(*b.parent_digest) == d
                    && (!self.verified_blocks.contains_key(*cd)
                        || self.pending_verifies.contains_key(*cd)
                        || self.pending_certifies.contains_key(*cd)
                        || self.waiting_on_parent.contains_key(*cd)
                        || self.waiting_certifies_on_parent.contains_key(*cd))
            })
            .map(|(cd, _)| *cd)
            .collect();
        queue.extend(ready_children);
    }

    /// A hot batch and a late announcement can both satisfy a live verification.
    /// In either case a positive answer must wait for the same storage barrier.
    fn answer_pending_verify(&mut self, tx: oneshot::Sender<bool>, ok: bool) {
        if ok && self.require_external_commitments {
            self.unsynced_approvals.push(tx);
        } else {
            tx.send_lossy(ok);
        }
    }

    /// A batch can supply both the block and its missing parent. Collect both kinds of
    /// waiters before finalization prunes the intermediate snapshots, leaving siblings alone.
    pub(super) fn take_requests_for(
        &mut self,
        digest: Sha256Digest,
        block: &SimplexBlock,
    ) -> (Vec<PendingVerify>, Vec<PendingCertify>) {
        let parent = Sha256Digest::from(*block.parent_digest);
        let mut verifies = self.pending_verifies.remove(&digest).unwrap_or_default();
        let mut certifies = self.pending_certifies.remove(&digest).unwrap_or_default();
        if let Some(waiters) = self.waiting_on_parent.get_mut(&parent) {
            verifies.extend(
                waiters
                    .extract_if(.., |(d, _)| *d == digest)
                    .map(|(_, v)| v),
            );
        }
        if let Some(waiters) = self.waiting_certifies_on_parent.get_mut(&parent) {
            certifies.extend(
                waiters
                    .extract_if(.., |(d, _)| *d == digest)
                    .map(|(_, v)| v),
            );
        }
        (verifies, certifies)
    }

    /// Verifies the buffered blocks in `queue` whose parents are known, answering their pending
    /// verify / certify requests and cascading to their children. Returns the missing digests that
    /// consensus needs.
    /// With storage attached, approvals wait for `SimplexAutomaton::release_approvals`.
    pub(super) fn cascade(&mut self, mut queue: VecDeque<Sha256Digest>) -> Vec<Sha256Digest> {
        let mut missing_parents = Vec::new();
        let mut visited = BTreeSet::new();
        while let Some(d) = queue.pop_front() {
            if !visited.insert(d) {
                continue;
            }
            let Some(raw) = self.received_raw.get(&d).cloned() else {
                continue;
            };
            let envelope_ok = self.verified_blocks.contains_key(&d)
                || raw
                    .verify_envelope(&self.scheme, &self.template.chain_id, false)
                    .is_ok();
            if !envelope_ok {
                // Evict a malformed peer body whose subtrees do not match `SimplexHeader` (`d`).
                // Live `verify` fails fast on invalid proposals, while `certify` (for an already
                // notarized digest `d`) keeps waiting and re-requests the authentic preimage.
                self.received_raw.remove(&d);
                if let Some(waiters) = self.pending_verifies.remove(&d) {
                    for (_, tx) in waiters {
                        tx.send_lossy(false);
                    }
                }
                if self.pending_certifies.contains_key(&d) {
                    missing_parents.push(d);
                }
                continue;
            }
            let parent_d = Sha256Digest::from(*raw.parent_digest);
            if !self.snapshots.contains_key(&parent_d) {
                if let Some(waiters) = self.pending_verifies.remove(&d) {
                    for (ctx, tx) in waiters {
                        if ctx.parent.1 == parent_d {
                            self.waiting_on_parent
                                .entry(parent_d)
                                .or_default()
                                .push((d, (ctx, tx)));
                        } else {
                            // Not built on the certified parent, so never go looking for its own.
                            tx.send_lossy(false);
                        }
                    }
                }
                if let Some(waiters) = self.pending_certifies.remove(&d) {
                    for pc in waiters {
                        self.waiting_certifies_on_parent
                            .entry(parent_d)
                            .or_default()
                            .push((d, pc));
                    }
                }
                // Only consensus makes an ancestor worth fetching, not an announcement.
                missing_parents.extend(self.awaited_missing(parent_d));
                continue;
            }

            let standalone_ok = self.verify_standalone_block(&raw).is_ok();
            if let Some(waiters) = self.pending_verifies.remove(&d) {
                for (ctx, tx) in waiters {
                    let ok = standalone_ok
                        && self.verify_block_against_context(&ctx, d, &raw).is_ok();
                    self.answer_pending_verify(tx, ok);
                }
            }
            if let Some(waiters) = self.pending_certifies.remove(&d) {
                for (round, tx) in waiters {
                    let ok = standalone_ok
                        && self
                            .verify_block_for_certification_with_mode(round, d, &raw, false)
                            .is_ok();
                    self.answer_pending_verify(tx, ok);
                }
            }
            if standalone_ok {
                self.enqueue_ready_children(d, &mut queue);
            }
        }
        missing_parents
    }

    /// Applies a `FinalizedBatch` from a peer. The blocks must extend this validator's finalized
    /// tip through their parent digests and either the hot `MlDsa65Certificate` or a permanent
    /// `BatchFinalityAuth::LandmarkAnchored` anchor must finalize the last block (`RFC-004` §4.3).
    #[allow(dead_code)]
    pub(super) fn apply_finalized_batch(
        &mut self,
        blocks: Vec<SimplexBlock>,
        certificate: &[u8],
    ) -> Result<BackfillActions, String> {
        self.apply_finalized_batch_with_auth(blocks, certificate, None)
    }

    pub(super) fn apply_finalized_batch_with_auth(
        &mut self,
        blocks: Vec<SimplexBlock>,
        certificate: &[u8],
        auth: Option<&BatchFinalityAuth>,
    ) -> Result<BackfillActions, String> {
        if blocks.len() > MAX_SYNC_BATCH_ACCEPT_BLOCKS {
            return Err("SIMPLEX_SYNC: batch exceeds maximum accepted block count".into());
        }
        let tip_height = self.canonical_chain.height;
        let blocks: Vec<SimplexBlock> = blocks
            .into_iter()
            .filter(|b| b.height > tip_height)
            .collect();
        let Some(last) = blocks.last() else {
            return Ok(BackfillActions::default());
        };
        let batch_len = blocks.len();
        let mut digests = Vec::with_capacity(batch_len);
        let mut parent = self.tip_digest;
        for b in &blocks {
            if Sha256Digest::from(*b.parent_digest) != parent {
                return Err("SIMPLEX_SYNC: batch does not extend the finalized tip".into());
            }
            parent = b.digest();
            digests.push(parent);
        }
        let participants = self.scheme.participants().len();
        let mut landmarks_to_persist = Vec::new();
        let (witness_free, maybe_cert) = match auth {
            Some(BatchFinalityAuth::LandmarkAnchored {
                landmark,
                end_header_inclusion_proof,
            }) => {
                self.verify_landmark_batch_auth_for_blocks(
                    landmark,
                    &blocks,
                    end_header_inclusion_proof,
                )?;
                if last.height == landmark.tree_size {
                    landmarks_to_persist.push((**landmark).clone());
                }
                (true, None)
            }
            Some(BatchFinalityAuth::DirectQuorumCert { certificate: c }) => {
                let decoded = MlDsa65Certificate::decode_cfg(c.to_vec(), &participants)
                    .map_err(|e| format!("SIMPLEX_SYNC: invalid certificate encoding: {e}"))?;
                if !verify_finalization(&self.scheme, last, parent, &decoded) {
                    return Err("SIMPLEX_SYNC: certificate does not finalize the last block".into());
                }
                (false, Some(decoded))
            }
            None => {
                let decoded = MlDsa65Certificate::decode_cfg(certificate.to_vec(), &participants)
                    .map_err(|e| format!("SIMPLEX_SYNC: invalid certificate encoding: {e}"))?;
                if !verify_finalization(&self.scheme, last, parent, &decoded) {
                    return Err("SIMPLEX_SYNC: certificate does not finalize the last block".into());
                }
                (false, Some(decoded))
            }
        };
        let (epoch, view) = (last.epoch, last.view);
        for b in &blocks {
            self.verify_standalone_block_with_mode(b, witness_free)?;
        }
        for (b, d) in blocks.iter().zip(&digests) {
            let (verifies, certifies) = self.take_requests_for(*d, b);
            // Only hot blocks have the witnesses required for a live vote.
            if !witness_free {
                for (ctx, tx) in verifies {
                    let ok = self.verify_block_against_context(&ctx, *d, b).is_ok();
                    self.answer_pending_verify(tx, ok);
                }
            }
            for (round, tx) in certifies {
                let ok = self
                    .verify_block_for_certification_with_mode(round, *d, b, witness_free)
                    .is_ok();
                self.answer_pending_verify(tx, ok);
            }
        }
        let mut committed = self
            .try_commit_finalization_inner(epoch, view, parent, maybe_cert)
            .ok_or("SIMPLEX_SYNC: verified batch could not be committed")?;
        let mut queue = VecDeque::new();
        self.enqueue_ready_children(parent, &mut queue);
        let request_blocks = self.cascade(queue);
        committed.extend(self.retry_deferred_finalizations());
        let still_behind = witness_free
            || batch_len >= MAX_SYNC_BATCH_BLOCKS
            || self.canonical_chain.height < self.highest_announced_height
            || !self.deferred_finalizations.is_empty();
        let request_finalized_from = if still_behind {
            self.next_sync_request()
        } else {
            self.sync_suppressed = 0;
            None
        };
        Ok(BackfillActions {
            request_blocks,
            request_finalized_from,
            committed,
            landmarks_to_persist,
        })
    }

    /// Commits a finalized digest (and any unfinalized verified ancestors) in height order.
    /// Returns `None` if an ancestor is still missing over `CH_BACKFILL` (the caller defers it).
    pub(super) fn try_commit_finalization(
        &mut self,
        epoch: u64,
        view: u64,
        digest: Sha256Digest,
        certificate: MlDsa65Certificate,
    ) -> Option<Vec<(FinalizedSimplexEntry, StateDelta)>> {
        self.try_commit_finalization_inner(epoch, view, digest, Some(certificate))
    }

    fn try_commit_finalization_inner(
        &mut self,
        epoch: u64,
        view: u64,
        digest: Sha256Digest,
        certificate_opt: Option<MlDsa65Certificate>,
    ) -> Option<Vec<(FinalizedSimplexEntry, StateDelta)>> {
        if digest == self.tip_digest || self.finalized_digests.contains(&digest) {
            return Some(Vec::new());
        }
        // Ignore stale historical finalizations whose round is at or below our already-committed
        // tip and whose block was pruned out of memory.
        if self.tip_view > 0
            && (epoch, view) <= (self.tip_epoch, self.tip_view)
            && !self.verified_blocks.contains_key(&digest)
        {
            return Some(Vec::new());
        }
        let mut chain_digests = Vec::new();
        let mut cursor = digest;
        while cursor != self.genesis_digest
            && cursor != self.tip_digest
            && !self.finalized_digests.contains(&cursor)
        {
            let cached = self.verified_blocks.get(&cursor)?;
            let parent_bytes = *cached.simplex_block.parent_digest;
            chain_digests.push(cursor);
            cursor = Sha256Digest::from(parent_bytes);
        }
        chain_digests.reverse();

        let (certificate, encoded_cert) = match certificate_opt {
            Some(cert) => {
                let enc = cert.encode().to_vec();
                (cert, enc)
            }
            None => (
                MlDsa65Certificate::empty_placeholder(self.scheme.participants().len()),
                Vec::new(),
            ),
        };
        let mut committed = Vec::with_capacity(chain_digests.len());
        for d in chain_digests {
            let cached = self.verified_blocks.get(&d)?;
            let mut tx_digests: BTreeSet<[u8; 32]> =
                cached.simplex_block.tx_ids().into_iter().collect();
            tx_digests.extend(self.mempool.superseded_reveals(&cached.ledger_block.txs));
            self.mempool
                .retain(|e| !tx_digests.contains(&e.digest));
            for td in &tx_digests {
                self.mempool_seen.remove(td);
            }
            let (header_hash, summary) = (
                cached.ledger_block.header_hash(),
                cached
                    .ledger_block
                    .to_summary(format!("simplex-e{epoch}-v{view}")),
            );
            if self.canonical_chain.is_paged_mode()
                && (!cached.state_delta.accounts.is_empty()
                    || !cached.state_delta.app_rows.is_empty()
                    || !cached.state_delta.stake_rows.is_empty()
                    || !cached.state_delta.beacon_entries.is_empty())
            {
                if self.inflight_paged_commits.len() >= 256 {
                    self.inflight_paged_commits.pop_front();
                }
                self.inflight_paged_commits.push_back((
                    cached.ledger_block.height,
                    cached.state_delta.accounts.clone(),
                    cached.state_delta.app_rows.clone(),
                    cached.state_delta.stake_rows.clone(),
                    cached.state_delta.beacon_entries.clone(),
                ));
            }
            self.canonical_chain
                .commit_finalized_state_delta(&cached.state_delta, header_hash, summary)
                .ok()?;
            self.canonical_chain
                .advance_header_log_with_simplex_digest(&digest_bytes(&d))
                .ok()?;
            let next_auth = self
                .current_auth_snapshot()
                .updated_with_delta(&cached.state_delta);
            let entry = FinalizedSimplexEntry {
                epoch: if d == digest {
                    epoch
                } else {
                    cached.simplex_block.epoch
                },
                view: if d == digest {
                    view
                } else {
                    cached.simplex_block.view
                },
                height: cached.ledger_block.height,
                digest: d,
                certified_digest: digest,
                simplex_block: cached.simplex_block.clone(),
                ledger_block: cached.ledger_block.clone(),
                certificate: certificate.clone(),
                encoded_certificate: encoded_cert.clone(),
            };
            let delta_clone = cached.state_delta.clone();
            // Enqueue `ArchiveRequest::Commit` strictly BEFORE publishing the new `auth_snapshot`
            // height so any lock-free RPC / micro-batch reader observing `height == H + 1` sends
            // `AuthAccountsAt(H + 1)` after `Commit(H + 1)` in FIFO channel order.
            if let Some(ref tx) = self.archive_sender {
                let _ = tx.unbounded_send(ArchiveRequest::Commit(
                    Box::new(entry.clone()),
                    Box::new(delta_clone.clone()),
                ));
            }
            *self.auth_snapshot.write().unwrap() = Arc::new(next_auth);
            self.finalized_digests.insert(d);
            self.finalized_log.push(entry.clone());
            self.finalized_total += 1;
            committed.push((entry, delta_clone));
        }

        if let Some((last_entry, _)) = committed.last() {
            for (entry, _) in &committed {
                for op in &entry.ledger_block.system_ops {
                    if let SystemOp::Threshold { command } = op {
                        self.threshold_pool.remove(&command.pool_key());
                    }
                    if let SystemOp::EnqueueGatewayOrder { order } = op {
                        self.order_pool.remove(&order.request.signing_digest());
                    }
                }
            }
            let c = &self.canonical_chain;
            self.threshold_pool.retain(|(id, _), command| {
                if let rta_core::threshold::Action::AuthorizeCommitteeSelfTest { grant } =
                    &command.action
                {
                    let t = &grant.target;
                    let seq = c
                        .threshold_accounting
                        .ceremonies
                        .get(&t.slot)
                        .map_or(0, |s| s.sequence);
                    return seq.checked_add(1) == Some(t.sequence)
                        && c.committee_epochs.get(&t.slot).is_some_and(|state| {
                            rta_core::threshold::candidate(
                                state,
                                t.rotation,
                                c.height.saturating_add(1),
                            )
                            .is_ok_and(|candidate| candidate.epoch == t.epoch)
                        });
                }
                c.pending_syscalls.iter().any(|q| q.call_id() == *id)
            });
            // Also sweep any mempool txs whose nonce has been consumed by the newly committed state
            // (including losers of same-nonce races on non-proposing validators).
            if !self.mempool.is_empty() || !self.order_pool.is_empty() {
                let accts = &self.canonical_chain.accounts;
                self.order_pool.retain(|_, order| {
                    std::iter::once(&order.request)
                        .chain(&order.fee)
                        .all(|t| accts.get(&t.sender).is_some_and(|a| t.nonce > a.tx_nonce))
                });
                let mut stale = Vec::new();
                self.mempool.retain(|e| {
                    let is_stale = accts
                        .get(&e.tx.sender)
                        .is_some_and(|a| e.tx.nonce <= a.tx_nonce);
                    if is_stale {
                        stale.push(e.digest);
                    }
                    !is_stale
                });
                for d in stale {
                    self.mempool_seen.remove(&d);
                }
            }
            let cur_len = self.finalized_total;
            let mut still_waiting = Vec::new();
            for (target, tx) in self.finality_waiters.drain(..) {
                if cur_len >= target {
                    tx.send_lossy(last_entry.clone());
                } else {
                    still_waiting.push((target, tx));
                }
            }
            self.finality_waiters = still_waiting;
            let (tip_digest, tip_height) = (last_entry.digest, last_entry.height);
            self.tip_digest = tip_digest;
            self.tip_epoch = last_entry.epoch;
            self.tip_view = last_entry.view;
            self.enter_view(last_entry.epoch, last_entry.view.saturating_add(1));
            self.prune_after_finalization(tip_digest, tip_height);
            self.publish_beacon_tip();
        }
        Some(committed)
    }
}
