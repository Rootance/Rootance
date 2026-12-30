use super::*;

impl<E: StorageContext + Spawner + Supervisor, S: Strategy> StorageEngine<E, S> {
    pub async fn get_raw_state(&self, state_key: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        let leaf_opt = self
            .try_db_ref()?
            .get(&FixedBytes::new(*state_key))
            .await
            .map_err(|e| format!("StateDb get failed: {e}"))?;
        match leaf_opt {
            Some(leaf) => Ok(Some(self.try_value_store_ref()?.resolve_leaf(&leaf).await?)),
            None => Ok(None),
        }
    }

    /// Batch point-fetch of raw `StateDb` entries for lock-free pre-block QMDB prefetch (`Task 5.2`, `F-09`).
    ///
    /// Executes a single parallel `StateDb::get_many` call so page reads coalesce across QMDB
    /// partitions instead of issuing `N` sequential awaits, then resolves external values via
    /// content-addressed `ExternalValueStore`.
    pub async fn get_raw_states_batch(
        &self,
        keys: &[[u8; 32]],
    ) -> Result<Vec<([u8; 32], Option<Vec<u8>>)>, String> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let db = self.try_db_ref()?;
        let val_store = self.try_value_store_ref()?;
        let fixed_keys: Vec<FixedBytes<32>> =
            keys.iter().map(|k| FixedBytes::new(*k)).collect();
        let leaves = db
            .get_many(&fixed_keys)
            .await
            .map_err(|e| format!("StateDb batch get_many failed: {e}"))?;
        let vals = val_store.resolve_leaves_batch(&leaves).await?;
        Ok(keys.iter().copied().zip(vals).collect())
    }

    /// Cryptographically authenticated cold-read batch fetch (`F-06`):
    /// verifies every returned value (or absence) via `KeyValueProof` / `ExclusionProof` against
    /// `self.try_state_root()?` AND validates lossless preimage decoding via `decode_state_db_entry`
    /// so even a bit-rot or malicious local disk corruption inside an active operation record is
    /// caught before entering consensus or RPC responses.
    pub async fn get_authenticated_states_batch(
        &self,
        keys: &[[u8; 32]],
    ) -> Result<Vec<([u8; 32], Option<Vec<u8>>)>, String> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let db = self.try_db_ref()?;
        let values = self.try_value_store_ref()?;
        let root = db.root();
        if self
            .commit_anchor()
            .is_some_and(|a| *a.state_root != <[u8; 32]>::from(root))
        {
            return Err("StateDb root diverged from CommitAnchor during prefetch".into());
        }
        // Verify native proofs before resolving external values. Keep the caller's order
        // (including duplicate keys) without serializing a wire proof for every cache miss.
        let read = |key| async move {
            let k = FixedBytes::new(key);
            match db.key_value_proof(&k).await {
                Ok((proof, leaf)) => {
                    if !proof.verify::<Sha256, FixedEncoding<FixedStateLeaf>>(
                        k,
                        leaf.clone(),
                        &root,
                    ) {
                        return Err("StateDb prefetch inclusion proof mismatch".to_string());
                    }
                    let raw = values.resolve_leaf(&leaf).await?;
                    decode_state_db_entry(&key, &raw)?;
                    Ok((key, Some(raw)))
                }
                Err(QmdbError::KeyNotFound) => {
                    let proof = db
                        .exclusion_proof(&k)
                        .await
                        .map_err(|e| format!("StateDb prefetch exclusion proof: {e}"))?;
                    if !proof.verify::<Sha256>(&k, &root) {
                        return Err("StateDb prefetch exclusion proof mismatch".to_string());
                    }
                    Ok((key, None))
                }
                Err(e) => Err(format!("StateDb prefetch inclusion proof: {e}")),
            }
        };
        let mut out = Vec::with_capacity(keys.len());
        for chunk in keys.chunks(32) {
            out.extend(futures::future::try_join_all(chunk.iter().copied().map(read)).await?);
        }
        Ok(out)
    }

    pub async fn get_global_economics(&self) -> Result<Option<GlobalEconomicsState>, String> {
        let key = global_state_key();
        match self.get_raw_state(&key).await? {
            Some(raw) => match decode_state_db_entry(&key, &raw)? {
                DecodedStateEntry::Global(g) => Ok(Some(g)),
                _ => Err("unexpected non-GLOBAL entry under global_state_key".into()),
            },
            None => Ok(None),
        }
    }

    pub async fn get_account(&self, id: AccountId) -> Result<Option<PasskeyAccountState>, String> {
        let key = acct_state_key(&id);
        match self.get_raw_state(&key).await? {
            Some(raw) => Ok(Some(decode_acct_value(&id, &raw)?)),
            None => Ok(None),
        }
    }

    pub async fn get_cert_state(
        &self,
        smt_key: &[u8; 32],
    ) -> Result<Option<PersistedCertState>, String> {
        let key = cert_state_key(smt_key);
        match self.get_raw_state(&key).await? {
            Some(raw) => Ok(Some(decode_cert_value(smt_key, &raw)?)),
            None => Ok(None),
        }
    }

    pub async fn get_identity(&self, uri: &str) -> Result<Option<IdentityRegistration>, String> {
        let key = ident_state_key(uri);
        match self.get_raw_state(&key).await? {
            Some(raw) => match decode_state_db_entry(&key, &raw)? {
                DecodedStateEntry::Identity { registration, .. } => Ok(Some(registration)),
                _ => Err("unexpected non-IDENT entry".into()),
            },
            None => Ok(None),
        }
    }

    pub async fn get_l2_signer(
        &self,
        id: AccountId,
    ) -> Result<Option<L2SignerRegistration>, String> {
        let key = signer_state_key(&id);
        match self.get_raw_state(&key).await? {
            Some(raw) => match decode_state_db_entry(&key, &raw)? {
                DecodedStateEntry::L2Signer(reg) => Ok(Some(reg)),
                _ => Err("unexpected non-SIGNER entry".into()),
            },
            None => Ok(None),
        }
    }

    /// `P2-8`: Only attach the ~283 KiB `BeaconPkBatchRecord` proof when a round is actually
    /// seeded or frozen (`frozen_beacon` or `seeded_beacon_round` is `Some`); ordinary unseeded
    /// `Sweep`/`Refill`/rotation queries never read the batch proof.
    pub(super) fn threshold_proof_beacon_batch_id(
        g: &rta_core::state_delta::GlobalEconomicsState,
    ) -> Option<u64> {
        g.frozen_beacon
            .map(|(b, _, _)| b)
            .or_else(|| g.seeded_beacon_round.map(|(b, _)| b))
    }

    /// Serve all authorization proofs while this actor owns one committed
    /// Current view. A later commit cannot splice different roots together.
    pub async fn threshold_proofs(
        &self,
        slot: ThresholdKeySlot,
        id: u64,
        history: Option<[u8; 32]>,
    ) -> Result<(u64, BTreeMap<[u8; 32], VerifiableStateProof>), String> {
        self.threshold_proofs_with_masters(slot, id, history, &[]).await
    }

    /// A departing member can still need public keys for retired masters.
    pub(crate) async fn threshold_proofs_with_masters(
        &self,
        slot: ThresholdKeySlot,
        id: u64,
        history: Option<[u8; 32]>,
        masters: &[[u8; 32]],
    ) -> Result<(u64, BTreeMap<[u8; 32], VerifiableStateProof>), String> {
        if masters.len() > 17 || (!masters.is_empty() && (slot != ThresholdKeySlot::Tkd || id != 0 || history.is_some())) {
            return Err("invalid requested master proof set".into());
        }
        let anchor = self.commit_anchor.as_ref().ok_or("missing proof anchor")?;
        let state = self
            .get_committee_epoch(slot)
            .await?
            .ok_or("missing slot")?;
        let mut keys = vec![global_state_key(), comm_state_key(slot)];
        // Only rotation and self-test authorization depend on the mandate.
        let mut rotation_proof = id == 0 && history.is_none() && state.pending_reshare.is_some();
        if slot == ThresholdKeySlot::Tkd && id == 0 {
            keys.push(rta_core::state_delta::tkd_directory_state_key());
            keys.extend(masters.iter().map(rta_core::state_delta::tkd_master_state_key));
            if let Some(g) = self.get_global_economics().await? {
                if let Some(batch) = Self::threshold_proof_beacon_batch_id(&g) {
                    keys.push(rta_core::state_delta::beacon_batch_state_key(batch));
                }
            }
            let dir_key = rta_core::state_delta::tkd_directory_state_key();
            if let Some(raw_dir) = self.get_raw_state(&dir_key).await? {
                if let Ok(DecodedStateEntry::TkdDirectory(dir)) =
                    decode_state_db_entry(&dir_key, &raw_dir)
                {
                    for entry in &dir.entries {
                        keys.push(rta_core::state_delta::tkd_master_state_key(
                            &entry.master_key_id,
                        ));
                    }
                }
            }
        }
        let mut accounts: std::collections::BTreeSet<_> = state.members.values().copied().collect();
        if let Some(r) = state.pending_reshare {
            accounts.extend(r.target_members.values().copied());
        }
        // A completely disjoint rotation needs proofs for both rosters.
        let max_accounts = if slot == ThresholdKeySlot::Tkd { 2 * 31 } else { 32 };
        if accounts.len() > max_accounts {
            return Err("invalid proof roster".into());
        }
        for a in accounts {
            keys.push(signer_state_key(&a));
            keys.push(acct_state_key(&a));
        }
        if let Some(record) = history {
            use rta_core::{state_delta::history_state_key, threshold_history::EvidenceRecord};
            let k = history_state_key(&record);
            let raw = self.get_raw_state(&k).await?.ok_or("unknown batch")?;
            let DecodedStateEntry::ThresholdHistory(r) = decode_state_db_entry(&k, &raw)? else {
                return Err("not history".into());
            };
            if id != 0 {
                return Err("history requires a terminal proof request".into());
            }
            let roster = match r.body {
                EvidenceRecord::Batch {
                    signing, roster, ..
                } if signing.batch.attempt.order.key_slot == slot => roster,
                EvidenceRecord::TkdDelivery {
                    derivation_anchor, ..
                } if slot == ThresholdKeySlot::Tkd => {
                    let deriv_key = history_state_key(&derivation_anchor);
                    let raw = self
                        .get_raw_state(&deriv_key)
                        .await?
                        .ok_or("missing derivation anchor")?;
                    let DecodedStateEntry::ThresholdHistory(d) =
                        decode_state_db_entry(&deriv_key, &raw)?
                    else {
                        return Err("wrong history".into());
                    };
                    let EvidenceRecord::Derivation { roster, .. } = d.body else {
                        return Err("wrong historical delivery".into());
                    };
                    keys.push(deriv_key);
                    roster
                }
                _ => return Err("wrong historical slot".into()),
            };
            keys.extend([k, history_state_key(&roster)]);
        }
        if id != 0 {
            let key = rta_core::state_delta::syscall_state_key(id);
            let raw = self.get_raw_state(&key).await?.ok_or("order not pending")?;
            let DecodedStateEntry::PendingSyscall(call) = decode_state_db_entry(&key, &raw)? else {
                return Err("wrong order".into());
            };
            let e = call.execution().ok_or("missing execution")?;
            if e.context.key_slot != slot {
                return Err("wrong slot".into());
            }
            keys.push(key);
            if e.registered_hold.is_some() {
                keys.push(rta_core::state_delta::tkd_master_state_key(
                    &e.context.key_id,
                ));
            }
            rotation_proof = e.self_test.as_ref().is_some_and(|t| t.rotation.is_some());
            if let Some(app) = call.app_derivation(&e.context.chain_id)? {
                self.extend_app_proof_keys(&app, &mut keys).await?;
            }
            if let Some(spec) = &e.spec {
                if self
                    .get_global_economics()
                    .await?
                    .and_then(|g| g.records?.protocol?.dacme_digest)
                    .is_some()
                {
                    keys.push(rta_core::state_delta::dacme_roster_state_key());
                }
                if let Some(org) = &spec.org_claim_ref {
                    keys.extend(org.input().state_keys()?);
                }
                let k = rta_core::mtc_plants::cert_smt_key(
                    &spec.issuer_ski,
                    &spec.registration.serial_bytes,
                );
                keys.push(cert_state_key(&k));
                keys.extend(spec.uri_sans.iter().map(|s| ident_state_key(s)));
            }
        }
        if rotation_proof {
            if let Some(g) = self
                .get_global_economics()
                .await?
                .and_then(|v| v.records.and_then(|q| q.g2_at(v.height)))
            {
                keys.extend(rta_core::records::ActiveCommitteeMandate::keys(g, slot)?);
            }
        }
        keys.sort_unstable();
        keys.dedup();
        let mut proofs = BTreeMap::new();
        for k in keys {
            let (root, p) = self.prove_state_key(&k).await?;
            if <[u8; 32]>::from(root) != *anchor.state_root {
                return Err("inconsistent proof anchor".into());
            }
            proofs.insert(k, p);
        }
        Ok((anchor.height, proofs))
    }

    pub(super) async fn extend_app_proof_keys(
        &self,
        app: &rta_core::records::AppDerivation<'_>,
        keys: &mut Vec<[u8; 32]>,
    ) -> Result<(), String> {
        use rta_core::records::{app_collection_state_key, AppValue, GuardNode};
        let collection = app.target.key()?;
        keys.push(collection);
        keys.extend(app.deps.iter().map(|k| **k));
        // Always return a proven exclusion for a missing collection. A
        // receipt witness can outlive the original grant.
        if let Some(raw) = self.get_raw_state(&collection).await? {
            let DecodedStateEntry::App(AppValue::Collection(row)) =
                decode_state_db_entry(&collection, &raw)?
            else {
                return Err("wrong app descriptor".into());
            };
            if let Some(policy) = row.spec.tkd_read_guard {
                for node in policy.nodes {
                    match node {
                        GuardNode::DepRecordActive {
                            dep_idx,
                            expected_ns_owner,
                            expected_collection_slug,
                            ..
                        } if usize::from(dep_idx) < app.deps.len() => {
                            keys.push(app_collection_state_key(
                                expected_ns_owner.as_ref().unwrap_or(&app.target.ns_owner),
                                &expected_collection_slug,
                            )?);
                        }
                        GuardNode::OwnsVerifiedIdentity { identity_uri, .. } => {
                            let k = ident_state_key(&identity_uri);
                            keys.push(k);
                            if let Some(raw) = self.get_raw_state(&k).await? {
                                let DecodedStateEntry::Identity { registration, .. } =
                                    decode_state_db_entry(&k, &raw)?
                                else {
                                    return Err("wrong identity proof".into());
                                };
                                keys.push(cert_state_key(&registration.record_key));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn get_committee_epoch(
        &self,
        slot: ThresholdKeySlot,
    ) -> Result<Option<CommitteeEpochState>, String> {
        let key = comm_state_key(slot);
        match self.get_raw_state(&key).await? {
            Some(raw) => match decode_state_db_entry(&key, &raw)? {
                DecodedStateEntry::CommitteeEpoch(st) => Ok(Some(st)),
                _ => Err("unexpected non-COMM entry".into()),
            },
            None => Ok(None),
        }
    }

    /// Generates an authenticated `KeyValueProof` (if `state_key` is active) or `ExclusionProof`
    /// (if `state_key` is absent/deleted/never-issued) against `StateDb::root()` (`RFC-002 §8`)
    /// using a single `key_value_proof` probe instead of `get` + `key_value_proof` (`Task 4.1`).
    pub async fn prove_state_key(
        &self,
        state_key: &[u8; 32],
    ) -> Result<(Sha256Digest, VerifiableStateProof), String> {
        let db = self.try_db_ref()?;
        let val_store = self.try_value_store_ref()?;
        let key_fb = FixedBytes::new(*state_key);
        let root = db.root();
        match db.key_value_proof(&key_fb).await {
            Ok((proof, leaf)) => {
                let value = val_store.resolve_leaf(&leaf).await?;
                Ok((
                    root,
                    VerifiableStateProof::Inclusion {
                        encoded_value: ByteBuf::from(value),
                        proof_bytes: ByteBuf::from(proof.encode().to_vec()),
                    },
                ))
            }
            Err(QmdbError::KeyNotFound) => {
                let proof = db
                    .exclusion_proof(&key_fb)
                    .await
                    .map_err(|e| format!("StateDb exclusion_proof failed: {e}"))?;
                Ok((
                    root,
                    VerifiableStateProof::Exclusion {
                        proof_bytes: ByteBuf::from(proof.encode().to_vec()),
                    },
                ))
            }
            Err(e) => Err(format!("StateDb key_value_proof failed: {e}")),
        }
    }

    /// Generates an atomic batch of `StateDb` inclusion/exclusion proofs sharing a single
    /// [`CommitAnchor`] without reading or decompressing `BlockArchive` (`Task 4.1`).
    pub async fn prove_state_keys_batch_light(
        &self,
        keys: &[[u8; 32]],
    ) -> Result<(CommitAnchor, Vec<([u8; 32], VerifiableStateProof)>), String> {
        self.check_not_poisoned()?;
        let anchor = self
            .commit_anchor
            .clone()
            .ok_or_else(|| "store has no committed anchor yet".to_string())?;
        let mut out = Vec::with_capacity(keys.len());
        for state_key in keys {
            let (root, proof) = self.prove_state_key(state_key).await?;
            if <[u8; 32]>::from(root) != *anchor.state_root {
                return Err("state_root diverged from CommitAnchor".into());
            }
            out.push((*state_key, proof));
        }
        Ok((anchor, out))
    }

    /// Generates an atomically anchored `StateDb` proof paired with the exact committed
    /// [`CommitAnchor`] and finalized [`StoredBlockRecord`] (carrying the 43-of-64 validator
    /// `MlDsa65Certificate`) at `anchor.height`.
    pub async fn prove_state_key_anchored(
        &self,
        state_key: &[u8; 32],
    ) -> Result<AnchoredStateProof, String> {
        self.check_not_poisoned()?;
        let anchor = self
            .commit_anchor
            .clone()
            .ok_or_else(|| "store has no committed anchor yet".to_string())?;
        let (root, proof) = self.prove_state_key(state_key).await?;
        if <[u8; 32]>::from(root) != *anchor.state_root {
            return Err("state_root diverged from CommitAnchor".into());
        }
        let block_record = if anchor.height > 0 {
            self.get_block_record(anchor.height).await?
        } else {
            None
        };
        Ok(AnchoredStateProof {
            anchor,
            block_record,
            state_key: *state_key,
            proof,
        })
    }

    /// Generates an `O(log N)` RFC 9162 `L1HeaderTiledLog` inclusion proof for finalized block leaf `leaf_idx` (`height - 1`).
    pub async fn prove_block_inclusion(&self, leaf_idx: u64) -> Result<L1HeaderInclusionProof, String> {
        self.check_not_poisoned()?;
        let tree_size = self.header_log.tree_size();
        let proof_bytes = self
            .header_log
            .build_inclusion_proof_at_size(tree_size, leaf_idx)?;
        Ok(L1HeaderInclusionProof {
            tree_size,
            leaf_idx,
            proof_bytes: ByteBuf::from(proof_bytes),
        })
    }

    /// Generates an `O(log N)` RFC 9162 `L1HeaderTiledLog` inclusion proof against historical
    /// snapshot `snapshot_size` (`leaf_idx < snapshot_size <= committed_height`), e.g. for
    /// [`rta_core::block::SimplexAncestryProof`] (`snapshot_size = certified_height - 1`).
    pub fn prove_header_inclusion_at_size(
        &self,
        snapshot_size: u64,
        leaf_idx: u64,
    ) -> Result<Vec<u8>, String> {
        self.check_not_poisoned()?;
        self.header_log
            .build_inclusion_proof_at_size(snapshot_size, leaf_idx)
    }

    /// Generates an atomically anchored RFC 9162 `L1HeaderTiledLog` inclusion proof paired with
    /// `anchor` and `block_record`.
    pub async fn prove_block_inclusion_anchored(
        &self,
        leaf_idx: u64,
    ) -> Result<AnchoredMmbProof, String> {
        self.check_not_poisoned()?;
        let anchor = self
            .commit_anchor
            .clone()
            .ok_or_else(|| "store has no committed anchor yet".to_string())?;
        let block_record = if anchor.height > 0 {
            self.get_block_record(anchor.height).await?
        } else {
            None
        };
        let header_leaves = anchor.block_mmb_leaves.saturating_sub(1);
        if header_leaves > 0 && leaf_idx < header_leaves {
            if let Some(ref rec) = block_record {
                let hdr_root_bytes: [u8; 32] = hex::decode(&rec.summary.block_mmb_root_hex)
                    .map_err(|e| format!("decode archived block_mmb_root_hex: {e}"))?
                    .try_into()
                    .map_err(|_| "archived block_mmb_root_hex is not 32 bytes".to_string())?;
                let proof_bytes = self
                    .header_log
                    .build_inclusion_proof_at_size(header_leaves, leaf_idx)?;
                return Ok(AnchoredMmbProof {
                    anchor,
                    block_record,
                    leaf_idx,
                    inactive_peaks: 0,
                    root: Sha256Digest::from(hdr_root_bytes),
                    anchored_to_header_root: true,
                    proof_bytes,
                });
            }
        }
        let proof = self.prove_block_inclusion(leaf_idx).await?;
        let root = self.block_mmb_root()?;
        Ok(AnchoredMmbProof {
            anchor,
            block_record,
            leaf_idx,
            inactive_peaks: 0,
            root,
            anchored_to_header_root: false,
            proof_bytes: proof.proof_bytes.into_vec(),
        })
    }

    /// Generates an atomically anchored IETF PLANTS (`draft-09` §4.4 / RFC 9162) subtree inclusion
    /// proof for `(track, leaf_idx)` on `track`'s current active generation against `anchor.ct_mmb_root`.
    pub async fn prove_mtc_inclusion_anchored(
        &self,
        track: MtcCaTrack,
        leaf_idx: u64,
    ) -> Result<AnchoredMtcInclusionProof, String> {
        self.prove_mtc_inclusion_anchored_for_log(track, None, leaf_idx)
            .await
    }

    /// Generates an atomically anchored IETF PLANTS (`draft-09` §4.4 / RFC 9162) subtree inclusion
    /// proof for `(track, log_number_opt, leaf_idx)` against `anchor.ct_mmb_root` (`C3`), supporting
    /// both the current active generation and any draining (non-pruned) historical generation.
    pub async fn prove_mtc_inclusion_anchored_for_log(
        &self,
        track: MtcCaTrack,
        log_number_opt: Option<u16>,
        leaf_idx: u64,
    ) -> Result<AnchoredMtcInclusionProof, String> {
        self.check_not_poisoned()?;
        let anchor = self
            .commit_anchor
            .clone()
            .ok_or_else(|| "store has no committed anchor yet".to_string())?;
        if self.mtc_store.ct_mmb_root() != *anchor.ct_mmb_root {
            return Err("ct_mmb_root diverged from CommitAnchor".into());
        }
        let cur_log = self.mtc_store.current_log(track);
        let target_log_no = log_number_opt.unwrap_or(cur_log.log_number);
        let log = self
            .mtc_store
            .log(track, target_log_no)
            .ok_or_else(|| format!("UNKNOWN_OR_PRUNED_MTC_LOG: {}/{target_log_no}", track.slug()))?;
        let tree_size = log.tree_size();
        if leaf_idx >= tree_size {
            return Err(format!(
                "MTC leaf_idx {leaf_idx} >= {}/{target_log_no} tree_size {tree_size}",
                track.slug()
            ));
        }
        let entry = log.get_entry(leaf_idx)?;
        let encoded_entry = entry.encode()?;
        let inclusion_proof = log.build_inclusion_proof(0, tree_size, leaf_idx)?;
        let sibling_track = match track {
            MtcCaTrack::TrackAPublicWebPki => MtcCaTrack::TrackBSovereignAgent,
            MtcCaTrack::TrackBSovereignAgent => MtcCaTrack::TrackAPublicWebPki,
        };
        let sib_log = self.mtc_store.current_log(sibling_track);
        let inner = self.mtc_store.inner();
        let historical_binding = (target_log_no != cur_log.log_number).then(|| {
            let cur_a = inner.current_log_number(MtcCaTrack::TrackAPublicWebPki);
            let cur_b = inner.current_log_number(MtcCaTrack::TrackBSovereignAgent);
            crate::storage_engine::HistoricalMtcGenerationBinding {
                current_track_log_number: cur_log.log_number,
                current_track_tree_size: cur_log.tree_size(),
                current_track_root_hash: cur_log.root_hash(),
                track_a_historical_logs: inner
                    .active_logs(MtcCaTrack::TrackAPublicWebPki)
                    .filter(|(&no, _)| no != cur_a)
                    .map(|(&no, l)| (no, l.tree_size(), l.root_hash()))
                    .collect(),
                track_a_retired_ranges: inner
                    .track_a_retired_ranges
                    .iter()
                    .map(|r| (r.start_inclusive, r.end_inclusive))
                    .collect(),
                track_b_historical_logs: inner
                    .active_logs(MtcCaTrack::TrackBSovereignAgent)
                    .filter(|(&no, _)| no != cur_b)
                    .map(|(&no, l)| (no, l.tree_size(), l.root_hash()))
                    .collect(),
                track_b_retired_ranges: inner
                    .track_b_retired_ranges
                    .iter()
                    .map(|r| (r.start_inclusive, r.end_inclusive))
                    .collect(),
            }
        });
        let block_record = if anchor.height > 0 {
            self.get_block_record(anchor.height).await?
        } else {
            None
        };
        Ok(AnchoredMtcInclusionProof {
            anchor,
            block_record,
            pen: self.mtc_store.pen(),
            track,
            log_number: log.log_number,
            leaf_idx,
            tree_size,
            track_root_hash: log.root_hash(),
            sibling_track_log_number: sib_log.log_number,
            sibling_track_tree_size: sib_log.tree_size(),
            sibling_track_root_hash: sib_log.root_hash(),
            historical_generations_digest: inner.historical_generations_digest(),
            historical_binding,
            encoded_entry,
            inclusion_proof,
        })
    }

    /// Verifies an RFC 9162 `L1HeaderTiledLog` inclusion proof for `simplex_digest` (`32 B`) against `root`.
    pub fn verify_mmb_inclusion(
        proof: &L1HeaderInclusionProof,
        leaf_idx: u64,
        leaf_bytes: &[u8],
        root: &Sha256Digest,
    ) -> bool {
        Self::verify_mmb_inclusion_with_inactive(proof, leaf_idx, leaf_bytes, 0, root)
    }

    pub fn verify_mmb_inclusion_with_inactive(
        proof: &L1HeaderInclusionProof,
        leaf_idx: u64,
        leaf_bytes: &[u8],
        inactive_peaks: usize,
        root: &Sha256Digest,
    ) -> bool {
        if inactive_peaks != 0 || proof.leaf_idx != leaf_idx {
            return false;
        }
        let Ok(simplex_digest): Result<&[u8; 32], _> = leaf_bytes.try_into() else {
            return false;
        };
        let expected_root: [u8; 32] = (*root).into();
        evaluate_subtree_inclusion_proof(
            0,
            proof.tree_size,
            leaf_idx,
            &l1_header_leaf_hash(simplex_digest),
            &proof.proof_bytes,
        )
        .is_ok_and(|r| r == expected_root)
    }

    /// Runs a non-destructive background/on-demand cryptographic scrub across all four storage
    /// pillars (`F-06`):
    /// 1. Cross-checks `StateDb::get_metadata()` (`WalCommitMeta`) against `CommitAnchor` and
    ///    `L1HeaderTiledLog::root_hash()` / `MtcTiledLogStore::ct_mmb_root()`;
    /// 2. Streams active `StateDb` records, verifying key-preimage integrity (`decode_state_db_entry`)
    ///    and spot-checking `KeyValueProof`s against `StateDb::root()`;
    /// 3. Flushes `L1HeaderTiledLog` & `MtcTiledLogStore` disk tile caches across both current and
    ///    draining non-retired generations, re-verifying every sealed `8,192 B` hash tile and
    ///    `256`-entry bundle from cold storage against its Merkle parent hash (including mirrored
    ///    Commonware `Storage` tile blobs);
    /// 4. Verifies retained `ColdCanonicalArchive` block records against `L1HeaderTiledLog`
    ///    inclusion proofs and canonical witness-free `SimplexBlock` body commitments.
    pub async fn scrub_storage_integrity(
        &self,
        max_proof_spot_checks: usize,
    ) -> Result<StorageScrubReport, String> {
        self.scrub_storage_integrity_with_options(max_proof_spot_checks, true)
            .await
    }

    pub async fn scrub_storage_integrity_with_options(
        &self,
        max_proof_spot_checks: usize,
        strict_canonical_blocks: bool,
    ) -> Result<StorageScrubReport, String> {
        self.check_not_poisoned()?;
        let db = self.try_db_ref()?;
        let val_store = self.try_value_store_ref()?;
        // Flush `ExternalValueStore` hot cache so scrub genuinely re-reads and SHA-256-verifies
        // every active external value blob directly from `Freezer` disk storage!
        val_store.clear_hot_cache();
        let expected_root = db.root();
        let mut active_state_entries = 0u64;
        let mut verified_state_proofs = 0u64;
        let mut spot_keys = Vec::new();
        let stride = 64u64;
        {
            let stream = db.stream_range(..);
            pin_mut!(stream);
            while let Some(item) = stream.next().await {
                let (k, leaf_fb) =
                    item.map_err(|e| format!("scrub StateDb stream_range failed: {e}"))?;
                let key_arr: [u8; 32] = k
                    .as_ref()
                    .try_into()
                    .map_err(|_| "scrub StateDb key length != 32".to_string())?;
                let v = val_store.resolve_leaf(&leaf_fb).await?;
                let _ = decode_state_db_entry(&key_arr, &v)?;
                if spot_keys.len() < max_proof_spot_checks && active_state_entries.is_multiple_of(stride)
                {
                    spot_keys.push(key_arr);
                }
                active_state_entries += 1;
            }
        }
        for k in &spot_keys {
            let (r, p) = self.prove_state_key(k).await?;
            if r != expected_root {
                return Err("scrub StateDb root changed during proof verification".into());
            }
            if p.verify(k, &expected_root)?.is_none() {
                return Err("scrub StateDb active key unexpectedly proved excluded".into());
            }
            verified_state_proofs += 1;
        }
        let expected_chain_id = self.genesis_static_anchor()?.map(|g| g.chain_id);
        let mut verified_archive_blocks = 0u64;
        if let Some(ref anchor) = self.commit_anchor {
            if <[u8; 32]>::from(expected_root) != *anchor.state_root {
                return Err("scrub CommitAnchor.state_root diverged from StateDb::root()".into());
            }
            if anchor.height > 0 {
                if let Some(meta_fb) = db
                    .get_metadata()
                    .await
                    .map_err(|e| format!("scrub StateDb::get_metadata failed: {e}"))?
                {
                    let wm = WalCommitMeta::from_fixed_bytes(&meta_fb);
                    if wm.height != anchor.height
                        || wm.block_mmb_leaves != anchor.block_mmb_leaves
                        || wm.ct_mmb_leaves != anchor.ct_mmb_leaves
                        || wm.ct_mmb_root != anchor.ct_mmb_root
                    {
                        return Err("scrub WalCommitMeta diverged from CommitAnchor".into());
                    }
                }
            }
            if self.header_log.tree_size() != anchor.block_mmb_leaves
                || self.header_log.root_hash() != *anchor.block_mmb_root
            {
                return Err("scrub L1HeaderTiledLog frontier diverged from CommitAnchor".into());
            }
            if self.mtc_store.ct_mmb_root() != *anchor.ct_mmb_root
                || self.mtc_store.inner().total_active_entries() != anchor.ct_mmb_leaves
            {
                return Err(
                    "scrub MtcTiledLogStore ct_mmb_root / leaves diverged from CommitAnchor".into(),
                );
            }
            if anchor.height > 0 {
                let min_retained_h = match self.profile.archive_mode() {
                    ArchiveMode::FullImmutable => 1,
                    ArchiveMode::ValidatorPrunable { retention_blocks } => {
                        let last_maint =
                            anchor.height - anchor.height % self.profile.prune_interval_blocks();
                        if last_maint > retention_blocks {
                            (last_maint - retention_blocks).max(1)
                        } else {
                            1
                        }
                    }
                };
                let mut seen_first_present = false;
                for h in min_retained_h..=anchor.height {
                    let Some(rec) = self.get_cold_block_record(h).await? else {
                        if h == anchor.height {
                            return Err(format!(
                                "scrub ColdCanonicalArchive missing committed tip block #{}",
                                anchor.height
                            ));
                        }
                        if seen_first_present {
                            return Err(format!(
                                "scrub ColdCanonicalArchive interior gap at height #{h}"
                            ));
                        }
                        if matches!(self.profile.archive_mode(), ArchiveMode::FullImmutable) {
                            return Err(format!(
                                "scrub FullImmutable ColdCanonicalArchive missing block #{h}"
                            ));
                        }
                        continue;
                    };
                    seen_first_present = true;
                    rec.validate_encoded_size()?;
                    if rec.summary.height != h || rec.block_mmb_leaf_index != h - 1 {
                        return Err(format!(
                            "scrub ColdCanonicalArchive coordinate mismatch at height #{h}"
                        ));
                    }
                    let hdr_hash_bytes: [u8; 32] = hex::decode(&rec.summary.header_hash_hex)
                        .map_err(|e| {
                            format!("scrub ColdCanonicalArchive invalid header_hash_hex #{h}: {e}")
                        })?
                        .try_into()
                        .map_err(|_| {
                            format!("scrub ColdCanonicalArchive header_hash_hex #{h} != 32 bytes")
                        })?;
                    if h == anchor.height
                        && (hdr_hash_bytes != *anchor.header_hash
                            || *rec.simplex_digest != *anchor.simplex_digest)
                    {
                        return Err(format!(
                            "scrub ColdCanonicalArchive tip #{h} diverged from CommitAnchor"
                        ));
                    }
                    let proof_bytes = self
                        .header_log
                        .build_inclusion_proof_at_size(anchor.block_mmb_leaves, h - 1)?;
                    let computed_hdr_root = evaluate_subtree_inclusion_proof(
                        0,
                        anchor.block_mmb_leaves,
                        h - 1,
                        &l1_header_leaf_hash(&rec.simplex_digest),
                        &proof_bytes,
                    )?;
                    if computed_hdr_root != *anchor.block_mmb_root {
                        return Err(format!(
                            "scrub ColdCanonicalArchive simplex_digest #{h} failed L1HeaderTiledLog verification"
                        ));
                    }
                    let should_verify_cbor_body = strict_canonical_blocks
                        || cbor2::from_slice::<crate::consensus_node::SimplexBlock>(
                            &rec.simplex_block,
                        )
                        .is_ok();
                    if should_verify_cbor_body {
                        let chain_id = match expected_chain_id.as_deref() {
                            Some(cid) => cid.to_string(),
                            None => {
                                let parsed: crate::consensus_node::SimplexBlock =
                                    cbor2::from_slice(&rec.simplex_block).map_err(|e| {
                                        format!("scrub ColdCanonicalArchive decode #{h}: {e}")
                                    })?;
                                parsed.chain_id
                            }
                        };
                        let hdr = retrievability::verify_cold_simplex_block_body(
                            &rec.simplex_block,
                            &chain_id,
                            h,
                        )?;
                        rec.check_cold_summary(&hdr)?;
                        verified_archive_blocks += 1;
                    }
                }
            }
        }

        // Flush disk LRU tile caches so every cold `.tile` across BOTH current and draining
        // non-retired MTC generations is re-read and verified against its parent hash.
        self.header_log.clear_disk_cache();
        let mut verified_header_tiles = 0u64;
        for lvl in 0..=5u8 {
            let sealed = (self.header_log.tree_size() >> (usize::from(lvl) * 8)) / 256;
            for idx in 0..sealed {
                let _ = self.header_log.read_hash_tile(lvl, idx, None)?;
                verified_header_tiles += 1;
            }
        }
        let verified_blob_tiles = self.verify_mirrored_header_tile_blobs().await?;

        let mut verified_mtc_tiles = 0u64;
        for track in [
            MtcCaTrack::TrackAPublicWebPki,
            MtcCaTrack::TrackBSovereignAgent,
        ] {
            for (_log_no, log) in self.mtc_store.inner().active_logs(track) {
                log.clear_disk_cache();
                for lvl in 0..=5u8 {
                    let sealed = (log.tree_size() >> (usize::from(lvl) * 8)) / 256;
                    for idx in 0..sealed {
                        let _ = log.read_hash_tile(lvl, idx, None)?;
                        verified_mtc_tiles += 1;
                    }
                }
                let sealed_entries = log.tree_size() / 256;
                for idx in 0..sealed_entries {
                    let _ = log.read_entry_bundle(idx, None)?;
                    verified_mtc_tiles += 1;
                }
            }
        }

        Ok(StorageScrubReport {
            active_state_entries,
            verified_state_proofs,
            verified_archive_blocks,
            verified_header_tiles,
            verified_blob_tiles,
            verified_mtc_tiles,
        })
    }
}

/// Summary returned by [`StorageEngine::scrub_storage_integrity`] (`F-06`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StorageScrubReport {
    pub active_state_entries: u64,
    pub verified_state_proofs: u64,
    pub verified_archive_blocks: u64,
    pub verified_header_tiles: u64,
    pub verified_blob_tiles: u64,
    pub verified_mtc_tiles: u64,
}
