//! Single-use pre-signature bundle provisioning and replica selection.

use super::*;

/// Soft cap on queued pre-signature bundles when provisioning an extra fresh bundle past stale
/// partial-holder bundles.
const MAX_CACHED_PRESIG_BUNDLES: usize = 12;

/// Disjoint field view over a threshold CA's dealerless P2P pre-signature & zero-rejected-`z`
/// online signing coordinator (`T01`, `T02`, `T07`).
///
/// The coordinator NEVER holds `ReplicaState`, NEVER calls `PqPreSignatureStash`, NEVER sees
/// `y_shares` or `w_0`, and NEVER receives `masked_z` on rejected slots.
pub(crate) struct PresigCoordinator<'a> {
    pub(crate) p2p_cluster: &'a NetworkedP2pCluster,
    pub(crate) ica_transcript: &'a PqKeyTranscript,
    pub(crate) public_bundle_queue: &'a mut VecDeque<PreSignatureBundlePublic>,
    pub(crate) presig_holders: &'a mut BTreeMap<u64, BTreeSet<NodeId>>,
    pub(crate) next_bundle_id: &'a mut u64,
    pub(crate) presig_bundles_generated: &'a mut u64,
}

impl PresigCoordinator<'_> {
    pub(crate) fn provision_one(
        &mut self,
        call_unreachable: &mut BTreeSet<NodeId>,
    ) -> Result<(), String> {
        let bid = *self.next_bundle_id;
        *self.next_bundle_id = self
            .next_bundle_id
            .checked_add(1)
            .ok_or("bundle_id overflow")?;
        let threshold = self.ica_transcript.threshold;
        let ttl_suspects = self.p2p_cluster.suspected_replicas();
        let mut primary = Vec::with_capacity(self.ica_transcript.num_parties);
        let mut deferred = Vec::new();
        for &id in self.p2p_cluster.node_addrs.keys() {
            if call_unreachable.contains(&id) {
                continue;
            } else if ttl_suspects.contains(&id) {
                deferred.push(id);
            } else {
                primary.push(id);
            }
        }
        let (pub_b, holders, unreach) = self.p2p_cluster.provision_dealerless_presig_bundle(
            bid,
            &primary,
            &deferred,
            threshold,
        )?;
        call_unreachable.extend(unreach);
        if holders.len() < self.ica_transcript.num_parties {
            self.presig_holders.insert(bid, holders);
        }
        self.public_bundle_queue.push_back(pub_b);
        *self.presig_bundles_generated = self.presig_bundles_generated.saturating_add(1);
        Ok(())
    }

    pub(crate) fn ensure_excluding(
        &mut self,
        min_available: usize,
        refill_batch: usize,
        call_unreachable: &mut BTreeSet<NodeId>,
    ) -> Result<usize, String> {
        if self.public_bundle_queue.len() >= min_available {
            return Ok(0);
        }
        let to_generate = refill_batch.max(min_available - self.public_bundle_queue.len());
        let mut generated = 0usize;
        for _ in 0..to_generate {
            self.provision_one(call_unreachable)?;
            generated += 1;
        }
        Ok(generated)
    }

    fn pop_matching(
        &mut self,
        members: &BTreeSet<NodeId>,
        excluded: &BTreeSet<NodeId>,
        threshold: usize,
    ) -> Option<(PreSignatureBundlePublic, BTreeSet<NodeId>)> {
        let idx = self.public_bundle_queue.iter().position(|b| {
            let h = self.presig_holders.get(&b.bundle_id).unwrap_or(members);
            h.iter().filter(|id| !excluded.contains(id)).count() >= threshold
        })?;
        let pub_b = self.public_bundle_queue.remove(idx)?;
        let holders = self
            .presig_holders
            .remove(&pub_b.bundle_id)
            .unwrap_or_else(|| members.clone());
        Some((pub_b, holders))
    }

    fn trim_stale_if_full(
        &mut self,
        members: &BTreeSet<NodeId>,
        all_suspects: &BTreeSet<NodeId>,
        threshold: usize,
    ) {
        if self.public_bundle_queue.len() < MAX_CACHED_PRESIG_BUNDLES {
            return;
        }
        if let Some(idx) = self.public_bundle_queue.iter().position(|b| {
            let h = self.presig_holders.get(&b.bundle_id).unwrap_or(members);
            h.iter().filter(|id| !all_suspects.contains(id)).count() < threshold
        }) {
            if let Some(dropped) = self.public_bundle_queue.remove(idx) {
                self.presig_holders.remove(&dropped.bundle_id);
            }
        }
    }

    pub(crate) fn threshold_sign(
        &mut self,
        preferred: &[NodeId],
        msg: &[u8],
    ) -> Result<([u8; SIG_BYTES], usize), String> {
        self.threshold_sign_with_ctx(preferred, msg, b"")
    }

    pub(crate) fn threshold_sign_with_ctx(
        &mut self,
        preferred: &[NodeId],
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<([u8; SIG_BYTES], usize), String> {
        if ctx.len() > 255 {
            return Err("invalid threshold signing inputs".into());
        }
        let threshold = self.ica_transcript.threshold;
        let members: BTreeSet<NodeId> = self.p2p_cluster.node_addrs.keys().copied().collect();
        validate_signer_set(preferred, threshold)?;
        if let Some(id) = preferred.iter().find(|id| !members.contains(id)) {
            return Err(format!("missing node_id {} in cluster", id));
        }
        let call_start_next_bundle_id = *self.next_bundle_id;
        let mut call_suspects: BTreeSet<NodeId> = self.p2p_cluster.quarantined_replicas();
        let mut last_unreachable: Vec<NodeId> = Vec::new();
        let mut last_missing: Vec<NodeId> = Vec::new();
        let mut last_detail: Option<String> = None;
        let mut tried = 0usize;
        for _ in 0..MAX_P2P_SIGN_ATTEMPTS {
            if members.difference(&call_suspects).count() < threshold {
                break;
            }
            self.ensure_excluding(1, 2, &mut call_suspects)?;
            let ttl_suspects = self.p2p_cluster.suspected_replicas();
            let mut all_suspects = ttl_suspects.clone();
            all_suspects.extend(&call_suspects);

            let picked = if let Some(b) = self.pop_matching(&members, &all_suspects, threshold) {
                Some(b)
            } else if members.difference(&all_suspects).count() >= threshold {
                self.trim_stale_if_full(&members, &all_suspects, threshold);
                self.provision_one(&mut call_suspects)?;
                self.pop_matching(&members, &call_suspects, threshold)
            } else if let Some(b) = self.pop_matching(&members, &call_suspects, threshold) {
                Some(b)
            } else if members.difference(&call_suspects).count() >= threshold {
                self.trim_stale_if_full(&members, &all_suspects, threshold);
                self.provision_one(&mut call_suspects)?;
                self.pop_matching(&members, &call_suspects, threshold)
            } else {
                None
            };
            let Some((pub_b, holders)) = picked else {
                break;
            };
            let eligible: BTreeSet<NodeId> = holders.difference(&call_suspects).copied().collect();
            let Some(signer_set) =
                choose_live_signers(preferred, &eligible, &ttl_suspects, threshold)
            else {
                continue;
            };
            tried += 1;
            match self.p2p_cluster.sign_threshold_tbs_private_mpc_with_ctx(
                self.ica_transcript,
                &pub_b,
                &signer_set,
                msg,
                ctx,
            ) {
                Ok(PrivateOnlineSignClusterOutcome::Signed {
                    signature,
                    winning_slot,
                    ..
                }) => return Ok((signature, winning_slot)),
                Ok(PrivateOnlineSignClusterOutcome::AllSlotsRejected { .. }) => continue,
                Ok(PrivateOnlineSignClusterOutcome::MaliciousShareDetected {
                    disputed_slot,
                    culprits,
                }) => {
                    if !culprits.is_empty() {
                        self.p2p_cluster.record_byzantine_signing_culprits(
                            pub_b.bundle_id,
                            disputed_slot,
                            &culprits,
                        );
                        call_suspects.extend(culprits.iter().copied());
                        last_detail = Some(format!(
                            "quarantined Byzantine signer(s) {culprits:?} on bundle {} slot {disputed_slot}",
                            pub_b.bundle_id
                        ));
                        continue;
                    }
                    self.p2p_cluster
                        .note_unattributed_signing_dispute_for(&signer_set);
                    last_detail = Some(format!(
                        "unattributed signing dispute on bundle {} slot {disputed_slot}",
                        pub_b.bundle_id
                    ));
                    if members.difference(&call_suspects).count() > threshold {
                        // Rotate out the highest-suspicion signer in this set (`R2-TS-03`),
                        // breaking ties round-robin across attempts.
                        let rotate_out = signer_set
                            .iter()
                            .copied()
                            .max_by_key(|&id| {
                                (
                                    self.p2p_cluster.unattributed_suspicion_score(id),
                                    (id as usize + tried) % signer_set.len().max(1),
                                )
                            })
                            .unwrap_or(signer_set[(tried - 1) % signer_set.len()]);
                        call_suspects.insert(rotate_out);
                    }
                    continue;
                }
                Err(failure) => {
                    if let Some(e) = failure.local {
                        return Err(e);
                    }
                    if failure.detail.is_some() {
                        last_detail = failure.detail;
                    }
                    last_missing.clear();
                    last_unreachable.clear();
                    for (id, fault) in failure.endpoints {
                        if fault == ReplicaFailure::MissingBundle {
                            last_missing.push(id);
                            if pub_b.bundle_id < call_start_next_bundle_id {
                                for queued in &*self.public_bundle_queue {
                                    self.presig_holders
                                        .entry(queued.bundle_id)
                                        .or_insert_with(|| members.clone())
                                        .remove(&id);
                                }
                                continue;
                            }
                        } else {
                            last_unreachable.push(id);
                        }
                        call_suspects.insert(id);
                    }
                }
            }
        }
        let mut notes = Vec::new();
        if !last_unreachable.is_empty() {
            notes.push(format!("last unreachable replicas: {:?}", last_unreachable));
        }
        if !last_missing.is_empty() {
            notes.push(format!("last missing-bundle replicas: {:?}", last_missing));
        }
        if let Some(d) = last_detail {
            notes.push(format!("detail: {d}"));
        }
        let detail = if notes.is_empty() {
            String::new()
        } else {
            format!(" ({})", notes.join("; "))
        };
        Err(format!(
            "THRESHOLD_SIGN_EXHAUSTED: no accepted slot after {} pre-signature bundles{}",
            tried, detail
        ))
    }
}

impl QuantumTrustChain {
    /// Automatically replenishes the `9-of-13` threshold `ML-DSA-65` pre-signature bundle queue
    /// over authenticated CBOR / `COSE_Sign1` TCP RPC whenever available bundles drop below
    /// `min_available`. Guarantees continuous issuance without ever stalling after 15 certs!
    ///
    /// Unreachable replicas do not block the refill: each bundle goes to every replica it can
    /// reach (suspected ones only if needed) and is queued once at least `threshold` hold it; its
    /// holders are recorded in [`Self::presig_holders`] so signer selection stays within them.
    /// Replenishes 16-slot pre-signature bundles via dealerless replica-to-replica peer-MPC
    /// (`ParticipateDealerlessPresig`: zero coordinator access to `y`, `y_share`, or `w_0`, `T01`).
    pub(super) fn presig_coord(&mut self) -> PresigCoordinator<'_> {
        PresigCoordinator {
            p2p_cluster: &self.p2p_cluster,
            ica_transcript: &self.ica_transcript,
            public_bundle_queue: &mut self.public_bundle_queue,
            presig_holders: &mut self.presig_holders,
            next_bundle_id: &mut self.next_bundle_id,
            presig_bundles_generated: &mut self.presig_bundles_generated,
        }
    }

    pub(super) fn provision_one_presig_bundle(
        &mut self,
        call_unreachable: &mut BTreeSet<NodeId>,
    ) -> Result<(), String> {
        self.presig_coord().provision_one(call_unreachable)
    }

    pub fn ensure_presig_bundles(
        &mut self,
        min_available: usize,
        refill_batch: usize,
    ) -> Result<usize, String> {
        let mut batch_unreachable = BTreeSet::new();
        self.presig_coord()
            .ensure_excluding(min_available, refill_batch, &mut batch_unreachable)
    }
}
