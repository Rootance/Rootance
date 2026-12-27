use super::*;

impl NetworkedP2pCluster {
    /// Dispatches `DeriveEncryptedVetKdShare` over TCP, verifies every replica's `ML-DSA-65`
    /// share authentication signature, and homomorphically aggregates the encrypted shares.
    /// Replicas that cannot be reached come back as [`ReplicaFailure::Unreachable`]; the
    /// session is then spent at the replicas that answered.
    pub fn request_vetkd_aggregated_share(
        &self,
        session_id: u64,
        enforced_scope: &str,
        enforced_identity: &str,
        signer_set: &[NodeId],
        ciphertext: &PqVetKdCiphertext,
        tpk: &PqTransportPublicKey,
    ) -> Result<AggregatedEncryptedVetKdShare, ReplicaRoundError> {
        self.request_vetkd_aggregated_share_optional_ct(
            session_id,
            enforced_scope,
            enforced_identity,
            signer_set,
            Some(ciphertext),
            tpk,
        )
    }

    pub fn request_vetkd_aggregated_share_optional_ct(
        &self,
        session_id: u64,
        enforced_scope: &str,
        enforced_identity: &str,
        signer_set: &[NodeId],
        ciphertext: Option<&PqVetKdCiphertext>,
        tpk: &PqTransportPublicKey,
    ) -> Result<AggregatedEncryptedVetKdShare, ReplicaRoundError> {
        let slot_id = self.alloc_vetkd_perturb_slot();
        self.request_vetkd_aggregated_share_at_slot_optional_ct(
            session_id,
            slot_id,
            enforced_scope,
            enforced_identity,
            signer_set,
            ciphertext,
            tpk,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn request_vetkd_aggregated_share_at_slot_optional_ct(
        &self,
        session_id: u64,
        slot_id: u64,
        enforced_scope: &str,
        enforced_identity: &str,
        signer_set: &[NodeId],
        ciphertext: Option<&PqVetKdCiphertext>,
        tpk: &PqTransportPublicKey,
    ) -> Result<AggregatedEncryptedVetKdShare, ReplicaRoundError> {
        self.request_vetkd_aggregated_share_at_slot_optional_ct_verified(
            session_id,
            slot_id,
            enforced_scope,
            enforced_identity,
            signer_set,
            ciphertext,
            tpk,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn request_vetkd_aggregated_share_at_slot_optional_ct_verified(
        &self,
        session_id: u64,
        slot_id: u64,
        enforced_scope: &str,
        enforced_identity: &str,
        signer_set: &[NodeId],
        ciphertext: Option<&PqVetKdCiphertext>,
        tpk: &PqTransportPublicKey,
        verify_tsk: Option<&PqTransportSecretKey>,
    ) -> Result<AggregatedEncryptedVetKdShare, ReplicaRoundError> {
        let mut sorted_set = signer_set.to_vec();
        sorted_set.sort_unstable();
        let targets = self.round_targets(&sorted_set)?;
        let verifier_cfg = self.vetkd_verifier_anchor.lock().unwrap().clone();

        // 1. Run Oblivious Active-Secure `SampleG` across `targets` (`R2-VK-01`, `V03`):
        // Dispatch each lock-step round to all replicas in parallel via `thread::scope` (matching
        // `signing.rs`, without touching Rayon's bounded pool) and filter each round message with
        // `for_recipient` so replicas only receive their own private ciphertext.
        let mut sample_g_mpk_epoch: Option<([u8; 32], u64)> = None;
        let begin_outcomes: Vec<_> = thread::scope(|s| {
            let handles: Vec<_> = targets
                .iter()
                .map(|&(expected_id, addr)| {
                    let sorted_set = &sorted_set;
                    s.spawn(move || {
                        let req = P2pRpcRequest::VetKdSampleGBegin {
                            session_id,
                            slot_id,
                            enforced_scope: enforced_scope.to_string(),
                            enforced_identity: enforced_identity.to_string(),
                            signer_set: sorted_set.clone(),
                        };
                        let outcome = match call_p2p_rpc_classified(
                            addr,
                            &self.coordinator_sk_bytes,
                            self.alloc_nonce(),
                            &req,
                        ) {
                            Err(RpcCallError::Local(e)) => RpcOutcome::LocalFailure(e),
                            Err(RpcCallError::Transport(_)) => RpcOutcome::Unreachable,
                            Err(RpcCallError::Protocol(_)) => RpcOutcome::InvalidResponse,
                            Ok(P2pRpcResponse::VetKdSampleGRound {
                                mpk_digest,
                                epoch,
                                msg,
                            }) if msg.sender_id == expected_id => {
                                RpcOutcome::Answered((*mpk_digest, epoch, msg))
                            }
                            Ok(P2pRpcResponse::Error(e)) => RpcOutcome::Refused(e),
                            Ok(_) => RpcOutcome::InvalidResponse,
                        };
                        (expected_id, outcome)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let begin_msgs = self.settle_round(begin_outcomes)?;
        let mut current_msgs: Vec<VetKdSampleGRoundMsg> = Vec::with_capacity(targets.len());
        for (mpk_d, ep, msg) in begin_msgs {
            if let Some((prev_d, prev_ep)) = sample_g_mpk_epoch {
                if prev_d != mpk_d || prev_ep != ep {
                    return Err(ReplicaRoundError::fatal(
                        "VETKD_SAMPLEG_EPOCH_OR_MPK_MISMATCH_ACROSS_QUORUM".into(),
                    ));
                }
            } else {
                sample_g_mpk_epoch = Some((mpk_d, ep));
            }
            current_msgs.push(msg);
        }

        let delta_z_packed = loop {
            enum StepReply {
                Next(VetKdSampleGRoundMsg),
                Done(Vec<u8>, [u8; 32]),
            }
            let step_outcomes: Vec<_> = thread::scope(|s| {
                let handles: Vec<_> = targets
                    .iter()
                    .map(|&(expected_id, addr)| {
                        let current_msgs = &current_msgs;
                        s.spawn(move || {
                            let incoming = current_msgs
                                .iter()
                                .map(|m| m.for_recipient(expected_id))
                                .collect();
                            let req = P2pRpcRequest::VetKdSampleGStep {
                                session_id,
                                incoming,
                            };
                            let outcome = match call_p2p_rpc_classified(
                                addr,
                                &self.coordinator_sk_bytes,
                                self.alloc_nonce(),
                                &req,
                            ) {
                                Err(RpcCallError::Local(e)) => RpcOutcome::LocalFailure(e),
                                Err(RpcCallError::Transport(_)) => RpcOutcome::Unreachable,
                                Err(RpcCallError::Protocol(_)) => RpcOutcome::InvalidResponse,
                                Ok(P2pRpcResponse::VetKdSampleGRound { msg, .. })
                                    if msg.sender_id == expected_id =>
                                {
                                    RpcOutcome::Answered(StepReply::Next(msg))
                                }
                                Ok(P2pRpcResponse::VetKdSampleGDone {
                                    delta_z_packed,
                                    delta_z_digest,
                                    ..
                                }) if delta_z_packed.len() == VETKD_DELTA_Z_PACKED_BYTES => {
                                    RpcOutcome::Answered(StepReply::Done(
                                        delta_z_packed.into_vec(),
                                        *delta_z_digest,
                                    ))
                                }
                                Ok(P2pRpcResponse::Error(e)) => RpcOutcome::Refused(e),
                                Ok(_) => RpcOutcome::InvalidResponse,
                            };
                            (expected_id, outcome)
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            let replies = self.settle_round(step_outcomes)?;
            let mut next_msgs = Vec::new();
            let mut agreed_done: Option<(Vec<u8>, [u8; 32])> = None;
            for rep in replies {
                match rep {
                    StepReply::Next(m) => next_msgs.push(m),
                    StepReply::Done(dz, dig) => {
                        if let Some((ref prev_dz, prev_dig)) = agreed_done {
                            if prev_dig != dig || prev_dz != &dz {
                                return Err(ReplicaRoundError::fatal(
                                    "VETKD_OBLIVIOUS_SAMPLEG_DELTA_DISAGREEMENT".into(),
                                ));
                            }
                        } else {
                            agreed_done = Some((dz, dig));
                        }
                    }
                }
            }
            if let Some((dz, _)) = agreed_done {
                if !next_msgs.is_empty() {
                    return Err(ReplicaRoundError::fatal(
                        "VETKD_OBLIVIOUS_SAMPLEG_ROUND_DESYNC".into(),
                    ));
                }
                break dz;
            }
            current_msgs = next_msgs;
        };

        // 2. Optimistic (`0`-STARK, `< 1.5 ms`/signer) encrypted share derivation (`VK-06`):
        let checked_outcomes: Vec<_> = thread::scope(|s| {
            let handles: Vec<_> = targets
                .iter()
                .map(|&(expected_id, addr)| {
                    let sorted_set = &sorted_set;
                    let delta_z_packed = &delta_z_packed;
                    let verifier_cfg = &verifier_cfg;
                    s.spawn(move || {
                        let req = P2pRpcRequest::DeriveEncryptedVetKdShare {
                            session_id,
                            enforced_scope: enforced_scope.to_string(),
                            enforced_identity: enforced_identity.to_string(),
                            signer_set: sorted_set.clone(),
                            ciphertext: ciphertext.cloned(),
                            tpk: tpk.clone(),
                            slot_id,
                            delta_z_packed: ByteBuf::from(delta_z_packed.clone()),
                            prove_dispute_stark: false,
                        };
                        let mut fault: Option<String> = None;
                        let outcome = match call_p2p_rpc_classified(
                            addr,
                            &self.coordinator_sk_bytes,
                            self.alloc_nonce(),
                            &req,
                        ) {
                            Err(RpcCallError::Local(e)) => RpcOutcome::LocalFailure(e),
                            Err(RpcCallError::Transport(_)) => RpcOutcome::Unreachable,
                            Err(RpcCallError::Protocol(_)) => RpcOutcome::InvalidResponse,
                            Ok(P2pRpcResponse::VetKdEncryptedShare(s)) => match self
                                .check_vetkd_share(
                                    &s,
                                    expected_id,
                                    session_id,
                                    slot_id,
                                    sorted_set,
                                    enforced_scope,
                                    enforced_identity,
                                    tpk,
                                    delta_z_packed,
                                    false,
                                    verifier_cfg.as_ref(),
                                ) {
                                Ok(()) => RpcOutcome::Answered(s),
                                Err(reason) => {
                                    fault = Some(reason);
                                    RpcOutcome::BadAuthentication
                                }
                            },
                            Ok(P2pRpcResponse::Error(e)) => RpcOutcome::Refused(e),
                            Ok(_) => RpcOutcome::InvalidResponse,
                        };
                        (expected_id, outcome, fault)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let mut outcomes = Vec::with_capacity(checked_outcomes.len());
        for (expected_id, outcome, fault) in checked_outcomes {
            if let Some(reason) = fault {
                self.faulty_vetkd_shares
                    .lock()
                    .unwrap()
                    .push((expected_id, reason));
            }
            outcomes.push((expected_id, outcome));
        }
        let shares = self.settle_round(outcomes)?;
        let agg = aggregate_encrypted_vetkd_shares(&shares, sorted_set.len())
            .map_err(ReplicaRoundError::fatal)?;

        // 3. `R2-VK-02`: Whenever caller supplies `verify_tsk` (including all public `tpk_pub`
        //    `StrongBeacon` and `TimeLockUnixSec` derivations), run the algebraic self-check
        //    `[A_0 | B] sk_id == H_id` immediately; on mismatch, fall back to dispute-only
        //    `VetKdExtractShareAir` STARK verification to pinpoint and permanently quarantine the
        //    poisoning replica(s), letting the caller retry cleanly on an honest quorum!
        if let (Some(tsk), Some((mpk, ..))) = (verify_tsk, verifier_cfg.as_ref()) {
            if client_recover_and_verify_identity_key(
                mpk,
                tsk,
                enforced_scope,
                enforced_identity,
                &agg,
            )
            .is_err()
            {
                let dispute_outcomes = targets
                    .iter()
                    .map(|&(expected_id, addr)| {
                        let req = P2pRpcRequest::DeriveEncryptedVetKdShare {
                            session_id,
                            enforced_scope: enforced_scope.to_string(),
                            enforced_identity: enforced_identity.to_string(),
                            signer_set: sorted_set.clone(),
                            ciphertext: ciphertext.cloned(),
                            tpk: tpk.clone(),
                            slot_id,
                            delta_z_packed: ByteBuf::from(delta_z_packed.clone()),
                            prove_dispute_stark: true,
                        };
                        let outcome = match call_p2p_rpc_classified(
                            addr,
                            &self.coordinator_sk_bytes,
                            self.alloc_nonce(),
                            &req,
                        ) {
                            Err(RpcCallError::Local(e)) => RpcOutcome::LocalFailure(e),
                            Err(RpcCallError::Transport(_)) => RpcOutcome::Unreachable,
                            Err(RpcCallError::Protocol(_)) => RpcOutcome::InvalidResponse,
                            Ok(P2pRpcResponse::VetKdEncryptedShare(s)) => match self
                                .check_vetkd_share(
                                    &s,
                                    expected_id,
                                    session_id,
                                    slot_id,
                                    &sorted_set,
                                    enforced_scope,
                                    enforced_identity,
                                    tpk,
                                    &delta_z_packed,
                                    true,
                                    verifier_cfg.as_ref(),
                                ) {
                                Ok(()) => RpcOutcome::Answered(s),
                                Err(reason) => {
                                    self.faulty_vetkd_shares
                                        .lock()
                                        .unwrap()
                                        .push((expected_id, reason));
                                    RpcOutcome::BadAuthentication
                                }
                            },
                            Ok(P2pRpcResponse::Error(e)) => {
                                self.faulty_vetkd_shares
                                    .lock()
                                    .unwrap()
                                    .push((expected_id, e.clone()));
                                RpcOutcome::BadAuthentication
                            }
                            Ok(_) => RpcOutcome::BadAuthentication,
                        };
                        (expected_id, outcome)
                    })
                    .collect();
                let _ = self.settle_round(dispute_outcomes)?;
                return Err(ReplicaRoundError::fatal(
                    "VETKD_OPTIMISTIC_RECOVERY_FAILED_AFTER_DISPUTE_CHECK".into(),
                ));
            }
        }
        Ok(agg)
    }

    /// Checks that a vetKD share answers `(session_id, slot_id)`, carries a valid `ML-DSA-65`
    /// signature + authenticated `anchor_opening` + `G * \Delta + \tilde{v}_{off} == u_{id}` (`0` STARKs
    /// on the optimistic critical path, and full `VetKdExtractShareAir` verification whenever a STARK
    /// proof is attached or `require_dispute_stark == true`; `VK-01`, `VK-06`).
    #[allow(clippy::too_many_arguments)]
    fn check_vetkd_share(
        &self,
        s: &ReplicaEncryptedVetKdShare,
        expected_id: NodeId,
        session_id: u64,
        slot_id: u64,
        sorted_signer_set: &[NodeId],
        enforced_scope: &str,
        enforced_identity: &str,
        tpk: &PqTransportPublicKey,
        delta_z_packed: &[u8],
        require_dispute_stark: bool,
        verifier_cfg: Option<&(VetKdIbeMasterPublicKeyV3, u64, BTreeMap<NodeId, [u8; 32]>)>,
    ) -> Result<(), String> {
        if s.node_id != expected_id || s.session_id != session_id || s.slot_id != slot_id {
            return Err("vetKD share node_id/session_id/slot_id mismatch".into());
        }
        let pk_bytes = self
            .node_auth_pks
            .get(&expected_id)
            .ok_or_else(|| format!("no auth PK for replica #{}", expected_id))?;
        let pk = ml_dsa_65::PublicKey::try_from_bytes(*pk_bytes)
            .map_err(|_| "invalid replica auth PK".to_string())?;
        let sig_arr: [u8; SIG_BYTES] = s
            .replica_sig
            .as_slice()
            .try_into()
            .map_err(|_| "invalid vetKD share ML-DSA-65 sig length".to_string())?;
        s.validate_ciphertext()?;
        let msg = s.signing_bytes(enforced_scope, enforced_identity);
        if !pk.verify(&msg, &sig_arr, VETKD_SHARE_SIG_CTX) {
            return Err(format!(
                "replica #{} vetKD share ML-DSA-65 signature invalid",
                expected_id
            ));
        }
        if let Some((mpk, epoch, anchor_comms)) = verifier_cfg {
            let expected_com = anchor_comms
                .get(&expected_id)
                .ok_or_else(|| format!("missing vetKD anchor commitment for replica #{expected_id}"))?;
            let Some(ref opening) = s.anchor_opening else {
                return Err(format!("replica #{expected_id} omitted anchor slot opening"));
            };
            opening
                .verify_against_commitment(*epoch, expected_id, expected_com, slot_id)
                .map_err(|e| format!("replica #{expected_id} failed anchor opening check: {e}"))?;

            // Public algebraic check `G * \Delta + \tilde{v}_{off} == u_{id} mod Q_MP12`:
            let delta_vec = unpack_poly_vec_mp12_30(delta_z_packed, VETKD_M1_MP12)?;
            let v_tilde_vec = unpack_poly_vec_mp12_30(&opening.v_off_packed, 2 * VETKD_K_MP12)?;
            let u_id =
                hash_identity_to_syndrome_mp12(&mpk.mpk_digest, enforced_scope, enforced_identity);
            for row in 0..VETKD_K_MP12 {
                for m in 0..MP12_N {
                    let mut acc = v_tilde_vec[row].0[m];
                    for d in 0..VETKD_GADGET_DIGITS {
                        acc = crate::pq_vetkd::add_mp12(
                            acc,
                            crate::pq_vetkd::mul_fast_mp12(
                                1u32 << (6 * d),
                                delta_vec[row * VETKD_GADGET_DIGITS + d].0[m],
                            ),
                        );
                    }
                    if acc != u_id[row].0[m] {
                        return Err("VETKD_DELTA_Z_SYNDROME_MISMATCH".into());
                    }
                }
            }

            if require_dispute_stark || !s.stark_proof.is_empty() {
                verify_replica_vetkd_share_proof_with_delta(
                    mpk,
                    *epoch,
                    expected_com,
                    sorted_signer_set,
                    session_id,
                    slot_id,
                    enforced_scope,
                    enforced_identity,
                    tpk,
                    delta_z_packed,
                    s,
                )
                .map_err(|e| format!("replica #{expected_id} failed VetKdExtractShareAir proof: {e}"))?;
            }
        } else if s.anchor_opening.is_none()
            || (require_dispute_stark && s.stark_proof.is_empty())
        {
            return Err(format!(
                "replica #{expected_id} omitted mandatory vetKD anchor opening or dispute proof"
            ));
        }
        Ok(())
    }

    /// [`Self::request_vetkd_aggregated_share`] over a live quorum of `threshold` replicas:
    /// suspected replicas are skipped, and when a replica turns out to be unreachable the
    /// derivation is retried with other replicas under a fresh session id (see
    /// [`VETKD_RETRY_SHIFT`]). Every attempt that reaches a replica counts towards that replica's
    /// per-key derivation cap.
    pub fn derive_vetkd_with_live_quorum(
        &self,
        session_id: u64,
        enforced_scope: &str,
        enforced_identity: &str,
        threshold: usize,
        ciphertext: &PqVetKdCiphertext,
        tpk: &PqTransportPublicKey,
    ) -> Result<AggregatedEncryptedVetKdShare, String> {
        self.derive_vetkd_with_live_quorum_optional_ct(
            session_id,
            enforced_scope,
            enforced_identity,
            threshold,
            Some(ciphertext),
            tpk,
        )
    }

    pub fn derive_vetkd_with_live_quorum_optional_ct(
        &self,
        session_id: u64,
        enforced_scope: &str,
        enforced_identity: &str,
        threshold: usize,
        ciphertext: Option<&PqVetKdCiphertext>,
        tpk: &PqTransportPublicKey,
    ) -> Result<AggregatedEncryptedVetKdShare, String> {
        self.derive_vetkd_with_live_quorum_optional_ct_verified(
            session_id,
            enforced_scope,
            enforced_identity,
            threshold,
            ciphertext,
            tpk,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn derive_vetkd_with_live_quorum_optional_ct_verified(
        &self,
        session_id: u64,
        enforced_scope: &str,
        enforced_identity: &str,
        threshold: usize,
        ciphertext: Option<&PqVetKdCiphertext>,
        tpk: &PqTransportPublicKey,
        verify_tsk: Option<&PqTransportSecretKey>,
    ) -> Result<AggregatedEncryptedVetKdShare, String> {
        if session_id & VETKD_RETRY_MASK != 0 {
            return Err(format!("vetKD session id {:#x} overlaps the retry bits", session_id));
        }
        let members: BTreeSet<NodeId> = self.node_addrs.keys().copied().collect();
        if threshold == 0 || members.len() < threshold {
            return Err(format!(
                "vetKD needs {} replicas, the cluster has {}",
                threshold,
                members.len()
            ));
        }
        let attempts = (members.len().saturating_sub(threshold) + 1).min(5) as u64;
        // Per-call exclusion: never re-pick a replica already confirmed unreachable during this
        // call, even if `REPLICA_SUSPECT_TTL` ticks over between slow timeouts.
        let mut call_suspects: BTreeSet<NodeId> = BTreeSet::new();
        let mut last_unreachable = Vec::new();
        let mut tried = 0u64;
        for attempt in 0..attempts {
            let eligible: BTreeSet<NodeId> =
                members.difference(&call_suspects).copied().collect();
            let Some(signers) =
                choose_live_signers(&[], &eligible, &self.suspected_replicas(), threshold)
            else {
                break;
            };
            tried = attempt + 1;
            let slot_id = self.alloc_vetkd_perturb_slot();
            match self.request_vetkd_aggregated_share_at_slot_optional_ct_verified(
                session_id | (attempt << VETKD_RETRY_SHIFT),
                slot_id,
                enforced_scope,
                enforced_identity,
                &signers,
                ciphertext,
                tpk,
                verify_tsk,
            ) {
                Ok(agg) => return Ok(agg),
                Err(failure) => {
                    if let Some(msg) = failure.local {
                        return Err(msg);
                    }
                    last_unreachable = failure.endpoints.into_keys().collect();
                    call_suspects.extend(&last_unreachable);
                }
            }
        }
        Err(format!(
            "VETKD_QUORUM_UNREACHABLE: no live {}-replica quorum after {} attempts (last unreachable: {:?})",
            threshold, tried, last_unreachable
        ))
    }
}
