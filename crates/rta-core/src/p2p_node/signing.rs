use super::*;

// A failing participant closes all peer streams. Prefer its diagnostic over the
// secondary read/write failures, keeping the first refusal if all peers disconnected.
fn primary_presig_error(errors: &[(NodeId, String)]) -> &(NodeId, String) {
    errors
        .iter()
        .find(|(_, msg)| {
            ![
                "Connection reset by peer",
                "Broken pipe",
                "unexpected end of file",
                "failed to fill whole buffer",
            ]
            .iter()
            .any(|reason| msg.contains(reason))
        })
        .unwrap_or(&errors[0])
}

#[test]
fn presig_error_prefers_cause_over_peer_eof() {
    let errors = [
        (1, "failed to fill whole buffer".to_owned()),
        (2, "peer: Broken pipe".to_owned()),
        (3, "PEER_TCP_ACCEPT_TIMEOUT_WAITING_FOR_4".to_owned()),
    ];
    assert_eq!(primary_presig_error(&errors).0, 3);
    assert_eq!(primary_presig_error(&errors[..2]).0, 1);
}

impl NetworkedP2pCluster {
    /// Collects every signer's share bundle for `pub_bundle` in parallel. Replicas that cannot be
    /// reached come back as [`ReplicaFailure::Unreachable`]; the bundle is then spent at the
    /// replicas that answered, so callers retry with a fresh bundle and other signers.
    pub fn request_threshold_shares(
        &self,
        pub_bundle: &PreSignatureBundlePublic,
        signer_set: &[NodeId],
        tbs_der: &[u8],
    ) -> Result<Vec<ThresholdSigShareBundle>, ReplicaRoundError> {
        let wire_pub = WirePublicBundle::from(pub_bundle);
        let targets = self.round_targets(signer_set)?;
        let outcomes = targets
            .into_par_iter()
            .map(|(expected_id, addr)| {
                let req = P2pRpcRequest::SignThresholdTbs {
                    pub_bundle: wire_pub.clone(),
                    signer_set: signer_set.to_vec(),
                    tbs_der: ByteBuf::from(tbs_der.to_vec()),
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
                    Ok(P2pRpcResponse::ThresholdSigShare(w))
                        if !w
                            .slots_w1_digest
                            .iter()
                            .map(|d| **d)
                            .eq(pub_bundle.slots_w1_encoded.iter().map(|w1| slot_w1_digest(w1)))
                            || (!w.slots_nonce_commitment.is_empty()
                                && w.slots_nonce_commitment.len()
                                    != w.slots_nonce_manifest_digest.len()) =>
                    {
                        RpcOutcome::Refused(format!(
                            "REPLICA_SIG_SHARE_AUTH_REJECTED: replica #{} signed inconsistent w1 / offline nonce manifest commitments for bundle {}",
                            expected_id, pub_bundle.bundle_id
                        ))
                    }
                    Ok(P2pRpcResponse::ThresholdSigShare(w)) => {
                        match self.node_auth_pks.get(&expected_id) {
                            Some(pk_bytes) => match w.verify_and_into_native(
                                expected_id,
                                pub_bundle.bundle_id,
                                signer_set,
                                tbs_der,
                                pk_bytes,
                            ) {
                                Ok(native) => RpcOutcome::Answered(native),
                                Err(_) => RpcOutcome::BadAuthentication,
                            },
                            None => RpcOutcome::Refused(format!(
                                "no auth PK registered for replica #{}",
                                expected_id
                            )),
                        }
                    }
                    Ok(P2pRpcResponse::Error(e)) if e.starts_with(MISSING_BUNDLE_ERR_PREFIX) => {
                        RpcOutcome::MissingBundle
                    }
                    Ok(P2pRpcResponse::Error(e)) => RpcOutcome::Refused(e),
                    Ok(_) => RpcOutcome::InvalidResponse,
                };
                (expected_id, outcome)
            })
            .collect();
        self.settle_round(outcomes)
    }

    /// Lazily requests ONLY `slot_idx` from `signer_set` in parallel (`1` slot per round;
    /// unreached slots are never transmitted, and each replica writes an irreversible WAL slot
    /// tombstone before answering).
    pub fn request_single_slot_shares(
        &self,
        pub_bundle: &PreSignatureBundlePublic,
        slot_idx: usize,
        signer_set: &[NodeId],
        tbs_der: &[u8],
    ) -> Result<Vec<SingleSlotSigShare>, ReplicaRoundError> {
        let wire_pub = WirePublicBundle::from(pub_bundle);
        let expected_w1_dig = slot_w1_digest(&pub_bundle.slots_w1_encoded[slot_idx]);
        let targets = self.round_targets(signer_set)?;
        let outcomes = targets
            .into_par_iter()
            .map(|(expected_id, addr)| {
                let req = P2pRpcRequest::SignThresholdSingleSlot {
                    pub_bundle: wire_pub.clone(),
                    slot_idx,
                    signer_set: signer_set.to_vec(),
                    tbs_der: ByteBuf::from(tbs_der.to_vec()),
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
                    Ok(P2pRpcResponse::ThresholdSigShare(w))
                        if w.masked_z_shares.len() != 1
                            || w.slots_w1_digest.len() != 1
                            || *w.slots_w1_digest[0] != expected_w1_dig =>
                    {
                        RpcOutcome::Refused(format!(
                            "REPLICA_SIG_SHARE_AUTH_REJECTED: replica #{} single-slot w1 mismatch",
                            expected_id
                        ))
                    }
                    Ok(P2pRpcResponse::ThresholdSigShare(w)) => {
                        match self.node_auth_pks.get(&expected_id) {
                            Some(pk_bytes) => match w.verify_and_into_native(
                                expected_id,
                                pub_bundle.bundle_id,
                                signer_set,
                                tbs_der,
                                pk_bytes,
                            ) {
                                Ok(mut native) => RpcOutcome::Answered(SingleSlotSigShare {
                                    node_id: expected_id,
                                    bundle_id: pub_bundle.bundle_id,
                                    slot_idx,
                                    masked_z: native.masked_z_shares.pop().unwrap(),
                                }),
                                Err(_) => RpcOutcome::BadAuthentication,
                            },
                            None => RpcOutcome::Refused(format!(
                                "no auth PK registered for replica #{}",
                                expected_id
                            )),
                        }
                    }
                    Ok(P2pRpcResponse::Error(e)) if e.starts_with(MISSING_BUNDLE_ERR_PREFIX) => {
                        RpcOutcome::MissingBundle
                    }
                    Ok(P2pRpcResponse::Error(e)) => RpcOutcome::Refused(e),
                    Ok(_) => RpcOutcome::InvalidResponse,
                };
                (expected_id, outcome)
            })
            .collect();
        self.settle_round(outcomes)
    }

    /// Collects and `COSE_Sign1`-verifies single-use ephemeral mask openings for a disputed
    /// `(bundle_id, slot_idx)`. Unsigned or forged openings are silently excluded.
    pub fn request_disputed_slot_masks(
        &self,
        bundle_id: u64,
        slot_idx: usize,
        signer_set: &[NodeId],
    ) -> BTreeMap<NodeId, SlotMaskOpening> {
        let mut out = BTreeMap::new();
        for &id in signer_set {
            let (Some(&addr), Some(pk_bytes)) =
                (self.node_addrs.get(&id), self.node_auth_pks.get(&id))
            else {
                continue;
            };
            let req = P2pRpcRequest::OpenDisputedSlotMask {
                bundle_id,
                slot_idx,
                signer_set: signer_set.to_vec(),
            };
            if let Ok(P2pRpcResponse::DisputedSlotMask(w)) =
                call_p2p_rpc(addr, &self.coordinator_sk_bytes, self.alloc_nonce(), &req)
            {
                if let Ok(native) =
                    w.verify_and_into_native(id, bundle_id, slot_idx, signer_set, pk_bytes)
                {
                    out.insert(id, native);
                }
            }
        }
        out
    }

    /// Collects and `COSE_Sign1`-verifies single-use per-peer pairwise mask openings for a
    /// disputed `(bundle_id, slot_idx)`.
    pub fn request_pairwise_slot_masks(
        &self,
        bundle_id: u64,
        slot_idx: usize,
        signer_set: &[NodeId],
    ) -> BTreeMap<NodeId, WirePairwiseMaskOpening> {
        let mut out = BTreeMap::new();
        for &id in signer_set {
            let (Some(&addr), Some(pk_bytes)) =
                (self.node_addrs.get(&id), self.node_auth_pks.get(&id))
            else {
                continue;
            };
            let req = P2pRpcRequest::OpenPairwiseSlotMasks {
                bundle_id,
                slot_idx,
                signer_set: signer_set.to_vec(),
            };
            if let Ok(P2pRpcResponse::PairwiseSlotMasks(w)) =
                call_p2p_rpc(addr, &self.coordinator_sk_bytes, self.alloc_nonce(), &req)
            {
                if w.verify_signature(id, bundle_id, slot_idx as u32, signer_set, pk_bytes)
                    .is_ok()
                {
                    out.insert(id, w);
                }
            }
        }
        out
    }

    /// Queries `GetPeerMpcEndpoint` across `candidate_ids` in parallel, authenticating every
    /// endpoint's `ML-DSA-65` key against `self.node_auth_pks` and validating its `ML-KEM-768`
    /// encapsulation key. Returns `(live_endpoints, unreachable_ids)`.
    pub fn discover_live_peer_mpc_endpoints(
        &self,
        candidate_ids: &[NodeId],
    ) -> Result<(BTreeMap<NodeId, PeerMpcEndpoint>, Vec<NodeId>), String> {
        let outcomes: Vec<(NodeId, RpcOutcome<PeerMpcEndpoint>)> = candidate_ids
            .par_iter()
            .map(|&id| {
                let Some(&addr) = self.node_addrs.get(&id) else {
                    return (id, RpcOutcome::LocalFailure(format!("unknown node_id {id}")));
                };
                let Some(&expected_pk) = self.node_auth_pks.get(&id) else {
                    return (
                        id,
                        RpcOutcome::LocalFailure(format!("missing auth key for {id}")),
                    );
                };
                let outcome = match call_p2p_rpc_classified(
                    addr,
                    &self.coordinator_sk_bytes,
                    self.alloc_nonce(),
                    &P2pRpcRequest::GetPeerMpcEndpoint,
                ) {
                    Err(RpcCallError::Local(e)) => RpcOutcome::LocalFailure(e),
                    Err(RpcCallError::Transport(_)) => {
                        self.note_reachability(id, false);
                        RpcOutcome::Unreachable
                    }
                    Err(RpcCallError::Protocol(e)) => {
                        self.note_reachability(id, false);
                        RpcOutcome::Refused(e)
                    }
                    Ok(P2pRpcResponse::PeerMpcEndpointInfo(ep)) => {
                        if ep.node_id != id
                            || *ep.auth_pk != expected_pk
                            || validate_ml_kem_768_ek(&ep.kem_ek).is_err()
                        {
                            self.note_reachability(id, false);
                            RpcOutcome::BadAuthentication
                        } else {
                            self.note_reachability(id, true);
                            RpcOutcome::Answered(ep)
                        }
                    }
                    Ok(P2pRpcResponse::Error(e)) => {
                        self.note_reachability(id, false);
                        RpcOutcome::Refused(e)
                    }
                    Ok(_) => {
                        self.note_reachability(id, false);
                        RpcOutcome::InvalidResponse
                    }
                };
                (id, outcome)
            })
            .collect();

        let mut live = BTreeMap::new();
        let mut unreachable = Vec::new();
        let mut local_err = None;
        for (id, out) in outcomes {
            match out {
                RpcOutcome::Answered(ep) => {
                    live.insert(id, ep);
                }
                RpcOutcome::LocalFailure(e) => {
                    if local_err.is_none() {
                        local_err = Some(e);
                    }
                }
                _ => unreachable.push(id),
            }
        }
        if let Some(e) = local_err {
            return Err(e);
        }
        Ok((live, unreachable))
    }

    /// Runs a dealerless 16-slot peer-to-peer pre-signature ceremony across reachable replicas in
    /// `primary_ids` (falling back to `deferred_ids` if `primary_ids` yields `< threshold` live
    /// replicas). The coordinator NEVER generates, holds, or observes `y`, `y_share`, or `w_0` (`T01`, `T05`).
    pub fn provision_dealerless_presig_bundle(
        &self,
        bundle_id: u64,
        primary_ids: &[NodeId],
        deferred_ids: &[NodeId],
        threshold: usize,
    ) -> Result<(PreSignatureBundlePublic, BTreeSet<NodeId>, Vec<NodeId>), String> {
        let (mut live_eps, mut unreachable) = self.discover_live_peer_mpc_endpoints(primary_ids)?;
        if live_eps.len() < threshold && !deferred_ids.is_empty() {
            let (extra_eps, unreach2) = self.discover_live_peer_mpc_endpoints(deferred_ids)?;
            live_eps.extend(extra_eps);
            unreachable.extend(unreach2);
        }
        if live_eps.len() < threshold {
            return Err(format!(
                "PRESIG_PROVISIONING_FAILED: bundle {} reached only {}/{} replicas (signing needs {})",
                bundle_id,
                live_eps.len(),
                self.node_addrs.len(),
                threshold
            ));
        }

        let participants: Vec<NodeId> = live_eps.keys().copied().collect();
        // IMPORTANT: Every participant in a synchronous peer-to-peer MPC ceremony MUST run on its
        // own dedicated OS thread (`std::thread::scope`), NEVER on Rayon's bounded CPU thread pool
        // (`par_iter` deadlocks whenever `participants.len() > rayon::current_num_threads()`, such
        // as 13-node ICA / 16-node Root CA on <=12-core hosts or under `RAYON_NUM_THREADS=1`).
        let outcomes: Vec<(NodeId, RpcOutcome<WirePublicBundle>)> = thread::scope(|s| {
            let handles: Vec<_> = participants
                .iter()
                .map(|&id| {
                    let addr = self.node_addrs[&id];
                    let parts = participants.clone();
                    let eps = live_eps.clone();
                    s.spawn(move || {
                        let req = P2pRpcRequest::ParticipateDealerlessPresig {
                            bundle_id,
                            participants: parts,
                            peer_endpoints: eps,
                        };
                        let outcome = match call_p2p_rpc_classified(
                            addr,
                            &self.coordinator_sk_bytes,
                            self.alloc_nonce(),
                            &req,
                        ) {
                            Err(RpcCallError::Local(e)) => RpcOutcome::LocalFailure(e),
                            Err(RpcCallError::Transport(_)) => {
                                self.note_reachability(id, false);
                                RpcOutcome::Unreachable
                            }
                            Err(RpcCallError::Protocol(e)) => RpcOutcome::Refused(e),
                            Ok(P2pRpcResponse::PresigBundlePublicReady(w)) => {
                                self.note_reachability(id, true);
                                RpcOutcome::Answered(w)
                            }
                            Ok(P2pRpcResponse::Error(e)) => RpcOutcome::Refused(e),
                            Ok(_) => RpcOutcome::InvalidResponse,
                        };
                        (id, outcome)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("dealerless presig RPC worker thread"))
                .collect()
        });

        let mut agreed_wire: Option<WirePublicBundle> = None;
        let mut holders = BTreeSet::new();
        let mut refused_errors: Vec<(NodeId, String)> = Vec::new();
        for (id, out) in outcomes {
            match out {
                RpcOutcome::Answered(w) => {
                    if let Some(ref first) = agreed_wire {
                        if first != &w {
                            return Err(format!(
                                "PRESIG_PROVISIONING_MISMATCH: replica #{id} reported divergent w1/commitments for bundle {bundle_id}"
                            ));
                        }
                    } else {
                        agreed_wire = Some(w);
                    }
                    holders.insert(id);
                }
                RpcOutcome::LocalFailure(e) => return Err(e),
                RpcOutcome::Unreachable => {
                    unreachable.push(id);
                }
                RpcOutcome::Refused(e) => {
                    refused_errors.push((id, e));
                }
                _ => {
                    unreachable.push(id);
                }
            }
        }
        if !refused_errors.is_empty() {
            let (id, e) = primary_presig_error(&refused_errors);
            return Err(format!(
                "PRESIG_PROVISIONING_FAILED: replica #{id} refused bundle {bundle_id}: {e}"
            ));
        }
        if holders.len() < threshold {
            return Err(format!(
                "PRESIG_PROVISIONING_FAILED: bundle {} completed on only {}/{} replicas (signing needs {})",
                bundle_id,
                holders.len(),
                self.node_addrs.len(),
                threshold
            ));
        }
        let pub_bundle = agreed_wire
            .ok_or("PRESIG_PROVISIONING_FAILED: no public bundle returned")?
            .try_into_native()?;
        Ok((pub_bundle, holders, unreachable))
    }

    /// Executes a zero-rejected-`z`-leakage online signing round across `signer_set` (`T02`, `T07`):
    /// 1. Preflights `PrepareOnlineSignSession` across `signer_set` so unreachable or `MissingBundle`
    ///    replicas are classified in `< 1 ms` without hanging peer sockets or leaking shares.
    /// 2. Dispatches `ParticipatePrivateOnlineSign`: replicas evaluate all norm/hint/envelope
    ///    predicates peer-to-peer inside bit-sliced MPC + `GF(2^128)` SPDZ MAC.
    ///    - Rejected slots transmit **0 `z` bytes** to the coordinator.
    ///    - Poisoned slots (`!env_ok`) return `COSE_Sign1` shares + pairwise mask openings +
    ///      Plonky3 `SignDisputeAir` ZK proofs, deterministically attributing `culprits`.
    ///    - Winning slot returns ONLY the single permitted slot's `COSE_Sign1` `masked_z` share +
    ///      `threshold` `WireSlotAcceptPermit`s, verified here and gated by `release_gate_accepts`.
    pub fn sign_threshold_tbs_private_mpc(
        &self,
        transcript: &PqKeyTranscript,
        pub_bundle: &PreSignatureBundlePublic,
        signer_set: &[NodeId],
        tbs_der: &[u8],
    ) -> Result<PrivateOnlineSignClusterOutcome, ReplicaRoundError> {
        self.sign_threshold_tbs_private_mpc_with_ctx(
            transcript,
            pub_bundle,
            signer_set,
            tbs_der,
            b"",
        )
    }

    pub fn sign_threshold_tbs_private_mpc_with_ctx(
        &self,
        transcript: &PqKeyTranscript,
        pub_bundle: &PreSignatureBundlePublic,
        signer_set: &[NodeId],
        tbs_der: &[u8],
        ctx: &[u8],
    ) -> Result<PrivateOnlineSignClusterOutcome, ReplicaRoundError> {
        if ctx.len() > 255 {
            return Err(ReplicaRoundError::fatal(
                "FIPS 204 context exceeds 255 bytes".into(),
            ));
        }
        let targets = self.round_targets(signer_set)?;
        let prep_outcomes: Vec<(NodeId, RpcOutcome<PeerMpcEndpoint>)> = targets
            .par_iter()
            .map(|&(expected_id, addr)| {
                let req = P2pRpcRequest::PrepareOnlineSignSession {
                    bundle_id: pub_bundle.bundle_id,
                    bundle_width: pub_bundle.bundle_width,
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
                    Ok(P2pRpcResponse::OnlineSignPrepared(ep)) => {
                        let pk_ok = self
                            .node_auth_pks
                            .get(&expected_id)
                            .is_some_and(|pk| *ep.auth_pk == *pk);
                        if ep.node_id == expected_id
                            && pk_ok
                            && validate_ml_kem_768_ek(&ep.kem_ek).is_ok()
                        {
                            RpcOutcome::Answered(ep)
                        } else {
                            RpcOutcome::BadAuthentication
                        }
                    }
                    Ok(P2pRpcResponse::Error(e)) if e.starts_with(MISSING_BUNDLE_ERR_PREFIX) => {
                        RpcOutcome::MissingBundle
                    }
                    Ok(P2pRpcResponse::Error(e)) => RpcOutcome::Refused(e),
                    Ok(_) => RpcOutcome::InvalidResponse,
                };
                (expected_id, outcome)
            })
            .collect();
        let prep_eps = self.settle_round(prep_outcomes)?;
        let peer_endpoints: BTreeMap<NodeId, PeerMpcEndpoint> =
            prep_eps.into_iter().map(|ep| (ep.node_id, ep)).collect();

        let wire_pub = WirePublicBundle::from(pub_bundle);
        enum RawNodeSignReply {
            Winner {
                winning_slot: usize,
                rejected_slots_zeroized: usize,
                share: WireSigShareBundle,
                permits: Vec<WireSlotAcceptPermit>,
            },
            AllRejected {
                evaluated_slots: usize,
            },
            Dispute {
                disputed_slot: usize,
                packet: WireReplicaSlotDisputePacket,
            },
        }

        let sign_outcomes: Vec<(NodeId, RpcOutcome<RawNodeSignReply>)> = thread::scope(|s| {
            let handles: Vec<_> = targets
                .into_iter()
                .map(|(expected_id, addr)| {
                    let wp = wire_pub.clone();
                    let sset = signer_set.to_vec();
                    let tbs_b = ByteBuf::from(tbs_der.to_vec());
                    let eps = peer_endpoints.clone();
                    let ctx_b = ByteBuf::from(ctx.to_vec());
                    s.spawn(move || {
                        let req = P2pRpcRequest::ParticipatePrivateOnlineSign {
                            pub_bundle: wp,
                            signer_set: sset,
                            tbs_der: tbs_b,
                            peer_endpoints: eps,
                            ctx: ctx_b,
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
                            Ok(P2pRpcResponse::PrivateSignWinner {
                                winning_slot,
                                rejected_slots_zeroized,
                                share,
                                permits,
                            }) => RpcOutcome::Answered(RawNodeSignReply::Winner {
                                winning_slot,
                                rejected_slots_zeroized,
                                share,
                                permits,
                            }),
                            Ok(P2pRpcResponse::PrivateSignAllRejected { evaluated_slots }) => {
                                RpcOutcome::Answered(RawNodeSignReply::AllRejected {
                                    evaluated_slots,
                                })
                            }
                            Ok(P2pRpcResponse::PrivateSignDispute {
                                disputed_slot,
                                packet,
                            }) => RpcOutcome::Answered(RawNodeSignReply::Dispute {
                                disputed_slot,
                                packet,
                            }),
                            Ok(P2pRpcResponse::Error(e))
                                if e.starts_with(MISSING_BUNDLE_ERR_PREFIX) =>
                            {
                                RpcOutcome::MissingBundle
                            }
                            Ok(P2pRpcResponse::Error(e)) => RpcOutcome::Refused(e),
                            Ok(_) => RpcOutcome::InvalidResponse,
                        };
                        (expected_id, outcome)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("private online sign RPC worker thread"))
                .collect()
        });

        let replies = self.settle_round(sign_outcomes)?;
        if replies
            .iter()
            .any(|r| matches!(r, RawNodeSignReply::Dispute { .. }))
        {
            let mut disputed_slot = 0usize;
            let mut packets = BTreeMap::new();
            let mut non_dispute_senders = Vec::new();
            for (&expected_id, r) in signer_set.iter().zip(replies.into_iter()) {
                if let RawNodeSignReply::Dispute {
                    disputed_slot: ds,
                    packet,
                } = r
                {
                    disputed_slot = ds;
                    packets.insert(packet.node_id, packet);
                } else {
                    non_dispute_senders.push(expected_id);
                }
            }
            let attribution = crate::bitsliced_mpc::identify_dispute_attribution(
                transcript,
                pub_bundle,
                signer_set,
                disputed_slot,
                tbs_der,
                ctx,
                &self.node_auth_pks,
                &packets,
            );
            let mut temporary_suspects = attribution.unverified_participants;
            for id in non_dispute_senders {
                if !temporary_suspects.contains(&id)
                    && !attribution.confirmed_culprits.contains(&id)
                {
                    temporary_suspects.push(id);
                }
            }
            if !temporary_suspects.is_empty() {
                self.mark_temporarily_suspected(&temporary_suspects);
            }
            return Ok(PrivateOnlineSignClusterOutcome::MaliciousShareDetected {
                disputed_slot,
                culprits: attribution.confirmed_culprits,
            });
        }

        if replies
            .iter()
            .all(|r| matches!(r, RawNodeSignReply::AllRejected { .. }))
        {
            let evaluated_slots = replies
                .iter()
                .find_map(|r| match r {
                    RawNodeSignReply::AllRejected { evaluated_slots } => Some(*evaluated_slots),
                    _ => None,
                })
                .unwrap_or(pub_bundle.bundle_width);
            return Ok(PrivateOnlineSignClusterOutcome::AllSlotsRejected { evaluated_slots });
        }

        let session_id = compute_peer_online_session_id(
            transcript,
            pub_bundle.bundle_id,
            signer_set,
            tbs_der,
            ctx,
        );
        let mut agreed_slot: Option<usize> = None;
        let mut rejected_zeroized = 0usize;
        let mut winner_shares = Vec::with_capacity(signer_set.len());

        for (&expected_id, reply) in signer_set.iter().zip(replies.into_iter()) {
            let RawNodeSignReply::Winner {
                winning_slot,
                rejected_slots_zeroized: rej_cnt,
                share,
                permits,
            } = reply
            else {
                return Err(ReplicaRoundError::fatal(
                    "inconsistent replica online sign outcomes across quorum".into(),
                ));
            };
            if let Some(s0) = agreed_slot {
                if s0 != winning_slot {
                    return Err(ReplicaRoundError::fatal(
                        "divergent winning_slot across online sign quorum".into(),
                    ));
                }
            } else {
                agreed_slot = Some(winning_slot);
                rejected_zeroized = rej_cnt;
            }
            if winning_slot >= pub_bundle.bundle_width || permits.len() != signer_set.len() {
                return Err(ReplicaRoundError::fatal(
                    "invalid winning_slot or quorum permit count".into(),
                ));
            }
            let expected_echo = permits[0].echo_digest;
            for (&pid, permit) in signer_set.iter().zip(permits.iter()) {
                let Some(pk_b) = self.node_auth_pks.get(&pid) else {
                    return Err(ReplicaRoundError::fatal(format!("missing PK for {pid}")));
                };
                if permit.signer_id != pid
                    || permit.bundle_id != pub_bundle.bundle_id
                    || permit.slot_idx != winning_slot as u32
                    || permit.echo_digest != expected_echo
                    || !permit.verify(&session_id, pk_b)
                {
                    return Err(ReplicaRoundError::fatal(format!(
                        "invalid WireSlotAcceptPermit from replica #{pid}"
                    )));
                }
            }
            let expected_w1_dig = slot_w1_digest(&pub_bundle.slots_w1_encoded[winning_slot]);
            if share.masked_z_shares.len() != 1
                || share.slots_w1_digest.len() != 1
                || *share.slots_w1_digest[0] != expected_w1_dig
            {
                return Err(ReplicaRoundError::fatal(format!(
                    "replica #{expected_id} winning share w1 digest mismatch"
                )));
            }
            let pk_bytes = &self.node_auth_pks[&expected_id];
            let mut native = share
                .verify_and_into_native(
                    expected_id,
                    pub_bundle.bundle_id,
                    signer_set,
                    tbs_der,
                    pk_bytes,
                )
                .map_err(ReplicaRoundError::fatal)?;
            winner_shares.push(SingleSlotSigShare {
                node_id: expected_id,
                bundle_id: pub_bundle.bundle_id,
                slot_idx: winning_slot,
                masked_z: native.masked_z_shares.pop().unwrap(),
            });
        }

        let win_slot = agreed_slot.unwrap();
        match evaluate_single_slot_shares(
            transcript,
            pub_bundle,
            signer_set,
            win_slot,
            &winner_shares,
            None,
            None,
            None,
            tbs_der,
            ctx,
        ) {
            Ok(Some(done)) => Ok(PrivateOnlineSignClusterOutcome::Signed {
                signature: done.signature,
                winning_slot: done.winning_slot,
                rejected_slots_zeroized: rejected_zeroized,
            }),
            Ok(None) => Err(ReplicaRoundError::fatal(
                "SECURITY_ABORT: quorum-permitted winning slot failed coordinator FIPS 204 check"
                    .into(),
            )),
            Err(ThresholdSignError::MaliciousShareDetected {
                disputed_slot,
                culprits,
            }) => Ok(PrivateOnlineSignClusterOutcome::MaliciousShareDetected {
                disputed_slot,
                culprits,
            }),
            Err(e) => Err(ReplicaRoundError::fatal(format!(
                "coordinator FIPS 204 release gate rejected winning slot: {e:?}"
            ))),
        }
    }
}
