//! V3 Online Private Rejection-Sampling MPC, Pre-Open MAC Gate & Fault-Isolated Dispute Mode
//! (`RTA-REFACTOR-TSS-V3` §4.2, §4.3 & §5.1).
//!
//! Key guarantees:
//! 1. **Zero Plaintext Rejected-`z` Leakage**: All four FIPS 204 rejection predicates
//!    (`||z||_∞ < γ_1 - β`, `||LowBits(w - c s_2)||_∞ < γ_2 - β` with `HighBits == w_1`,
//!    `||c t_0||_∞ < γ_2`, `weight(MakeHint) <= ω`) execute privately inside MPC, opening **ONLY
//!    a 1-bit `accept_slot` flag**. Rejected slots NEVER open `z` or `r_0`, immediately `Zeroize`,
//!    and trigger irreversible `ConsumeSlots` WAL tombstones.
//! 2. **Pre-Open MAC Sacrifice & Echo-Transcript Gate**: Before opening `accept_slot` or releasing
//!    the single winning slot's `z`, every participant verifies a hardware-accelerated `GF(2^128)`
//!    SPDZ MAC check (`gf2_128_mul`) and unanimous [`crate::aead_channel::EchoTranscriptHasher`]
//!    `ML-DSA-65` permits,
//!    and syncs its durable `OpenWinner` WAL barrier.
//! 3. **Silent-Peer Liveness Isolation (`ExcludeSilent`) vs On-Demand Dispute (`Equivocation` /
//!    `InvalidShare`)**: Unresponsive/partitioned peers trigger `ExcludeSilent` (**0 false
//!    slashing**, automatic retry on an alternate live `t`-subset), whereas active equivocation or
//!    poisoned shares freeze the round with **0 secret leakage** and emit verifiable on-chain
//!    slashing evidence.

use crate::aead_channel::{
    verify_broadcast_equivocation_evidence, MpcPeerPrivateIdentity, MpcPeerPublicIdentity,
    SignedDisputeBroadcastFrame,
};
use crate::protocol_core::{
    OnlineSignStateMachine, ProtocolAction, ProtocolOutput, SansIoOnlineFaultConfig, SansIoParty,
    StepEffects, StepInput, WalBarrierKind, WalFsyncReceipt,
};
use crate::MpcMetrics;
use rand::RngExt;
use rta_core::bitsliced_mpc::WireReplicaSlotDisputePacket;
use rta_core::dkg::{PqKeyTranscript, ReplicaState};
use rta_core::ring::{os_seeded_rng, PK_BYTES};
use rta_core::shamir::{validate_signer_set, NodeId};
use rta_core::signer::CombinedThresholdSignature;
use rta_core::stash::{PreSignatureBundlePublic, ReplicaNonceBundleShare};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{mpsc, Arc};
use std::time::Duration;

/// Audit telemetry proving zero plaintext rejected-slot exposure during private MPC signing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MpcPrivateRejectionReport {
    /// Number of candidate slots evaluated and privately rejected without ever opening `z_sum`.
    pub rejected_slots_zeroized: usize,
    /// Number of candidate slots whose `z_sum` was opened in plaintext (`0` on failure, `1` on success).
    pub opened_z_slots: usize,
    pub winning_slot: Option<usize>,
    pub metrics: MpcMetrics,
}

/// On-chain slashable evidence produced by On-Demand Dispute Mode (`RTA-REFACTOR-TSS-V3` §4.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ThresholdDisputeEvidence {
    /// Two valid `ML-DSA-65`-signed frames from `culprit` for the exact same `(session_id, round)`
    /// with distinct `payload_sha3` digests (`slash_l2_signer`).
    Equivocation {
        culprit: NodeId,
        frame_a: SignedDisputeBroadcastFrame,
        frame_b: SignedDisputeBroadcastFrame,
    },
    /// Active share poisoning detected by Pre-Open MAC / carry-envelope gate and attributed via
    /// zero-`z`-leakage Plonky3 `ZkSignDisputeProofV4` proofs against anchored `Poseidon2KoalaBear`
    /// commitments without opening `masked_z`, `v_pub`, or any secret share (`TS-02`, `TS-06`).
    InvalidShare {
        culprit: NodeId,
        bundle_id: u64,
        slot_idx: u32,
        expected_poseidon_commitment: [u8; 32],
        observed_share_digest: [u8; 32],
        dispute_packets: BTreeMap<NodeId, WireReplicaSlotDisputePacket>,
    },
}

impl ThresholdDisputeEvidence {
    pub fn culprit_node_id(&self) -> NodeId {
        match self {
            Self::Equivocation { culprit, .. } | Self::InvalidShare { culprit, .. } => *culprit,
        }
    }
}

/// Outcome of a single V3 online threshold signing attempt (`RTA-REFACTOR-TSS-V3` §4.3).
#[derive(Clone, Debug)]
pub enum SignAttemptOutcome {
    /// Verified standard FIPS 204 `ML-DSA-65` signature (`3,309 B`) + zero-leakage telemetry.
    Signed(CombinedThresholdSignature, MpcPrivateRejectionReport),
    /// All candidate slots in this bundle were honestly rejected (`0` `z` opened; retry fresh bundle).
    AllSlotsRejected {
        bundle_id: u64,
        evaluated_slots: usize,
    },
    /// Non-slashable liveness timeout: `silent_nodes` failed to respond before deadline (`0` false
    /// slashing; exclude `silent_nodes` on `attempt + 1` with a fresh bundle & alternate `t`-subset).
    ExcludeSilent { silent_nodes: BTreeSet<NodeId> },
    /// Active Byzantine attack caught with **0 secret/rejected-`z` leakage** and deterministic
    /// slashable evidence.
    Dispute(ThresholdDisputeEvidence),
}

/// WAL lifecycle events recorded by each isolated signer actor (`RTA-REFACTOR-TSS-V3` §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnlineWalEvent {
    ReserveBundle { bundle_id: u64 },
    ConsumeRejectedSlot { bundle_id: u64, slot_idx: u8 },
    OpenWinnerSlot {
        bundle_id: u64,
        slot_idx: u8,
        echo_digest: [u8; 32],
    },
}

// ============================================================================
// Multi-Actor Fast Bit-Sliced AEAD Online Signing + Fault Isolation (`W2A.4`)
// ============================================================================

/// Injected Byzantine / network fault hooks for deterministic unit & chaos testing of `W2A.4`.
#[derive(Clone, Debug, Default)]
pub struct OnlineFaultInjection {
    /// Peers that drop offline / remain silent during the attempt (`ExcludeSilent`, 0 slashing!).
    pub silent_nodes: BTreeSet<NodeId>,
    /// Peers that equivocate on broadcast frames (sending altered signed payloads to a peer).
    pub equivocating_nodes: BTreeSet<NodeId>,
    /// Peers that add a malicious perturbation `delta != 0` to their secret share `z^{(i)}`.
    pub share_poisoning_nodes: BTreeSet<NodeId>,
    /// Peers that corrupt ONLY their local `GF(2^128)` SPDZ MAC tag share while keeping all
    /// Shamir bit openings and norm envelopes honest (`T06` negative gate test).
    pub corrupt_mac_tag_nodes: BTreeSet<NodeId>,
    /// Core MPC parties that consistently flip a gate output wire across all `AND` / Pre-Open
    /// phases (`TS-01` negative gate test: caught by Pre-Open `BGIN19` `dZK` with `0` bits opened).
    pub corrupt_gate_output_nodes: BTreeSet<NodeId>,
}

/// Runs ONE online threshold signing attempt across `signer_set` (`|M| = t = 2f + 1`) independent
/// actor threads over `ML-KEM-768` + `ML-DSA-65` -> `ChaCha20-Poly1305` `MpcAeadLink` streams
/// with fresh OS-CSPRNG actor identities (`T04`).
#[allow(clippy::too_many_arguments)]
pub fn run_aead_online_sign_attempt(
    chain_id: &str,
    exec_epoch: u64,
    attempt_no: u8,
    transcript: &PqKeyTranscript,
    replicas: &BTreeMap<NodeId, ReplicaState>,
    pub_bundle: &PreSignatureBundlePublic,
    nonce_shares: &BTreeMap<NodeId, ReplicaNonceBundleShare>,
    signer_set: &[NodeId],
    msg: &[u8],
    ctx: &[u8],
    faults: &OnlineFaultInjection,
    recv_timeout: Duration,
    simulated_wan_rtt: Duration,
) -> Result<(SignAttemptOutcome, BTreeMap<NodeId, Vec<OnlineWalEvent>>), String> {
    run_aead_online_sign_attempt_with_identities(
        chain_id,
        exec_epoch,
        attempt_no,
        transcript,
        replicas,
        pub_bundle,
        nonce_shares,
        signer_set,
        None,
        msg,
        ctx,
        faults,
        recv_timeout,
        simulated_wan_rtt,
    )
}

/// Runs ONE online threshold signing attempt across `signer_set` (`|M| = t = 2f + 1`) independent
/// actor threads over `ML-KEM-768` + `ML-DSA-65` -> `ChaCha20-Poly1305` `MpcAeadLink` streams:
/// - Isolated per-actor `os_seeded_rng()` & multi-dealer secret-shared `GF(2^8)` masking (`T04`, `T05`),
/// - Cross-party hardware `GF(2^128)` SPDZ MAC commitment-and-open gate (`authenticate_and_open_bits_with_spdz_mac`)
///   + `EchoTranscriptHasher` quorum permit verification strictly BEFORE `OpenWinner` (`T06`),
/// - Wire-captured `SignedDisputeBroadcastFrame` equivocation evidence & zero-knowledge Plonky3
///   `SignDisputeAir` share-poisoning attribution without inspecting private `replicas` (`T07`),
/// - Durable WAL barriers (`ReserveBundle` -> `ConsumeRejectedSlot` -> `OpenWinnerSlot`, `T08`).
#[allow(clippy::too_many_arguments)]
pub fn run_aead_online_sign_attempt_with_identities(
    chain_id: &str,
    exec_epoch: u64,
    attempt_no: u8,
    transcript: &PqKeyTranscript,
    replicas: &BTreeMap<NodeId, ReplicaState>,
    pub_bundle: &PreSignatureBundlePublic,
    nonce_shares: &BTreeMap<NodeId, ReplicaNonceBundleShare>,
    signer_set: &[NodeId],
    peer_identities: Option<BTreeMap<NodeId, MpcPeerPrivateIdentity>>,
    msg: &[u8],
    ctx: &[u8],
    faults: &OnlineFaultInjection,
    recv_timeout: Duration,
    simulated_wan_rtt: Duration,
) -> Result<(SignAttemptOutcome, BTreeMap<NodeId, Vec<OnlineWalEvent>>), String> {
    validate_signer_set(signer_set, transcript.threshold)?;
    if signer_set.windows(2).any(|w| w[0] >= w[1]) {
        return Err("ONLINE_SIGNER_SET_NOT_SORTED".into());
    }
    if pub_bundle.bundle_width == 0 || pub_bundle.bundle_width > rta_zk::threshold::SLOTS {
        return Err(format!(
            "INVALID_ONLINE_BUNDLE_WIDTH: {} outside 1..={}",
            pub_bundle.bundle_width,
            rta_zk::threshold::SLOTS
        ));
    }
    let t = signer_set.len();
    let f = ((t - 1) / 2).max(1);
    if t < 2 * f + 1 {
        return Err("ONLINE_ACTIVE_MPC_REQUIRES_2F_PLUS_1_SIGNERS".into());
    }

    // Build per-actor identity keys (`T04`: fresh OS-CSPRNG when `peer_identities` is `None`;
    // `T07`: ZERO `privs_for_dispute` copy kept outside the actors!).
    let mut privs: BTreeMap<NodeId, Arc<MpcPeerPrivateIdentity>> = BTreeMap::new();
    let mut pubs: BTreeMap<NodeId, MpcPeerPublicIdentity> = BTreeMap::new();
    let mut roster_pks: BTreeMap<NodeId, [u8; PK_BYTES]> = BTreeMap::new();
    match peer_identities {
        Some(mut provided) => {
            for &id in signer_set {
                let ident = provided
                    .remove(&id)
                    .ok_or_else(|| format!("MISSING_ONLINE_PEER_IDENTITY_FOR_NODE_{id}"))?;
                if ident.node_id != id {
                    return Err("MISMATCHED_ONLINE_PEER_IDENTITY_NODE_ID".into());
                }
                roster_pks.insert(id, ident.auth_pk);
                pubs.insert(id, ident.public_identity());
                privs.insert(id, Arc::new(ident));
            }
        }
        None => {
            let mut id_rng = os_seeded_rng();
            for &id in signer_set {
                let ident = MpcPeerPrivateIdentity::generate_random(id, &mut id_rng);
                roster_pks.insert(id, ident.auth_pk);
                pubs.insert(id, ident.public_identity());
                privs.insert(id, Arc::new(ident));
            }
        }
    }

    let mut inbox_txs = BTreeMap::new();
    let mut inbox_rxs = BTreeMap::new();
    for &b in signer_set {
        let (itx, irx) = mpsc::channel::<(NodeId, Vec<u8>)>();
        inbox_txs.insert(b, itx);
        inbox_rxs.insert(b, irx);
    }

    enum ActorResult {
        Completed {
            outcome: SignAttemptOutcome,
            wire_signed_frames: Vec<SignedDisputeBroadcastFrame>,
            wal: Vec<OnlineWalEvent>,
        },
        SilentTimeout(BTreeSet<NodeId>, Vec<OnlineWalEvent>),
        Aborted {
            err: String,
            wire_signed_frames: Vec<SignedDisputeBroadcastFrame>,
            wal: Vec<OnlineWalEvent>,
        },
    }

    let actor_results: Vec<(NodeId, ActorResult)> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(t);
        for &my_id in signer_set {
            let local_ident = privs.remove(&my_id).unwrap();
            let my_rep = replicas[&my_id].clone();
            let my_nonce = nonce_shares[&my_id].clone();
            let pubs_map = pubs.clone();
            let peer_txs = inbox_txs.clone();
            let my_inbox_rx = inbox_rxs.remove(&my_id).unwrap();
            let is_silent = faults.silent_nodes.contains(&my_id);
            let fault_cfg = SansIoOnlineFaultConfig {
                poison_slot0_delta: faults.share_poisoning_nodes.contains(&my_id).then_some(4096),
                corrupt_mac_tag: faults.corrupt_mac_tag_nodes.contains(&my_id),
                equivocate_to_highest_peer: faults.equivocating_nodes.contains(&my_id),
                force_accept_bit_override: None,
                corrupt_gate_output: faults.corrupt_gate_output_nodes.contains(&my_id),
            };
            let tx_transcript = transcript.clone();
            let tx_bundle = pub_bundle.clone();
            let tx_signers = signer_set.to_vec();
            let tx_msg = msg.to_vec();
            let tx_ctx = ctx.to_vec();

            handles.push(scope.spawn(move || -> Result<(NodeId, ActorResult), String> {
                let _hw = rta_ct::hw::HardwareCtGuard::enter();
                rta_ct::wiped!(65536, {
                    let mut wal = Vec::new();
                    if is_silent {
                        return Ok((
                            my_id,
                            ActorResult::SilentTimeout(BTreeSet::from([my_id]), wal),
                        ));
                    }

                    let mut actor_rng = os_seeded_rng();
                    let mut next_entropy = || -> [u8; 32] {
                        let mut e = [0u8; 32];
                        actor_rng.fill(&mut e);
                        e
                    };

                    let mut sm = OnlineSignStateMachine::with_faults_and_wal(
                        chain_id,
                        exec_epoch,
                        attempt_no,
                        tx_transcript,
                        my_rep,
                        tx_bundle,
                        my_nonce,
                        tx_signers,
                        local_ident,
                        pubs_map,
                        tx_msg,
                        tx_ctx,
                        fault_cfg,
                        BTreeSet::new(),
                    )?;
                    let mut flushed_rejected_count = 0usize;

                    let mut dispatch_effects =
                        |sm_ref: &mut OnlineSignStateMachine,
                         eff: StepEffects,
                         wal_log: &mut Vec<OnlineWalEvent>|
                         -> Result<Option<SignAttemptOutcome>, String> {
                            let actions = if let Some(barrier) = eff.pre_send_wal_barrier().cloned()
                            {
                                let rej = sm_ref.rejected_slots_consumed();
                                while flushed_rejected_count < rej.len() {
                                    wal_log.push(OnlineWalEvent::ConsumeRejectedSlot {
                                        bundle_id: pub_bundle.bundle_id,
                                        slot_idx: rej[flushed_rejected_count],
                                    });
                                    flushed_rejected_count += 1;
                                }
                                match &barrier {
                                    WalBarrierKind::ReservePresigBundle { bundle_id, .. } => {
                                        wal_log.push(OnlineWalEvent::ReserveBundle {
                                            bundle_id: *bundle_id,
                                        });
                                    }
                                    WalBarrierKind::OpenWinnerSlot {
                                        bundle_id,
                                        slot_idx,
                                        echo_digest,
                                    } => {
                                        wal_log.push(OnlineWalEvent::OpenWinnerSlot {
                                            bundle_id: *bundle_id,
                                            slot_idx: *slot_idx,
                                            echo_digest: *echo_digest,
                                        });
                                    }
                                    WalBarrierKind::ConsumeRejectedSlot { .. } => {}
                                    _ => {}
                                }
                                let rec = WalFsyncReceipt::attest_durable(&barrier);
                                sm_ref.notify_wal_persisted(&barrier);
                                eff.release_after_wal_fsync(rec)?
                            } else {
                                eff.release_immediate()?
                            };

                            let mut sent_any = false;
                            let mut finished = None;
                            for act in actions {
                                match act {
                                    ProtocolAction::PersistWalBarrier(_) => {}
                                    ProtocolAction::SendDirect { to, payload, .. } => {
                                        let _ = peer_txs[&to].send((my_id, payload));
                                        sent_any = true;
                                    }
                                    ProtocolAction::BroadcastSigned { payload, .. } => {
                                        for (&to, tx) in &peer_txs {
                                            if to != my_id {
                                                let _ = tx.send((my_id, payload.clone()));
                                                sent_any = true;
                                            }
                                        }
                                    }
                                    ProtocolAction::EmitDisputeEvidence(_) => {}
                                    ProtocolAction::Completed(ProtocolOutput::OnlineSign(
                                        outcome,
                                    )) => {
                                        let rej = sm_ref.rejected_slots_consumed();
                                        while flushed_rejected_count < rej.len() {
                                            wal_log.push(OnlineWalEvent::ConsumeRejectedSlot {
                                                bundle_id: pub_bundle.bundle_id,
                                                slot_idx: rej[flushed_rejected_count],
                                            });
                                            flushed_rejected_count += 1;
                                        }
                                        finished = Some(outcome);
                                    }
                                    ProtocolAction::Completed(_) => {
                                        return Err("UNEXPECTED_ONLINE_PROTOCOL_OUTPUT".into());
                                    }
                                }
                            }
                            if sent_any && !simulated_wan_rtt.is_zero() {
                                std::thread::sleep(simulated_wan_rtt);
                            }
                            Ok(finished)
                        };

                    let init_eff = match sm.step(StepInput::start(next_entropy())) {
                        Ok(e) => e,
                        Err(err) => {
                            return Ok((
                                my_id,
                                ActorResult::Aborted {
                                    err,
                                    wire_signed_frames: sm.wire_signed_history(),
                                    wal,
                                },
                            ));
                        }
                    };
                    if let Some(outcome) = dispatch_effects(&mut sm, init_eff, &mut wal)? {
                        return Ok((
                            my_id,
                            ActorResult::Completed {
                                outcome,
                                wire_signed_frames: sm.wire_signed_history(),
                                wal,
                            },
                        ));
                    }

                    loop {
                        let (from_peer, wire) = match my_inbox_rx.recv_timeout(recv_timeout) {
                            Ok(pkt) => pkt,
                            Err(_) => {
                                let missing = sm.missing_peers_in_current_round();
                                return Ok((my_id, ActorResult::SilentTimeout(missing, wal)));
                            }
                        };
                        let eff = match sm.step(StepInput::inbound(
                            from_peer,
                            &wire,
                            Some(next_entropy()),
                        )) {
                            Ok(e) => e,
                            Err(err) => {
                                return Ok((
                                    my_id,
                                    ActorResult::Aborted {
                                        err,
                                        wire_signed_frames: sm.wire_signed_history(),
                                        wal,
                                    },
                                ));
                            }
                        };
                        if let Some(outcome) = dispatch_effects(&mut sm, eff, &mut wal)? {
                            return Ok((
                                my_id,
                                ActorResult::Completed {
                                    outcome,
                                    wire_signed_frames: sm.wire_signed_history(),
                                    wal,
                                },
                            ));
                        }
                    }
                })
            }));
        }

        let mut out = Vec::with_capacity(t);
        for h in handles {
            out.push(h.join().map_err(|_| "AEAD_ONLINE_ACTOR_PANICKED".to_string())??);
        }
        Ok::<_, String>(out)
    })?;

    let mut wal_by_node = BTreeMap::new();
    let mut signed_out = None;
    let mut all_rejected_count = None;
    let mut dispute_out: Option<ThresholdDisputeEvidence> = None;
    let mut silent_union = BTreeSet::new();
    let mut wire_frames_pool: Vec<SignedDisputeBroadcastFrame> = Vec::new();
    let mut first_pre_open_abort: Option<String> = None;

    for (id, res) in actor_results {
        match res {
            ActorResult::Completed {
                outcome,
                wire_signed_frames,
                wal,
            } => {
                wal_by_node.insert(id, wal);
                wire_frames_pool.extend(wire_signed_frames);
                match outcome {
                    SignAttemptOutcome::Signed(sig, rep) => {
                        signed_out = Some((sig, rep));
                    }
                    SignAttemptOutcome::AllSlotsRejected {
                        evaluated_slots, ..
                    } => {
                        all_rejected_count = Some(evaluated_slots);
                    }
                    SignAttemptOutcome::ExcludeSilent { silent_nodes } => {
                        silent_union.extend(silent_nodes);
                    }
                    SignAttemptOutcome::Dispute(ev) => {
                        if dispute_out.is_none() {
                            dispute_out = Some(ev);
                        }
                    }
                }
            }
            ActorResult::SilentTimeout(s, wal) => {
                wal_by_node.insert(id, wal);
                silent_union.extend(s);
            }
            ActorResult::Aborted {
                err,
                wire_signed_frames,
                wal,
            } => {
                wal_by_node.insert(id, wal);
                wire_frames_pool.extend(wire_signed_frames);
                if first_pre_open_abort.is_none() {
                    first_pre_open_abort = Some(err);
                }
            }
        }
    }

    if let Some(ev) = dispute_out {
        return Ok((SignAttemptOutcome::Dispute(ev), wal_by_node));
    }

    // Scan wire-captured `SignedDisputeBroadcastFrame`s for dual-frame equivocation (`T07`)
    // whenever any actor aborted early before reaching the EchoPermit exchange:
    for i in 0..wire_frames_pool.len() {
        for j in (i + 1)..wire_frames_pool.len() {
            let fa = &wire_frames_pool[i];
            let fb = &wire_frames_pool[j];
            if let Some(verified_culprit) =
                verify_broadcast_equivocation_evidence(fa, fb, &roster_pks)
            {
                return Ok((
                    SignAttemptOutcome::Dispute(ThresholdDisputeEvidence::Equivocation {
                        culprit: verified_culprit,
                        frame_a: fa.clone(),
                        frame_b: fb.clone(),
                    }),
                    wal_by_node,
                ));
            }
        }
    }

    if let Some(err) = first_pre_open_abort {
        return Err(err);
    }

    if !silent_union.is_empty() {
        return Ok((
            SignAttemptOutcome::ExcludeSilent {
                silent_nodes: silent_union,
            },
            wal_by_node,
        ));
    }

    if let Some((sig, rep)) = signed_out {
        return Ok((SignAttemptOutcome::Signed(sig, rep), wal_by_node));
    }

    Ok((
        SignAttemptOutcome::AllSlotsRejected {
            bundle_id: pub_bundle.bundle_id,
            evaluated_slots: all_rejected_count.unwrap_or(pub_bundle.bundle_width),
        },
        wal_by_node,
    ))
}

/// High-level fault-isolating coordinator wrapper enforcing single-use `bundle_id` WAL tracking
/// across attempts (`T08`).
#[allow(clippy::too_many_arguments)]
pub fn run_aead_online_sign_with_fault_isolation(
    chain_id: &str,
    exec_epoch: u64,
    transcript: &PqKeyTranscript,
    replicas: &BTreeMap<NodeId, ReplicaState>,
    bundles: &[(
        PreSignatureBundlePublic,
        BTreeMap<NodeId, ReplicaNonceBundleShare>,
    )],
    all_committee_ids: &[NodeId],
    msg: &[u8],
    ctx: &[u8],
    faults: &OnlineFaultInjection,
    recv_timeout: Duration,
    simulated_wan_rtt: Duration,
) -> Result<(SignAttemptOutcome, BTreeSet<NodeId>), String> {
    let mut consumed_bundles_wal: BTreeMap<NodeId, BTreeSet<u64>> = BTreeMap::new();
    run_aead_online_sign_with_fault_isolation_and_wal(
        chain_id,
        exec_epoch,
        transcript,
        replicas,
        bundles,
        all_committee_ids,
        msg,
        ctx,
        faults,
        recv_timeout,
        simulated_wan_rtt,
        &mut consumed_bundles_wal,
    )
}

/// Fault-isolating coordinator wrapper with persistent per-signer consumed-bundle WAL state (`T08`):
/// - Rejects any duplicate or previously reserved `bundle_id` for any active signer with
///   `DUPLICATE_BUNDLE_ID_REJECTED_BY_SIGNER_WAL`,
/// - Isolates silent nodes (`ExcludeSilent`, **0 slashing**) and retries on a fresh bundle with
///   `t` remaining live signers.
#[allow(clippy::too_many_arguments)]
pub fn run_aead_online_sign_with_fault_isolation_and_wal(
    chain_id: &str,
    exec_epoch: u64,
    transcript: &PqKeyTranscript,
    replicas: &BTreeMap<NodeId, ReplicaState>,
    bundles: &[(
        PreSignatureBundlePublic,
        BTreeMap<NodeId, ReplicaNonceBundleShare>,
    )],
    all_committee_ids: &[NodeId],
    msg: &[u8],
    ctx: &[u8],
    faults: &OnlineFaultInjection,
    recv_timeout: Duration,
    simulated_wan_rtt: Duration,
    consumed_bundles_wal: &mut BTreeMap<NodeId, BTreeSet<u64>>,
) -> Result<(SignAttemptOutcome, BTreeSet<NodeId>), String> {
    let mut excluded_silent: BTreeSet<NodeId> = BTreeSet::new();
    for (attempt_idx, (pub_b, nonces)) in bundles.iter().enumerate() {
        let active_set: Vec<NodeId> = all_committee_ids
            .iter()
            .copied()
            .filter(|id| !excluded_silent.contains(id) && nonces.contains_key(id))
            .take(transcript.threshold)
            .collect();
        if active_set.len() < transcript.threshold {
            return Err("INSUFFICIENT_LIVE_SIGNERS_FOR_QUORUM".into());
        }
        for &id in &active_set {
            if consumed_bundles_wal
                .get(&id)
                .is_some_and(|s| s.contains(&pub_b.bundle_id))
            {
                return Err(format!(
                    "DUPLICATE_BUNDLE_ID_REJECTED_BY_SIGNER_WAL: node {} already reserved bundle {}",
                    id, pub_b.bundle_id
                ));
            }
        }
        let (outcome, wal) = run_aead_online_sign_attempt(
            chain_id,
            exec_epoch,
            attempt_idx as u8,
            transcript,
            replicas,
            pub_b,
            nonces,
            &active_set,
            msg,
            ctx,
            faults,
            recv_timeout,
            simulated_wan_rtt,
        )?;
        for (id, events) in &wal {
            for ev in events {
                if let OnlineWalEvent::ReserveBundle { bundle_id } = ev {
                    consumed_bundles_wal
                        .entry(*id)
                        .or_default()
                        .insert(*bundle_id);
                }
            }
        }
        match outcome {
            SignAttemptOutcome::ExcludeSilent { silent_nodes } => {
                excluded_silent.extend(silent_nodes);
                continue;
            }
            SignAttemptOutcome::AllSlotsRejected { .. } => continue,
            final_outcome @ (SignAttemptOutcome::Signed(..) | SignAttemptOutcome::Dispute(..)) => {
                return Ok((final_outcome, excluded_silent));
            }
        }
    }
    Err("ONLINE_SIGN_BUNDLES_EXHAUSTED".into())
}
