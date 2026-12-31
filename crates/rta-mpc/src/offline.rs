//! V3 Dealerless Offline 16-Slot Pre-Signature MPC (`RTA-REFACTOR-TSS-V3` §4.1 & §5).
//!
//! Eliminates trusted nonce dealers, ring-Pedersen blinders, HVZK-leaking offline `w_0` filters,
//! deterministic actor RNG seeds, and cleartext `w` openings:
//! 1. **Exact 20-Bit FIPS 204 `ExpandMask` Uniform Sampling (`T03`, `T04`)**: `>= f + 1` active
//!    contributors sample exact 20-bit uniform $y \sim U[-(\Gamma_1 - 1), \Gamma_1]^L$ via isolated
//!    per-actor OS-CSPRNGs (`os_seeded_rng()`) with **0.0 bits of dealer bias** and **zero offline
//!    `w_0` pre-filtering** (preserving exact FIPS 204 HVZK boundary independence, `~19.6%`
//!    single-slot and `~97%` 16-slot bundle online acceptance).
//! 2. **Zero-`w_0`-Leakage `HighBits` & `GF(2^128)` SPDZ MAC Gate (`T05`, `T06`)**: `w = A * y` is
//!    masked by an exact uniform multi-dealer $\mathbb{Z}_Q$ pad $R_w \in [0, Q)$ before opening
//!    public $\Delta_w = (w - R_w) \bmod Q$ (`0.0` bits of `w_0` leaked), `w_1 = HighBits(w)` is
//!    extracted via Sklansky Boolean MPC, and `w_1` is opened exclusively through the cross-party
//!    hardware `GF(2^128)` SPDZ MAC commitment-and-open gate (`authenticate_and_open_bits_with_spdz_mac`).
//! 3. **Distributed Multi-Actor AEAD Pipeline (`run_aead_presig_bundle_ceremony`)**: Executes across
//!    independent signer threads over mutually authenticated `ML-KEM-768` + `ML-DSA-65` ->
//!    `ChaCha20-Poly1305` streams and emits a frozen RFC 8949 CBOR [`PreSigBundleManifestV3`].

use crate::aead_channel::{MpcPeerPrivateIdentity, MpcPeerPublicIdentity};
use crate::protocol_core::{
    OfflinePresigStateMachine, ProtocolAction, ProtocolOutput, SansIoParty, StepEffects, StepInput,
    WalFsyncReceipt,
};
use rand::RngExt;
use rta_core::dkg::PqKeyTranscript;
use rta_core::ring::os_seeded_rng;
use rta_core::shamir::NodeId;
use rta_core::stash::{
    PreSigBundleManifestV3, PreSignatureBundlePublic, ReplicaNonceBundleShare,
    PRESIG_BUNDLE_SLOTS_V3,
};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;
use std::sync::mpsc;
use std::time::Duration;

/// Computes a replica's 32-byte commitment root across all slots of one bundle.
pub fn compute_node_bundle_commit_root(
    key_slot: u8,
    exec_epoch: u64,
    bundle_id: u64,
    node_id: NodeId,
    slot_commitments: &[[u8; 32]],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"RTA-PRESIG-NODE-ROOT-V3|");
    h.update([key_slot]);
    h.update(exec_epoch.to_be_bytes());
    h.update(bundle_id.to_be_bytes());
    h.update(node_id.to_be_bytes());
    h.update((slot_commitments.len() as u32).to_be_bytes());
    for c in slot_commitments {
        h.update(c);
    }
    h.finalize().into()
}

/// Canonical digest signed by each offline ceremony participant to freeze [`PreSigBundleManifestV3`].
pub fn presig_manifest_v3_signing_digest(m: &PreSigBundleManifestV3) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"RTA-PRESIG-MANIFEST-FREEZE-V3|");
    h.update([m.key_slot]);
    h.update(m.exec_epoch.to_be_bytes());
    h.update(m.bundle_id.to_be_bytes());
    h.update((m.participants.len() as u32).to_be_bytes());
    for &id in &m.participants {
        h.update(id.to_be_bytes());
    }
    h.update((m.slot_w1_packed.len() as u32).to_be_bytes());
    for w1 in &m.slot_w1_packed {
        h.update((w1.len() as u32).to_be_bytes());
        h.update(w1.as_slice());
    }
    for root in &m.per_node_commit_roots {
        h.update(root.as_slice());
    }
    h.finalize().into()
}

// ============================================================================
// Multi-Actor 6-Round AEAD 16-Slot Pre-Signature Ceremony (`W2A.3`)
// ============================================================================

/// Result returned by each independent signer actor in [`run_aead_presig_bundle_ceremony`].
pub struct AeadParticipantBundleOut {
    pub node_id: NodeId,
    pub manifest: PreSigBundleManifestV3,
    pub public_bundle: PreSignatureBundlePublic,
    pub local_share: ReplicaNonceBundleShare,
    pub aead_rounds: u64,
}

/// Executes the distributed 16-slot AEAD pre-signature generation ceremony across
/// `participants.len()` (`>= 2f + 1`, e.g. `9` threads for `9-of-13`) independent actors
/// communicating exclusively over pairwise `ML-KEM-768` + `ML-DSA-65` -> `ChaCha20-Poly1305`
/// [`MpcAeadLink`](crate::aead_channel::MpcAeadLink) channels with fresh OS-CSPRNG identities (`T04`).
pub fn run_aead_presig_bundle_ceremony(
    chain_id: &str,
    exec_epoch: u64,
    bundle_id: u64,
    transcript: &PqKeyTranscript,
    participants: &[NodeId],
    simulated_wan_rtt: Duration,
) -> Result<Vec<AeadParticipantBundleOut>, String> {
    run_aead_presig_bundle_ceremony_with_identities(
        chain_id,
        exec_epoch,
        bundle_id,
        transcript,
        participants,
        None,
        simulated_wan_rtt,
    )
}

/// Distributed 16-slot AEAD pre-signature ceremony accepting pre-provisioned actor identities
/// (or generating fresh OS-CSPRNG identities per actor when `peer_identities` is `None`, `T04`).
///
/// Guarantees:
/// - **Exact 20-bit uniform `y` & zero offline `w_0` pre-filtering** (`T03`),
/// - **Isolated per-actor `os_seeded_rng()`** (`T04`),
/// - **Zero `w_0` / cleartext `w` opening** (`\Delta_w = (w - R_w) \bmod Q` + Boolean `HighBits`, `T05`),
/// - **Cross-party hardware `GF(2^128)` SPDZ MAC check** before trusting `w_1` (`T06`).
pub fn run_aead_presig_bundle_ceremony_with_identities(
    chain_id: &str,
    exec_epoch: u64,
    bundle_id: u64,
    transcript: &PqKeyTranscript,
    participants: &[NodeId],
    peer_identities: Option<BTreeMap<NodeId, MpcPeerPrivateIdentity>>,
    simulated_wan_rtt: Duration,
) -> Result<Vec<AeadParticipantBundleOut>, String> {
    let m = participants.len();
    let t = transcript.threshold;
    if t < 2 || m < t || participants[0] == 0 || participants.windows(2).any(|w| w[0] >= w[1]) {
        return Err("INVALID_AEAD_PRESIG_ROSTER".into());
    }
    let f = ((t - 1) / 2).max(1);
    if m < 2 * f + 1 {
        return Err("AEAD_OFFLINE_REQUIRES_2F_PLUS_1_PARTICIPANTS".into());
    }

    // Provision isolated per-actor private identities (`T04`: fresh OS-CSPRNG when not supplied).
    let mut privs = BTreeMap::new();
    let mut pubs = BTreeMap::new();
    match peer_identities {
        Some(mut provided) => {
            for &id in participants {
                let ident = provided
                    .remove(&id)
                    .ok_or_else(|| format!("MISSING_PEER_IDENTITY_FOR_NODE_{id}"))?;
                if ident.node_id != id {
                    return Err("MISMATCHED_PEER_IDENTITY_NODE_ID".into());
                }
                pubs.insert(id, ident.public_identity());
                privs.insert(id, ident);
            }
        }
        None => {
            let mut id_rng = os_seeded_rng();
            for &id in participants {
                let ident = MpcPeerPrivateIdentity::generate_random(id, &mut id_rng);
                pubs.insert(id, ident.public_identity());
                privs.insert(id, ident);
            }
        }
    }

    let mut inbox_txs = BTreeMap::new();
    let mut inbox_rxs = BTreeMap::new();
    for &b in participants {
        let (itx, irx) = mpsc::channel::<(NodeId, Vec<u8>)>();
        inbox_txs.insert(b, itx);
        inbox_rxs.insert(b, irx);
    }

    let pubs_shared: BTreeMap<NodeId, MpcPeerPublicIdentity> = pubs;
    let roster_vec = participants.to_vec();

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(m);
        for &my_id in participants {
            let local_ident = privs.remove(&my_id).unwrap();
            let pubs_map = pubs_shared.clone();
            let roster = roster_vec.clone();
            let peer_txs = inbox_txs.clone();
            let my_inbox_rx = inbox_rxs.remove(&my_id).unwrap();
            let tx_transcript = transcript.clone();

            handles.push(scope.spawn(move || -> Result<AeadParticipantBundleOut, String> {
                let _hw = rta_ct::hw::HardwareCtGuard::enter();
                rta_ct::wiped!(65536, {
                    let mut actor_rng = os_seeded_rng();
                    let mut next_entropy = || -> [u8; 32] {
                        let mut e = [0u8; 32];
                        actor_rng.fill(&mut e);
                        e
                    };
                    let mut sm = OfflinePresigStateMachine::new(
                        chain_id,
                        exec_epoch,
                        bundle_id,
                        PRESIG_BUNDLE_SLOTS_V3,
                        tx_transcript,
                        roster,
                        local_ident,
                        pubs_map,
                    )?;

                    let dispatch_effects =
                        |sm_ref: &mut OfflinePresigStateMachine,
                         eff: StepEffects|
                         -> Result<Option<AeadParticipantBundleOut>, String> {
                            let actions = if let Some(barrier) = eff.pre_send_wal_barrier().cloned()
                            {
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
                                        peer_txs[&to]
                                            .send((my_id, payload))
                                            .map_err(|_| "AEAD_OFFLINE_SEND_ERR".to_string())?;
                                        sent_any = true;
                                    }
                                    ProtocolAction::BroadcastSigned { payload, .. } => {
                                        for (&to, tx) in &peer_txs {
                                            if to != my_id {
                                                tx.send((my_id, payload.clone())).map_err(|_| {
                                                    "AEAD_OFFLINE_BCAST_ERR".to_string()
                                                })?;
                                                sent_any = true;
                                            }
                                        }
                                    }
                                    ProtocolAction::EmitDisputeEvidence(_) => {}
                                    ProtocolAction::Completed(ProtocolOutput::OfflineBundle(
                                        out,
                                    )) => {
                                        finished = Some(*out);
                                    }
                                    ProtocolAction::Completed(_) => {
                                        return Err("UNEXPECTED_OFFLINE_PROTOCOL_OUTPUT".into());
                                    }
                                }
                            }
                            if sent_any && !simulated_wan_rtt.is_zero() {
                                std::thread::sleep(simulated_wan_rtt);
                            }
                            Ok(finished)
                        };

                    let init_eff = sm.step(StepInput::start(next_entropy()))?;
                    if let Some(out) = dispatch_effects(&mut sm, init_eff)? {
                        return Ok(out);
                    }
                    loop {
                        let (from_peer, wire) = my_inbox_rx
                            .recv()
                            .map_err(|_| "AEAD_OFFLINE_RECV_ERR".to_string())?;
                        let eff =
                            sm.step(StepInput::inbound(from_peer, &wire, Some(next_entropy())))?;
                        if let Some(out) = dispatch_effects(&mut sm, eff)? {
                            return Ok(out);
                        }
                    }
                })
            }));
        }

        let mut results = Vec::with_capacity(m);
        for h in handles {
            results.push(h.join().map_err(|_| "AEAD_OFFLINE_ACTOR_PANICKED".to_string())??);
        }
        Ok(results)
    })
}
