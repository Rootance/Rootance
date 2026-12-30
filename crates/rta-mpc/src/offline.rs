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

use crate::aead_bitsliced_circuit::{AeadActorMpcEngine, PackedShareBits};
use crate::aead_channel::{
    finalize_handshake_half, initiate_handshake_half, AeadRoundFrame, MpcAeadHandshakeMsg,
    MpcPeerPrivateIdentity, MpcPeerPublicIdentity,
};
use rta_core::dkg::PqKeyTranscript;
use rta_core::ring::{mat_vec_mul, mod_q, os_seeded_rng, w1_decode, w1_encode, Poly, K, L, Q};
use rta_core::shamir::NodeId;
use rta_core::stash::{
    compute_slot_nonce_poseidon_commitment, PreSigBundleManifestV3, PreSignatureBundlePublic,
    ReplicaNonceBundleShare, PRESIG_BUNDLE_SLOTS_V3,
};
use rand::RngExt;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;
use std::sync::mpsc;
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

const MANIFEST_ATTEST_CTX: &[u8] = b"rta-presig-manifest-v3";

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

    let mut session_id = [0u8; 32];
    {
        let mut h = Sha3_256::new();
        h.update(b"RTA-AEAD-OFFLINE-SESSION-V3|");
        h.update(chain_id.as_bytes());
        h.update(exec_epoch.to_be_bytes());
        h.update(bundle_id.to_be_bytes());
        session_id.copy_from_slice(&h.finalize());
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

    let mut hs_txs = BTreeMap::new();
    let mut hs_rxs = BTreeMap::new();
    let mut inbox_txs = BTreeMap::new();
    let mut inbox_rxs = BTreeMap::new();
    for &b in participants {
        let (itx, irx) = mpsc::channel::<AeadRoundFrame>();
        inbox_txs.insert(b, itx);
        inbox_rxs.insert(b, irx);
    }
    for &a in participants {
        for &b in participants {
            if a == b {
                continue;
            }
            let (htx, hrx) = mpsc::channel::<MpcAeadHandshakeMsg>();
            hs_txs.insert((a, b), htx);
            hs_rxs.insert((a, b), hrx);
        }
    }

    let pubs_shared: BTreeMap<NodeId, MpcPeerPublicIdentity> = pubs;
    let roster_vec = participants.to_vec();

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(m);
        for (my_idx, &my_id) in participants.iter().enumerate() {
            let local_ident = privs.remove(&my_id).unwrap();
            let pubs_map = &pubs_shared;
            let roster = &roster_vec;
            let mut my_hs_tx = BTreeMap::new();
            let mut my_hs_rx = BTreeMap::new();
            let my_ftx: Vec<Option<mpsc::Sender<AeadRoundFrame>>> = participants
                .iter()
                .map(|&peer| {
                    if peer == my_id {
                        None
                    } else {
                        Some(inbox_txs[&peer].clone())
                    }
                })
                .collect();
            let my_inbox_rx = inbox_rxs.remove(&my_id).unwrap();
            for &peer in participants {
                if peer == my_id {
                    continue;
                }
                my_hs_tx.insert(peer, hs_txs.remove(&(my_id, peer)).unwrap());
                my_hs_rx.insert(peer, hs_rxs.remove(&(peer, my_id)).unwrap());
            }

            handles.push(scope.spawn(move || -> Result<AeadParticipantBundleOut, String> {
                let _hw = rta_ct::hw::HardwareCtGuard::enter();
                rta_ct::wiped!(65536, {
                let mut aead_rounds = 0u64;
                let sleep_rtt = |rounds: &mut u64| {
                    *rounds += 1;
                    if !simulated_wan_rtt.is_zero() {
                        std::thread::sleep(simulated_wan_rtt);
                    }
                };

                // --- Round 1: 1-RTT Mutual `ML-KEM-768` + `ML-DSA-65` Handshake ---
                let mut pendings = BTreeMap::new();
                for &peer in roster {
                    if peer == my_id {
                        continue;
                    }
                    let (msg, pend) = initiate_handshake_half(
                        chain_id,
                        exec_epoch,
                        session_id,
                        &local_ident,
                        &pubs_map[&peer],
                    )?;
                    my_hs_tx[&peer].send(msg).map_err(|_| "HS_SEND_ERR")?;
                    pendings.insert(peer, pend);
                }
                sleep_rtt(&mut aead_rounds);
                let mut links: Vec<Option<crate::aead_channel::MpcAeadLink>> =
                    Vec::with_capacity(m);
                for &peer in roster {
                    if peer == my_id {
                        links.push(None);
                        continue;
                    }
                    let incoming = my_hs_rx[&peer].recv().map_err(|_| "HS_RECV_ERR")?;
                    let link = finalize_handshake_half(
                        pendings.remove(&peer).unwrap(),
                        &local_ident,
                        &pubs_map[&peer],
                        &incoming,
                    )?;
                    links.push(Some(link));
                }

                let mut seq_round_no = 0u64;
                let mut early_frames: Vec<AeadRoundFrame> = Vec::new();
                // Pre-reserve exact 128-way bit-sliced Replicated-PRSS Beaver capacity (`~22.0M`
                // gates for 9-of-13 via `8191*H` Mersenne fold + Parallel 3-way Sklansky) so
                // the 16-slot HighBits circuit executes with 0 mid-circuit refills!
                let k_dealers = f + 1;
                let mut csa_triples = 0usize;
                let mut rem_ops = k_dealers;
                while rem_ops > 2 {
                    let tr = rem_ops / 3;
                    csa_triples += tr;
                    rem_ops = 2 * tr + (rem_ops % 3);
                }
                let y_total_est = PRESIG_BUNDLE_SLOTS_V3 * L * 256;
                let w_total_est = PRESIG_BUNDLE_SLOTS_V3 * K * 256;
                let est_gates = (csa_triples * 25 + 109) * (y_total_est + w_total_est)
                    + 489 * w_total_est
                    + if k_dealers >= 8 { w_total_est } else { 0 }
                    + 4_096;
                let rotated_roster =
                    rta_core::bitsliced_mpc::rotate_mpc_roster_for_session(roster, &session_id);
                let mut engine = AeadActorMpcEngine::bootstrap_with_max_words(
                    my_id,
                    &rotated_roster,
                    f,
                    est_gates,
                    65_536,
                    |phase, mut per_peer| {
                        seq_round_no += 1;
                        let rno = seq_round_no;
                        let mut out_map = BTreeMap::new();
                        if let Some(self_bytes) = per_peer.remove(&my_id) {
                            out_map.insert(my_id, Zeroizing::new(self_bytes));
                        }
                        // Cyclic Latin-square dispatch `(my_idx + step) % m` wakes all `m` actors
                        // simultaneously on step 1 with zero receiver starvation:
                        for step in 1..m {
                            let p_idx = (my_idx + step) % m;
                            let target = roster[p_idx];
                            let bytes = per_peer.remove(&target).unwrap_or_default();
                            let frame = links[p_idx]
                                .as_mut()
                                .unwrap()
                                .seal_round_frame_owned(rno, 21, phase, bytes)?;
                            my_ftx[p_idx]
                                .as_ref()
                                .unwrap()
                                .send(frame)
                                .map_err(|_| "AEAD_SEND_ERR")?;
                        }
                        sleep_rtt(&mut aead_rounds);
                        // First-arrived, first-decrypted multiplexed MPSC receive eliminates
                        // head-of-line blocking across heterogeneous P/E cores:
                        let mut got = 0usize;
                        let mut idx_e = 0usize;
                        while idx_e < early_frames.len() {
                            if early_frames[idx_e].round == rno {
                                let frame = early_frames.swap_remove(idx_e);
                                let sender = frame.sender;
                                let p_idx = roster
                                    .binary_search(&sender)
                                    .map_err(|_| "UNKNOWN_FRAME_SENDER")?;
                                if out_map.contains_key(&sender) {
                                    return Err("DUPLICATE_PEER_ROUND_FRAME".into());
                                }
                                let pt = links[p_idx]
                                    .as_mut()
                                    .unwrap()
                                    .open_round_frame_owned(rno, 21, phase, frame)?;
                                out_map.insert(sender, pt);
                                got += 1;
                            } else {
                                idx_e += 1;
                            }
                        }
                        while got < m - 1 {
                            let frame = my_inbox_rx.recv().map_err(|_| "AEAD_RECV_ERR")?;
                            if frame.round > rno {
                                early_frames.push(frame);
                                continue;
                            }
                            let sender = frame.sender;
                            let p_idx = roster
                                .binary_search(&sender)
                                .map_err(|_| "UNKNOWN_FRAME_SENDER")?;
                            if p_idx == my_idx || out_map.contains_key(&sender) {
                                return Err("INVALID_OR_DUPLICATE_PEER_ROUND_FRAME".into());
                            }
                            let pt = links[p_idx]
                                .as_mut()
                                .unwrap()
                                .open_round_frame_owned(rno, 21, phase, frame)?;
                            out_map.insert(sender, pt);
                            got += 1;
                        }
                        Ok(out_map)
                    },
                )?;

                // 1. Sample exact 20-bit uniform `y` (`PRESIG_BUNDLE_SLOTS_V3 = 16` slots, zero
                //    `w_0` pre-filtering `T03`) + uniform mod-Q `R_w` masks (`T05`).
                let y_total = PRESIG_BUNDLE_SLOTS_V3 * L * 256;
                let w_total = PRESIG_BUNDLE_SLOTS_V3 * K * 256;
                let (y_deg_f, y_deg_target, rw_fq, s_w_bits_26) =
                    engine.sample_offline_20bit_y_and_w_masks(y_total, w_total, t - 1)?;

                // 2. Local NTT `[w]_f = A * [y]_f (mod Q)` (`0` network rounds) + local Poseidon2
                //    nonce commitments `Y_i^{(b,s)}` over `y_deg_target` with OS-CSPRNG salts (`T04`).
                let mut y_shares = Vec::with_capacity(PRESIG_BUNDLE_SLOTS_V3);
                let mut y_salts = Vec::with_capacity(PRESIG_BUNDLE_SLOTS_V3);
                let mut my_slot_comms = Vec::with_capacity(PRESIG_BUNDLE_SLOTS_V3);
                let mut w_minus_rw_bytes = Vec::with_capacity(3 * w_total + PRESIG_BUNDLE_SLOTS_V3 * 32);

                for slot in 0..PRESIG_BUNDLE_SLOTS_V3 {
                    let y_base = slot * L * 256;
                    let w_base = slot * K * 256;
                    let mut yf_polys: [Poly; L] = core::array::from_fn(|j| {
                        Poly(core::array::from_fn(|n| y_deg_f[y_base + j * 256 + n]))
                    });
                    let mut wf_polys = mat_vec_mul(&transcript.a_hat, &yf_polys);
                    yf_polys.iter_mut().for_each(Zeroize::zeroize);

                    for k_idx in 0..K {
                        for n in 0..256 {
                            let idx = w_base + k_idx * 256 + n;
                            let diff = mod_q(wf_polys[k_idx].0[n] as i64 - rw_fq[idx] as i64) as u32;
                            w_minus_rw_bytes.extend_from_slice(&diff.to_le_bytes()[..3]);
                        }
                    }
                    wf_polys.iter_mut().for_each(Zeroize::zeroize);

                    let yt_polys: [Poly; L] = core::array::from_fn(|j| {
                        Poly(core::array::from_fn(|n| y_deg_target[y_base + j * 256 + n]))
                    });
                    let mut salt = [0u8; 32];
                    engine.rng.fill(&mut salt);
                    let comm = compute_slot_nonce_poseidon_commitment(
                        transcript.key_slot_tag,
                        bundle_id,
                        my_id,
                        slot as u32,
                        &yt_polys,
                        &salt,
                    )?;
                    y_shares.push(yt_polys);
                    y_salts.push(salt);
                    my_slot_comms.push(comm);
                }
                for c in &my_slot_comms {
                    w_minus_rw_bytes.extend_from_slice(c);
                }
                drop(y_deg_f);
                drop(y_deg_target);
                drop(rw_fq);

                // 3. Zero-`w_0`-leakage Sklansky `HighBits((S_w + \Delta_w) mod Q)` (`T05`),
                //    piggybacking Reed-Solomon degree-`f` verified `\Delta_w = (w - R_w) mod Q`
                //    + per-slot `Poseidon2KoalaBear` nonce commitments onto the 1-RTT `8191*H`
                //    Mersenne fold + Cross-Party Hardware `GF(2^128)` Pre-Open `dZK` Gate (`T06`)!
                let mut nonce_poseidon_commitments: Vec<BTreeMap<NodeId, [u8; 32]>> =
                    (0..PRESIG_BUNDLE_SLOTS_V3)
                        .map(|_| BTreeMap::new())
                        .collect();
                let mut per_node_commit_roots_map: BTreeMap<NodeId, ByteArray<32>> = BTreeMap::new();
                let num_dealers = engine.num_dealers;
                let is_core = engine.is_core();
                let expected_row_len = 3 * w_total + PRESIG_BUNDLE_SLOTS_V3 * 32;
                let w1_bit_planes = engine.reconstruct_sum_high_bits_mod_q_with_delta_bcast(
                    &s_w_bits_26,
                    num_dealers,
                    w_total,
                    &w_minus_rw_bytes,
                    |fq_ctx, delta_and_comm_rows| {
                        let mut delta_shares_d: Vec<Vec<i32>> = Vec::with_capacity(m);
                        for (p_idx, row) in delta_and_comm_rows.iter().enumerate() {
                            if row.len() != expected_row_len {
                                return Err("INVALID_DELTA_AND_COMM_ROW_LEN".into());
                            }
                            let peer = rotated_roster[p_idx];
                            let mut d_vec = Vec::with_capacity(w_total);
                            for chunk in row[..3 * w_total].chunks_exact(3) {
                                let v = (chunk[0] as i32)
                                    | ((chunk[1] as i32) << 8)
                                    | ((chunk[2] as i32) << 16);
                                if v >= Q {
                                    return Err("NON_CANONICAL_DELTA_W_SHARE".into());
                                }
                                d_vec.push(v);
                            }
                            delta_shares_d.push(d_vec);

                            let comm_slice = &row[3 * w_total..];
                            let mut peer_comms = Vec::with_capacity(PRESIG_BUNDLE_SLOTS_V3);
                            for s in 0..PRESIG_BUNDLE_SLOTS_V3 {
                                let c: [u8; 32] =
                                    comm_slice[s * 32..(s + 1) * 32].try_into().unwrap();
                                nonce_poseidon_commitments[s].insert(peer, c);
                                peer_comms.push(c);
                            }
                            per_node_commit_roots_map.insert(
                                peer,
                                ByteArray::new(compute_node_bundle_commit_root(
                                    transcript.key_slot_tag,
                                    exec_epoch,
                                    bundle_id,
                                    peer,
                                    &peer_comms,
                                )),
                            );
                        }
                        let delta_w_i32 = fq_ctx.open_degree_d(&delta_shares_d)?;
                        Ok(delta_w_i32
                            .into_iter()
                            .map(|v| mod_q(v as i64) as u32)
                            .collect())
                    },
                )?;
                let per_node_commit_roots: Vec<ByteArray<32>> = roster
                    .iter()
                    .map(|id| {
                        per_node_commit_roots_map
                            .remove(id)
                            .expect("rotated roster covers every canonical roster member")
                    })
                    .collect();
                w_minus_rw_bytes.zeroize();
                drop(s_w_bits_26);

                let w1_refs: [&PackedShareBits; 4] = [
                    &w1_bit_planes[0],
                    &w1_bit_planes[1],
                    &w1_bit_planes[2],
                    &w1_bit_planes[3],
                ];
                let w1_packed = PackedShareBits::concat(&w1_refs, is_core);
                let mut slots_w1_encoded = Vec::with_capacity(PRESIG_BUNDLE_SLOTS_V3);
                let mut slots_w1_polys = Vec::with_capacity(PRESIG_BUNDLE_SLOTS_V3);
                let mut manifest = PreSigBundleManifestV3 {
                    key_slot: transcript.key_slot_tag,
                    exec_epoch,
                    bundle_id,
                    participants: roster.clone(),
                    slot_w1_packed: Vec::new(),
                    per_node_commit_roots,
                    quorum_attestation_sigs: Vec::new(),
                };
                let mut freeze_digest = [0u8; 32];

                let (_opened_w1_bits, in_sigs) = engine
                    .authenticate_and_open_bits_with_spdz_mac_and_piggyback(
                        session_id,
                        bundle_id,
                        &w1_packed,
                        false,
                        |cand_bits| {
                            for slot in 0..PRESIG_BUNDLE_SLOTS_V3 {
                                let w_base = slot * K * 256;
                                let w1_p: [Poly; K] = core::array::from_fn(|k_idx| {
                                    Poly(core::array::from_fn(|n| {
                                        let idx = w_base + k_idx * 256 + n;
                                        let mut val = 0i32;
                                        for b in 0..4 {
                                            val |= (cand_bits[b * w_total + idx] as i32) << b;
                                        }
                                        val
                                    }))
                                });
                                slots_w1_encoded.push(w1_encode(&w1_p));
                                slots_w1_polys.push(w1_p);
                            }
                            manifest.slot_w1_packed = slots_w1_encoded
                                .iter()
                                .map(|w| ByteBuf::from(w.to_vec()))
                                .collect();
                            freeze_digest = presig_manifest_v3_signing_digest(&manifest);
                            Ok(local_ident
                                .sign_context(MANIFEST_ATTEST_CTX, &freeze_digest)?
                                .to_vec())
                        },
                    )?;

                let mut sigs_by_peer: BTreeMap<NodeId, ByteBuf> = BTreeMap::new();
                for (p_idx, sig_bytes) in in_sigs.iter().enumerate() {
                    let peer = rotated_roster[p_idx];
                    if peer != my_id {
                        let raw_sig: [u8; rta_core::ring::SIG_BYTES] = sig_bytes
                            .as_slice()
                            .try_into()
                            .map_err(|_| "INVALID_MANIFEST_SIG_LEN".to_string())?;
                        let pk = fips204::ml_dsa_65::PublicKey::try_from_bytes(
                            *pubs_map[&peer].auth_pk,
                        )
                        .map_err(|_| "INVALID_PEER_PK".to_string())?;
                        use fips204::traits::{SerDes, Verifier};
                        if !pk.verify(&freeze_digest, &raw_sig, MANIFEST_ATTEST_CTX) {
                            return Err(format!("MANIFEST_ATTESTATION_VERIFY_FAILED:{peer}"));
                        }
                    }
                    sigs_by_peer.insert(peer, ByteBuf::from(sig_bytes.clone()));
                }
                for id in roster {
                    manifest.quorum_attestation_sigs.push(
                        sigs_by_peer
                            .remove(id)
                            .expect("rotated roster covers every canonical roster member"),
                    );
                }
                manifest.validate_shape(t)?;
                debug_assert_eq!(w1_decode(&slots_w1_encoded[0]), slots_w1_polys[0]);

                Ok(AeadParticipantBundleOut {
                    node_id: my_id,
                    manifest,
                    public_bundle: PreSignatureBundlePublic {
                        bundle_id,
                        bundle_width: PRESIG_BUNDLE_SLOTS_V3,
                        slots_w1_encoded,
                        slots_w1_polys,
                        nonce_poseidon_commitments,
                    },
                    local_share: ReplicaNonceBundleShare {
                        bundle_id,
                        y_shares,
                        y_salts,
                    },
                    aead_rounds,
                })
                });
            }));
        }

        let mut results = Vec::with_capacity(m);
        for h in handles {
            results.push(h.join().map_err(|_| "AEAD_OFFLINE_ACTOR_PANICKED".to_string())??);
        }
        Ok(results)
    })
}
