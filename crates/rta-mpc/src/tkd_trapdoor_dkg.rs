//! Dealerless Module-MP12 Lattice Trapdoor DKG, `12 x 12` Schur-Complement Factor `[L_R]` MPC,
//! 1-Round Offline Perturbation Pool Generation, and Zero-Norm-Growth Cross-Epoch Resharing
//! (`RTA-REFACTOR-TKD-V3` / Wave 3A `W3A.2`).
//!
//! ## Cryptographic & Architectural Guarantees
//! 1. **Zero Trusted Dealer & Zero Trapdoor Reconstruction**:
//!    - Samples `[R] ∈ U[-2, 2]^{12 x 30}` (`R_Q^{12 x 30}`, `Q = 2^30 - 2^18 + 1 = 1,073,479,681`)
//!      dealerlessly via random-square shared bits + 2-gate `U[-2, 2]` (`mod 5`) bit rejection.
//!    - Opens `MPK = (rho_A, B = G - A_0 [R] mod Q)` linearly from degree-`d` Shamir shares without
//!      ever reconstructing `R` on any participant.
//! 2. **Per-Epoch `12 x 12` Fixed-Point Schur-Complement Factor `[L_R]` MPC (Zero `f64`, Single Field `F_Q`)**:
//!    - Evaluates `[G_mat] = [R] * [R^*] mod Q` via dealerless degree-`d` Ring Beaver Triples,
//!      then computes the 4-term power-of-2 binomial square-root series
//!      `[S_q20] = 2^20 I_{12} - 64 [E_q13] - 16 [E_q13^2] - 8 [E_q13^3] - 5 [E_q13^4]`
//!      using information-theoretically uniform full-field masked truncation
//!      `C = (X_biased + R_full) mod Q` (`0` bits leaked!).
//! 3. **5-Exchange Offline Perturbation Syndrome Pool -> 1-Round Online Key Extraction (`V09`)**:
//!    - The offline ceremony checks bounded CDT samples with per-dealer coordinate and
//!      squared-norm constraints, then runs the shared products and masked truncations.
//!    - Opens only the public 6-polynomial syndrome `v_off = [A_0 | B] * (p_0, p_1) mod Q` (`5,760 B`),
//!      anchoring `(Y_R^{(i)}, Z_R^{(i)}, C_pad_i^{(e)}, P_tkd_i^{(slot)}, v_off)` into each
//!      member's on-chain `Poseidon2KoalaBear` commitment.
//! 4. **Zero-Norm-Growth Dynamic `t-of-n -> t'-of-n'` Trapdoor Resharing (`NodeId > 20`)**:
//!    - Old quorum members transmit `ML-KEM-768` + `ML-DSA-65` + `ChaCha20-Poly1305` sealed
//!      degree-`(t_new - 1)` sub-shares of `R^{(i)}` to the incoming committee; incoming members
//!      combine `R_new^{(j)} = sum_{i in S_old} lam_i R_{i->j} mod Q`, verify `G - A_0 [R_new] == B`
//!      so `MPK = (rho_A, B)` is preserved 100% bit-for-bit with zero norm growth, and run a fresh
//!      `[L_R]` + offline perturbation pool ceremony for the new epoch.

use crate::aead_channel::{
    finalize_handshake_half, initiate_handshake_half, AeadRoundFrame, MpcAeadHandshakeMsg,
    MpcAeadLink, MpcPeerPrivateIdentity, MpcPeerPublicIdentity, MLKEM768_CT_BYTES,
};
use cbor2::Cbor;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use fips203::ml_kem_768;
use fips203::traits::{Encaps, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as DsaSerDes, Verifier};
use rta_core::pq_tkd::{
    add_mp12_fast, compute_mpk_digest, effective_sample_g_var_for_draws,
    expand_mp12_public_matrices, lagrange_mp12_at_zero, mul_fast_mp12, pack_poly_slice_mp12_30,
    sample_unit_gauss_cdt_q20_rng, signed_to_mp12, sub_mp12_fast, unpack_poly_vec_mp12_30,
    Mp12ReplicaPerturbationSlot, NttPolyMp12, PolyMp12, ReplicaSlotRuntime, ReplicaTkdShare,
    TkdIbeMasterPublicKeyV3, TkdMemberPublicAnchorV3, MAX_TKD_THRESHOLD, MP12_N, Q_MP12,
    TKD_GADGET_DIGITS, TKD_MPK_B_PACKED_BYTES, TKD_SIGMA_PRE,
};
use rta_core::ring::SIG_BYTES;
use rta_core::shamir::{NodeId, PairwisePrfBook};
use rta_zk::{
    compute_mp12_perturbation_commitment, compute_mp12_ternary_pad_commitment, inv_mp12,
    pack_pad_trit_polys_canonical, pow_mp12, TKD_BIND_ROWS_MP12, TKD_K_MP12, TKD_K_TPK,
    TKD_M0_MP12, TKD_M1_MP12, TKD_MP12_PERTURB_POLYS,
};
use rand::{Rng, RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;
use std::sync::mpsc::{self, Receiver, Sender};
use zeroize::{Zeroize, Zeroizing};

mod anchor_check;
mod channel;
mod crt_p2;
use channel::{
    channel_coin_toss_async, channel_mul_scalars_deg_async, channel_open_degree_checked_async,
    channel_random_shares_async, channel_sample_uniform_eta2_async,
    channel_trunc_signed_zero_leakage_async, channel_zero_shares_async, check_zero_batch_async,
};
#[cfg(test)]
use channel::{channel_mul_scalars_deg, channel_open_degree_checked};
pub use anchor_check::{
    verify_mp12_private_openings, verify_mp12_private_openings_async, VerifiedAnchorOpenings,
};

const DOMAIN_TKD_DKG: u8 = 23;
const RESHARE_HANDOVER_SIG_CTX: &[u8] = b"rta-tkd-mp12-reshare-v3";
/// Maximum `u32` elements per MPC packet (`32,768 * 4 = 128 KiB < 256 KiB` `LocalMpcParticipant` cap).
const MAX_U32_PER_PACKET: usize = 32_768;

pub use rta_core::committee::mp12_offline_privacy;

/// Abstract synchronous round-based MPC channel for Module-MP12 trapdoor ceremonies,
/// implemented for both mutually authenticated [`ScopedAeadChannelEndpoint`] links and Protocol 21
/// [`crate::active::LocalMpcParticipant`].
pub trait TrapdoorMpcChannel {
    fn local_id(&self) -> NodeId;
    fn member_ids(&self) -> &[NodeId];
    fn rng_mut(&mut self) -> &mut ChaCha20Rng;
    /// Synchronized public transcript binding `(transcript_digest, current_round)` shared identically
    /// across all honest participants at public coin-toss boundaries.
    fn transcript_binding(&self) -> ([u8; 32], u64);
    /// Point-to-point private round exchange (`out` ordered parallel to `member_ids()`),
    /// returning incoming payloads ordered parallel to `member_ids()`.
    fn exchange_private(
        &mut self,
        phase: u8,
        out: Vec<Zeroizing<Vec<u8>>>,
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, String>;
    /// Public echo-consistent broadcast round returning payloads ordered parallel to `member_ids()`.
    fn broadcast_public(&mut self, phase: u8, payload: &[u8]) -> Result<Vec<Vec<u8>>, String>;
}

/// Stackless-async round channel abstraction for Module-MP12 trapdoor ceremonies, unifying
/// synchronous [`TrapdoorMpcChannel`] endpoints and step-driven [`crate::protocol_core::SansIoParty`]
/// state machines under one single protocol implementation.
pub trait AsyncTrapdoorMpcChannel {
    fn local_id(&self) -> NodeId;
    fn member_ids(&self) -> &[NodeId];
    fn rng_mut(&mut self) -> &mut ChaCha20Rng;
    fn transcript_binding(&self) -> ([u8; 32], u64);
    fn exchange_private(
        &mut self,
        phase: u8,
        out: Vec<Zeroizing<Vec<u8>>>,
    ) -> impl core::future::Future<Output = Result<Vec<Zeroizing<Vec<u8>>>, String>>;
    fn broadcast_public(
        &mut self,
        phase: u8,
        payload: &[u8],
    ) -> impl core::future::Future<Output = Result<Vec<Vec<u8>>, String>>;
}

impl<C: TrapdoorMpcChannel> AsyncTrapdoorMpcChannel for C {
    fn local_id(&self) -> NodeId {
        TrapdoorMpcChannel::local_id(self)
    }

    fn member_ids(&self) -> &[NodeId] {
        TrapdoorMpcChannel::member_ids(self)
    }

    fn rng_mut(&mut self) -> &mut ChaCha20Rng {
        TrapdoorMpcChannel::rng_mut(self)
    }

    fn transcript_binding(&self) -> ([u8; 32], u64) {
        TrapdoorMpcChannel::transcript_binding(self)
    }

    fn exchange_private(
        &mut self,
        phase: u8,
        out: Vec<Zeroizing<Vec<u8>>>,
    ) -> impl core::future::Future<Output = Result<Vec<Zeroizing<Vec<u8>>>, String>> {
        core::future::ready(TrapdoorMpcChannel::exchange_private(self, phase, out))
    }

    fn broadcast_public(
        &mut self,
        phase: u8,
        payload: &[u8],
    ) -> impl core::future::Future<Output = Result<Vec<Vec<u8>>, String>> {
        core::future::ready(TrapdoorMpcChannel::broadcast_public(self, phase, payload))
    }
}

/// Isolated per-member AEAD channel endpoint executing over `ChaCha20-Poly1305` [`MpcAeadLink`]s
/// established via 1-RTT mutual `ML-KEM-768` + `ML-DSA-65` handshakes.
pub struct ScopedAeadChannelEndpoint {
    pub local_id: NodeId,
    pub member_ids: Vec<NodeId>,
    pub round: u64,
    pub transcript_hash: [u8; 32],
    links: BTreeMap<NodeId, MpcAeadLink>,
    txs: BTreeMap<NodeId, Sender<AeadRoundFrame>>,
    rxs: BTreeMap<NodeId, Receiver<AeadRoundFrame>>,
    rng: ChaCha20Rng,
}

impl Drop for ScopedAeadChannelEndpoint {
    fn drop(&mut self) {
        self.links.clear();
        self.transcript_hash.zeroize();
    }
}

impl TrapdoorMpcChannel for ScopedAeadChannelEndpoint {
    fn local_id(&self) -> NodeId {
        self.local_id
    }

    fn member_ids(&self) -> &[NodeId] {
        &self.member_ids
    }

    fn rng_mut(&mut self) -> &mut ChaCha20Rng {
        &mut self.rng
    }

    fn transcript_binding(&self) -> ([u8; 32], u64) {
        (self.transcript_hash, self.round)
    }

    fn exchange_private(
        &mut self,
        phase: u8,
        out: Vec<Zeroizing<Vec<u8>>>,
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, String> {
        if out.len() != self.member_ids.len() {
            return Err("AEAD_EXCHANGE_OUT_LEN_MISMATCH".into());
        }
        self.round = self.round.checked_add(1).ok_or("AEAD_ROUND_OVERFLOW")?;
        let r = self.round;
        let mut self_msg = None;
        for (&peer, payload) in self.member_ids.iter().zip(out.into_iter()) {
            if peer == self.local_id {
                self_msg = Some(payload);
            } else {
                let link = self.links.get_mut(&peer).ok_or("MISSING_PEER_AEAD_LINK")?;
                let frame = link.seal_round_frame(r, DOMAIN_TKD_DKG, phase, &payload)?;
                self.txs[&peer]
                    .send(frame)
                    .map_err(|_| format!("PEER_{peer}_CHANNEL_CLOSED"))?;
            }
        }
        let mut incoming = Vec::with_capacity(self.member_ids.len());
        for &peer in &self.member_ids {
            if peer == self.local_id {
                incoming.push(self_msg.take().unwrap());
            } else {
                let frame = self.rxs[&peer]
                    .recv()
                    .map_err(|_| format!("PEER_{peer}_RECV_CLOSED"))?;
                let link = self.links.get_mut(&peer).unwrap();
                let pt = link.open_round_frame(r, DOMAIN_TKD_DKG, phase, &frame)?;
                incoming.push(pt);
            }
        }
        Ok(incoming)
    }

    fn broadcast_public(&mut self, phase: u8, payload: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        let fanout = vec![Zeroizing::new(payload.to_vec()); self.member_ids.len()];
        let recv = TrapdoorMpcChannel::exchange_private(self, phase, fanout)?;
        let rows: Vec<Vec<u8>> = recv.into_iter().map(|z| z.to_vec()).collect();

        let mut h = Sha3_256::new();
        h.update(b"RTA-TKD-MP12-ECHO-V3|");
        h.update(self.transcript_hash);
        h.update(self.round.to_be_bytes());
        h.update([phase]);
        for item in &rows {
            h.update((item.len() as u64).to_be_bytes());
            h.update(item);
        }
        let next_th: [u8; 32] = h.finalize().into();
        self.transcript_hash = next_th;
        Ok(rows)
    }
}

/// Establishes isolated [`ScopedAeadChannelEndpoint`] instances for all members via 1-RTT mutual
/// `ML-KEM-768` + `ML-DSA-65` handshakes (`aead_channel.rs`).
pub fn build_scoped_aead_endpoints<R: Rng>(
    chain_id: &str,
    exec_epoch: u64,
    session_id: [u8; 32],
    priv_ids: &BTreeMap<NodeId, MpcPeerPrivateIdentity>,
    rng: &mut R,
) -> Result<BTreeMap<NodeId, ScopedAeadChannelEndpoint>, String> {
    if priv_ids.len() < 3 {
        return Err("AEAD_TRAPDOOR_MESH_TOO_SMALL: need >= 3 members".into());
    }
    let member_ids: Vec<NodeId> = priv_ids.keys().copied().collect();
    if member_ids[0] == 0 {
        return Err("INVALID_ZERO_NODE_ID".into());
    }
    let pub_ids: BTreeMap<NodeId, MpcPeerPublicIdentity> = priv_ids
        .iter()
        .map(|(&id, p)| (id, p.public_identity()))
        .collect();

    let mut outgoing_hs: BTreeMap<(NodeId, NodeId), MpcAeadHandshakeMsg> = BTreeMap::new();
    let mut pendings: BTreeMap<(NodeId, NodeId), _> = BTreeMap::new();
    let mut txs_map: BTreeMap<NodeId, BTreeMap<NodeId, Sender<AeadRoundFrame>>> =
        member_ids.iter().map(|&id| (id, BTreeMap::new())).collect();
    let mut rxs_map: BTreeMap<NodeId, BTreeMap<NodeId, Receiver<AeadRoundFrame>>> =
        member_ids.iter().map(|&id| (id, BTreeMap::new())).collect();

    for &a in &member_ids {
        for &b in &member_ids {
            if a == b {
                continue;
            }
            let (msg, pending) = initiate_handshake_half(
                chain_id,
                exec_epoch,
                session_id,
                &priv_ids[&a],
                &pub_ids[&b],
            )?;
            outgoing_hs.insert((a, b), msg);
            pendings.insert((a, b), pending);
            let (tx, rx) = mpsc::channel();
            txs_map.get_mut(&a).unwrap().insert(b, tx);
            rxs_map.get_mut(&b).unwrap().insert(a, rx);
        }
    }

    let mut h0 = Sha3_256::new();
    h0.update(b"RTA-TKD-MP12-DKG-START-V3|");
    h0.update((chain_id.len() as u32).to_be_bytes());
    h0.update(chain_id.as_bytes());
    h0.update(exec_epoch.to_be_bytes());
    h0.update(session_id);
    for &id in &member_ids {
        h0.update(id.to_be_bytes());
    }
    let init_transcript: [u8; 32] = h0.finalize().into();

    let mut out = BTreeMap::new();
    for &a in &member_ids {
        let mut links = BTreeMap::new();
        for &b in &member_ids {
            if a == b {
                continue;
            }
            let pending = pendings.remove(&(a, b)).unwrap();
            let incoming = &outgoing_hs[&(b, a)];
            let link = finalize_handshake_half(pending, &priv_ids[&a], &pub_ids[&b], incoming)?;
            links.insert(b, link);
        }
        let mut seed = [0u8; 32];
        rng.fill(&mut seed);
        let endpoint = ScopedAeadChannelEndpoint {
            local_id: a,
            member_ids: member_ids.clone(),
            round: 0,
            transcript_hash: init_transcript,
            links,
            txs: txs_map.remove(&a).unwrap(),
            rxs: rxs_map.remove(&a).unwrap(),
            rng: ChaCha20Rng::from_seed(seed),
        };
        seed.zeroize();
        out.insert(a, endpoint);
    }
    Ok(out)
}

// ============================================================================
// `F_{Q_MP12}` Arithmetic, Tonelli-Shanks Square Root & Shamir Helpers
// ============================================================================

#[inline(always)]
fn eval_point_mp12(id: NodeId) -> Result<u32, String> {
    if id == 0 {
        return Err("INVALID_ZERO_NODE_ID".into());
    }
    let x = ((id as u64) % (Q_MP12 as u64)) as u32;
    if x == 0 {
        return Err(format!("NODE_ID_MOD_Q_ZERO: {id}"));
    }
    Ok(x)
}

fn lagrange_weights_at_mp12(basis: &[NodeId], target_x: u32) -> Result<Vec<u32>, String> {
    let xs: Vec<u32> = basis
        .iter()
        .map(|&id| eval_point_mp12(id))
        .collect::<Result<_, _>>()?;
    let mut out = Vec::with_capacity(xs.len());
    for i in 0..xs.len() {
        let mut num = 1u32;
        let mut den = 1u32;
        for j in 0..xs.len() {
            if i == j {
                continue;
            }
            num = mul_fast_mp12(num, sub_mp12_fast(target_x, xs[j]));
            den = mul_fast_mp12(den, sub_mp12_fast(xs[i], xs[j]));
        }
        out.push(mul_fast_mp12(num, inv_mp12(den)));
    }
    Ok(out)
}

#[inline]
fn eval_poly_mp12(secret: u32, higher: &[u32], x: u32) -> u32 {
    let mut acc = 0u32;
    for &c in higher.iter().rev() {
        acc = add_mp12_fast(mul_fast_mp12(acc, x), c);
    }
    add_mp12_fast(mul_fast_mp12(acc, x), secret)
}

/// Tonelli-Shanks square root modulo `Q_MP12 = 2^30 - 2^18 + 1` (`Q - 1 = 2^18 * 4095`)
/// on public nonzero quadratic residues opened during random-square bit sampling.
fn sqrt_mod_mp12(a: u32) -> Option<u32> {
    if a == 0 || a >= Q_MP12 {
        return None;
    }
    if pow_mp12(a, ((Q_MP12 - 1) / 2) as u64) != 1 {
        return None;
    }
    let mut s = 18u32;
    let q_odd = 4095u64;
    let z_nonres = (2..Q_MP12).find(|&z| pow_mp12(z, ((Q_MP12 - 1) / 2) as u64) == Q_MP12 - 1)?;
    let mut c = pow_mp12(z_nonres, q_odd);
    let mut r = pow_mp12(a, (q_odd + 1) / 2);
    let mut t = pow_mp12(a, q_odd);
    while t != 1 {
        let mut tt = t;
        let mut i = 0u32;
        while tt != 1 && i < s {
            tt = mul_fast_mp12(tt, tt);
            i += 1;
        }
        if i == s {
            return None;
        }
        let b = pow_mp12(c, 1u64 << (s - i - 1));
        r = mul_fast_mp12(r, b);
        c = mul_fast_mp12(b, b);
        t = mul_fast_mp12(t, c);
        s = i;
    }
    Some(r.min(Q_MP12 - r))
}

fn encode_u32_slice(xs: &[u32]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(xs.len() * 4));
    for &x in xs {
        out.extend_from_slice(&x.to_le_bytes());
    }
    out
}

fn decode_u32_slice(bytes: &[u8], expected_len: usize) -> Result<Zeroizing<Vec<u32>>, String> {
    if bytes.len() != expected_len * 4 {
        return Err(format!(
            "INVALID_MP12_U32_FRAME_LEN: expected {} B, got {} B",
            expected_len * 4,
            bytes.len()
        ));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(expected_len));
    for chunk in bytes.chunks_exact(4) {
        let v = u32::from_le_bytes(chunk.try_into().unwrap());
        if v >= Q_MP12 {
            return Err(format!("NON_CANONICAL_MP12_SHARE_SCALAR: {v} >= {Q_MP12}"));
        }
        out.push(v);
    }
    Ok(out)
}

fn unflatten_12x12_hermitian_upper(
    upper_flat: &[u32],
) -> Box<[[[u32; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12]> {
    let mut out: Box<[[[u32; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12]> =
        vec![[[0u32; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12]
            .into_boxed_slice()
            .try_into()
            .unwrap();
    let mut u_idx = 0usize;
    for i in 0..TKD_M0_MP12 {
        for j in i..TKD_M0_MP12 {
            let arr: [u32; MP12_N] = upper_flat[u_idx * MP12_N..(u_idx + 1) * MP12_N]
                .try_into()
                .unwrap();
            out[i][j] = arr;
            if i != j {
                out[j][i] = PolyMp12(arr).conjugate().0;
            }
            u_idx += 1;
        }
    }
    out
}

/// Computes the distributed Q2 fixed-point `12 x 12` Schur-complement factor `[L_{R, q2}]`
/// (`[L_R * 4]_deg`) over `F_{Q_MP12}` from degree-`deg` shares `[R]_deg` without ever opening `R` or `L_R`!
pub async fn run_schur_factor_lr_mpc_async<C: AsyncTrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_priv: usize,
    r_share: &[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12],
) -> Result<Box<[[[u32; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12]>, String> {
    crt_p2::run_schur_factor_lr_crt_mpc_async(ch, deg, f_priv, r_share).await
}

pub fn run_schur_factor_lr_mpc<C: TrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_priv: usize,
    r_share: &[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12],
) -> Result<Box<[[[u32; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12]>, String> {
    rta_core::bitsliced_mpc::poll_ready_mpc_future(run_schur_factor_lr_mpc_async(
        ch, deg, f_priv, r_share,
    ))
}

#[inline]
const fn isqrt_u128(x: u128) -> u128 {
    if x == 0 {
        return 0;
    }
    let mut r = 1u128 << ((128 - x.leading_zeros()).div_ceil(2));
    loop {
        let nr = (r + x / r) >> 1;
        if nr >= r {
            return r;
        }
        r = nr;
    }
}

/// Generates `pool_slots` offline perturbation syndrome slots starting at `slot_id = 0`
/// using `([R]_deg, [L_{R, q2}]_deg)` without opening `(p_0, p_1)` (`R2-VK-01`).
#[allow(clippy::too_many_arguments)]
pub async fn run_offline_perturbation_pool_mpc_async<C: AsyncTrapdoorMpcChannel>(
    ch: &mut C,
    epoch: u64,
    deg: usize,
    f_priv: usize,
    pool_slots: usize,
    a0_ntt: &[[NttPolyMp12; TKD_M0_MP12]; TKD_K_MP12],
    b_ntt: &[[NttPolyMp12; TKD_M1_MP12]; TKD_K_MP12],
    r_share: &[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12],
    lr_q2_share: &[[[u32; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12],
) -> Result<(BTreeMap<u64, Mp12ReplicaPerturbationSlot>, BTreeMap<u64, ByteBuf>), String> {
    run_offline_perturbation_pool_mpc_from_slot_async(
        ch,
        epoch,
        deg,
        f_priv,
        0,
        pool_slots,
        a0_ntt,
        b_ntt,
        r_share,
        lr_q2_share,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub fn run_offline_perturbation_pool_mpc<C: TrapdoorMpcChannel>(
    ch: &mut C,
    epoch: u64,
    deg: usize,
    f_priv: usize,
    pool_slots: usize,
    a0_ntt: &[[NttPolyMp12; TKD_M0_MP12]; TKD_K_MP12],
    b_ntt: &[[NttPolyMp12; TKD_M1_MP12]; TKD_K_MP12],
    r_share: &[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12],
    lr_q2_share: &[[[u32; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12],
) -> Result<(BTreeMap<u64, Mp12ReplicaPerturbationSlot>, BTreeMap<u64, ByteBuf>), String> {
    rta_core::bitsliced_mpc::poll_ready_mpc_future(run_offline_perturbation_pool_mpc_async(
        ch,
        epoch,
        deg,
        f_priv,
        pool_slots,
        a0_ntt,
        b_ntt,
        r_share,
        lr_q2_share,
    ))
}

/// Production (non-dev) online MPC replenishment for an active epoch's perturbation pool (`R2-VK-03`, `V04`):
/// appends `add_slots` fresh slots starting at `start_slot_id` without reconstructing `R` or `(p_0, p_1)`.
#[allow(clippy::too_many_arguments)]
pub fn run_offline_perturbation_pool_replenish_mpc<C: TrapdoorMpcChannel>(
    ch: &mut C,
    epoch: u64,
    threshold: usize,
    start_slot_id: u64,
    add_slots: usize,
    mpk: &TkdIbeMasterPublicKeyV3,
    r_share: &[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12],
    lr_q2_share: &rta_core::pq_tkd::SchurShare,
) -> Result<
    (
        BTreeMap<u64, Mp12ReplicaPerturbationSlot>,
        BTreeMap<u64, ByteBuf>,
    ),
    String,
> {
    let m = ch.member_ids().len();
    let full_n = mpk.num_parties;
    if threshold < 2 || threshold >= full_n || m < threshold || m > full_n {
        return Err(format!(
            "INVALID_TKD_REPLENISH_THRESHOLD: {threshold} of {m} (committee {full_n})"
        ));
    }
    if add_slots == 0
        || start_slot_id
            .checked_add(add_slots as u64)
            .is_none_or(|end| end > rta_core::threshold::MASTER_LIMIT)
        || mpk.threshold != threshold
    {
        return Err("invalid replenishment range or committee".into());
    }
    let deg = threshold - 1;
    let f_priv = mp12_offline_privacy(full_n, threshold)?;
    let pub_mats = expand_mp12_public_matrices(&mpk.rho_a);
    let b_polys = unpack_poly_vec_mp12_30(&mpk.b_packed, TKD_K_MP12 * TKD_M1_MP12)?;
    let mut b_ntt = vec![[NttPolyMp12::ZERO; TKD_M1_MP12]; TKD_K_MP12];
    for r in 0..TKD_K_MP12 {
        for c in 0..TKD_M1_MP12 {
            b_ntt[r][c] = b_polys[r * TKD_M1_MP12 + c].ntt();
        }
    }
    let b_ntt_arr: Box<[[NttPolyMp12; TKD_M1_MP12]; TKD_K_MP12]> =
        b_ntt.into_boxed_slice().try_into().unwrap();
    rta_core::bitsliced_mpc::poll_ready_mpc_future(
        run_offline_perturbation_pool_mpc_from_slot_async(
            ch,
            epoch,
            deg,
            f_priv,
            start_slot_id,
            add_slots,
            &pub_mats.a0_ntt,
            &b_ntt_arr,
            r_share,
            lr_q2_share,
        ),
    )
}

// In radix 64 each digit is low + selector * shift - bound, in [-63,126].
// Each product sum is bounded by 4 * 7680 * 126^2 < Q/2. Including
// both signed carries and the two public/secret radix digits, every
// residual has magnitude <= 4*7680*126^2 + 65*2^23 + 126 < Q.
const NORM_RADIX: usize = 6;
const NORM_DIGITS: usize = 8;
const NORM_CARRY_BITS: usize = 24;
const NORM_AUX: usize = NORM_RADIX * NORM_DIGITS + (NORM_DIGITS - 1) * NORM_CARRY_BITS;

#[derive(Clone, Copy)]
struct GaussianBand {
    count: usize,
    sigma: i128,
    bound: u32,
    width: usize,
    shift: u32,
    lower: u64,
    upper: u64,
}

impl GaussianBand {
    fn new(count: usize, sigma: i128) -> Result<Self, String> {
        if !(1..=7680).contains(&count) || !((1i128 << 20)..=(150_000i128 << 20)).contains(&sigma) {
            return Err("invalid MP12 norm dimensions".into());
        }
        let moment = count as i128 * sigma * sigma;
        let lower = ((moment * 4 / 5) >> 40) as u64;
        let upper = ((moment * 6 / 5) >> 40) as u64;
        // `6 * sigma_dealer` combined with all-roster dealing (`dealers = n`) keeps honest
        // resampling negligible while slashing worst-case `f`-corrupt spike collisions below 0.11%.
        let bound = ((sigma * 6 + (1 << 19)) >> 20) as u32;
        let k = 32 - bound.leading_zeros();
        // Two overlapping intervals [0,2^k) and [shift,shift+2^k)
        // cover exactly [0,2*bound]. No rounding of the accepted endpoints.
        let shift = 2 * bound + 1 - (1 << k);
        if upper >= 1 << (NORM_RADIX * NORM_DIGITS) || k > 24 {
            return Err("MP12 norm limit does not fit".into());
        }
        Ok(Self {
            count,
            sigma,
            bound,
            width: k as usize + 1,
            shift,
            lower,
            upper,
        })
    }

    fn len(self) -> usize {
        self.count * self.width + 2 * NORM_AUX
    }

    fn value(self, bits: &[u32]) -> u32 {
        let (selector, low) = bits.split_last().unwrap();
        sub_mp12_fast(
            add_mp12_fast(bits_value(low), mul_fast_mp12(*selector, self.shift)),
            self.bound,
        )
    }

    fn products(self, coeffs: &[u32]) -> [u32; NORM_DIGITS] {
        let mut products = [0u32; NORM_DIGITS];
        for coeff in coeffs.chunks_exact(self.width) {
            let (selector, low) = coeff.split_last().unwrap();
            let mut digits = [0u32; 4];
            let n = low.len().div_ceil(NORM_RADIX);
            for (i, bits) in low.chunks(NORM_RADIX).enumerate() {
                let at = i * NORM_RADIX;
                let extra = mul_fast_mp12(*selector, (self.shift >> at) & 63);
                digits[i] = sub_mp12_fast(
                    add_mp12_fast(bits_value(bits), extra),
                    (self.bound >> at) & 63,
                );
            }
            for i in 0..n {
                for j in 0..n {
                    products[i + j] =
                        add_mp12_fast(products[i + j], mul_fast_mp12(digits[i], digits[j]));
                }
            }
            digits.zeroize();
        }
        products
    }

    fn witness(self, values: &[i64]) -> Result<Zeroizing<Vec<u32>>, String> {
        if values.len() != self.count {
            return Err("invalid Gaussian count".into());
        }
        let mut out = Zeroizing::new(Vec::with_capacity(self.len()));
        let mut norm = 0u64;
        for &v in values {
            if v.unsigned_abs() > u64::from(self.bound) {
                return Err("MP12_GAUSSIAN_COORDINATE".into());
            }
            norm += (v * v) as u64;
            let x = (v + i64::from(self.bound)) as u32;
            let hi = u32::from(x >= 1 << (self.width - 1));
            push_bits(&mut out, u64::from(x - hi * self.shift), self.width - 1);
            out.push(hi);
        }
        if !(self.lower..=self.upper).contains(&norm) {
            return Err("MP12_GAUSSIAN_NORM".into());
        }
        let products = Zeroizing::new(self.products(&out));
        for (limit, slack, sign) in [
            (self.upper, self.upper - norm, 1i64),
            (self.lower, norm - self.lower, -1),
        ] {
            push_bits(&mut out, slack, NORM_DIGITS * NORM_RADIX);
            let mut carry = 0i64;
            let mid = 1i64 << (NORM_CARRY_BITS - 1);
            for (i, &prod) in products.iter().enumerate() {
                let at = i * NORM_RADIX;
                let p = if prod > Q_MP12 / 2 {
                    i64::from(prod) - i64::from(Q_MP12)
                } else {
                    i64::from(prod)
                };
                let sum =
                    p + carry + sign * ((slack >> at) & 63) as i64 - ((limit >> at) & 63) as i64;
                if sum % 64 != 0 {
                    return Err("MP12 Gaussian carry mismatch".into());
                }
                carry = sum / 64;
                if i + 1 < NORM_DIGITS {
                    if !(-mid..mid).contains(&carry) {
                        return Err("MP12 Gaussian carry overflow".into());
                    }
                    push_bits(&mut out, (carry + mid) as u64, NORM_CARRY_BITS);
                }
            }
            if carry != 0 {
                return Err("MP12 Gaussian carry overflow".into());
            }
        }
        Ok(out)
    }

    fn residuals(self, row: &[u32]) -> [u32; 2 * NORM_DIGITS] {
        let (coeffs, aux) = row.split_at(self.count * self.width);
        let products = Zeroizing::new(self.products(coeffs));
        let mut result = [0; 2 * NORM_DIGITS];
        for (side, part) in aux.chunks_exact(NORM_AUX).enumerate() {
            let limit = [self.upper, self.lower][side];
            let (slack, carries) = part.split_at(NORM_DIGITS * NORM_RADIX);
            let mut carry = 0;
            for (i, &p) in products.iter().enumerate() {
                let off = i * NORM_RADIX;
                let d = bits_value(&slack[off..off + NORM_RADIX]);
                let v = if side == 0 {
                    add_mp12_fast(p, d)
                } else {
                    sub_mp12_fast(p, d)
                };
                let mut v = sub_mp12_fast(add_mp12_fast(v, carry), ((limit >> off) & 63) as u32);
                if i + 1 < NORM_DIGITS {
                    let at = i * NORM_CARRY_BITS;
                    carry = sub_mp12_fast(
                        bits_value(&carries[at..at + NORM_CARRY_BITS]),
                        1 << (NORM_CARRY_BITS - 1),
                    );
                    v = sub_mp12_fast(v, mul_fast_mp12(64, carry));
                }
                result[side * NORM_DIGITS + i] = v;
            }
        }
        result
    }
}

fn push_bits(out: &mut Vec<u32>, value: u64, width: usize) {
    out.extend((0..width).map(|i| ((value >> i) & 1) as u32));
}

fn bits_value(bits: &[u32]) -> u32 {
    bits.iter()
        .rev()
        .fold(0, |acc, &b| add_mp12_fast(add_mp12_fast(acc, acc), b))
}

/// Batch the degree and product checks while retaining a separate norm band
/// for each slot, component and dealer. Only masked checks are opened.
async fn checked_gaussian_dealing_async<C: AsyncTrapdoorMpcChannel>(
    ch: &mut C,
    xs: &[u32],
    dealers: usize,
    f: usize,
    bands: &[(usize, GaussianBand)],
    dst: &mut [u32],
) -> Result<(), String> {
    use rand::seq::SliceRandom;
    let m: usize = bands.iter().map(|(_, band)| band.len()).sum();
    let is_dealer = ch
        .member_ids()
        .iter()
        .take(dealers)
        .any(|&id| id == ch.local_id());
    let witness = if is_dealer {
        let mut bits = Zeroizing::new(Vec::with_capacity(m));
        for &(_, band) in bands {
            // Re-sample locally if a rare `6σ` tail or `[0.8, 1.2]` L2 draw occurs (~0.01%),
            // keeping honest ceremonies failure-free with negligible statistical shift.
            let mut accepted = None;
            for _ in 0..16 {
                let values = Zeroizing::new(
                    (0..band.count)
                        .map(|_| {
                            let sample = sample_unit_gauss_cdt_q20_rng(ch.rng_mut()) as i128;
                            ((sample * band.sigma + (1i128 << 39)) >> 40) as i64
                        })
                        .collect::<Vec<_>>(),
                );
                if let Ok(w) = band.witness(&values) {
                    accepted = Some(w);
                    break;
                }
            }
            let w = accepted.ok_or_else(|| "MP12_GAUSSIAN_HONEST_RESAMPLE_EXHAUSTED".to_string())?;
            bits.extend_from_slice(&w);
        }
        Some(bits)
    } else {
        None
    };
    let mut rows: Vec<_> = (0..dealers)
        .map(|_| Zeroizing::new(Vec::with_capacity(m)))
        .collect();
    let mut higher = Zeroizing::new(vec![0u32; f]);
    for off in (0..m).step_by(MAX_U32_PER_PACKET) {
        let len = (m - off).min(MAX_U32_PER_PACKET);
        let mut outgoing: Vec<_> = (0..xs.len()).map(|_| {
            Zeroizing::new(Vec::<u32>::with_capacity(if is_dealer { len } else { 0 }))
        }).collect();
        if let Some(bits) = &witness {
            for &b in &bits[off..off + len] {
                for c in higher.iter_mut() {
                    *c = ch.rng_mut().random_range(0..Q_MP12);
                }
                for (out, &x) in outgoing.iter_mut().zip(xs) {
                    out.push(eval_poly_mp12(b, &higher, x));
                }
            }
        }
        let incoming = ch
            .exchange_private(20, outgoing.iter().map(|v| encode_u32_slice(v)).collect())
            .await?;
        if incoming.len() != xs.len() {
            return Err("INCOMPLETE_MP12_GAUSSIAN_DEALING".into());
        }
        for (row, raw) in rows.iter_mut().zip(incoming) {
            row.extend_from_slice(&decode_u32_slice(&raw, len)?);
        }
    }
    let mut degrees = channel_random_shares_async(ch, 53, f, f, 6).await?;
    let mut rng =
        ChaCha20Rng::from_seed(channel_coin_toss_async(ch, b"MP12-GAUSSIAN-DEGREE-V3").await?);
    for check in degrees.iter_mut() {
        for row in &rows {
            for &b in row.iter() {
                *check = add_mp12_fast(*check, mul_fast_mp12(rng.random_range(1..Q_MP12), b));
            }
        }
    }
    channel_open_degree_checked_async(ch, 54, f, &degrees).await?;
    let mut residuals = Zeroizing::new(Vec::with_capacity(
        (m + 2 * NORM_DIGITS * bands.len()) * dealers,
    ));
    for row in &rows {
        residuals.extend(row.iter().map(|&b| sub_mp12_fast(mul_fast_mp12(b, b), b)));
        let mut rest = row.as_slice();
        for &(_, band) in bands {
            let (vector, tail) = rest.split_at(band.len());
            residuals.extend(band.residuals(vector));
            rest = tail;
        }
    }
    check_zero_batch_async(ch, 2 * f, f, &residuals, b"MP12-GAUSSIAN-NORM-V3").await?;
    // Independent signed permutations after commitment preserve the honest
    // law and keep different dealers from choosing aligned coordinates.
    let mut signs =
        ChaCha20Rng::from_seed(channel_coin_toss_async(ch, b"MP12-GAUSSIAN-SHUFFLE-V3").await?);
    for row in rows {
        let mut rest = row.as_slice();
        for &(start, band) in bands {
            let (vector, tail) = rest.split_at(band.len());
            rest = tail;
            let mut order: Vec<_> = (start..start + band.count).collect();
            order.shuffle(&mut signs);
            for (i, bits) in order.into_iter().zip(vector.chunks_exact(band.width)) {
                let x = band.value(bits);
                dst[i] = if signs.random::<bool>() {
                    add_mp12_fast(dst[i], x)
                } else {
                    sub_mp12_fast(dst[i], x)
                };
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_offline_perturbation_pool_mpc_from_slot_async<C: AsyncTrapdoorMpcChannel>(
    ch: &mut C,
    epoch: u64,
    deg: usize,
    f_priv: usize,
    start_slot_id: u64,
    pool_slots: usize,
    a0_ntt: &[[NttPolyMp12; TKD_M0_MP12]; TKD_K_MP12],
    b_ntt: &[[NttPolyMp12; TKD_M1_MP12]; TKD_K_MP12],
    r_share: &[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12],
    lr_q2_share: &[[[u32; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12],
) -> Result<(BTreeMap<u64, Mp12ReplicaPerturbationSlot>, BTreeMap<u64, ByteBuf>), String> {
    let my_id = ch.local_id();
    let ids = ch.member_ids().to_vec();
    let eval_xs: Vec<u32> = ids
        .iter()
        .map(|&id| eval_point_mp12(id))
        .collect::<Result<_, _>>()?;
    let my_pos = ids
        .iter()
        .position(|&id| id == my_id)
        .ok_or("LOCAL_ID_NOT_IN_ROSTER")?;
    // Use all `n` committee members as independent Gaussian dealers (each capped at `6 * sigma_dealer`),
    // eliminating the `f`-corrupt dealer birthday-collision spike attack against `TKD_BETA_SK`.
    let num_dealers = ids.len();
    if f_priv == 0
        || deg >= num_dealers
        || 2 * f_priv >= num_dealers
        || (deg / 2) < f_priv
    {
        return Err("INVALID_TKD_POOL_THRESHOLD".into());
    }
    let num_slots = pool_slots.max(1);

    // `R2-VK-01`: Single oblivious `SampleG` draw (`sample_g_draws = 1`, `TKD_SIGMA_G = 150`).
    // `b_slot` and `v_off_share_packed` use degree `f_sample_g = (threshold - 1) / 2` so any `t`-signer
    // quorum runs active-secure oblivious `SampleG` with full degree-`f_sample_g` RS verification!
    let threshold = deg + 1;
    let f_sample_g = (threshold - 1) / 2;
    let sg_sq: u128 = effective_sample_g_var_for_draws(1);
    let spre_sq: u128 = (TKD_SIGMA_PRE as u128) * (TKD_SIGMA_PRE as u128);
    let var_p1: u128 = spre_sq - sg_sq;
    let alpha_q21 = (((sg_sq << 21) + var_p1 / 2) / var_p1) as u32;
    let sigma_p1_q20_dealer = isqrt_u128((var_p1 << 40) / (num_dealers as u128)) as i128;
    // `xi_0` in Q4 (`sigma = 16`, `var = 256`) so `lr_q2 * xi_0` is Q6 (`sigma = 9.6M << 2^28`)!
    let sigma_xi0_q20_dealer = isqrt_u128((256u128 << 40) / (num_dealers as u128)) as i128;

    // Deal Gaussian coefficients at the offline degree and refresh to deg below.
    let gauss_polys_per_slot = TKD_M1_MP12 + TKD_M0_MP12;
    let per_slot_len = (gauss_polys_per_slot + TKD_M1_MP12) * MP12_N;
    let total_scalars = num_slots * per_slot_len;
    let mut dealt_acc = Zeroizing::new(vec![0u32; total_scalars]);
    let p1_len = TKD_M1_MP12 * MP12_N;
    let gaussian_len = gauss_polys_per_slot * MP12_N;
    let p1 = GaussianBand::new(p1_len, sigma_p1_q20_dealer)?;
    let xi = GaussianBand::new(gaussian_len - p1_len, sigma_xi0_q20_dealer)?;
    // Match the worker refill batch. Bound peak memory even for large DKG pools.
    for batch in dealt_acc.chunks_mut(8 * per_slot_len) {
        let count = batch.len() / per_slot_len;
        let bands: Vec<_> = (0..count)
            .flat_map(|i| {
                let base = i * per_slot_len;
                [(base, p1), (base + p1_len, xi)]
            })
            .collect();
        checked_gaussian_dealing_async(ch, &eval_xs, num_dealers, f_priv, &bands, batch).await?;
        if deg > f_priv {
            let refresh =
                channel_zero_shares_async(ch, 55, deg, f_priv, count * gaussian_len).await?;
            check_zero_batch_async(ch, deg, f_priv, &refresh, b"MP12-GAUSSIAN-REFRESH-V3").await?;
            for (slot, masks) in batch
                .chunks_exact_mut(per_slot_len)
                .zip(refresh.chunks_exact(gaussian_len))
            {
                for (out, &mask) in slot.iter_mut().zip(masks) {
                    *out = add_mp12_fast(*out, mask);
                }
            }
        }
        let masks =
            channel_random_shares_async(ch, 20, f_sample_g, f_priv, count * p1_len).await?;
        let mut checks = channel_random_shares_async(ch, 49, f_sample_g, f_priv, 6).await?;
        let mut rng = ChaCha20Rng::from_seed(
            channel_coin_toss_async(ch, b"MP12-SAMPLE-G-DEGREE-V1").await?,
        );
        for check in checks.iter_mut() {
            for &mask in masks.iter() {
                *check = add_mp12_fast(*check, mul_fast_mp12(rng.random_range(1..Q_MP12), mask));
            }
        }
        channel_open_degree_checked_async(ch, 50, f_sample_g, &checks)
            .await
            .map_err(|e| format!("INVALID_MP12_SAMPLE_G_MASK_DEGREE: {e}"))?;
        for (slot, mask) in batch
            .chunks_exact_mut(per_slot_len)
            .zip(masks.chunks_exact(p1_len))
        {
            slot[gaussian_len..].copy_from_slice(mask);
        }
    }

    let mut r_ntt = vec![[[0u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12];
    for l in 0..TKD_M0_MP12 {
        for n in 0..TKD_M1_MP12 {
            r_ntt[l][n] = PolyMp12(r_share[l][n]).ntt().0;
        }
    }
    let mut lr_ntt = vec![[[0u32; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12];
    for l in 0..TKD_M0_MP12 {
        for k in 0..TKD_M0_MP12 {
            lr_ntt[l][k] = PolyMp12(lr_q2_share[l][k]).ntt().0;
        }
    }

    // Batch `[R * p_1]`, `[L_R * xi_0]`, AND `[R * b_slot]` in ONE single `channel_mul_scalars_deg` round (`VK-01`):
    let prods_per_slot = TKD_M0_MP12 * (TKD_M1_MP12 + TKD_M0_MP12 + TKD_M1_MP12);
    let mut mul_lhs = Zeroizing::new(Vec::with_capacity(num_slots * prods_per_slot * MP12_N));
    let mut mul_rhs = Zeroizing::new(Vec::with_capacity(num_slots * prods_per_slot * MP12_N));
    let mut p1_all: Vec<Vec<[u32; MP12_N]>> = Vec::with_capacity(num_slots);
    let mut b_mask_all: Vec<Box<[[u32; MP12_N]; TKD_M1_MP12]>> = Vec::with_capacity(num_slots);

    for s_idx in 0..num_slots {
        let base = s_idx * per_slot_len;
        let mut p1_slot = Vec::with_capacity(TKD_M1_MP12);
        let mut p1_ntt = Vec::with_capacity(TKD_M1_MP12);
        for n in 0..TKD_M1_MP12 {
            let arr: [u32; MP12_N] = dealt_acc[base + n * MP12_N..base + (n + 1) * MP12_N]
                .try_into()
                .unwrap();
            p1_slot.push(arr);
            p1_ntt.push(PolyMp12(arr).ntt().0);
        }
        let xi_base = base + TKD_M1_MP12 * MP12_N;
        let mut xi_ntt = Vec::with_capacity(TKD_M0_MP12);
        for k in 0..TKD_M0_MP12 {
            let arr: [u32; MP12_N] = dealt_acc[xi_base + k * MP12_N..xi_base + (k + 1) * MP12_N]
                .try_into()
                .unwrap();
            xi_ntt.push(PolyMp12(arr).ntt().0);
        }
        let b_base = base + gauss_polys_per_slot * MP12_N;
        let mut b_slot_box: Box<[[u32; MP12_N]; TKD_M1_MP12]> =
            vec![[0u32; MP12_N]; TKD_M1_MP12]
                .into_boxed_slice()
                .try_into()
                .unwrap();
        let mut b_ntt_slot = Vec::with_capacity(TKD_M1_MP12);
        for n in 0..TKD_M1_MP12 {
            let arr: [u32; MP12_N] = dealt_acc[b_base + n * MP12_N..b_base + (n + 1) * MP12_N]
                .try_into()
                .unwrap();
            b_slot_box[n] = arr;
            b_ntt_slot.push(PolyMp12(arr).ntt().0);
        }

        for l in 0..TKD_M0_MP12 {
            for n in 0..TKD_M1_MP12 {
                mul_lhs.extend_from_slice(&r_ntt[l][n]);
                mul_rhs.extend_from_slice(&p1_ntt[n]);
            }
            for k in 0..TKD_M0_MP12 {
                mul_lhs.extend_from_slice(&lr_ntt[l][k]);
                mul_rhs.extend_from_slice(&xi_ntt[k]);
            }
            for n in 0..TKD_M1_MP12 {
                mul_lhs.extend_from_slice(&r_ntt[l][n]);
                mul_rhs.extend_from_slice(&b_ntt_slot[n]);
            }
        }
        p1_all.push(p1_slot);
        b_mask_all.push(b_slot_box);
    }
    r_ntt.zeroize();
    lr_ntt.zeroize();

    let mul_out = channel_mul_scalars_deg_async(ch, deg, f_priv, &mul_lhs, &mul_rhs).await?;

    let mut rp1_flat = Zeroizing::new(Vec::with_capacity(num_slots * TKD_M0_MP12 * MP12_N));
    let mut lrxi_flat = Zeroizing::new(Vec::with_capacity(num_slots * TKD_M0_MP12 * MP12_N));
    let mut rb_flat = Zeroizing::new(Vec::with_capacity(num_slots * TKD_M0_MP12 * MP12_N));
    let mut cursor = 0usize;
    for _s_idx in 0..num_slots {
        for _l in 0..TKD_M0_MP12 {
            let mut rp1_ntt = [0u32; MP12_N];
            for _n in 0..TKD_M1_MP12 {
                let sl = &mul_out[cursor * MP12_N..(cursor + 1) * MP12_N];
                for m in 0..MP12_N {
                    rp1_ntt[m] = add_mp12_fast(rp1_ntt[m], sl[m]);
                }
                cursor += 1;
            }
            rp1_flat.extend_from_slice(&NttPolyMp12(rp1_ntt).inv_ntt().0);

            let mut lrxi_ntt = [0u32; MP12_N];
            for _k in 0..TKD_M0_MP12 {
                let sl = &mul_out[cursor * MP12_N..(cursor + 1) * MP12_N];
                for m in 0..MP12_N {
                    lrxi_ntt[m] = add_mp12_fast(lrxi_ntt[m], sl[m]);
                }
                cursor += 1;
            }
            lrxi_flat.extend_from_slice(&NttPolyMp12(lrxi_ntt).inv_ntt().0);

            let mut rb_ntt = [0u32; MP12_N];
            for _n in 0..TKD_M1_MP12 {
                let sl = &mul_out[cursor * MP12_N..(cursor + 1) * MP12_N];
                for m in 0..MP12_N {
                    rb_ntt[m] = add_mp12_fast(rb_ntt[m], sl[m]);
                }
                cursor += 1;
            }
            rb_flat.extend_from_slice(&NttPolyMp12(rb_ntt).inv_ntt().0);
        }
    }

    let rp1_t15 = channel_trunc_signed_zero_leakage_async(ch, deg, f_priv, &rp1_flat, 15).await?;
    let mut p0_q6 = Zeroizing::new(Vec::with_capacity(rp1_t15.len()));
    for i in 0..rp1_t15.len() {
        p0_q6.push(sub_mp12_fast(lrxi_flat[i], mul_fast_mp12(alpha_q21, rp1_t15[i])));
    }
    let p0_flat = channel_trunc_signed_zero_leakage_async(ch, deg, f_priv, &p0_q6, 6).await?;

    let mut v_tilde_shares_flat =
        Zeroizing::new(Vec::with_capacity(num_slots * TKD_K_MP12 * MP12_N));
    let mut v_off_deg_flat =
        Zeroizing::new(Vec::with_capacity(num_slots * TKD_K_MP12 * MP12_N));
    let mut local_p_tilde: Vec<Box<[[u32; MP12_N]; TKD_MP12_PERTURB_POLYS]>> =
        Vec::with_capacity(num_slots);

    for s_idx in 0..num_slots {
        let mut p_unmasked: Box<[[u32; MP12_N]; TKD_MP12_PERTURB_POLYS]> =
            vec![[0u32; MP12_N]; TKD_MP12_PERTURB_POLYS]
                .into_boxed_slice()
                .try_into()
                .unwrap();
        let mut p_tilde: Box<[[u32; MP12_N]; TKD_MP12_PERTURB_POLYS]> =
            vec![[0u32; MP12_N]; TKD_MP12_PERTURB_POLYS]
                .into_boxed_slice()
                .try_into()
                .unwrap();
        let p0_base = s_idx * TKD_M0_MP12 * MP12_N;
        for l in 0..TKD_M0_MP12 {
            let p0_slice = &p0_flat[p0_base + l * MP12_N..p0_base + (l + 1) * MP12_N];
            let rb_slice = &rb_flat[p0_base + l * MP12_N..p0_base + (l + 1) * MP12_N];
            p_unmasked[l].copy_from_slice(p0_slice);
            for m in 0..MP12_N {
                p_tilde[l][m] = add_mp12_fast(p0_slice[m], rb_slice[m]);
            }
        }
        for n in 0..TKD_M1_MP12 {
            p_unmasked[TKD_M0_MP12 + n] = p1_all[s_idx][n];
            for m in 0..MP12_N {
                p_tilde[TKD_M0_MP12 + n][m] =
                    add_mp12_fast(p1_all[s_idx][n][m], b_mask_all[s_idx][n][m]);
            }
        }

        // Private `v_off^{(i)} = [A_0 | B] * p_unmasked^{(i)} mod Q` (degree `deg`, NEVER opened!):
        let p_un_ntt: Vec<NttPolyMp12> =
            p_unmasked.iter().map(|arr| PolyMp12(*arr).ntt()).collect();
        for row in 0..TKD_K_MP12 {
            let mut acc = NttPolyMp12::ZERO;
            for l in 0..TKD_M0_MP12 {
                acc.add_assign(&a0_ntt[row][l].pointwise_mul(&p_un_ntt[l]));
            }
            for n in 0..TKD_M1_MP12 {
                acc.add_assign(&b_ntt[row][n].pointwise_mul(&p_un_ntt[TKD_M0_MP12 + n]));
            }
            v_off_deg_flat.extend_from_slice(&acc.inv_ntt().0);
        }
        p_unmasked.zeroize();

        // Public `\tilde{v}_{off}^{(i)} = [A_0 | B] * \tilde{p}^{(i)} mod Q` (opened safely; `v_off + G b_slot` is uniform!):
        let p_tilde_ntt: Vec<NttPolyMp12> =
            p_tilde.iter().map(|arr| PolyMp12(*arr).ntt()).collect();
        for row in 0..TKD_K_MP12 {
            let mut acc = NttPolyMp12::ZERO;
            for l in 0..TKD_M0_MP12 {
                acc.add_assign(&a0_ntt[row][l].pointwise_mul(&p_tilde_ntt[l]));
            }
            for n in 0..TKD_M1_MP12 {
                acc.add_assign(&b_ntt[row][n].pointwise_mul(&p_tilde_ntt[TKD_M0_MP12 + n]));
            }
            v_tilde_shares_flat.extend_from_slice(&acc.inv_ntt().0);
        }
        local_p_tilde.push(p_tilde);
    }
    for slot_v in p1_all.iter_mut() {
        slot_v.zeroize();
    }

    // Re-share `[v_off]_deg` -> `[v_off]_{f_sample_g}` across `basis = ids[..=deg]` with 6-lane active
    // zero-difference check (`[v_off]_deg(0) == [v_off]_{f_sample_g}(0)`, `R2-VK-01` + `V08`)!
    let v_len = v_off_deg_flat.len();
    let basis_deg = &ids[..=deg];
    let w_zero_deg = lagrange_weights_at_mp12(basis_deg, 0)?;
    let mut v_off_low_flat = Zeroizing::new(vec![0u32; v_len]);
    let mut higher_v = Zeroizing::new(vec![0u32; f_sample_g]);
    for chunk_start in (0..v_len).step_by(MAX_U32_PER_PACKET) {
        let chunk_len = (v_len - chunk_start).min(MAX_U32_PER_PACKET);
        let mut out_vecs: Vec<Zeroizing<Vec<u32>>> =
            (0..ids.len()).map(|_| Zeroizing::new(Vec::new())).collect();
        if my_pos <= deg {
            for v in &mut out_vecs {
                v.reserve(chunk_len);
            }
            for j in 0..chunk_len {
                let s0 = v_off_deg_flat[chunk_start + j];
                for c in higher_v.iter_mut() {
                    *c = ch.rng_mut().random_range(0..Q_MP12);
                }
                for (r_idx, &x) in eval_xs.iter().enumerate() {
                    out_vecs[r_idx].push(eval_poly_mp12(s0, &higher_v, x));
                }
            }
        }
        let wire_out: Vec<Zeroizing<Vec<u8>>> = out_vecs
            .iter()
            .map(|v| {
                if v.is_empty() {
                    Zeroizing::new(Vec::new())
                } else {
                    encode_u32_slice(v)
                }
            })
            .collect();
        let incoming = ch.exchange_private(36, wire_out).await?;
        for (b_idx, &w) in w_zero_deg.iter().enumerate() {
            let row = decode_u32_slice(&incoming[b_idx], chunk_len)?;
            for j in 0..chunk_len {
                v_off_low_flat[chunk_start + j] =
                    add_mp12_fast(v_off_low_flat[chunk_start + j], mul_fast_mp12(w, row[j]));
            }
        }
    }
    {
        const LANES: usize = 6;
        let m_low = channel_random_shares_async(ch, 37, f_sample_g, f_priv, LANES).await?;
        let z_diff = channel_zero_shares_async(ch, 38, deg, f_priv, LANES).await?;
        let coin = channel_coin_toss_async(ch, b"VOFF-RESHARE-ACTIVE-CHECK-V5").await?;
        let mut ch_rng = ChaCha20Rng::from_seed(coin);
        let mut deg_low_chk = vec![0u32; LANES];
        let mut diff_chk = vec![0u32; LANES];
        for lane in 0..LANES {
            let mut l_acc = m_low[lane];
            let mut d_acc = z_diff[lane];
            for i in 0..v_len {
                let r1 = ch_rng.random_range(1..Q_MP12);
                let r2 = ch_rng.random_range(1..Q_MP12);
                l_acc = add_mp12_fast(l_acc, mul_fast_mp12(r1, v_off_low_flat[i]));
                d_acc = add_mp12_fast(
                    d_acc,
                    mul_fast_mp12(r2, sub_mp12_fast(v_off_deg_flat[i], v_off_low_flat[i])),
                );
            }
            deg_low_chk[lane] = l_acc;
            diff_chk[lane] = d_acc;
        }
        let _ = channel_open_degree_checked_async(ch, 39, f_sample_g, &deg_low_chk).await?;
        let diff_opened = channel_open_degree_checked_async(ch, 40, deg, &diff_chk).await?;
        if diff_opened.iter().any(|&v| v != 0) {
            return Err("ACTIVE_VOFF_DEGREE_REDUCTION_CHECK_FAILED".into());
        }
    }
    let mut local_v_off_share_packed: Vec<Vec<u8>> = Vec::with_capacity(num_slots);
    for s_idx in 0..num_slots {
        let base = s_idx * TKD_K_MP12 * MP12_N;
        let v_off_i_polys: [PolyMp12; TKD_K_MP12] = core::array::from_fn(|r| {
            let arr: [u32; MP12_N] =
                v_off_low_flat[base + r * MP12_N..base + (r + 1) * MP12_N]
                    .try_into()
                    .unwrap();
            PolyMp12(arr)
        });
        local_v_off_share_packed.push(pack_poly_slice_mp12_30(&v_off_i_polys));
    }

    let v_tilde_opened = channel_open_degree_checked_async(ch, 21, deg, &v_tilde_shares_flat).await?;

    let mut my_pool = BTreeMap::new();
    let mut v_off_map = BTreeMap::new();
    for (((s_idx, p_tilde), b_mask_polys), v_off_share_packed) in local_p_tilde
        .into_iter()
        .enumerate()
        .zip(b_mask_all)
        .zip(local_v_off_share_packed)
    {
        let slot_id = start_slot_id + (s_idx as u64);
        let base = s_idx * TKD_K_MP12 * MP12_N;
        let v_polys: [PolyMp12; TKD_K_MP12] = core::array::from_fn(|r| {
            let arr: [u32; MP12_N] =
                v_tilde_opened[base + r * MP12_N..base + (r + 1) * MP12_N]
                    .try_into()
                    .unwrap();
            PolyMp12(arr)
        });
        let mut v_off_packed = pack_poly_slice_mp12_30(&v_polys);
        let local_image: [PolyMp12; TKD_K_MP12] = core::array::from_fn(|r| {
            let at = base + r * MP12_N;
            PolyMp12(v_tilde_shares_flat[at..at + MP12_N].try_into().unwrap())
        });
        v_off_packed.extend(pack_poly_slice_mp12_30(&local_image));
        v_off_map.insert(slot_id, ByteBuf::from(v_off_packed.clone()));

        let mut salt_perturb = [0u8; 32];
        ch.rng_mut().fill(&mut salt_perturb);
        let mut flat = Zeroizing::new(Vec::with_capacity(TKD_MP12_PERTURB_POLYS * MP12_N));
        for poly in p_tilde.iter() {
            flat.extend_from_slice(poly);
        }
        let perturbation_commitment =
            compute_mp12_perturbation_commitment(epoch, slot_id, my_id, &flat, &salt_perturb)?;
        my_pool.insert(
            slot_id,
            Mp12ReplicaPerturbationSlot {
                slot_id,
                perturb_polys: p_tilde,
                b_mask_polys,
                v_off_share_packed,
                salt_perturb,
                perturbation_commitment,
                v_off_packed,
            },
        );
    }
    Ok((my_pool, v_off_map))
}

/// Output of one participant's dealerless Module-MP12 trapdoor DKG or resharing ceremony.
pub struct DistributedMp12EpochMemberOut {
    pub mpk: TkdIbeMasterPublicKeyV3,
    pub replica_share: ReplicaTkdShare,
    pub all_member_commitments: BTreeMap<NodeId, [u8; 32]>,
}

/// Recompute the old root from compact leaf hashes. A surviving leaf is
/// opened twice because its index and the size of its tree may have changed.
fn retained_slots(
    old: &TkdMemberPublicAnchorV3,
    next: &TkdMemberPublicAnchorV3,
    epoch: u64,
    id: NodeId,
    expected: &[u8; 32],
    first_unused: u64,
    range: &std::ops::Range<u64>,
) -> Result<Vec<(u64, usize, usize)>, String> {
    const TEST: u64 = rta_core::pq_tkd::TKD_RESHARE_SELFTEST_SLOT_ID;
    if old.perturb_commitments.len() > 4096
        || old.pool_v_off_packed.values().any(|v| v.len() != 32)
        || old.perturb_commitments.keys().any(|&slot| slot >= range.start && slot != TEST)
        || old.yr_packed != next.yr_packed || old.zr_packed != next.zr_packed
        || old.epoch_pad_commitment != next.epoch_pad_commitment
        || old.anchor_commitment(epoch, id)? != *expected
    {
        return Err(format!("changed epoch anchor from {id}"));
    }
    // Require every unspent slot present in `old` (`first_unused..range.start`) to survive in `next`,
    // while allowing a holder that missed an intermediate `m-of-n` replenishment batch to rejoin
    // and self-heal on subsequent refills.
    if first_unused > range.start
        || range.end - first_unused > 4096
        || old
            .perturb_commitments
            .range(first_unused..range.start)
            .any(|(slot, _)| !next.perturb_commitments.contains_key(slot))
    {
        return Err(format!("missing unspent refill slot from {id}"));
    }
    let positions: BTreeMap<_, _> = old.perturb_commitments.keys().enumerate()
        .map(|(pos, &slot)| (slot, pos)).collect();
    let mut out = Vec::new();
    for (new_pos, (&slot, com)) in next.perturb_commitments.iter().enumerate() {
        if range.contains(&slot) { continue; }
        if old.perturb_commitments.get(&slot) != Some(com) {
            return Err(format!("changed retained slot {slot} from {id}"));
        }
        out.push((slot, positions[&slot], new_pos));
    }
    Ok(out)
}

/// Both fresh and retained public openings are streamed in bounded frames.
/// A refill also carries the finalized cursor and the old compact tree.
#[allow(clippy::too_many_arguments)]
pub fn verify_mp12_anchor_exchange<C: TrapdoorMpcChannel>(
    ch: &mut C,
    epoch: u64,
    threshold: usize,
    range: std::ops::Range<u64>,
    local: &TkdMemberPublicAnchorV3,
    openings: &VerifiedAnchorOpenings,
    setup_yr: Option<&[Vec<u8>]>,
    refill: Option<(
        &TkdMemberPublicAnchorV3,
        &BTreeMap<NodeId, ByteArray<32>>,
        u64,
    )>,
) -> Result<BTreeMap<NodeId, [u8; 32]>, String> {
    rta_core::bitsliced_mpc::poll_ready_mpc_future(exchange_anchors_async(
        ch,
        epoch,
        threshold,
        range,
        local,
        Some(openings),
        setup_yr,
        refill,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn exchange_anchors_async<C: AsyncTrapdoorMpcChannel>(
    ch: &mut C,
    epoch: u64,
    threshold: usize,
    range: std::ops::Range<u64>,
    local: &TkdMemberPublicAnchorV3,
    openings: Option<&VerifiedAnchorOpenings>,
    setup_yr: Option<&[Vec<u8>]>,
    refill: Option<(&TkdMemberPublicAnchorV3, &BTreeMap<NodeId, ByteArray<32>>, u64)>,
) -> Result<BTreeMap<NodeId, [u8; 32]>, String> {
    use rta_core::pq_tkd::TKD_SLOT_PUBLIC_BYTES;
    let ids = ch.member_ids().to_vec();
    let threshold_bounds_ok = if refill.is_some() {
        (2..=ids.len()).contains(&threshold)
    } else {
        (2..ids.len()).contains(&threshold)
    };
    if !threshold_bounds_ok
        || range.is_empty()
        || range.end - range.start > 4096
        || setup_yr.is_some() == refill.is_some()
        || setup_yr.is_some_and(|ys| ys.len() != ids.len())
    {
        return Err("invalid anchor verification context".into());
    }
    let prior = refill.map(|(old, _, _)| {
        if old.pool_v_off_packed.values().all(|v| v.len() == 32) {
            Ok(old.clone())
        } else {
            old.compact_for_exchange()
        }
    }).transpose()?;
    let compact = local.compact_for_exchange()?;
    let raw = cbor2::to_canonical_vec(&(compact, prior)).map_err(|e| e.to_string())?;
    const MAX_HEADER: usize = 2 * 1024 * 1024;
    const CHUNK: usize = 96 * 1024;
    let lengths = ch
        .broadcast_public(22, &(raw.len() as u64).to_be_bytes())
        .await?;
    let lengths: Vec<_> = lengths
        .iter()
        .map(|v| {
            let n = u64::from_be_bytes(
                v.as_slice()
                    .try_into()
                    .map_err(|_| "invalid anchor length")?,
            );
            if n > MAX_HEADER as u64 {
                return Err("oversize anchor");
            }
            Ok(n as usize)
        })
        .collect::<Result<_, _>>()?;
    if lengths.len() != ids.len() {
        return Err("missing anchor lengths".into());
    }
    let mut buffers = vec![Vec::new(); ids.len()];
    for off in (0..*lengths.iter().max().unwrap()).step_by(CHUNK) {
        let chunk = raw.get(off..).unwrap_or_default();
        let chunks = ch
            .broadcast_public(22, &chunk[..chunk.len().min(CHUNK)])
            .await?;
        if chunks.len() != ids.len() {
            return Err("missing anchor messages".into());
        }
        for ((buf, part), &len) in buffers.iter_mut().zip(chunks).zip(&lengths) {
            if part.len() != len.saturating_sub(off).min(CHUNK) {
                return Err("truncated anchor header".into());
            }
            buf.extend(part);
        }
    }
    let mut checked = BTreeMap::new();
    let mut headers = Vec::new();
    let mut retained = Vec::new();
    for (i, (&id, buf)) in ids.iter().zip(buffers).enumerate() {
        let (anchor, old_tree): (TkdMemberPublicAnchorV3, Option<TkdMemberPublicAnchorV3>) =
            cbor2::from_slice(&buf).map_err(|e| format!("invalid anchor from {id}: {e}"))?;
        if anchor.perturb_commitments.len() > 4096
            || anchor.pool_v_off_packed.values().any(|v| v.len() != 32)
            || anchor.perturb_commitments.keys().any(|&slot| {
                slot >= range.end && slot != rta_core::pq_tkd::TKD_RESHARE_SELFTEST_SLOT_ID
            })
        {
            return Err(format!("invalid slot window from {id}"));
        }
        unpack_poly_vec_mp12_30(&anchor.yr_packed, TKD_K_MP12 * TKD_M1_MP12)?;
        unpack_poly_vec_mp12_30(&anchor.zr_packed, TKD_BIND_ROWS_MP12 * TKD_M1_MP12)?;
        let _ = rta_zk::poseidon::bytes_to_digest(&anchor.epoch_pad_commitment)?;
        for c in anchor.perturb_commitments.values() {
            let _ = rta_zk::poseidon::bytes_to_digest(c)?;
        }
        if let Some(ys) = setup_yr {
            if anchor.yr_packed.as_slice() != ys[i].as_slice() || old_tree.is_some() || !anchor.perturb_commitments.keys().copied().eq(range.clone()) {
                return Err(format!("unverified setup anchor from {id}"));
            }
        } else if let Some((_, expected, first_unused)) = refill {
            let old = old_tree.ok_or("missing prior tree")?;
            let slots = retained_slots(&old, &anchor, epoch, id,
                expected.get(&id).ok_or("missing finalized member anchor")?,
                first_unused, &range)?;
            retained.push((old, slots));
        }
        if let Some(verified) = openings {
            verified.matches(epoch, threshold, &range, id, &anchor)?;
        } else if refill.is_some() {
            return Err("missing refill opening checks".into());
        }
        let pos = anchor.perturb_commitments.range(..range.start).count();
        checked.insert(id, anchor.anchor_commitment(epoch, id)?);
        headers.push((anchor, pos));
    }
    if !retained.is_empty() {
        let me = ids
            .iter()
            .position(|&id| id == ch.local_id())
            .ok_or("unknown refill participant")?;
        let max = retained
            .iter()
            .map(|(_, slots)| slots.len())
            .max()
            .unwrap_or_default();
        const PER_FRAME: usize = CHUNK / TKD_SLOT_PUBLIC_BYTES;
        for offset in (0..max).step_by(PER_FRAME) {
            let mut opening = Vec::with_capacity(CHUNK);
            for (slot, ..) in retained[me].1.iter().skip(offset).take(PER_FRAME) {
                let leaf = local
                    .pool_v_off_packed
                    .get(slot)
                    .ok_or("missing retained opening")?;
                if leaf.len() != TKD_SLOT_PUBLIC_BYTES {
                    return Err("wrong retained opening size".into());
                }
                opening.extend_from_slice(leaf);
            }
            let rows = ch.broadcast_public(52, &opening).await?;
            if rows.len() != ids.len() {
                return Err("missing retained openings".into());
            }
            for (((old, slots), (next, _)), raw) in retained.iter().zip(&headers).zip(rows) {
                let page = slots.get(offset..).unwrap_or_default();
                let page = &page[..page.len().min(PER_FRAME)];
                if raw.len() != page.len() * TKD_SLOT_PUBLIC_BYTES {
                    return Err("unexpected retained opening size".into());
                }
                for (&(slot, old_pos, new_pos), leaf) in
                    page.iter().zip(raw.chunks_exact(TKD_SLOT_PUBLIC_BYTES))
                {
                    old.verify_public_leaf(old_pos, slot, leaf)?;
                    next.verify_public_leaf(new_pos, slot, leaf)?;
                }
            }
        }
    }
    let basis = &ids[..threshold];
    let at_zero = lagrange_weights_at_mp12(basis, 0)?;
    let at_rest: Vec<_> = ids[threshold..]
        .iter()
        .map(|&id| lagrange_weights_at_mp12(basis, eval_point_mp12(id)?))
        .collect::<Result<_, String>>()?;
    const IMAGE_BYTES: usize = TKD_SLOT_PUBLIC_BYTES / 2;
    const IMAGES_PER_FRAME: usize = CHUNK / IMAGE_BYTES;
    let mut page = Vec::new();
    for (off, slot) in range.clone().enumerate() {
        let pos_in_page = off % IMAGES_PER_FRAME;
        if pos_in_page == 0 {
            let mut images = Vec::with_capacity(CHUNK);
            for sid in slot..range.end.min(slot + IMAGES_PER_FRAME as u64) {
                let pair = local
                    .pool_v_off_packed
                    .get(&sid)
                    .ok_or("missing local slot")?;
                if pair.len() != TKD_SLOT_PUBLIC_BYTES {
                    return Err("bad local slot size".into());
                }
                images.extend_from_slice(&pair[IMAGE_BYTES..]);
            }
            page = ch.broadcast_public(51, &images).await?;
            if page.len() != ids.len() || page.iter().any(|p| p.len() != images.len()) {
                return Err("incomplete slot images".into());
            }
        }
        let pair = local
            .pool_v_off_packed
            .get(&slot)
            .ok_or("missing local slot")?;
        if pair.len() != TKD_SLOT_PUBLIC_BYTES {
            return Err("bad local slot size".into());
        }
        let common = unpack_poly_vec_mp12_30(&pair[..IMAGE_BYTES], TKD_K_MP12)?;
        let mut values = Vec::new();
        for ((anchor, pos), images) in headers.iter().zip(&page) {
            let image = &images[pos_in_page * IMAGE_BYTES..(pos_in_page + 1) * IMAGE_BYTES];
            let row = unpack_poly_vec_mp12_30(image, TKD_K_MP12)?;
            let mut opening = pair[..TKD_SLOT_PUBLIC_BYTES / 2].to_vec();
            opening.extend(image);
            anchor.verify_public_leaf(pos + off, slot, &opening)?;
            values.push(row);
        }
        for (weights, expected) in
            std::iter::once((&at_zero, &common)).chain(at_rest.iter().zip(&values[threshold..]))
        {
            for row in 0..TKD_K_MP12 {
                let mut v = PolyMp12::ZERO;
                for (&w, item) in weights.iter().zip(&values) {
                    v = v.add(&item[row].scale(w));
                }
                if v != expected[row] {
                    return Err(format!("inconsistent public image at slot {slot}"));
                }
            }
        }
    }
    Ok(checked)
}

/// Finalizes a participant's zero-kernel pad `(s_pad, e_pad, salt_pad)`, public anchor
/// `(Y_R^{(i)}, Z_R^{(i)}, C_pad_i^{(e)})`, offline perturbation pool, and full committee
/// `Poseidon2KoalaBear` commitment map over `TrapdoorMpcChannel`.
#[allow(clippy::too_many_arguments)]
pub fn finalize_mp12_epoch_from_r_share<C: TrapdoorMpcChannel>(
    ch: &mut C,
    epoch: u64,
    threshold: usize,
    pool_slots: usize,
    mpk: TkdIbeMasterPublicKeyV3,
    b_ntt: &[[NttPolyMp12; TKD_M1_MP12]; TKD_K_MP12],
    r_share: Box<[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]>,
    prf_book: PairwisePrfBook,
) -> Result<DistributedMp12EpochMemberOut, String> {
    rta_core::bitsliced_mpc::poll_ready_mpc_future(finalize_epoch_async(
        ch,
        epoch,
        threshold,
        pool_slots,
        mpk,
        b_ntt,
        r_share,
        prf_book,
        Custody::Independent,
    ))
}

/// Only in-process joint-custody ceremonies (where `verify_joint_mp12_material` checks every raw
/// share across all committee members) and fast non-STARK `ProtocolMeter` audits choose `Joint`.
#[derive(Clone, Copy)]
pub(crate) enum Custody {
    Independent,
    Joint,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn finalize_epoch_async<C: AsyncTrapdoorMpcChannel>(
    ch: &mut C,
    epoch: u64,
    threshold: usize,
    pool_slots: usize,
    mpk: TkdIbeMasterPublicKeyV3,
    b_ntt: &[[NttPolyMp12; TKD_M1_MP12]; TKD_K_MP12],
    r_share: Box<[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]>,
    prf_book: PairwisePrfBook,
    custody: Custody,
) -> Result<DistributedMp12EpochMemberOut, String> {
    let my_id = ch.local_id();
    let ids = ch.member_ids().to_vec();
    if !(2..ids.len()).contains(&threshold) {
        return Err("INVALID_TKD_EPOCH_THRESHOLD".into());
    }
    let deg = threshold - 1;
    let f_priv = mp12_offline_privacy(ids.len(), threshold)?;
    let pub_mats = expand_mp12_public_matrices(&mpk.rho_a);

    // 1. Distributed `12 x 12` Schur-complement factor `[L_{R, q2}]` MPC + 1-round perturbation pool:
    let lr_q2 = rta_core::pq_tkd::SecretMatrix(
        run_schur_factor_lr_mpc_async(ch, deg, f_priv, &r_share).await?,
    );
    let (perturbation_pool, pool_v_off_packed) = run_offline_perturbation_pool_mpc_async(
        ch,
        epoch,
        deg,
        f_priv,
        pool_slots,
        &pub_mats.a0_ntt,
        b_ntt,
        &r_share,
        &lr_q2,
    )
    .await?;
    // 2. Sample private zero-kernel ternary pad `(s_pad, e_pad, salt_pad)` and compute `(Y_R^{(i)}, Z_R^{(i)})`
    //    matching `TkdExtractShareAir` (`Y_R = A_0 R^{(i)}`, `Z_R = A_bind R^{(i)} + s_pad A_pad + e_pad`):
    let mut r_i_ntt: Vec<[NttPolyMp12; TKD_M1_MP12]> =
        vec![[NttPolyMp12::ZERO; TKD_M1_MP12]; TKD_M0_MP12];
    for l in 0..TKD_M0_MP12 {
        for n in 0..TKD_M1_MP12 {
            r_i_ntt[l][n] = PolyMp12(r_share[l][n]).ntt();
        }
    }

    let mut yr_vec = Vec::with_capacity(TKD_K_MP12 * TKD_M1_MP12);
    for row in 0..TKD_K_MP12 {
        for col in 0..TKD_M1_MP12 {
            let mut acc = NttPolyMp12::ZERO;
            for l in 0..TKD_M0_MP12 {
                acc.add_assign(&pub_mats.a0_ntt[row][l].pointwise_mul(&r_i_ntt[l][col]));
            }
            yr_vec.push(acc.inv_ntt());
        }
    }

    let mut s_pad: Box<[[[i8; MP12_N]; TKD_K_TPK]; TKD_BIND_ROWS_MP12]> =
        vec![[[0i8; MP12_N]; TKD_K_TPK]; TKD_BIND_ROWS_MP12]
            .into_boxed_slice()
            .try_into()
            .unwrap();
    let mut e_pad: Box<[[[i8; MP12_N]; TKD_M1_MP12]; TKD_BIND_ROWS_MP12]> =
        vec![[[0i8; MP12_N]; TKD_M1_MP12]; TKD_BIND_ROWS_MP12]
            .into_boxed_slice()
            .try_into()
            .unwrap();
    for r in 0..TKD_BIND_ROWS_MP12 {
        for k in 0..TKD_K_TPK {
            s_pad[r][k] = core::array::from_fn(|_| (ch.rng_mut().random_range(0..3u8) as i8) - 1);
        }
        for c in 0..TKD_M1_MP12 {
            e_pad[r][c] = core::array::from_fn(|_| (ch.rng_mut().random_range(0..3u8) as i8) - 1);
        }
    }
    let mut salt_pad = [0u8; 32];
    ch.rng_mut().fill(&mut salt_pad);

    let a_bind_ntt: Vec<[NttPolyMp12; TKD_M0_MP12]> = (0..TKD_BIND_ROWS_MP12)
        .map(|r| core::array::from_fn(|c| PolyMp12(pub_mats.a_bind[r][c]).ntt()))
        .collect();
    let a_pad_ntt: Vec<[NttPolyMp12; TKD_M1_MP12]> = (0..TKD_K_TPK)
        .map(|r| core::array::from_fn(|c| PolyMp12(pub_mats.a_pad[r][c]).ntt()))
        .collect();
    let mut s_pad_ntt: Vec<[NttPolyMp12; TKD_K_TPK]> = (0..TKD_BIND_ROWS_MP12)
        .map(|r| {
            core::array::from_fn(|p| {
                PolyMp12(core::array::from_fn(|m| signed_to_mp12(s_pad[r][p][m] as i64))).ntt()
            })
        })
        .collect();

    let mut zr_vec = Vec::with_capacity(TKD_BIND_ROWS_MP12 * TKD_M1_MP12);
    for row in 0..TKD_BIND_ROWS_MP12 {
        for col in 0..TKD_M1_MP12 {
            let mut acc = NttPolyMp12::ZERO;
            for l in 0..TKD_M0_MP12 {
                acc.add_assign(&a_bind_ntt[row][l].pointwise_mul(&r_i_ntt[l][col]));
            }
            for p in 0..TKD_K_TPK {
                acc.add_assign(&s_pad_ntt[row][p].pointwise_mul(&a_pad_ntt[p][col]));
            }
            let e_poly =
                PolyMp12(core::array::from_fn(|m| signed_to_mp12(e_pad[row][col][m] as i64)));
            zr_vec.push(acc.inv_ntt().add(&e_poly));
        }
    }
    r_i_ntt.zeroize();
    s_pad_ntt.zeroize();

    let mut pad_trits = pack_pad_trit_polys_canonical(&s_pad, &e_pad);
    let epoch_pad_com =
        compute_mp12_ternary_pad_commitment(epoch, my_id, &pad_trits, &salt_pad)?;
    for p in pad_trits.iter_mut() {
        p.zeroize();
    }

    let yr_packed = pack_poly_slice_mp12_30(&yr_vec);
    let zr_packed = pack_poly_slice_mp12_30(&zr_vec);

    // Publicly verify across all `n` members that `Y_R^{(i)}` is degree-`deg` consistent with `G - B`!
    let all_yr_raw = ch.broadcast_public(24, &yr_packed).await?;
    if all_yr_raw.len() != ids.len() {
        return Err("incomplete MP12 Y roster".into());
    }
    let b_expected_polys = unpack_poly_vec_mp12_30(&mpk.b_packed, TKD_K_MP12 * TKD_M1_MP12)?;
    let mut parsed_yr = Vec::with_capacity(ids.len());
    for raw in &all_yr_raw {
        parsed_yr.push(unpack_poly_vec_mp12_30(raw, TKD_K_MP12 * TKD_M1_MP12)?);
    }
    let basis = &ids[..=deg];
    let w_zero = lagrange_weights_at_mp12(basis, 0)?;
    for row in 0..TKD_K_MP12 {
        for col in 0..TKD_M1_MP12 {
            let p_idx = row * TKD_M1_MP12 + col;
            let mut ar0 = PolyMp12::ZERO;
            for (b_i, &w) in w_zero.iter().enumerate() {
                ar0 = ar0.add(&parsed_yr[b_i][p_idx].scale(w));
            }
            let mut g_minus_ar = PolyMp12::ZERO.sub(&ar0);
            if col / TKD_GADGET_DIGITS == row {
                let d = col % TKD_GADGET_DIGITS;
                g_minus_ar.0[0] = add_mp12_fast(g_minus_ar.0[0], 1u32 << (6 * d));
            }
            if g_minus_ar != b_expected_polys[p_idx] {
                return Err("TKD_ANCHOR_YR_MPK_CONSISTENCY_FAILED".into());
            }
        }
    }
    for (chk_off, &chk_id) in ids[deg + 1..].iter().enumerate() {
        let w_chk = lagrange_weights_at_mp12(basis, eval_point_mp12(chk_id)?)?;
        for p_idx in 0..(TKD_K_MP12 * TKD_M1_MP12) {
            let mut exp_p = PolyMp12::ZERO;
            for (b_i, &w) in w_chk.iter().enumerate() {
                exp_p = exp_p.add(&parsed_yr[b_i][p_idx].scale(w));
            }
            if exp_p != parsed_yr[deg + 1 + chk_off][p_idx] {
                return Err(format!("TKD_ANCHOR_YR_DEGREE_MISMATCH"));
            }
        }
    }

    let perturb_commitments: BTreeMap<u64, ByteArray<32>> = perturbation_pool
        .iter()
        .map(|(&sid, sl)| (sid, ByteArray::new(sl.perturbation_commitment)))
        .collect();
    let public_anchor = TkdMemberPublicAnchorV3 {
        yr_packed: ByteBuf::from(yr_packed),
        zr_packed: ByteBuf::from(zr_packed),
        epoch_pad_commitment: ByteArray::new(epoch_pad_com),
        perturb_commitments,
        pool_v_off_packed,
    };
    // Negotiate pairwise PRF seeds over authenticated AEAD channel if not pre-supplied:
    let mut prf_book = prf_book;
    let mut prf_out: Vec<Zeroizing<Vec<u8>>> =
        (0..ids.len()).map(|_| Zeroizing::new(Vec::new())).collect();
    for (idx, &peer_id) in ids.iter().enumerate() {
        if peer_id != my_id && my_id < peer_id && !prf_book.peer_seeds.contains_key(&peer_id) {
            let mut s = [0u8; 32];
            ch.rng_mut().fill(&mut s);
            prf_book.peer_seeds.insert(peer_id, s);
            prf_out[idx] = Zeroizing::new(s.to_vec());
            s.zeroize();
        }
    }
    let prf_in = ch.exchange_private(25, prf_out).await?;
    for (&peer_id, raw) in ids.iter().zip(&prf_in) {
        if peer_id != my_id && peer_id < my_id && !prf_book.peer_seeds.contains_key(&peer_id) {
            let s: [u8; 32] = raw
                .as_slice()
                .try_into()
                .map_err(|_| "INVALID_PAIRWISE_PRF_SEED_LEN".to_string())?;
            prf_book.peer_seeds.insert(peer_id, s);
        }
    }

    let replica_share = ReplicaTkdShare {
        node_id: my_id,
        epoch,
        mpk: mpk.clone(),
        r_trap_share: r_share,
        lr_q2_share: Some(lr_q2),
        r_trap_ntt: Default::default(),
        s_pad,
        e_pad,
        salt_pad,
        public_anchor,
        perturbation_pool,
        prf_book,
        runtime_slots: std::sync::Mutex::new(ReplicaSlotRuntime::default()),
    };
    let range = 0..pool_slots.max(1) as u64;
    let openings = match custody {
        Custody::Independent => Some(
            verify_mp12_private_openings_async(ch, &replica_share, range.clone()).await?,
        ),
        Custody::Joint => None,
    };
    let all_member_commitments = exchange_anchors_async(
        ch,
        epoch,
        threshold,
        range,
        &replica_share.public_anchor,
        openings.as_ref(),
        Some(&all_yr_raw),
        None,
    )
    .await?;
    Ok(DistributedMp12EpochMemberOut {
        mpk,
        replica_share,
        all_member_commitments,
    })
}

/// Runs the full single-participant dealerless Module-MP12 Genesis Trapdoor DKG over `TrapdoorMpcChannel`
/// (`R` is never reconstructed; `B = G - A_0 [R] mod Q_MP12` is opened linearly from degree-`d` shares).
pub fn run_participant_mp12_trapdoor_dkg<C: TrapdoorMpcChannel>(
    ch: &mut C,
    epoch: u64,
    threshold: usize,
    pool_slots: usize,
    prf_book: PairwisePrfBook,
) -> Result<DistributedMp12EpochMemberOut, String> {
    let _hw = rta_ct::hw::HardwareCtGuard::enter();
    rta_ct::run_and_wipe_stack::<65536, _>(|| {
        rta_core::bitsliced_mpc::poll_ready_mpc_future(participant_dkg_async(
            ch,
            epoch,
            threshold,
            pool_slots,
            prf_book,
            None,
            Custody::Independent,
        ))
    })
}

/// Independent dealerless DKG under a genesis-pinned matrix. The caller must
/// authenticate the plan, use fresh private randomness and a fresh channel
/// instance. The broadcast fixes the complete plan before any private draw.
pub fn run_participant_mp12_trapdoor_dkg_for_plan<C: TrapdoorMpcChannel>(
    ch: &mut C,
    epoch: u64,
    threshold: usize,
    pool_slots: usize,
    prf_book: PairwisePrfBook,
    plan_id: [u8; 32],
    genesis: &rta_core::pq_tkd::ValidatedTkdMpk,
) -> Result<DistributedMp12EpochMemberOut, String> {
    if plan_id == [0; 32] || epoch == 0 {
        return Err("INVALID_TKD_PLAN".into());
    }
    let _hw = rta_ct::hw::HardwareCtGuard::enter();
    rta_ct::run_and_wipe_stack::<65536, _>(|| {
        rta_core::bitsliced_mpc::poll_ready_mpc_future(participant_dkg_async(
            ch,
            epoch,
            threshold,
            pool_slots,
            prf_book,
            Some((plan_id, *genesis.raw_mpk().rho_a)),
            Custody::Independent,
        ))
    })
}

pub(crate) async fn participant_dkg_async<C: AsyncTrapdoorMpcChannel>(
    ch: &mut C,
    epoch: u64,
    threshold: usize,
    pool_slots: usize,
    prf_book: PairwisePrfBook,
    plan: Option<([u8; 32], [u8; 32])>,
    custody: Custody,
) -> Result<DistributedMp12EpochMemberOut, String> {
    let ids = ch.member_ids().to_vec();
    let n = ids.len();
    if threshold < 2 || threshold >= n {
        return Err(format!("INVALID_TKD_DKG_THRESHOLD: {threshold} of {n}"));
    }
    let deg = threshold - 1;
    let f_priv = mp12_offline_privacy(n, threshold)?;

    let rho_a = if let Some((plan_id, rho)) = plan {
        if n > 31
            || threshold > MAX_TKD_THRESHOLD
            || !ids.contains(&ch.local_id())
            || ids.windows(2).any(|w| w[0] >= w[1])
            || pool_slots == 0
            || pool_slots > rta_core::threshold::MASTER_LIMIT as usize
        {
            return Err("INVALID_TKD_PLAN".into());
        }
        lagrange_mp12_at_zero(&ids)?;
        let digest = rta_zk::threshold::hash(
            "TkdDkgPlan",
            &(
                ByteArray::new(plan_id),
                ByteArray::new(rho),
                epoch,
                threshold as u64,
                pool_slots as u64,
                &ids,
            ),
        )?;
        let peers = ch.broadcast_public(37, &digest).await?;
        if peers.len() != n || peers.iter().any(|v| v.as_slice() != digest) {
            return Err("TKD_DKG_PLAN_MISMATCH".into());
        }
        rho
    } else {
        channel_coin_toss_async(ch, b"rho_a").await?
    };
    let pub_mats = expand_mp12_public_matrices(&rho_a);

    let r_total = TKD_M0_MP12 * TKD_M1_MP12 * MP12_N;
    let r_flat = channel_sample_uniform_eta2_async(ch, deg, f_priv, r_total).await?;
    let mut r_share: Box<[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]> =
        vec![[[0u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]
            .into_boxed_slice()
            .try_into()
            .unwrap();
    for l in 0..TKD_M0_MP12 {
        for c in 0..TKD_M1_MP12 {
            let base = (l * TKD_M1_MP12 + c) * MP12_N;
            r_share[l][c].copy_from_slice(&r_flat[base..base + MP12_N]);
        }
    }

    let mut r_ntt = vec![[NttPolyMp12::ZERO; TKD_M1_MP12]; TKD_M0_MP12];
    for l in 0..TKD_M0_MP12 {
        for c in 0..TKD_M1_MP12 {
            r_ntt[l][c] = PolyMp12(r_share[l][c]).ntt();
        }
    }
    let mut b_share_flat =
        Zeroizing::new(Vec::with_capacity(TKD_K_MP12 * TKD_M1_MP12 * MP12_N));
    for row in 0..TKD_K_MP12 {
        for col in 0..TKD_M1_MP12 {
            let mut ar_ntt = NttPolyMp12::ZERO;
            for l in 0..TKD_M0_MP12 {
                ar_ntt.add_assign(&pub_mats.a0_ntt[row][l].pointwise_mul(&r_ntt[l][col]));
            }
            let mut poly = PolyMp12::ZERO.sub(&ar_ntt.inv_ntt());
            if col / TKD_GADGET_DIGITS == row {
                let d = col % TKD_GADGET_DIGITS;
                poly.0[0] = add_mp12_fast(poly.0[0], 1u32 << (6 * d));
            }
            b_share_flat.extend_from_slice(&poly.0);
        }
    }
    r_ntt.zeroize();

    let b_opened = channel_open_degree_checked_async(ch, 23, deg, &b_share_flat).await?;
    let mut b_polys = Vec::with_capacity(TKD_K_MP12 * TKD_M1_MP12);
    let mut b_ntt = vec![[NttPolyMp12::ZERO; TKD_M1_MP12]; TKD_K_MP12];
    for row in 0..TKD_K_MP12 {
        for col in 0..TKD_M1_MP12 {
            let idx = (row * TKD_M1_MP12 + col) * MP12_N;
            let p = PolyMp12(b_opened[idx..idx + MP12_N].try_into().unwrap());
            b_polys.push(p);
            b_ntt[row][col] = p.ntt();
        }
    }
    let b_packed = pack_poly_slice_mp12_30(&b_polys);
    assert_eq!(b_packed.len(), TKD_MPK_B_PACKED_BYTES);
    let mpk_digest = compute_mpk_digest(&rho_a, &b_packed);
    let mpk = TkdIbeMasterPublicKeyV3 {
        version: 3,
        rho_a: ByteArray::new(rho_a),
        b_packed: std::sync::Arc::new(ByteBuf::from(b_packed)),
        mpk_digest: ByteArray::new(mpk_digest),
        threshold,
        num_parties: n,
        dealer_count: f_priv + 1,
    };
    let b_ntt_arr: Box<[[NttPolyMp12; TKD_M1_MP12]; TKD_K_MP12]> =
        b_ntt.into_boxed_slice().try_into().unwrap();

    finalize_epoch_async(
        ch, epoch, threshold, pool_slots, mpk, &b_ntt_arr, r_share, prf_book, custody,
    )
    .await
}

// ============================================================================
// Multi-Party Lockstep AEAD DKG & Zero-Norm-Growth Cross-Epoch Resharing
// ============================================================================

/// Canonical CBOR envelope for one old-epoch signer's `ML-KEM-768` + `ML-DSA-65` + `ChaCha20-Poly1305`
/// encrypted sub-share `R_{i -> j}` handed over during cross-epoch `t-of-n -> t'-of-n'` resharing.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct EncryptedTrapdoorReshareEnvelope {
    #[cbor(key = 1)]
    pub target_epoch: u64,
    #[cbor(key = 2)]
    pub sender: NodeId,
    #[cbor(key = 3)]
    pub receiver: NodeId,
    #[cbor(key = 4)]
    pub kem_ciphertext: ByteArray<MLKEM768_CT_BYTES>,
    #[cbor(key = 5)]
    pub ciphertext_and_tag: ByteBuf,
    #[cbor(key = 6)]
    pub signature: ByteBuf,
}

impl EncryptedTrapdoorReshareEnvelope {
    fn aad_bytes(
        chain_id: &str,
        target_epoch: u64,
        mpk_digest: &[u8; 32],
        sender: NodeId,
        receiver: NodeId,
        kem_ct: &[u8; MLKEM768_CT_BYTES],
        dealer_root: &[u8; 32],
    ) -> Vec<u8> {
        let mut h = Sha3_256::new();
        h.update(b"RTA-TKD-RESHARE-AAD-V4|");
        h.update(dealer_root);
        h.update((chain_id.len() as u32).to_be_bytes());
        h.update(chain_id.as_bytes());
        h.update(target_epoch.to_be_bytes());
        h.update(mpk_digest);
        h.update(sender.to_be_bytes());
        h.update(receiver.to_be_bytes());
        h.update(kem_ct);
        h.finalize().to_vec()
    }

    fn signing_digest(aad: &[u8], ct_and_tag: &[u8]) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"RTA-TKD-RESHARE-SIG-V3|");
        h.update(aad);
        h.update((ct_and_tag.len() as u64).to_be_bytes());
        h.update(ct_and_tag);
        h.finalize().into()
    }
}

fn derive_reshare_aead_key_nonce(ss: &[u8; 32], aad: &[u8]) -> (Zeroizing<[u8; 32]>, [u8; 12]) {
    let mut hk = Sha3_256::new();
    hk.update(b"RTA-TKD-RESHARE-KEY-V3|");
    hk.update(ss);
    hk.update(aad);
    let key: [u8; 32] = hk.finalize().into();

    let mut hn = Sha3_256::new();
    hn.update(b"RTA-TKD-RESHARE-IV-V3|");
    hn.update(ss);
    hn.update(aad);
    let full_n: [u8; 32] = hn.finalize().into();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&full_n[..12]);
    (Zeroizing::new(key), nonce)
}

/// Self-contained signed reshare dealer package transmitted to an incoming epoch member,
/// bundling the `ML-KEM-768` + `ML-DSA-65` + `ChaCha20-Poly1305` sub-share envelope together
/// with the dealer's public polynomial image commitments `(dealer_yr_packed, coeff_images_packed)`
/// committed into the signed AEAD AAD (`dealer_root`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SealedTrapdoorResharePackage {
    #[cbor(key = 1)]
    pub envelope: EncryptedTrapdoorReshareEnvelope,
    #[cbor(key = 2)]
    pub dealer_yr_packed: ByteBuf,
    #[cbor(key = 3)]
    pub coeff_images_packed: Vec<ByteBuf>,
}

pub(crate) fn compute_reshare_dealer_root(
    session_id: &[u8; 32],
    dealer_id: NodeId,
    new_threshold: usize,
    dealer_yr_packed: &[u8],
    coeff_images_packed: &[ByteBuf],
) -> [u8; 32] {
    let mut transcript = Sha3_256::new();
    transcript.update(b"RTA-TKD-RESHARE-DEALER-V1|");
    transcript.update(session_id);
    transcript.update(dealer_id.to_be_bytes());
    transcript.update((new_threshold as u32).to_be_bytes());
    transcript.update(dealer_yr_packed);
    for packed in coeff_images_packed {
        transcript.update(packed);
    }
    transcript.finalize().into()
}

/// Seals outgoing dealer `old_id`'s degree-`(new_threshold - 1)` sub-shares of `old_rep.r_trap_share`
/// for every `new_id` in `new_member_ids` using explicit `rng` entropy (zero ambient OS RNG calls),
/// returning `(per_receiver_packages, per_receiver_plaintext_sha3)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_reshare_dealer_packages<R: Rng>(
    chain_id: &str,
    session_id: [u8; 32],
    preserved_mpk: &TkdIbeMasterPublicKeyV3,
    old_id: NodeId,
    old_rep: &ReplicaTkdShare,
    finalized_anchors: &BTreeMap<NodeId, ByteArray<32>>,
    enforce_pinned_anchor: bool,
    old_priv_id: &MpcPeerPrivateIdentity,
    new_epoch: u64,
    new_threshold: usize,
    new_member_ids: &[NodeId],
    new_pub_ids: &BTreeMap<NodeId, MpcPeerPublicIdentity>,
    rng: &mut R,
) -> Result<(BTreeMap<NodeId, SealedTrapdoorResharePackage>, BTreeMap<NodeId, [u8; 32]>), String> {
    if old_rep.mpk.rho_a != preserved_mpk.rho_a
        || old_rep.mpk.b_packed != preserved_mpk.b_packed
        || old_rep.mpk.mpk_digest != preserved_mpk.mpk_digest
        || old_rep.node_id != old_id
        || old_rep.epoch.checked_add(1) != Some(new_epoch)
    {
        return Err("OLD_QUORUM_MPK_MISMATCH".into());
    }
    if enforce_pinned_anchor {
        let header = rta_core::pq_tkd::tkd_epoch_header(old_rep)?;
        let verified = rta_core::pq_tkd::verify_tkd_vault_bytes_and_anchor_commitment(
            old_rep.epoch,
            old_id,
            &header,
        )?;
        if finalized_anchors.get(&old_id).map(|a| **a) != Some(verified) {
            return Err("UNPINNED_RESHARE_DEALER_ANCHOR".into());
        }
    }

    let deg_new = new_threshold - 1;
    let total_polys = TKD_M0_MP12 * TKD_M1_MP12;
    let new_eval_xs: Vec<u32> = new_member_ids
        .iter()
        .map(|&id| eval_point_mp12(id))
        .collect::<Result<_, _>>()?;
    let mut higher = Zeroizing::new(vec![0u32; deg_new]);
    let mut coefficients = Zeroizing::new(vec![vec![PolyMp12::ZERO; total_polys]; deg_new]);
    let mut sub_polys_per_new: Vec<Vec<PolyMp12>> = (0..new_member_ids.len())
        .map(|_| Vec::with_capacity(total_polys))
        .collect();
    for l in 0..TKD_M0_MP12 {
        for c in 0..TKD_M1_MP12 {
            let mut per_new_coeffs = vec![[0u32; MP12_N]; new_member_ids.len()];
            for m in 0..MP12_N {
                let s0 = old_rep.r_trap_share[l][c][m];
                for (d, coeff) in higher.iter_mut().enumerate() {
                    *coeff = rng.random_range(0..Q_MP12);
                    coefficients[d][l * TKD_M1_MP12 + c].0[m] = *coeff;
                }
                for (r_idx, &x_j) in new_eval_xs.iter().enumerate() {
                    per_new_coeffs[r_idx][m] = eval_poly_mp12(s0, &higher, x_j);
                }
            }
            for (r_idx, coeffs) in per_new_coeffs.into_iter().enumerate() {
                sub_polys_per_new[r_idx].push(PolyMp12(coeffs));
            }
        }
    }

    let mut coeff_images_packed = Vec::with_capacity(deg_new);
    for coeff in coefficients.iter() {
        let packed = rta_core::pq_tkd::mp12_reshare_image(&preserved_mpk.rho_a, coeff)?;
        coeff_images_packed.push(ByteBuf::from(packed));
    }
    drop(coefficients);
    let dealer_yr_packed = old_rep.public_anchor.yr_packed.clone();
    let root = compute_reshare_dealer_root(
        &session_id,
        old_id,
        new_threshold,
        &dealer_yr_packed,
        &coeff_images_packed,
    );

    let mut packages = BTreeMap::new();
    let mut pinned = BTreeMap::new();
    for (r_idx, &new_id) in new_member_ids.iter().enumerate() {
        let mut packed = Zeroizing::new(pack_poly_slice_mp12_30(&sub_polys_per_new[r_idx]));
        sub_polys_per_new[r_idx].zeroize();
        pinned.insert(new_id, Sha3_256::digest(packed.as_slice()).into());

        let pub_new = new_pub_ids
            .get(&new_id)
            .ok_or_else(|| format!("MISSING_NEW_SIGNER_PUBLIC_IDENTITY_{new_id}"))?;
        let ek = ml_kem_768::EncapsKey::try_from_bytes(*pub_new.kem_ek)
            .map_err(|e| format!("INVALID_NEW_KEM_EK: {e}"))?;
        let mut kem_seed = Zeroizing::new([0u8; 32]);
        let mut sig_seed = Zeroizing::new([0u8; 32]);
        rng.fill(&mut *kem_seed);
        rng.fill(&mut *sig_seed);
        let (ssk, kem_ct) = ek.encaps_from_seed(&kem_seed);
        let kem_ct_bytes = kem_ct.into_bytes();
        let ss_bytes = Zeroizing::new(ssk.into_bytes());
        let aad = EncryptedTrapdoorReshareEnvelope::aad_bytes(
            chain_id,
            new_epoch,
            &preserved_mpk.mpk_digest,
            old_id,
            new_id,
            &kem_ct_bytes,
            &root,
        );
        let (aead_key, nonce) = derive_reshare_aead_key_nonce(&ss_bytes, &aad);
        let cipher = ChaCha20Poly1305::new((&*aead_key).into());
        let ct_and_tag = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: &packed,
                    aad: &aad,
                },
            )
            .map_err(|_| "RESHARE_AEAD_ENCRYPT_FAILED".to_string())?;
        packed.zeroize();

        let sig_digest = EncryptedTrapdoorReshareEnvelope::signing_digest(&aad, &ct_and_tag);
        let sig = old_priv_id.sign_context_with_seed(
            &sig_seed,
            RESHARE_HANDOVER_SIG_CTX,
            &sig_digest,
        )?;
        packages.insert(
            new_id,
            SealedTrapdoorResharePackage {
                envelope: EncryptedTrapdoorReshareEnvelope {
                    target_epoch: new_epoch,
                    sender: old_id,
                    receiver: new_id,
                    kem_ciphertext: ByteArray::new(kem_ct_bytes),
                    ciphertext_and_tag: ByteBuf::from(ct_and_tag),
                    signature: ByteBuf::from(sig.to_vec()),
                },
                dealer_yr_packed: dealer_yr_packed.clone(),
                coeff_images_packed: coeff_images_packed.clone(),
            },
        );
    }
    Ok((packages, pinned))
}

/// Verifies the `ML-DSA-65` signature, `ML-KEM-768` + `ChaCha20-Poly1305` decryption, and
/// `A_0 * R_{old -> new}` polynomial image consistency of a [`SealedTrapdoorResharePackage`],
/// returning `(sub_polys, dealer_root, plaintext_sha3)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_and_decrypt_reshare_package(
    chain_id: &str,
    session_id: &[u8; 32],
    preserved_mpk: &TkdIbeMasterPublicKeyV3,
    new_epoch: u64,
    new_threshold: usize,
    old_id: NodeId,
    old_pub_id: &MpcPeerPublicIdentity,
    new_id: NodeId,
    new_priv_id: &MpcPeerPrivateIdentity,
    pkg: &SealedTrapdoorResharePackage,
) -> Result<(Zeroizing<Vec<PolyMp12>>, [u8; 32], [u8; 32]), String> {
    let env = &pkg.envelope;
    if env.target_epoch != new_epoch
        || env.sender != old_id
        || env.receiver != new_id
        || pkg.coeff_images_packed.len() != new_threshold.saturating_sub(1)
    {
        return Err("INVALID_RESHARE_PACKAGE_HEADER".into());
    }
    let dealer_root = compute_reshare_dealer_root(
        session_id,
        old_id,
        new_threshold,
        &pkg.dealer_yr_packed,
        &pkg.coeff_images_packed,
    );
    let aad = EncryptedTrapdoorReshareEnvelope::aad_bytes(
        chain_id,
        new_epoch,
        &preserved_mpk.mpk_digest,
        old_id,
        new_id,
        &env.kem_ciphertext,
        &dealer_root,
    );
    let sig_digest = EncryptedTrapdoorReshareEnvelope::signing_digest(&aad, &env.ciphertext_and_tag);
    let raw_sig: [u8; SIG_BYTES] = env
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| "INVALID_RESHARE_SIG_LEN".to_string())?;
    let old_pk = ml_dsa_65::PublicKey::try_from_bytes(*old_pub_id.auth_pk)
        .map_err(|e| format!("INVALID_OLD_AUTH_PK: {e}"))?;
    if !old_pk.verify(&sig_digest, &raw_sig, RESHARE_HANDOVER_SIG_CTX) {
        return Err(format!("INVALID_RESHARE_SIGNATURE_FROM_{old_id}"));
    }

    let ss_bytes = new_priv_id.decaps_kem(&env.kem_ciphertext)?;
    let (aead_key, nonce) = derive_reshare_aead_key_nonce(&ss_bytes, &aad);
    let cipher = ChaCha20Poly1305::new((&*aead_key).into());
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: &env.ciphertext_and_tag,
                    aad: &aad,
                },
            )
            .map_err(|_| format!("RESHARE_AEAD_DECRYPT_FAILED_FROM_{old_id}"))?,
    );
    let pt_sha3: [u8; 32] = Sha3_256::digest(pt.as_slice()).into();

    let total_polys = TKD_M0_MP12 * TKD_M1_MP12;
    let sub_polys = Zeroizing::new(
        unpack_poly_vec_mp12_30(&pt, total_polys)
            .map_err(|e| format!("INVALID_RESHARE_ENCODING_FROM_{old_id}: {e}"))?,
    );
    let image_len = TKD_K_MP12 * TKD_M1_MP12;
    let mut images = Vec::with_capacity(1 + pkg.coeff_images_packed.len());
    images.push(unpack_poly_vec_mp12_30(&pkg.dealer_yr_packed, image_len)?);
    for packed_img in &pkg.coeff_images_packed {
        images.push(unpack_poly_vec_mp12_30(packed_img, image_len)?);
    }
    let x = eval_point_mp12(new_id)?;
    let mut expected = vec![PolyMp12::ZERO; image_len];
    for coeff in images.iter().rev() {
        for (v, c) in expected.iter_mut().zip(coeff) {
            *v = v.scale(x).add(c);
        }
    }
    let actual = rta_core::pq_tkd::mp12_reshare_image(&preserved_mpk.rho_a, &sub_polys)?;
    if actual != pack_poly_slice_mp12_30(&expected) {
        return Err(format!("INVALID_RESHARE_IMAGE_FROM_{old_id}_TO_{new_id}"));
    }
    Ok((sub_polys, dealer_root, pt_sha3))
}

fn drive_trapdoor_sans_io_ceremony<R: Rng>(
    parties: BTreeMap<NodeId, crate::protocol_core::TrapdoorDkgStateMachine>,
    rng: &mut R,
) -> Result<BTreeMap<NodeId, DistributedMp12EpochMemberOut>, String> {
    use crate::protocol_core::{
        ProtocolAction, ProtocolOutput, SansIoParty, StepEffects, StepInput, WalFsyncReceipt,
    };

    let mut inbox_txs = BTreeMap::new();
    let mut inbox_rxs = BTreeMap::new();
    let mut party_seeds = BTreeMap::new();
    for &id in parties.keys() {
        let (itx, irx) = mpsc::channel::<(NodeId, Vec<u8>)>();
        inbox_txs.insert(id, itx);
        inbox_rxs.insert(id, irx);
        let mut s = [0u8; 32];
        rng.fill(&mut s);
        party_seeds.insert(id, s);
    }

    let results: BTreeMap<NodeId, Result<DistributedMp12EpochMemberOut, String>> =
        std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(parties.len());
            for (id, mut sm) in parties {
                let peer_txs = inbox_txs.clone();
                let my_rx = inbox_rxs.remove(&id).unwrap();
                let seed = party_seeds.remove(&id).unwrap();
                let h = std::thread::Builder::new()
                    .name(format!("tkd-sans-io-{id}"))
                    .stack_size(2 * 1024 * 1024)
                    .spawn_scoped(s, move || -> Result<DistributedMp12EpochMemberOut, String> {
                        let _hw = rta_ct::hw::HardwareCtGuard::enter();
                        let mut actor_rng = ChaCha20Rng::from_seed(seed);
                        let mut next_entropy = || -> [u8; 32] {
                            let mut e = [0u8; 32];
                            actor_rng.fill(&mut e);
                            e
                        };
                        let dispatch_effects =
                            |sm_ref: &mut crate::protocol_core::TrapdoorDkgStateMachine,
                             eff: StepEffects|
                             -> Result<Option<DistributedMp12EpochMemberOut>, String> {
                                let actions =
                                    if let Some(barrier) = eff.pre_send_wal_barrier().cloned() {
                                        let rec = WalFsyncReceipt::attest_durable(&barrier);
                                        sm_ref.notify_wal_persisted(&barrier);
                                        eff.release_after_wal_fsync(rec)?
                                    } else {
                                        eff.release_immediate()?
                                    };
                                let mut finished = None;
                                for act in actions {
                                    match act {
                                        ProtocolAction::PersistWalBarrier(_) => {}
                                        ProtocolAction::SendDirect { to, payload, .. } => {
                                            peer_txs[&to]
                                                .send((id, payload))
                                                .map_err(|_| format!("PEER_{to}_CHANNEL_CLOSED"))?;
                                        }
                                        ProtocolAction::BroadcastSigned { payload, .. } => {
                                            for (&to, tx) in &peer_txs {
                                                if to != id {
                                                    tx.send((id, payload.clone())).map_err(
                                                        |_| format!("PEER_{to}_CHANNEL_CLOSED"),
                                                    )?;
                                                }
                                            }
                                        }
                                        ProtocolAction::EmitDisputeEvidence(_) => {}
                                        ProtocolAction::Completed(
                                            ProtocolOutput::TrapdoorDkg {
                                                mpk,
                                                replica_share,
                                                all_member_commitments,
                                                ..
                                            },
                                        ) => {
                                            finished = Some(DistributedMp12EpochMemberOut {
                                                mpk,
                                                replica_share: *replica_share,
                                                all_member_commitments,
                                            });
                                        }
                                        ProtocolAction::Completed(_) => {
                                            return Err("UNEXPECTED_TKD_PROTOCOL_OUTPUT".into());
                                        }
                                    }
                                }
                                Ok(finished)
                            };

                        let init_eff = sm.step(StepInput::start(next_entropy()))?;
                        if let Some(out) = dispatch_effects(&mut sm, init_eff)? {
                            return Ok(out);
                        }
                        loop {
                            let (from_peer, wire) = my_rx
                                .recv()
                                .map_err(|_| format!("PEER_{id}_RECV_CLOSED"))?;
                            let eff = sm.step(StepInput::inbound(
                                from_peer,
                                &wire,
                                Some(next_entropy()),
                            ))?;
                            if let Some(out) = dispatch_effects(&mut sm, eff)? {
                                return Ok(out);
                            }
                        }
                    })
                    .expect("spawn tkd-sans-io thread");
                handles.push((id, h));
            }
            handles
                .into_iter()
                .map(|(id, h)| (id, h.join().expect("tkd-sans-io thread join")))
                .collect()
        });

    let mut out = BTreeMap::new();
    for (id, res) in results {
        out.insert(id, res?);
    }
    Ok(out)
}

/// Runs a full dealerless Module-MP12 Genesis Trapdoor DKG across isolated 2 MiB participant threads
/// driving [`crate::protocol_core::TrapdoorDkgStateMachine`] over mutually authenticated
/// `ML-KEM-768` + `ML-DSA-65` AEAD channels.
pub fn run_distributed_mp12_trapdoor_dkg_aead<R: Rng>(
    chain_id: &str,
    epoch: u64,
    threshold: usize,
    pool_slots: usize,
    session_id: [u8; 32],
    priv_ids: &BTreeMap<NodeId, MpcPeerPrivateIdentity>,
    prf_books: &BTreeMap<NodeId, PairwisePrfBook>,
    rng: &mut R,
) -> Result<(TkdIbeMasterPublicKeyV3, BTreeMap<NodeId, ReplicaTkdShare>), String> {
    if !(2..priv_ids.len()).contains(&threshold) {
        return Err("INVALID_TKD_DKG_THRESHOLD".into());
    }
    mp12_offline_privacy(priv_ids.len(), threshold)?;
    let roster: Vec<NodeId> = priv_ids.keys().copied().collect();
    if roster[0] == 0 {
        return Err("INVALID_ZERO_NODE_ID".into());
    }
    let peer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity> = priv_ids
        .iter()
        .map(|(&id, p)| (id, p.public_identity()))
        .collect();
    let pool_eff = pool_slots.max(1);
    let mut parties = BTreeMap::new();
    for (&id, p) in priv_ids {
        let local_clone = p.duplicate();
        let book = prf_books
            .get(&id)
            .cloned()
            .unwrap_or_else(|| PairwisePrfBook {
                peer_seeds: BTreeMap::new(),
            });
        parties.insert(
            id,
            crate::protocol_core::TrapdoorDkgStateMachine::new_dkg_with_options(
                chain_id,
                epoch,
                epoch,
                threshold,
                pool_eff,
                session_id,
                roster.clone(),
                local_clone,
                peer_pubs.clone(),
                book,
                false,
            )?,
        );
    }

    let results = drive_trapdoor_sans_io_ceremony(parties, rng)?;
    let mut mpk_common: Option<TkdIbeMasterPublicKeyV3> = None;
    let mut coms_common: Option<BTreeMap<NodeId, [u8; 32]>> = None;
    let mut replicas = BTreeMap::new();
    for (id, out) in results {
        if let Some(ref exp) = mpk_common {
            if exp != &out.mpk {
                return Err("TKD_DKG_MPK_DISAGREEMENT".into());
            }
        } else {
            mpk_common = Some(out.mpk);
        }
        if let Some(ref exp_c) = coms_common {
            if exp_c != &out.all_member_commitments {
                return Err("TKD_DKG_COMMITMENTS_DISAGREEMENT".into());
            }
        } else {
            coms_common = Some(out.all_member_commitments);
        }
        replicas.insert(id, out.replica_share);
    }
    verify_joint_mp12_material(&replicas, &coms_common.ok_or("missing DKG commitments")?)?;
    Ok((mpk_common.unwrap(), replicas))
}

/// Check the raw coefficient sharings in the joint-custody ceremony. The
/// caller already owns all participants. Never request private shares over RPC
/// or reconstruct an epoch secret to run this check.
pub fn verify_joint_mp12_material(
    replicas: &BTreeMap<NodeId, ReplicaTkdShare>,
    anchors: &BTreeMap<NodeId, [u8; 32]>,
) -> Result<(), String> {
    use rta_core::pq_tkd::{
        try_replica_tkd_share_to_vault_bytes, verify_tkd_vault_bytes_and_anchor_commitment,
    };
    let first = replicas.values().next().ok_or("missing MP12 replicas")?;
    let t = first.mpk.threshold;
    let ids: Vec<_> = replicas.keys().copied().collect();
    mp12_offline_privacy(ids.len(), t)?;
    if first.mpk.num_parties != ids.len() || !replicas.keys().eq(anchors.keys()) {
        return Err("incomplete joint committee".into());
    }
    for (&id, rep) in replicas {
        if rep.node_id != id
            || rep.epoch != first.epoch
            || rep.mpk != first.mpk
            || rep.lr_q2_share.is_none()
            || !rep
                .perturbation_pool
                .keys()
                .eq(first.perturbation_pool.keys())
            || !rep
                .perturbation_pool
                .keys()
                .eq(rep.public_anchor.perturb_commitments.keys())
        {
            return Err("inconsistent joint ceremony material".into());
        }
        let raw = try_replica_tkd_share_to_vault_bytes(rep)?;
        if verify_tkd_vault_bytes_and_anchor_commitment(rep.epoch, id, &raw)? != anchors[&id] {
            return Err("unverified joint ceremony anchor".into());
        }
    }
    for &id in &ids[t..] {
        let weights = lagrange_weights_at_mp12(&ids[..t], eval_point_mp12(id)?)?;
        let other = &replicas[&id];
        let basis: Vec<_> = ids[..t].iter().map(|i| &replicas[i]).collect();
        let check = |expected: u32, value: &dyn Fn(&ReplicaTkdShare) -> u32| {
            let got = weights.iter().zip(&basis).fold(0, |acc, (&w, rep)| {
                add_mp12_fast(acc, mul_fast_mp12(w, value(rep)))
            });
            if got == expected {
                Ok(())
            } else {
                Err("inconsistent joint MP12 share")
            }
        };
        for (l, row) in other.r_trap_share.iter().enumerate() {
            for (c, poly) in row.iter().enumerate() {
                for (j, &value) in poly.iter().enumerate() {
                    check(value, &|r| r.r_trap_share[l][c][j])?;
                }
            }
        }
        for (l, row) in other.lr_q2_share.as_deref().unwrap().iter().enumerate() {
            for (c, poly) in row.iter().enumerate() {
                for (j, &value) in poly.iter().enumerate() {
                    check(value, &|r| r.lr_q2_share.as_deref().unwrap()[l][c][j])?;
                }
            }
        }
        for (&slot, material) in &other.perturbation_pool {
            for (c, poly) in material.perturb_polys.iter().enumerate() {
                for (j, &value) in poly.iter().enumerate() {
                    check(value, &|r| r.perturbation_pool[&slot].perturb_polys[c][j])?;
                }
            }
        }
    }
    // Online masks and private offsets use a lower degree than the trapdoor.
    let low = (t - 1) / 2 + 1;
    let checks: Vec<_> = ids[low..]
        .iter()
        .enumerate()
        .map(|(index, &id)| {
            Ok((
                index + low,
                lagrange_weights_at_mp12(&ids[..low], eval_point_mp12(id)?)?,
            ))
        })
        .collect::<Result<_, String>>()?;
    for slot in first.perturbation_pool.keys() {
        let inputs: Vec<_> = replicas
            .values()
            .map(|r| &r.perturbation_pool[slot])
            .collect();
        let offsets = Zeroizing::new(
            inputs
                .iter()
                .map(|m| unpack_poly_vec_mp12_30(&m.v_off_share_packed, TKD_K_MP12))
                .collect::<Result<Vec<_>, _>>()?,
        );
        for (idx, weights) in &checks {
            for c in 0..TKD_M1_MP12 + TKD_K_MP12 {
                for j in 0..MP12_N {
                    let value = |i: usize| {
                        if c < TKD_M1_MP12 {
                            inputs[i].b_mask_polys[c][j]
                        } else {
                            offsets[i][c - TKD_M1_MP12].0[j]
                        }
                    };
                    let got = weights
                        .iter()
                        .enumerate()
                        .fold(0, |a, (i, &w)| add_mp12_fast(a, mul_fast_mp12(w, value(i))));
                    if got != value(*idx) {
                        return Err("inconsistent joint MP12 mask or offset".into());
                    }
                }
            }
        }
    }
    Ok(())
}

/// Check the difference coefficient by coefficient. Never serialize or
/// materialize either trapdoor at the origin.
fn verify_joint_reshare_constant(
    old: &BTreeMap<NodeId, ReplicaTkdShare>,
    old_weights: &BTreeMap<NodeId, u32>,
    new: &BTreeMap<NodeId, ReplicaTkdShare>,
    threshold: usize,
) -> Result<(), String> {
    let ids: Vec<_> = new.keys().copied().take(threshold).collect();
    let new_weights = lagrange_mp12_at_zero(&ids)?;
    let mut terms: Vec<_> = old_weights.iter().map(|(id, &w)| (w, &old[id])).collect();
    terms.extend(
        new_weights
            .iter()
            .map(|(id, &w)| (sub_mp12_fast(0, w), &new[id])),
    );
    let mut mismatch = 0u32;
    for l in 0..TKD_M0_MP12 {
        for c in 0..TKD_M1_MP12 {
            for j in 0..MP12_N {
                mismatch |= terms.iter().fold(0, |a, &(w, r)| {
                    add_mp12_fast(a, mul_fast_mp12(w, r.r_trap_share[l][c][j]))
                });
            }
        }
    }
    if mismatch != 0 {
        return Err("RESHARE_CHANGED_TRAPDOOR".into());
    }
    Ok(())
}

/// Runs a zero-norm-growth cross-epoch Module-MP12 trapdoor resharing ceremony (`t-of-n -> t'-of-n'`,
/// supporting arbitrary `NodeId > 20`) over `ML-KEM-768` + `ML-DSA-65` + `ChaCha20-Poly1305`,
/// preserving `MPK = (rho_a, b_packed, mpk_digest)` bit-for-bit!
#[allow(clippy::too_many_arguments)]
pub fn run_distributed_mp12_trapdoor_reshare_aead<R: Rng>(
    chain_id: &str,
    old_quorum_shares: &BTreeMap<NodeId, ReplicaTkdShare>,
    finalized_anchors: &BTreeMap<NodeId, ByteArray<32>>,
    old_priv_ids: &BTreeMap<NodeId, MpcPeerPrivateIdentity>,
    new_epoch: u64,
    new_threshold: usize,
    pool_slots: usize,
    session_id: [u8; 32],
    new_priv_ids: &BTreeMap<NodeId, MpcPeerPrivateIdentity>,
    new_prf_books: &BTreeMap<NodeId, PairwisePrfBook>,
    rng: &mut R,
) -> Result<(TkdIbeMasterPublicKeyV3, BTreeMap<NodeId, ReplicaTkdShare>), String> {
    if old_quorum_shares.is_empty() {
        return Err("EMPTY_OLD_TKD_QUORUM".into());
    }
    let first_old = old_quorum_shares.values().next().unwrap();
    let preserved_mpk = first_old.mpk.clone();
    if old_quorum_shares.len() < preserved_mpk.threshold {
        return Err(format!(
            "INSUFFICIENT_OLD_QUORUM: got {}, need {}",
            old_quorum_shares.len(),
            preserved_mpk.threshold
        ));
    }
    if new_threshold < 2
        || new_threshold > MAX_TKD_THRESHOLD
        || new_threshold >= new_priv_ids.len()
        || new_priv_ids.len() > 31
    {
        return Err(format!(
            "INVALID_NEW_TKD_THRESHOLD: {new_threshold} of {} (max threshold {MAX_TKD_THRESHOLD})",
            new_priv_ids.len()
        ));
    }

    mp12_offline_privacy(new_priv_ids.len(), new_threshold)?;
    let old_quorum_ids: Vec<NodeId> = old_quorum_shares
        .keys()
        .copied()
        .take(preserved_mpk.threshold)
        .collect();
    let mut target_mpk = preserved_mpk.clone();
    target_mpk.threshold = new_threshold;
    target_mpk.num_parties = new_priv_ids.len();
    target_mpk.dealer_count = old_quorum_ids.len();
    let old_lams = lagrange_mp12_at_zero(&old_quorum_ids)?;
    let new_member_ids: Vec<NodeId> = new_priv_ids.keys().copied().collect();
    let new_pub_ids: BTreeMap<NodeId, MpcPeerPublicIdentity> = new_priv_ids
        .iter()
        .map(|(&id, p)| (id, p.public_identity()))
        .collect();
    let old_pub_ids: BTreeMap<NodeId, MpcPeerPublicIdentity> = old_quorum_ids
        .iter()
        .map(|&id| {
            old_priv_ids
                .get(&id)
                .map(|p| (id, p.public_identity()))
                .ok_or_else(|| format!("MISSING_OLD_SIGNER_IDENTITY_{id}"))
        })
        .collect::<Result<_, _>>()?;

    // 1. Old quorum members seal degree-`(new_threshold - 1)` sub-shares `R_{i -> j}` via ML-KEM-768 + ML-DSA-65:
    let mut packages_by_new: BTreeMap<NodeId, BTreeMap<NodeId, SealedTrapdoorResharePackage>> =
        new_member_ids
            .iter()
            .map(|&id| (id, BTreeMap::new()))
            .collect();
    let mut pinned_packets: BTreeMap<(NodeId, NodeId), [u8; 32]> = BTreeMap::new();

    for &old_id in &old_quorum_ids {
        let old_rep = &old_quorum_shares[&old_id];
        if old_rep.mpk != preserved_mpk {
            return Err("OLD_QUORUM_MPK_MISMATCH".into());
        }
        let (pkgs, pinned) = seal_reshare_dealer_packages(
            chain_id,
            session_id,
            &preserved_mpk,
            old_id,
            old_rep,
            finalized_anchors,
            true,
            &old_priv_ids[&old_id],
            new_epoch,
            new_threshold,
            &new_member_ids,
            &new_pub_ids,
            rng,
        )?;
        for (new_id, sha) in pinned {
            pinned_packets.insert((old_id, new_id), sha);
        }
        for (new_id, pkg) in pkgs {
            packages_by_new
                .get_mut(&new_id)
                .unwrap()
                .insert(old_id, pkg);
        }
    }

    // Joint-custody pre-check matching pinned plaintext digests before launching incoming actors:
    for &new_id in &new_member_ids {
        for &old_id in &old_quorum_ids {
            let pkg = &packages_by_new[&new_id][&old_id];
            let (_, _, pt_sha3) = verify_and_decrypt_reshare_package(
                chain_id,
                &session_id,
                &preserved_mpk,
                new_epoch,
                new_threshold,
                old_id,
                &old_pub_ids[&old_id],
                new_id,
                &new_priv_ids[&new_id],
                pkg,
            )?;
            if pinned_packets.remove(&(old_id, new_id)) != Some(pt_sha3) {
                return Err("RESHARE_PACKET_MISMATCH".into());
            }
        }
    }

    // 2. Incoming committee members drive `TrapdoorDkgStateMachine::new_reshare_from_packages`
    //    across isolated 2 MiB actor threads over mutually authenticated AEAD channels:
    let pool_eff = pool_slots.max(1);
    let mut parties = BTreeMap::new();
    for (&id, p) in new_priv_ids {
        let local_clone = p.duplicate();
        let book = new_prf_books
            .get(&id)
            .cloned()
            .unwrap_or_else(|| PairwisePrfBook {
                peer_seeds: BTreeMap::new(),
            });
        parties.insert(
            id,
            crate::protocol_core::TrapdoorDkgStateMachine::new_reshare_from_packages(
                chain_id,
                new_epoch,
                new_epoch,
                new_threshold,
                pool_eff,
                session_id,
                preserved_mpk.clone(),
                new_member_ids.clone(),
                old_quorum_ids.clone(),
                old_pub_ids.clone(),
                packages_by_new.remove(&id).unwrap(),
                local_clone,
                new_pub_ids.clone(),
                book,
                false,
            )?,
        );
    }

    let results = drive_trapdoor_sans_io_ceremony(parties, rng)?;
    let mut replicas = BTreeMap::new();
    let mut coms_common: Option<BTreeMap<NodeId, [u8; 32]>> = None;
    for (id, out) in results {
        if out.mpk.rho_a != preserved_mpk.rho_a
            || out.mpk.b_packed != preserved_mpk.b_packed
            || out.mpk.mpk_digest != preserved_mpk.mpk_digest
            || out.mpk != target_mpk
        {
            return Err("RESHARE_MUTATED_MPK".into());
        }
        if let Some(ref exp_c) = coms_common {
            if exp_c != &out.all_member_commitments {
                return Err("TKD_RESHARE_COMMITMENTS_DISAGREEMENT".into());
            }
        } else {
            coms_common = Some(out.all_member_commitments);
        }
        replicas.insert(id, out.replica_share);
    }
    verify_joint_mp12_material(
        &replicas,
        &coms_common.ok_or("missing reshare commitments")?,
    )?;
    verify_joint_reshare_constant(old_quorum_shares, &old_lams, &replicas, new_threshold)?;
    Ok((target_mpk, replicas))
}

#[cfg(test)]
mod tests;
