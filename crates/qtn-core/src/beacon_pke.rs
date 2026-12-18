//! Batch Ephemeral Threshold RLWE-PKE for `StrongBeacon` (Phase 4 — Scheme A).
//!
//! Decouples periodic `StrongBeacon` seed-decryption completely from the `2^20`-budgeted
//! Module-MP12 `PQ-vetKD` trapdoor master key:
//! - **Zero MP12 trapdoor usage**: `StrongBeacon` can run indefinitely (decades / millions of
//!   rounds) without consuming a single `PQ-vetKD` master derivation slot.
//! - **1-round online reveal**: instead of 25-round `SampleG` MPC, any `t` L2 members reveal
//!   their Shamir shares `(S_{r,i}, E_{r,i}) mod Q_MLDSA` for the frozen round `r`.
//! - **Instant 0-STARK linear verification & slashing**: every reveal share is linearly
//!   verified via `A * S_{r,i} + E_{r,i} == PK_{r,i}` against `member_share_roots[i]`, and the
//!   reconstructed short pair `(s_r, e_r)` is verified on L1 via `||s_r||_inf, ||e_r||_inf <= 124`
//!   and `A * s_r + e_r == pk_r (mod Q_MLDSA)` (unique by MSIS hardness, zero subset grinding).
//! - **Deterministic zero decryption failure**: over `R_Q = Z_Q[X]/(X^256 + 1)` with
//!   `Q = Q_MLDSA = 8,380,417`, `K = 6` (`n = 1,536`, `208.2b` classical / `188.9b` quantum
//!   Core-SVP even with only 1 honest dealer), `CBD_4` noise, up to `31` dealers (`||s||_inf <= 124`),
//!   uncompressed 23-bit `u` (`4,416 B`) and 8-bit `v` (`256 B`), the worst-case deterministic
//!   decryption error is `<= 1,540,085 < Q / 4 = 2,095,104` — mathematically eliminating false
//!   validator slashing on honest seeds while cutting ciphertext size `8.7x` (`4.7 KiB` vs `40.6 KiB`).

use crate::ring::{center_mod, ct_eq_bytes, mod_q, NttPoly, Poly, K, Q};
use crate::shamir::NodeId;
use cbor2::Cbor;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use rand::RngExt;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake128, Shake256, XofReader};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use zeroize::Zeroize;

pub const BEACON_PKE_K: usize = K; // 6 (n = 1,536)
pub const BEACON_PKE_N: usize = 256;
pub const BEACON_PKE_Q: i32 = Q; // 8,380,417
pub const BEACON_PKE_ETA: i32 = 4; // CBD_4 in [-4, 4]
pub const BEACON_PKE_MAX_DEALERS: usize = 31;
/// Deterministic max infinity norm of `(s_r, e_r)` across up to 31 dealers (`31 * 4 = 124`).
pub const BEACON_PKE_MAX_NORM: i32 = (BEACON_PKE_MAX_DEALERS as i32) * BEACON_PKE_ETA;
/// Exact 23-bit canonical packed byte size of one polynomial in `R_{Q_MLDSA}` (`256 * 23 / 8 = 736 B`).
pub const BEACON_PKE_POLY_PACKED_BYTES: usize = 736;
/// Exact 23-bit canonical packed byte size of a `K = 6` vector (`6 * 736 = 4,416 B`).
pub const BEACON_PKE_VEC_PACKED_BYTES: usize = BEACON_PKE_K * BEACON_PKE_POLY_PACKED_BYTES;
/// Exact KEM ciphertext length (`u_packed: 4,416 B` + `v_compressed_8: 256 B` = `4,672 B`).
pub const BEACON_PKE_CT_KEM_BYTES: usize = BEACON_PKE_VEC_PACKED_BYTES + BEACON_PKE_N;
/// Exact compact signed byte length of opened short `(s_r)` or `(e_r)` (`6 * 256 = 1,536 B`).
pub const BEACON_PKE_SHORT_VEC_BYTES: usize = BEACON_PKE_K * BEACON_PKE_N;
/// Maximum rounds per single `BeaconPkBatch` (`4,096` rounds ≈ 2.8 days at 1 round/min).
pub const BEACON_PKE_MAX_BATCH_ROUNDS: u64 = 4_096;
pub const BEACON_PKE_CT_VERSION: u8 = 1;

/// Domain-separated SHA3-256 Merkle proof over a batch's round list (`0..batch_len`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct BeaconMerkleProof {
    #[cbor(key = 1)]
    pub leaf_index: u32,
    #[cbor(key = 2)]
    pub siblings: Vec<ByteArray<32>>,
}

/// Public key for one ephemeral `StrongBeacon` round (`4,416 B` packed `pk_r = A s_r + e_r`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct BeaconRoundPublicKey {
    #[cbor(key = 1)]
    pub batch_id: u64,
    #[cbor(key = 2)]
    pub round: u64,
    #[cbor(key = 3)]
    pub pk_packed: ByteBuf,
}

impl BeaconRoundPublicKey {
    pub fn digest(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"QTN-BEACON-PKE-PK-V1|");
        h.update(self.batch_id.to_be_bytes());
        h.update(self.round.to_be_bytes());
        h.update((self.pk_packed.len() as u32).to_be_bytes());
        h.update(self.pk_packed.as_slice());
        h.finalize().into()
    }
}

/// On-chain manifest committing a batch of ephemeral `StrongBeacon` public keys `[start_round, end_round)`
/// plus per-member linear share-image roots (`PK_{r,i} = A S_{r,i} + E_{r,i}`) for 0-STARK reveal auditing.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct BeaconPkBatchManifest {
    #[cbor(key = 1)]
    pub batch_id: u64,
    #[cbor(key = 2)]
    pub epoch: u64,
    #[cbor(key = 3)]
    pub start_round: u64,
    #[cbor(key = 4)]
    pub end_round: u64,
    #[cbor(key = 5)]
    pub threshold: u32,
    #[cbor(key = 6)]
    pub batch_pk_root: ByteArray<32>,
    #[cbor(key = 7)]
    pub member_share_roots: BTreeMap<NodeId, ByteArray<32>>,
}

impl BeaconPkBatchManifest {
    pub fn round_count(&self) -> Result<u64, String> {
        if self.batch_id == 0
            || self.epoch == 0
            || self.start_round == 0
            || self.end_round <= self.start_round
        {
            return Err("INVALID_BEACON_BATCH_RANGE".into());
        }
        let count = self.end_round - self.start_round;
        if count > BEACON_PKE_MAX_BATCH_ROUNDS {
            return Err("BEACON_BATCH_TOO_LARGE".into());
        }
        if self.threshold < 2
            || (self.threshold as usize) > self.member_share_roots.len()
            || self.member_share_roots.len() > BEACON_PKE_MAX_DEALERS
            || self.member_share_roots.contains_key(&0)
        {
            return Err("INVALID_BEACON_BATCH_COMMITTEE".into());
        }
        Ok(count)
    }

    pub fn contains_round(&self, round: u64) -> bool {
        round >= self.start_round && round < self.end_round
    }

    pub fn signing_digest(&self, chain_id: &str) -> Result<[u8; 32], String> {
        let raw = cbor2::to_canonical_vec(self).map_err(|e| format!("BEACON_MANIFEST_CBOR: {e}"))?;
        let mut h = Sha3_256::new();
        h.update(b"QTN-BEACON-PK-BATCH-MANIFEST-V1|");
        h.update((chain_id.len() as u32).to_be_bytes());
        h.update(chain_id.as_bytes());
        h.update(&raw);
        Ok(h.finalize().into())
    }
}

/// Committee-signed ephemeral `StrongBeacon` PK batch stored in `NS_BEACON`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct BeaconPkBatchRecord {
    #[cbor(key = 1)]
    pub manifest: BeaconPkBatchManifest,
    #[cbor(key = 2)]
    pub committee_signatures: BTreeMap<NodeId, ByteBuf>,
}

/// Compact `4,720 B` FO IND-CCA2 encrypted validator beacon seed (`8.7x` smaller than MP12).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct BeaconPkeCiphertext {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub batch_id: u64,
    #[cbor(key = 3)]
    pub round: u64,
    #[cbor(key = 4)]
    pub pk_digest: ByteArray<32>,
    #[cbor(key = 5)]
    pub kem_packed: ByteBuf,
    #[cbor(key = 6)]
    pub encrypted_seed: ByteArray<32>,
    #[cbor(key = 7)]
    pub aead_tag: ByteArray<16>,
}

impl BeaconPkeCiphertext {
    pub fn validate_structure(&self, expected_batch_id: u64, expected_round: u64) -> Result<(), String> {
        if self.version != BEACON_PKE_CT_VERSION {
            return Err(format!("INVALID_BEACON_PKE_CT_VERSION: {}", self.version));
        }
        if self.batch_id != expected_batch_id || self.round != expected_round {
            return Err("BEACON_PKE_CT_ROUND_MISMATCH".into());
        }
        if self.kem_packed.len() != BEACON_PKE_CT_KEM_BYTES {
            return Err(format!(
                "INVALID_BEACON_PKE_KEM_LEN: expected {BEACON_PKE_CT_KEM_BYTES}, got {}",
                self.kem_packed.len()
            ));
        }
        Ok(())
    }

    pub fn beacon_digest(&self) -> ByteArray<32> {
        let mut h = Sha3_256::new();
        h.update(b"QTN-BEACON-PKE-CT-DIGEST-V1|");
        h.update([self.version]);
        h.update(self.batch_id.to_be_bytes());
        h.update(self.round.to_be_bytes());
        h.update(&*self.pk_digest);
        h.update((self.kem_packed.len() as u32).to_be_bytes());
        h.update(self.kem_packed.as_slice());
        h.update(&*self.encrypted_seed);
        h.update(&*self.aead_tag);
        ByteArray::new(h.finalize().into())
    }
}

/// One member's 1-round Shamir share reveal for a frozen `StrongBeacon` round.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct BeaconRevealShare {
    #[cbor(key = 1)]
    pub batch_id: u64,
    #[cbor(key = 2)]
    pub round: u64,
    #[cbor(key = 3)]
    pub node_id: NodeId,
    #[cbor(key = 4)]
    pub s_share_packed: ByteBuf,
    #[cbor(key = 5)]
    pub e_share_packed: ByteBuf,
    #[cbor(key = 6)]
    pub share_pk_proof: BeaconMerkleProof,
    #[cbor(key = 7)]
    pub auth_sig: ByteBuf,
}

impl BeaconRevealShare {
    pub fn signing_digest(&self, chain_id: &str) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"QTN-BEACON-PKE-REVEAL-V1|");
        h.update((chain_id.len() as u32).to_be_bytes());
        h.update(chain_id.as_bytes());
        h.update(self.batch_id.to_be_bytes());
        h.update(self.round.to_be_bytes());
        h.update(self.node_id.to_be_bytes());
        h.update(self.s_share_packed.as_slice());
        h.update(self.e_share_packed.as_slice());
        h.finalize().into()
    }
}

/// Reconstructed short secret key `(s_r, e_r)` for one settled round (`Zeroize` on drop).
#[derive(Clone)]
pub struct BeaconRoundSecretKey {
    pub batch_id: u64,
    pub round: u64,
    pub s_signed: [[i8; BEACON_PKE_N]; BEACON_PKE_K],
    pub e_signed: [[i8; BEACON_PKE_N]; BEACON_PKE_K],
}

impl Drop for BeaconRoundSecretKey {
    fn drop(&mut self) {
        for p in self.s_signed.iter_mut() {
            p.zeroize();
        }
        for p in self.e_signed.iter_mut() {
            p.zeroize();
        }
    }
}

impl BeaconRoundSecretKey {
    pub fn pack_s(&self) -> Vec<u8> {
        pack_short_vec(&self.s_signed)
    }

    pub fn pack_e(&self) -> Vec<u8> {
        pack_short_vec(&self.e_signed)
    }

    pub fn sk_digest(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"QTN-BEACON-PKE-SK-DIGEST-V1|");
        h.update(self.batch_id.to_be_bytes());
        h.update(self.round.to_be_bytes());
        for p in &self.s_signed {
            for &c in p {
                h.update([c as u8]);
            }
        }
        for p in &self.e_signed {
            for &c in p {
                h.update([c as u8]);
            }
        }
        h.finalize().into()
    }
}

/// Per-member secret batch vault holding Shamir shares `(S_{r,i}, E_{r,i})` and proofs for a batch.
pub struct BeaconMemberBatchVault {
    pub node_id: NodeId,
    pub batch_id: u64,
    pub start_round: u64,
    pub end_round: u64,
    s_shares: BTreeMap<u64, [Poly; BEACON_PKE_K]>,
    e_shares: BTreeMap<u64, [Poly; BEACON_PKE_K]>,
    share_pk_proofs: BTreeMap<u64, BeaconMerkleProof>,
}

impl Drop for BeaconMemberBatchVault {
    fn drop(&mut self) {
        for v in self.s_shares.values_mut() {
            for p in v.iter_mut() {
                p.zeroize();
            }
        }
        for v in self.e_shares.values_mut() {
            for p in v.iter_mut() {
                p.zeroize();
            }
        }
    }
}

impl BeaconMemberBatchVault {
    pub fn reveal_round(
        &self,
        chain_id: &str,
        round: u64,
        auth_sk_seed: &[u8; 32],
    ) -> Result<BeaconRevealShare, String> {
        let s = self
            .s_shares
            .get(&round)
            .ok_or_else(|| format!("BEACON_SHARE_MISSING_ROUND: {round}"))?;
        let e = self
            .e_shares
            .get(&round)
            .ok_or_else(|| format!("BEACON_SHARE_MISSING_ROUND: {round}"))?;
        let proof = self
            .share_pk_proofs
            .get(&round)
            .ok_or_else(|| format!("BEACON_SHARE_PROOF_MISSING: {round}"))?
            .clone();
        let mut share = BeaconRevealShare {
            batch_id: self.batch_id,
            round,
            node_id: self.node_id,
            s_share_packed: ByteBuf::from(pack_vec_23(s)),
            e_share_packed: ByteBuf::from(pack_vec_23(e)),
            share_pk_proof: proof,
            auth_sig: ByteBuf::new(),
        };
        let digest = share.signing_digest(chain_id);
        let (_, sk) = ml_dsa_65::KG::keygen_from_seed(auth_sk_seed);
        let sig = sk
            .try_sign(&digest, b"QTN-BEACON-PKE-REVEAL-SIG-V1")
            .map_err(|_| "BEACON_REVEAL_SIGN_FAILED".to_string())?;
        share.auth_sig = ByteBuf::from(sig.to_vec());
        Ok(share)
    }

    pub fn discard_round(&mut self, round: u64) {
        if let Some(mut v) = self.s_shares.remove(&round) {
            for p in v.iter_mut() {
                p.zeroize();
            }
        }
        if let Some(mut v) = self.e_shares.remove(&round) {
            for p in v.iter_mut() {
                p.zeroize();
            }
        }
        self.share_pk_proofs.remove(&round);
    }
}

// ============================================================================
// Exact Field / Packing / Compression / NTT Matrix Helpers (`Q = 8,380,417`)
// ============================================================================

#[inline]
fn pow_mod_q(mut base: i64, mut exp: u64) -> i32 {
    let mut acc = 1i64;
    base = mod_q(base) as i64;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = (acc * base) % (BEACON_PKE_Q as i64);
        }
        base = (base * base) % (BEACON_PKE_Q as i64);
        exp >>= 1;
    }
    acc as i32
}

#[inline]
fn inv_mod_q(a: i32) -> Result<i32, String> {
    let r = mod_q(a as i64);
    if r == 0 {
        return Err("BEACON_PKE_DIV_BY_ZERO".into());
    }
    Ok(pow_mod_q(r as i64, (BEACON_PKE_Q - 2) as u64))
}

/// Exact Lagrange coefficients at `x = 0` over `F_{Q_MLDSA}` for arbitrary positive `NodeId`s.
pub fn lagrange_mldsa_q_at_zero(signer_set: &[NodeId]) -> Result<BTreeMap<NodeId, i32>, String> {
    if signer_set.is_empty() || signer_set.len() > BEACON_PKE_MAX_DEALERS {
        return Err("INVALID_BEACON_SIGNER_SET_LEN".into());
    }
    let mut xs = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for &id in signer_set {
        if id == 0 {
            return Err("INVALID_BEACON_NODE_ID_ZERO".into());
        }
        let x = mod_q(id as i64);
        if x == 0 || !seen.insert(x) {
            return Err(format!("COLLIDING_BEACON_EVAL_POINT: node_id={id}"));
        }
        xs.insert(id, x);
    }
    let mut weights = BTreeMap::new();
    let q = BEACON_PKE_Q as i64;
    for (&id_i, &x_i) in &xs {
        let mut num = 1i64;
        let mut den = 1i64;
        for (&id_j, &x_j) in &xs {
            if id_j == id_i {
                continue;
            }
            num = (num * mod_q(-(x_j as i64)) as i64) % q;
            den = (den * mod_q((x_i as i64) - (x_j as i64)) as i64) % q;
        }
        let inv = inv_mod_q(den as i32)? as i64;
        weights.insert(id_i, mod_q(num * inv));
    }
    Ok(weights)
}

#[inline]
fn pack_poly_23(poly: &Poly, dst: &mut [u8]) {
    debug_assert_eq!(dst.len(), BEACON_PKE_POLY_PACKED_BYTES);
    let mut bit_buf = 0u64;
    let mut bits = 0u32;
    let mut out_idx = 0usize;
    for &c in &poly.0 {
        let v = mod_q(c as i64) as u64;
        bit_buf |= v << bits;
        bits += 23;
        while bits >= 8 {
            dst[out_idx] = (bit_buf & 0xFF) as u8;
            out_idx += 1;
            bit_buf >>= 8;
            bits -= 8;
        }
    }
    debug_assert_eq!(bits, 0);
    debug_assert_eq!(out_idx, BEACON_PKE_POLY_PACKED_BYTES);
}

#[inline]
fn unpack_poly_23(src: &[u8]) -> Result<Poly, String> {
    if src.len() != BEACON_PKE_POLY_PACKED_BYTES {
        return Err("INVALID_BEACON_POLY_LEN".into());
    }
    let mut out = [0i32; BEACON_PKE_N];
    let mut bit_buf = 0u64;
    let mut bits = 0u32;
    let mut in_idx = 0usize;
    for dst in out.iter_mut() {
        while bits < 23 {
            bit_buf |= (src[in_idx] as u64) << bits;
            in_idx += 1;
            bits += 8;
        }
        let v = (bit_buf & ((1u64 << 23) - 1)) as i32;
        if v >= BEACON_PKE_Q {
            return Err("NON_CANONICAL_BEACON_POLY_COEFF".into());
        }
        *dst = v;
        bit_buf >>= 23;
        bits -= 23;
    }
    Ok(Poly(out))
}

pub fn pack_vec_23(v: &[Poly; BEACON_PKE_K]) -> Vec<u8> {
    let mut out = vec![0u8; BEACON_PKE_VEC_PACKED_BYTES];
    for i in 0..BEACON_PKE_K {
        pack_poly_23(
            &v[i],
            &mut out[i * BEACON_PKE_POLY_PACKED_BYTES..(i + 1) * BEACON_PKE_POLY_PACKED_BYTES],
        );
    }
    out
}

pub fn unpack_vec_23(raw: &[u8]) -> Result<[Poly; BEACON_PKE_K], String> {
    if raw.len() != BEACON_PKE_VEC_PACKED_BYTES {
        return Err(format!(
            "INVALID_BEACON_VEC_LEN: expected {BEACON_PKE_VEC_PACKED_BYTES}, got {}",
            raw.len()
        ));
    }
    let mut out = [Poly::ZERO; BEACON_PKE_K];
    for i in 0..BEACON_PKE_K {
        out[i] = unpack_poly_23(
            &raw[i * BEACON_PKE_POLY_PACKED_BYTES..(i + 1) * BEACON_PKE_POLY_PACKED_BYTES],
        )?;
    }
    Ok(out)
}

fn pack_short_vec(v: &[[i8; BEACON_PKE_N]; BEACON_PKE_K]) -> Vec<u8> {
    let mut out = Vec::with_capacity(BEACON_PKE_SHORT_VEC_BYTES);
    for p in v {
        for &c in p {
            out.push(c as u8);
        }
    }
    out
}

fn unpack_short_vec(raw: &[u8]) -> Result<[[i8; BEACON_PKE_N]; BEACON_PKE_K], String> {
    if raw.len() != BEACON_PKE_SHORT_VEC_BYTES {
        return Err(format!(
            "INVALID_BEACON_SHORT_VEC_LEN: expected {BEACON_PKE_SHORT_VEC_BYTES}, got {}",
            raw.len()
        ));
    }
    let mut out = [[0i8; BEACON_PKE_N]; BEACON_PKE_K];
    for k in 0..BEACON_PKE_K {
        for m in 0..BEACON_PKE_N {
            let v = raw[k * BEACON_PKE_N + m] as i8;
            if i32::from(v).abs() > BEACON_PKE_MAX_NORM {
                return Err(format!(
                    "BEACON_PKE_SHORT_NORM_EXCEEDED: |{v}| > {BEACON_PKE_MAX_NORM}"
                ));
            }
            out[k][m] = v;
        }
    }
    Ok(out)
}

#[inline(always)]
fn compress_8_q(x: i32) -> u8 {
    let v = mod_q(x as i64) as u64;
    let q = BEACON_PKE_Q as u64;
    (((v << 8) + (q / 2)) / q) as u8
}

#[inline(always)]
fn decompress_8_q(y: u8) -> i32 {
    let q = BEACON_PKE_Q as u64;
    (((y as u64) * q + 128) >> 8) as i32
}

#[inline]
fn sample_cbd4_poly(xof: &mut impl XofReader) -> Poly {
    let mut raw = [0u8; BEACON_PKE_N];
    xof.read(&mut raw);
    let mut out = [0i32; BEACON_PKE_N];
    for (dst, &b) in out.iter_mut().zip(raw.iter()) {
        let b2 = (b & 0x55) + ((b >> 1) & 0x55);
        let b4 = (b2 & 0x33) + ((b2 >> 2) & 0x33);
        let c = ((b4 & 0x0F) as i32) - ((b4 >> 4) as i32);
        *dst = mod_q(c as i64);
    }
    raw.zeroize();
    Poly(out)
}

fn sample_uniform_poly_q(xof: &mut impl XofReader) -> Poly {
    let mut out = [0i32; BEACON_PKE_N];
    let mut idx = 0usize;
    let mut buf = [0u8; 256 * 3];
    while idx < BEACON_PKE_N {
        xof.read(&mut buf);
        for chunk in buf.chunks_exact(3) {
            let v = (chunk[0] as u32) | ((chunk[1] as u32) << 8) | (((chunk[2] & 0x7F) as u32) << 16);
            if (v as i32) < BEACON_PKE_Q {
                out[idx] = v as i32;
                idx += 1;
                if idx == BEACON_PKE_N {
                    break;
                }
            }
        }
    }
    Poly(out)
}

/// Cached `6 x 6` NTT matrix `A_hat` for `(chain_id, batch_id)` (`36 KiB`, lock-free `OnceLock`
/// single-flight under a bounded 16-entry `RwLock` LRU so parallel seed decryptions never contend).
pub fn expand_beacon_a_ntt(
    chain_id: &str,
    batch_id: u64,
) -> Arc<Box<[[NttPoly; BEACON_PKE_K]; BEACON_PKE_K]>> {
    type Mat = Arc<Box<[[NttPoly; BEACON_PKE_K]; BEACON_PKE_K]>>;
    type Entry = (Arc<OnceLock<Mat>>, AtomicU64);
    static TICK: AtomicU64 = AtomicU64::new(1);
    static CACHE: OnceLock<RwLock<BTreeMap<(String, u64), Entry>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| RwLock::new(BTreeMap::new()));
    let key = (chain_id.to_string(), batch_id);
    let hit = cache.read().unwrap().get(&key).map(|(cell, t)| {
        t.store(TICK.fetch_add(1, Ordering::Relaxed), Ordering::Relaxed);
        Arc::clone(cell)
    });
    let cell = hit.unwrap_or_else(|| {
        let mut w = cache.write().unwrap();
        if w.len() >= 16 && !w.contains_key(&key) {
            if let Some(evict) = w
                .iter()
                .min_by_key(|(_, (_, t))| t.load(Ordering::Relaxed))
                .map(|(k, _)| k.clone())
            {
                w.remove(&evict);
            }
        }
        Arc::clone(
            &w.entry(key)
                .or_insert_with(|| {
                    (
                        Arc::default(),
                        AtomicU64::new(TICK.fetch_add(1, Ordering::Relaxed)),
                    )
                })
                .0,
        )
    });
    Arc::clone(cell.get_or_init(|| {
        let mut mat = Box::new([[NttPoly::ZERO; BEACON_PKE_K]; BEACON_PKE_K]);
        for row in 0..BEACON_PKE_K {
            for col in 0..BEACON_PKE_K {
                let mut h = Shake128::default();
                shake::Update::update(&mut h, b"QTN-BEACON-PKE-A-V1|");
                shake::Update::update(&mut h, &(chain_id.len() as u32).to_be_bytes());
                shake::Update::update(&mut h, chain_id.as_bytes());
                shake::Update::update(&mut h, &batch_id.to_be_bytes());
                shake::Update::update(&mut h, &[row as u8, col as u8]);
                let mut xof = h.finalize_xof();
                mat[row][col] = sample_uniform_poly_q(&mut xof).ntt();
            }
        }
        Arc::new(mat)
    }))
}

fn mat_mul_a_plus_e(
    a_hat: &[[NttPoly; BEACON_PKE_K]; BEACON_PKE_K],
    s: &[Poly; BEACON_PKE_K],
    e: &[Poly; BEACON_PKE_K],
) -> [Poly; BEACON_PKE_K] {
    let s_hat: [NttPoly; BEACON_PKE_K] = core::array::from_fn(|j| s[j].ntt());
    core::array::from_fn(|i| {
        let mut acc = NttPoly::ZERO;
        for j in 0..BEACON_PKE_K {
            let prod = a_hat[i][j].pointwise_mul(&s_hat[j]);
            acc = acc.add(&prod);
        }
        acc.inv_ntt().add(&e[i])
    })
}

fn mat_mul_at_plus_e(
    a_hat: &[[NttPoly; BEACON_PKE_K]; BEACON_PKE_K],
    r_hat: &[NttPoly; BEACON_PKE_K],
    e1: &[Poly; BEACON_PKE_K],
) -> [Poly; BEACON_PKE_K] {
    core::array::from_fn(|j| {
        let mut acc = NttPoly::ZERO;
        for i in 0..BEACON_PKE_K {
            let prod = a_hat[i][j].pointwise_mul(&r_hat[i]);
            acc = acc.add(&prod);
        }
        acc.inv_ntt().add(&e1[j])
    })
}

fn inner_prod_ntt(lhs_hat: &[NttPoly; BEACON_PKE_K], rhs_hat: &[NttPoly; BEACON_PKE_K]) -> Poly {
    let mut acc = NttPoly::ZERO;
    for i in 0..BEACON_PKE_K {
        let prod = lhs_hat[i].pointwise_mul(&rhs_hat[i]);
        acc = acc.add(&prod);
    }
    acc.inv_ntt()
}

// ============================================================================
// Merkle Tree Helpers for Batch PKs and Per-Member Linear Share Commitments
// ============================================================================

fn merkle_leaf_hash(domain: &[u8], round: u64, payload_digest: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(domain);
    h.update([0x00]);
    h.update(round.to_be_bytes());
    h.update(payload_digest);
    h.finalize().into()
}

fn merkle_node_hash(domain: &[u8], left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(domain);
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn build_merkle_tree(
    domain: &[u8],
    leaves: &[[u8; 32]],
) -> ([u8; 32], Vec<BeaconMerkleProof>) {
    assert!(!leaves.is_empty());
    let width = leaves.len().next_power_of_two();
    let mut levels = Vec::new();
    let mut cur = vec![[0u8; 32]; width];
    cur[..leaves.len()].copy_from_slice(leaves);
    levels.push(cur);
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let mut next = Vec::with_capacity(prev.len() / 2);
        for pair in prev.chunks_exact(2) {
            next.push(merkle_node_hash(domain, &pair[0], &pair[1]));
        }
        levels.push(next);
    }
    let root = levels.last().unwrap()[0];
    let mut proofs = Vec::with_capacity(leaves.len());
    for i in 0..leaves.len() {
        let mut idx = i;
        let mut siblings = Vec::with_capacity(levels.len() - 1);
        for level in &levels[..levels.len() - 1] {
            siblings.push(ByteArray::new(level[idx ^ 1]));
            idx >>= 1;
        }
        proofs.push(BeaconMerkleProof {
            leaf_index: i as u32,
            siblings,
        });
    }
    (root, proofs)
}

fn verify_merkle_proof(
    domain: &[u8],
    root: &[u8; 32],
    batch_len: u64,
    expected_leaf_index: u32,
    leaf: &[u8; 32],
    proof: &BeaconMerkleProof,
) -> bool {
    if proof.leaf_index != expected_leaf_index || u64::from(expected_leaf_index) >= batch_len {
        return false;
    }
    let width = (batch_len as usize).next_power_of_two();
    let depth = width.trailing_zeros() as usize;
    if proof.siblings.len() != depth {
        return false;
    }
    let mut cur = *leaf;
    let mut idx = expected_leaf_index as usize;
    for sib in &proof.siblings {
        cur = if idx & 1 == 0 {
            merkle_node_hash(domain, &cur, sib.as_ref())
        } else {
            merkle_node_hash(domain, sib.as_ref(), &cur)
        };
        idx >>= 1;
    }
    ct_eq_bytes(&cur, root)
}

const PK_TREE_DOMAIN: &[u8] = b"QTN-BEACON-PK-TREE-V1|";
const SHARE_PK_TREE_DOMAIN: &[u8] = b"QTN-BEACON-SHARE-PK-TREE-V1|";

pub fn verify_round_pk_inclusion(
    manifest: &BeaconPkBatchManifest,
    pk: &BeaconRoundPublicKey,
    proof: &BeaconMerkleProof,
) -> Result<(), String> {
    let count = manifest.round_count()?;
    if pk.batch_id != manifest.batch_id || !manifest.contains_round(pk.round) {
        return Err("BEACON_PK_BATCH_OR_ROUND_MISMATCH".into());
    }
    if pk.pk_packed.len() != BEACON_PKE_VEC_PACKED_BYTES {
        return Err("INVALID_BEACON_PK_LEN".into());
    }
    let idx = (pk.round - manifest.start_round) as u32;
    let leaf = merkle_leaf_hash(PK_TREE_DOMAIN, pk.round, &pk.digest());
    if !verify_merkle_proof(
        PK_TREE_DOMAIN,
        &manifest.batch_pk_root,
        count,
        idx,
        &leaf,
        proof,
    ) {
        return Err("BEACON_PK_MERKLE_PROOF_INVALID".into());
    }
    Ok(())
}

// ============================================================================
// FO IND-CCA2 Encryption & Decryption (0% Failure, 4.7 KiB Ciphertext)
// ============================================================================

fn derive_fo_coins(
    chain_id: &str,
    batch_id: u64,
    round: u64,
    pk_digest: &[u8; 32],
    seed_m: &[u8; 32],
) -> ([u8; 32], [u8; 32], [u8; 12]) {
    let mut h0 = sha2::Sha512::new();
    sha2::Digest::update(&mut h0, b"QTN-BEACON-PKE-FO-V1|");
    sha2::Digest::update(&mut h0, (chain_id.len() as u32).to_be_bytes());
    sha2::Digest::update(&mut h0, chain_id.as_bytes());
    sha2::Digest::update(&mut h0, batch_id.to_be_bytes());
    sha2::Digest::update(&mut h0, round.to_be_bytes());
    sha2::Digest::update(&mut h0, pk_digest);
    sha2::Digest::update(&mut h0, seed_m);
    let mut out: [u8; 64] = h0.finalize().into();
    let mut r_coins = [0u8; 32];
    let mut k_aead = [0u8; 32];
    r_coins.copy_from_slice(&out[..32]);
    k_aead.copy_from_slice(&out[32..64]);
    out.zeroize();

    let mut h1 = sha2::Sha256::new();
    sha2::Digest::update(&mut h1, b"QTN-BEACON-PKE-IV-V1|");
    sha2::Digest::update(&mut h1, r_coins);
    let mut iv: [u8; 32] = h1.finalize().into();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv[..12]);
    iv.zeroize();
    (r_coins, k_aead, nonce)
}

fn build_aad(chain_id: &str, batch_id: u64, round: u64, pk_digest: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(24 + chain_id.len() + 16 + 32);
    aad.extend_from_slice(b"QTN-BEACON-PKE-AAD-V1|");
    aad.push(BEACON_PKE_CT_VERSION);
    aad.extend_from_slice(&(chain_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(chain_id.as_bytes());
    aad.extend_from_slice(&batch_id.to_be_bytes());
    aad.extend_from_slice(&round.to_be_bytes());
    aad.extend_from_slice(pk_digest);
    aad
}

fn pack_deterministic_kem(
    a_hat: &[[NttPoly; BEACON_PKE_K]; BEACON_PKE_K],
    pk_hat: &[NttPoly; BEACON_PKE_K],
    seed_m: &[u8; 32],
    r_coins: &[u8; 32],
) -> Vec<u8> {
    let mut h = Shake256::default();
    shake::Update::update(&mut h, b"QTN-BEACON-PKE-CBD4-V1|");
    shake::Update::update(&mut h, r_coins);
    let mut xof = h.finalize_xof();

    let mut r_polys: [Poly; BEACON_PKE_K] = core::array::from_fn(|_| sample_cbd4_poly(&mut xof));
    let mut e1_polys: [Poly; BEACON_PKE_K] = core::array::from_fn(|_| sample_cbd4_poly(&mut xof));
    let mut e2_poly = sample_cbd4_poly(&mut xof);
    let mut r_hat: [NttPoly; BEACON_PKE_K] = core::array::from_fn(|i| r_polys[i].ntt());

    let u = mat_mul_at_plus_e(a_hat, &r_hat, &e1_polys);
    let v_raw = inner_prod_ntt(pk_hat, &r_hat).add(&e2_poly);
    let half_q = (BEACON_PKE_Q + 1) / 2;

    let mut kem = vec![0u8; BEACON_PKE_CT_KEM_BYTES];
    for i in 0..BEACON_PKE_K {
        pack_poly_23(
            &u[i],
            &mut kem[i * BEACON_PKE_POLY_PACKED_BYTES..(i + 1) * BEACON_PKE_POLY_PACKED_BYTES],
        );
    }
    for bit_idx in 0..BEACON_PKE_N {
        let bit = ((seed_m[bit_idx >> 3] >> (bit_idx & 7)) & 1) as i32;
        let coeff = mod_q(v_raw.0[bit_idx] as i64 + (half_q * bit) as i64);
        kem[BEACON_PKE_VEC_PACKED_BYTES + bit_idx] = compress_8_q(coeff);
    }

    for p in r_polys.iter_mut() {
        p.zeroize();
    }
    for p in e1_polys.iter_mut() {
        p.zeroize();
    }
    e2_poly.zeroize();
    for p in r_hat.iter_mut() {
        p.zeroize();
    }
    kem
}

/// Pure offline FO IND-CCA2 encryption of a 32-byte L1 validator `StrongBeacon` seed under `pk_r`.
pub fn beacon_pke_encrypt<R: rand::Rng>(
    chain_id: &str,
    pk: &BeaconRoundPublicKey,
    validator_seed: &[u8; 32],
    rng: &mut R,
) -> Result<BeaconPkeCiphertext, String> {
    let pk_polys = unpack_vec_23(&pk.pk_packed)?;
    let pk_hat: [NttPoly; BEACON_PKE_K] = core::array::from_fn(|i| pk_polys[i].ntt());
    let a_hat = expand_beacon_a_ntt(chain_id, pk.batch_id);
    let pk_digest = pk.digest();

    let mut seed_m = [0u8; 32];
    rng.fill(&mut seed_m);
    let (mut r_coins, mut k_aead, nonce) =
        derive_fo_coins(chain_id, pk.batch_id, pk.round, &pk_digest, &seed_m);
    let kem_packed = pack_deterministic_kem(&a_hat, &pk_hat, &seed_m, &r_coins);
    let aad = build_aad(chain_id, pk.batch_id, pk.round, &pk_digest);

    let mut buf = *validator_seed;
    let cipher = ChaCha20Poly1305::new((&k_aead).into());
    let tag = cipher
        .encrypt_inout_detached((&nonce).into(), &aad, buf.as_mut_slice().into())
        .map_err(|_| "BEACON_PKE_AEAD_ENCRYPT_FAILED".to_string());
    seed_m.zeroize();
    r_coins.zeroize();
    k_aead.zeroize();
    let tag = tag?;

    Ok(BeaconPkeCiphertext {
        version: BEACON_PKE_CT_VERSION,
        batch_id: pk.batch_id,
        round: pk.round,
        pk_digest: ByteArray::new(pk_digest),
        kem_packed: ByteBuf::from(kem_packed),
        encrypted_seed: ByteArray::new(buf),
        aead_tag: ByteArray::new(tag.into()),
    })
}

/// Precomputed per-round NTT decryptor avoiding redundant `A_hat` lookups, `pk_packed` unpacking,
/// and `pk_hat` / `s_hat` NTTs when settling multiple validator seeds in parallel.
pub struct PreparedBeaconRoundDecryptor {
    chain_id: String,
    batch_id: u64,
    round: u64,
    pk_digest: [u8; 32],
    a_hat: Arc<Box<[[NttPoly; BEACON_PKE_K]; BEACON_PKE_K]>>,
    pk_hat: [NttPoly; BEACON_PKE_K],
    s_hat: [NttPoly; BEACON_PKE_K],
    aad: Vec<u8>,
}

impl Drop for PreparedBeaconRoundDecryptor {
    fn drop(&mut self) {
        for p in self.s_hat.iter_mut() {
            p.zeroize();
        }
    }
}

impl PreparedBeaconRoundDecryptor {
    pub fn new(
        chain_id: &str,
        pk: &BeaconRoundPublicKey,
        sk: &BeaconRoundSecretKey,
    ) -> Result<Self, String> {
        if sk.batch_id != pk.batch_id || sk.round != pk.round {
            return Err("BEACON_PKE_SK_ROUND_MISMATCH".into());
        }
        let pk_digest = pk.digest();
        let pk_polys = unpack_vec_23(&pk.pk_packed)?;
        let pk_hat: [NttPoly; BEACON_PKE_K] = core::array::from_fn(|i| pk_polys[i].ntt());
        let s_hat: [NttPoly; BEACON_PKE_K] = core::array::from_fn(|i| {
            Poly(core::array::from_fn(|m| mod_q(sk.s_signed[i][m] as i64))).ntt()
        });
        let a_hat = expand_beacon_a_ntt(chain_id, pk.batch_id);
        let aad = build_aad(chain_id, pk.batch_id, pk.round, &pk_digest);
        Ok(Self {
            chain_id: chain_id.to_string(),
            batch_id: pk.batch_id,
            round: pk.round,
            pk_digest,
            a_hat,
            pk_hat,
            s_hat,
            aad,
        })
    }

    pub fn decrypt(&self, ct: &BeaconPkeCiphertext) -> Result<[u8; 32], String> {
        ct.validate_structure(self.batch_id, self.round)?;
        if !ct_eq_bytes(&*ct.pk_digest, &self.pk_digest) {
            return Err("BEACON_PKE_PK_DIGEST_MISMATCH".into());
        }
        let u_polys = unpack_vec_23(&ct.kem_packed[..BEACON_PKE_VEC_PACKED_BYTES])?;
        let u_hat: [NttPoly; BEACON_PKE_K] = core::array::from_fn(|i| u_polys[i].ntt());

        let inner = inner_prod_ntt(&u_hat, &self.s_hat);
        let cv_raw = &ct.kem_packed[BEACON_PKE_VEC_PACKED_BYTES..];
        let mut seed_m = [0u8; 32];
        let q_quarter = BEACON_PKE_Q / 4;
        for bit_idx in 0..BEACON_PKE_N {
            let diff = mod_q(decompress_8_q(cv_raw[bit_idx]) as i64 - inner.0[bit_idx] as i64);
            let centered_abs = center_mod(diff).abs();
            let bit = (centered_abs > q_quarter) as u8;
            seed_m[bit_idx >> 3] |= bit << (bit_idx & 7);
        }

        let (mut r_coins, mut k_aead, nonce) = derive_fo_coins(
            &self.chain_id,
            self.batch_id,
            self.round,
            &self.pk_digest,
            &seed_m,
        );
        let expected_kem = pack_deterministic_kem(&self.a_hat, &self.pk_hat, &seed_m, &r_coins);
        let kem_ok = ct_eq_bytes(&expected_kem, &ct.kem_packed);

        let mut plain = *ct.encrypted_seed;
        let cipher = ChaCha20Poly1305::new((&k_aead).into());
        let aead_ok = cipher
            .decrypt_inout_detached(
                (&nonce).into(),
                &self.aad,
                plain.as_mut_slice().into(),
                (&*ct.aead_tag).into(),
            )
            .is_ok();

        seed_m.zeroize();
        r_coins.zeroize();
        k_aead.zeroize();

        if !kem_ok || !aead_ok {
            plain.zeroize();
            return Err("BEACON_PKE_DECRYPT_AUTH_FAILED".into());
        }
        Ok(plain)
    }
}

/// Constant-time FO IND-CCA2 decryption of a validator's encrypted `StrongBeacon` seed once
/// `(s_r, e_r)` is publicly reconstructed on L1.
pub fn beacon_pke_decrypt(
    chain_id: &str,
    pk: &BeaconRoundPublicKey,
    sk: &BeaconRoundSecretKey,
    ct: &BeaconPkeCiphertext,
) -> Result<[u8; 32], String> {
    PreparedBeaconRoundDecryptor::new(chain_id, pk, sk)?.decrypt(ct)
}

// ============================================================================
// Dealerless Linear Threshold Batch Keygen, Reveal Verification & Reconstruction
// ============================================================================

/// Dealerless additive-Shamir batch keygen for `[start_round, start_round + count)`.
///
/// Every dealer `j in member_ids` independently draws short `(s_{r,j}, e_{r,j}) <- CBD_4^6`,
/// Shamir-shares them at degree `threshold - 1` over `F_{Q_MLDSA}`, and each member `i` sums
/// all received shares to obtain `(S_{r,i}, E_{r,i})` and linear image `PK_{r,i} = A S_{r,i} + E_{r,i}`.
/// Security holds as long as at least ONE dealer is honest (`208.2b` classical / `188.9b` quantum).
pub fn run_beacon_batch_keygen<R: rand::Rng>(
    chain_id: &str,
    batch_id: u64,
    epoch: u64,
    start_round: u64,
    count: u64,
    threshold: usize,
    member_ids: &[NodeId],
    rng: &mut R,
) -> Result<
    (
        BeaconPkBatchManifest,
        BTreeMap<u64, (BeaconRoundPublicKey, BeaconMerkleProof)>,
        BTreeMap<NodeId, BeaconMemberBatchVault>,
    ),
    String,
> {
    if batch_id == 0
        || epoch == 0
        || start_round == 0
        || count == 0
        || count > BEACON_PKE_MAX_BATCH_ROUNDS
    {
        return Err("INVALID_BEACON_BATCH_PARAMS".into());
    }
    if threshold < 2 || threshold > member_ids.len() || member_ids.len() > BEACON_PKE_MAX_DEALERS {
        return Err("INVALID_BEACON_BATCH_THRESHOLD".into());
    }
    let mut unique = BTreeSet::new();
    for &id in member_ids {
        if id == 0 || !unique.insert(id) {
            return Err("INVALID_OR_DUPLICATE_BEACON_NODE_ID".into());
        }
    }
    let end_round = start_round
        .checked_add(count)
        .ok_or("BEACON_BATCH_ROUND_OVERFLOW")?;
    let a_hat = expand_beacon_a_ntt(chain_id, batch_id);
    let q = BEACON_PKE_Q as i64;

    let mut per_member_s: BTreeMap<NodeId, BTreeMap<u64, [Poly; BEACON_PKE_K]>> =
        member_ids.iter().map(|&id| (id, BTreeMap::new())).collect();
    let mut per_member_e: BTreeMap<NodeId, BTreeMap<u64, [Poly; BEACON_PKE_K]>> =
        member_ids.iter().map(|&id| (id, BTreeMap::new())).collect();
    let mut per_member_pk_leaves: BTreeMap<NodeId, Vec<[u8; 32]>> = member_ids
        .iter()
        .map(|&id| (id, Vec::with_capacity(count as usize)))
        .collect();
    let mut round_pks = Vec::with_capacity(count as usize);
    let mut pk_leaves = Vec::with_capacity(count as usize);

    for offset in 0..count {
        let round = start_round + offset;
        let mut s_total = [Poly::ZERO; BEACON_PKE_K];
        let mut e_total = [Poly::ZERO; BEACON_PKE_K];
        let mut member_s_sum: BTreeMap<NodeId, [Poly; BEACON_PKE_K]> = member_ids
            .iter()
            .map(|&id| (id, [Poly::ZERO; BEACON_PKE_K]))
            .collect();
        let mut member_e_sum: BTreeMap<NodeId, [Poly; BEACON_PKE_K]> = member_ids
            .iter()
            .map(|&id| (id, [Poly::ZERO; BEACON_PKE_K]))
            .collect();

        // Each member acts as an independent dealer contributing CBD_4 (s_{r,j}, e_{r,j}).
        for &_dealer in member_ids {
            let mut dealer_seed = [0u8; 32];
            rng.fill(&mut dealer_seed);
            let mut h = Shake256::default();
            shake::Update::update(&mut h, b"QTN-BEACON-DEALER-CBD4-V1|");
            shake::Update::update(&mut h, &dealer_seed);
            dealer_seed.zeroize();
            let mut xof = h.finalize_xof();

            let mut s_j: [Poly; BEACON_PKE_K] =
                core::array::from_fn(|_| sample_cbd4_poly(&mut xof));
            let mut e_j: [Poly; BEACON_PKE_K] =
                core::array::from_fn(|_| sample_cbd4_poly(&mut xof));
            for k in 0..BEACON_PKE_K {
                s_total[k] = s_total[k].add(&s_j[k]);
                e_total[k] = e_total[k].add(&e_j[k]);
            }

            // Shamir-share s_j and e_j at degree threshold - 1 over F_{Q_MLDSA}.
            for k in 0..BEACON_PKE_K {
                for coeff_idx in 0..BEACON_PKE_N {
                    let mut s_coeffs = Vec::with_capacity(threshold);
                    let mut e_coeffs = Vec::with_capacity(threshold);
                    s_coeffs.push(s_j[k].0[coeff_idx]);
                    e_coeffs.push(e_j[k].0[coeff_idx]);
                    for _ in 1..threshold {
                        s_coeffs.push(rng.random_range(0..BEACON_PKE_Q));
                        e_coeffs.push(rng.random_range(0..BEACON_PKE_Q));
                    }
                    for &id in member_ids {
                        let x = mod_q(id as i64) as i64;
                        let mut s_val = 0i64;
                        let mut e_val = 0i64;
                        for d in (0..threshold).rev() {
                            s_val = (s_val * x + s_coeffs[d] as i64) % q;
                            e_val = (e_val * x + e_coeffs[d] as i64) % q;
                        }
                        let dst_s = &mut member_s_sum.get_mut(&id).unwrap()[k].0[coeff_idx];
                        *dst_s = mod_q(*dst_s as i64 + s_val);
                        let dst_e = &mut member_e_sum.get_mut(&id).unwrap()[k].0[coeff_idx];
                        *dst_e = mod_q(*dst_e as i64 + e_val);
                    }
                    s_coeffs.zeroize();
                    e_coeffs.zeroize();
                }
            }
            for p in s_j.iter_mut() {
                p.zeroize();
            }
            for p in e_j.iter_mut() {
                p.zeroize();
            }
        }

        let pk_polys = mat_mul_a_plus_e(&a_hat, &s_total, &e_total);
        for p in s_total.iter_mut() {
            p.zeroize();
        }
        for p in e_total.iter_mut() {
            p.zeroize();
        }
        let pk = BeaconRoundPublicKey {
            batch_id,
            round,
            pk_packed: ByteBuf::from(pack_vec_23(&pk_polys)),
        };
        pk_leaves.push(merkle_leaf_hash(PK_TREE_DOMAIN, round, &pk.digest()));
        round_pks.push(pk);

        for &id in member_ids {
            let s_i = member_s_sum.remove(&id).unwrap();
            let e_i = member_e_sum.remove(&id).unwrap();
            let pk_i = mat_mul_a_plus_e(&a_hat, &s_i, &e_i);
            let pk_i_hash: [u8; 32] = {
                let mut h = Sha3_256::new();
                h.update(b"QTN-BEACON-SHARE-PK-IMG-V1|");
                h.update(batch_id.to_be_bytes());
                h.update(round.to_be_bytes());
                h.update(id.to_be_bytes());
                h.update(pack_vec_23(&pk_i));
                h.finalize().into()
            };
            per_member_pk_leaves
                .get_mut(&id)
                .unwrap()
                .push(merkle_leaf_hash(SHARE_PK_TREE_DOMAIN, round, &pk_i_hash));
            per_member_s.get_mut(&id).unwrap().insert(round, s_i);
            per_member_e.get_mut(&id).unwrap().insert(round, e_i);
        }
    }

    let (batch_pk_root, pk_proofs) = build_merkle_tree(PK_TREE_DOMAIN, &pk_leaves);
    let mut member_share_roots = BTreeMap::new();
    let mut vaults = BTreeMap::new();
    for &id in member_ids {
        let (root_i, proofs_i) =
            build_merkle_tree(SHARE_PK_TREE_DOMAIN, &per_member_pk_leaves[&id]);
        member_share_roots.insert(id, ByteArray::new(root_i));
        let mut proof_map = BTreeMap::new();
        for (idx, p) in proofs_i.into_iter().enumerate() {
            proof_map.insert(start_round + idx as u64, p);
        }
        vaults.insert(
            id,
            BeaconMemberBatchVault {
                node_id: id,
                batch_id,
                start_round,
                end_round,
                s_shares: per_member_s.remove(&id).unwrap(),
                e_shares: per_member_e.remove(&id).unwrap(),
                share_pk_proofs: proof_map,
            },
        );
    }

    let manifest = BeaconPkBatchManifest {
        batch_id,
        epoch,
        start_round,
        end_round,
        threshold: threshold as u32,
        batch_pk_root: ByteArray::new(batch_pk_root),
        member_share_roots,
    };
    let mut pk_map = BTreeMap::new();
    for (pk, proof) in round_pks.into_iter().zip(pk_proofs) {
        pk_map.insert(pk.round, (pk, proof));
    }
    Ok((manifest, pk_map, vaults))
}

/// Signs a [`BeaconPkBatchManifest`] with an L2 committee member's `ML-DSA-65` auth key.
pub fn sign_beacon_batch_manifest(
    chain_id: &str,
    manifest: &BeaconPkBatchManifest,
    auth_sk_seed: &[u8; 32],
) -> Result<ByteBuf, String> {
    let digest = manifest.signing_digest(chain_id)?;
    let (_, sk) = ml_dsa_65::KG::keygen_from_seed(auth_sk_seed);
    let sig = sk
        .try_sign(&digest, b"QTN-BEACON-BATCH-SIG-V1")
        .map_err(|_| "BEACON_BATCH_SIGN_FAILED".to_string())?;
    Ok(ByteBuf::from(sig.to_vec()))
}

/// Verifies a [`BeaconPkBatchRecord`] against the active L2 committee members' `ML-DSA-65` auth PKs.
pub fn verify_beacon_batch_record(
    chain_id: &str,
    record: &BeaconPkBatchRecord,
    member_auth_pks: &BTreeMap<NodeId, [u8; crate::ring::PK_BYTES]>,
) -> Result<(), String> {
    let _ = record.manifest.round_count()?;
    let digest = record.manifest.signing_digest(chain_id)?;
    if record.committee_signatures.len() < record.manifest.threshold as usize {
        return Err("BEACON_BATCH_INSUFFICIENT_SIGNATURES".into());
    }
    let mut valid = 0usize;
    for (&node_id, sig_bytes) in &record.committee_signatures {
        if !record.manifest.member_share_roots.contains_key(&node_id) {
            return Err(format!("BEACON_BATCH_UNKNOWN_SIGNER: {node_id}"));
        }
        let pk_bytes = member_auth_pks
            .get(&node_id)
            .ok_or_else(|| format!("BEACON_BATCH_SIGNER_NOT_IN_ROSTER: {node_id}"))?;
        let pk = ml_dsa_65::PublicKey::try_from_bytes(*pk_bytes)
            .map_err(|_| "INVALID_BEACON_SIGNER_PK".to_string())?;
        let sig: [u8; crate::ring::SIG_BYTES] = sig_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "INVALID_BEACON_BATCH_SIG_LEN".to_string())?;
        if !pk.verify(&digest, &sig, b"QTN-BEACON-BATCH-SIG-V1") {
            return Err(format!("INVALID_BEACON_BATCH_SIG: node_id={node_id}"));
        }
        valid += 1;
    }
    if valid < record.manifest.threshold as usize {
        return Err("BEACON_BATCH_INSUFFICIENT_VALID_SIGNATURES".into());
    }
    Ok(())
}

/// Verifies a single L2 member's 1-round [`BeaconRevealShare`] linearly (`0` STARK!).
///
/// If a member signs a corrupted share `(S'_i, E'_i)` whose linear image `A S'_i + E'_i` does
/// not match `manifest.member_share_roots[node_id]`, this immediately detects and attributes the
/// Byzantine fault with the member's own `ML-DSA-65` signature as slashing evidence.
pub fn verify_beacon_reveal_share(
    chain_id: &str,
    manifest: &BeaconPkBatchManifest,
    share: &BeaconRevealShare,
    member_auth_pk: &[u8; crate::ring::PK_BYTES],
) -> Result<([Poly; BEACON_PKE_K], [Poly; BEACON_PKE_K]), String> {
    let count = manifest.round_count()?;
    if share.batch_id != manifest.batch_id || !manifest.contains_round(share.round) {
        return Err("BEACON_REVEAL_BATCH_OR_ROUND_MISMATCH".into());
    }
    let share_root = manifest
        .member_share_roots
        .get(&share.node_id)
        .ok_or("BEACON_REVEAL_UNKNOWN_MEMBER")?;
    let pk = ml_dsa_65::PublicKey::try_from_bytes(*member_auth_pk)
        .map_err(|_| "INVALID_BEACON_MEMBER_AUTH_PK".to_string())?;
    let sig: [u8; crate::ring::SIG_BYTES] = share
        .auth_sig
        .as_slice()
        .try_into()
        .map_err(|_| "INVALID_BEACON_REVEAL_SIG_LEN".to_string())?;
    let digest = share.signing_digest(chain_id);
    if !pk.verify(&digest, &sig, b"QTN-BEACON-PKE-REVEAL-SIG-V1") {
        return Err("BEACON_REVEAL_BAD_SIGNATURE".into());
    }
    let s_i = unpack_vec_23(&share.s_share_packed)?;
    let e_i = unpack_vec_23(&share.e_share_packed)?;
    let a_hat = expand_beacon_a_ntt(chain_id, manifest.batch_id);
    let pk_i = mat_mul_a_plus_e(&a_hat, &s_i, &e_i);
    let pk_i_hash: [u8; 32] = {
        let mut h = Sha3_256::new();
        h.update(b"QTN-BEACON-SHARE-PK-IMG-V1|");
        h.update(manifest.batch_id.to_be_bytes());
        h.update(share.round.to_be_bytes());
        h.update(share.node_id.to_be_bytes());
        h.update(pack_vec_23(&pk_i));
        h.finalize().into()
    };
    let idx = (share.round - manifest.start_round) as u32;
    let leaf = merkle_leaf_hash(SHARE_PK_TREE_DOMAIN, share.round, &pk_i_hash);
    if !verify_merkle_proof(
        SHARE_PK_TREE_DOMAIN,
        share_root,
        count,
        idx,
        &leaf,
        &share.share_pk_proof,
    ) {
        return Err(format!(
            "BEACON_REVEAL_INVALID_SHARE_ATTRIBUTED: node_id={}",
            share.node_id
        ));
    }
    Ok((s_i, e_i))
}

/// Reconstructs and algebraically verifies `(s_r, e_r)` from `>= threshold` verified 1-round shares.
///
/// Returns `(BeaconRoundSecretKey, bad_members)` where any member whose signed reveal failed
/// linear share verification is filtered out and attributed without stalling liveness.
pub fn reconstruct_beacon_round_secret(
    chain_id: &str,
    manifest: &BeaconPkBatchManifest,
    pk: &BeaconRoundPublicKey,
    pk_proof: &BeaconMerkleProof,
    reveals: &[BeaconRevealShare],
    member_auth_pks: &BTreeMap<NodeId, [u8; crate::ring::PK_BYTES]>,
) -> Result<(BeaconRoundSecretKey, Vec<NodeId>), String> {
    verify_round_pk_inclusion(manifest, pk, pk_proof)?;
    let mut valid_shares = BTreeMap::<NodeId, ([Poly; BEACON_PKE_K], [Poly; BEACON_PKE_K])>::new();
    let mut bad_members = BTreeSet::new();
    for share in reveals {
        let Some(auth_pk) = member_auth_pks.get(&share.node_id) else {
            continue;
        };
        match verify_beacon_reveal_share(chain_id, manifest, share, auth_pk) {
            Ok(pair) => {
                valid_shares.entry(share.node_id).or_insert(pair);
            }
            Err(e) if e.starts_with("BEACON_REVEAL_INVALID_SHARE_ATTRIBUTED") => {
                bad_members.insert(share.node_id);
            }
            Err(_) => {}
        }
    }
    let threshold = manifest.threshold as usize;
    if valid_shares.len() < threshold {
        return Err(format!(
            "BEACON_REVEAL_INSUFFICIENT_VALID_SHARES: got {}, need {threshold}",
            valid_shares.len()
        ));
    }
    let chosen_ids: Vec<NodeId> = valid_shares.keys().copied().take(threshold).collect();
    let lambdas = lagrange_mldsa_q_at_zero(&chosen_ids)?;
    let q = BEACON_PKE_Q as i64;
    let mut s_signed = [[0i8; BEACON_PKE_N]; BEACON_PKE_K];
    let mut e_signed = [[0i8; BEACON_PKE_N]; BEACON_PKE_K];
    for k in 0..BEACON_PKE_K {
        for m in 0..BEACON_PKE_N {
            let mut acc_s = 0i64;
            let mut acc_e = 0i64;
            for &id in &chosen_ids {
                let lam = lambdas[&id] as i64;
                let (ref s_i, ref e_i) = valid_shares[&id];
                acc_s = (acc_s + lam * (s_i[k].0[m] as i64)) % q;
                acc_e = (acc_e + lam * (e_i[k].0[m] as i64)) % q;
            }
            let cs = center_mod(mod_q(acc_s));
            let ce = center_mod(mod_q(acc_e));
            if cs.abs() > BEACON_PKE_MAX_NORM || ce.abs() > BEACON_PKE_MAX_NORM {
                return Err("BEACON_RECONSTRUCTED_KEY_NORM_EXCEEDED".into());
            }
            s_signed[k][m] = cs as i8;
            e_signed[k][m] = ce as i8;
        }
    }
    let sk = BeaconRoundSecretKey {
        batch_id: manifest.batch_id,
        round: pk.round,
        s_signed,
        e_signed,
    };
    verify_opened_beacon_round_secret(
        chain_id,
        manifest,
        pk,
        pk_proof,
        &sk.pack_s(),
        &sk.pack_e(),
    )?;
    Ok((sk, bad_members.into_iter().collect()))
}

/// On-chain L1 deterministic verifier for a settled ephemeral `StrongBeacon` round (`< 50 us`, 0 STARK!).
///
/// Checks:
/// 1. `(round, pk)` Merkle inclusion in `manifest.batch_pk_root`.
/// 2. `||s_r||_inf <= 124` and `||e_r||_inf <= 124`.
/// 3. `A * s_r + e_r == pk_r (mod Q_MLDSA)`.
pub fn verify_opened_beacon_round_secret(
    chain_id: &str,
    manifest: &BeaconPkBatchManifest,
    pk: &BeaconRoundPublicKey,
    pk_proof: &BeaconMerkleProof,
    sk_s_packed: &[u8],
    sk_e_packed: &[u8],
) -> Result<BeaconRoundSecretKey, String> {
    verify_round_pk_inclusion(manifest, pk, pk_proof)?;
    let s_signed = unpack_short_vec(sk_s_packed)?;
    let e_signed = unpack_short_vec(sk_e_packed)?;
    let s_polys: [Poly; BEACON_PKE_K] = core::array::from_fn(|k| {
        Poly(core::array::from_fn(|m| mod_q(s_signed[k][m] as i64)))
    });
    let e_polys: [Poly; BEACON_PKE_K] = core::array::from_fn(|k| {
        Poly(core::array::from_fn(|m| mod_q(e_signed[k][m] as i64)))
    });
    let a_hat = expand_beacon_a_ntt(chain_id, manifest.batch_id);
    let computed_pk = mat_mul_a_plus_e(&a_hat, &s_polys, &e_polys);
    let expected_pk = unpack_vec_23(&pk.pk_packed)?;
    if computed_pk != expected_pk {
        return Err("BEACON_OPENED_SK_PK_EQUATION_MISMATCH".into());
    }
    Ok(BeaconRoundSecretKey {
        batch_id: manifest.batch_id,
        round: pk.round,
        s_signed,
        e_signed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn beacon_pke_batch_keygen_encrypt_1round_reveal_and_attribution() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xBEA0_2026);
        let chain_id = "qtn-beacon-pke-test";
        let member_ids = vec![1, 2, 7, 15, 29];
        let mut auth_seeds = BTreeMap::new();
        let mut auth_pks = BTreeMap::new();
        for &id in &member_ids {
            let mut seed = [0u8; 32];
            rng.fill(&mut seed);
            let (pk, _) = ml_dsa_65::KG::keygen_from_seed(&seed);
            auth_seeds.insert(id, seed);
            auth_pks.insert(id, pk.into_bytes());
        }

        let (manifest, pks, vaults) =
            run_beacon_batch_keygen(chain_id, 1, 1, 1, 8, 3, &member_ids, &mut rng).unwrap();
        let mut sigs = BTreeMap::new();
        for &id in &member_ids[..3] {
            sigs.insert(
                id,
                sign_beacon_batch_manifest(chain_id, &manifest, &auth_seeds[&id]).unwrap(),
            );
        }
        let batch_record = BeaconPkBatchRecord {
            manifest: manifest.clone(),
            committee_signatures: sigs,
        };
        verify_beacon_batch_record(chain_id, &batch_record, &auth_pks).unwrap();

        // Encrypt 5 validator seeds under round 4's ephemeral pk_r.
        let (pk4, proof4) = &pks[&4];
        verify_round_pk_inclusion(&manifest, pk4, proof4).unwrap();
        let mut seeds = Vec::new();
        let mut cts = Vec::new();
        for i in 0..5u8 {
            let seed = [0xA0 + i; 32];
            let ct = beacon_pke_encrypt(chain_id, pk4, &seed, &mut rng).unwrap();
            assert_eq!(ct.kem_packed.len(), BEACON_PKE_CT_KEM_BYTES);
            seeds.push(seed);
            cts.push(ct);
        }

        // Member 29 acts Byzantine and signs a corrupted Shamir share; members 1, 7, 15 are honest.
        let mut bad_share = vaults[&29].reveal_round(chain_id, 4, &auth_seeds[&29]).unwrap();
        bad_share.s_share_packed.as_mut()[0] ^= 0x01;
        // Re-sign the corrupted share so it has a valid signature (proving attributable fault!).
        let bad_digest = bad_share.signing_digest(chain_id);
        let (_, bad_sk) = ml_dsa_65::KG::keygen_from_seed(&auth_seeds[&29]);
        bad_share.auth_sig = ByteBuf::from(
            bad_sk
                .try_sign(&bad_digest, b"QTN-BEACON-PKE-REVEAL-SIG-V1")
                .unwrap()
                .to_vec(),
        );

        let reveals = vec![
            bad_share,
            vaults[&1].reveal_round(chain_id, 4, &auth_seeds[&1]).unwrap(),
            vaults[&7].reveal_round(chain_id, 4, &auth_seeds[&7]).unwrap(),
            vaults[&15].reveal_round(chain_id, 4, &auth_seeds[&15]).unwrap(),
        ];

        let (sk4, accused) = reconstruct_beacon_round_secret(
            chain_id, &manifest, pk4, proof4, &reveals, &auth_pks,
        )
        .unwrap();
        assert_eq!(accused, vec![29], "Byzantine reveal share must be attributed");

        // Any other honest 3-of-5 subset (e.g., 2, 7, 15) MUST reconstruct the exact same sk4!
        let reveals_alt = vec![
            vaults[&2].reveal_round(chain_id, 4, &auth_seeds[&2]).unwrap(),
            vaults[&7].reveal_round(chain_id, 4, &auth_seeds[&7]).unwrap(),
            vaults[&15].reveal_round(chain_id, 4, &auth_seeds[&15]).unwrap(),
        ];
        let (sk4_alt, accused_alt) = reconstruct_beacon_round_secret(
            chain_id,
            &manifest,
            pk4,
            proof4,
            &reveals_alt,
            &auth_pks,
        )
        .unwrap();
        assert!(accused_alt.is_empty());
        assert_eq!(sk4.sk_digest(), sk4_alt.sk_digest());

        // On-chain verification of packed short (s_r, e_r) succeeds & rejects tampering.
        let verified = verify_opened_beacon_round_secret(
            chain_id,
            &manifest,
            pk4,
            proof4,
            &sk4.pack_s(),
            &sk4.pack_e(),
        )
        .unwrap();
        let mut bad_s = sk4.pack_s();
        bad_s[0] = bad_s[0].wrapping_add(1);
        assert!(verify_opened_beacon_round_secret(
            chain_id,
            &manifest,
            pk4,
            proof4,
            &bad_s,
            &sk4.pack_e(),
        )
        .is_err());

        // All 5 honest validator seeds decrypt identically; tampered ciphertext fails FO check!
        for (seed, ct) in seeds.iter().zip(cts.iter()) {
            let dec = beacon_pke_decrypt(chain_id, pk4, &verified, ct).unwrap();
            assert_eq!(&dec, seed);
        }
        let mut tampered = cts[0].clone();
        tampered.kem_packed.as_mut()[10] ^= 0x04;
        assert!(beacon_pke_decrypt(chain_id, pk4, &verified, &tampered).is_err());
    }
}
