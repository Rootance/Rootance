//! Batch Ephemeral Threshold RLWE-PKE for `StrongBeacon` (Phase 4 — Scheme A).
//!
//! Decouples periodic `StrongBeacon` seed-decryption completely from the `2^20`-budgeted
//! Module-MP12 `PQ-TKD` trapdoor master key:
//! - **Zero MP12 trapdoor usage**: `StrongBeacon` can run indefinitely (decades / millions of
//!   rounds) without consuming a single `PQ-TKD` master derivation slot.
//! - **1-round online reveal**: instead of 25-round `SampleG` MPC, any `t` L2 members reveal
//!   their Shamir shares `(S_{r,i}, E_{r,i}) mod Q_MLDSA` for the frozen round `r`.
//! - **Instant 0-STARK verification & slashing**: every reveal share is checked against a binding
//!   hash commitment to the packed `(S_{r,i}, E_{r,i})` under `member_share_roots[i]` (a linear
//!   image `A * S + E` would not bind it: any `(S', PK - A * S')` reproduces the same image), and the
//!   reconstructed short pair `(s_r, e_r)` is verified on L1 via `||s_r||_inf, ||e_r||_inf <= 124`
//!   and `A * s_r + e_r == pk_r (mod Q_MLDSA)` (binding to a unique bounded opening is a computational assumption).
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
use fips204::traits::{KeyGen, Signer};
#[cfg(test)]
use fips204::traits::SerDes;
use rand::RngExt;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake128, Shake256, XofReader};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use zeroize::Zeroize;

mod batch;
pub use batch::*;
mod binding;
pub use binding::*;
mod dealing;
pub use dealing::*;
mod encryption;
pub use encryption::*;
mod recovery;
pub use recovery::*;
mod vault;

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
/// Maximum rounds per single `BeaconPkBatch` (`128` rounds ≈ 2.1 h at 1 round/min). The batch
/// record carries every round public key on chain (`128 * 4,416 B ≈ 565 KB`), so all proposers can
/// encrypt their seeds without an off-chain key directory.
pub const BEACON_PKE_MAX_BATCH_ROUNDS: u64 = 128;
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
        round_pk_digest(self.batch_id, self.round, &self.pk_packed)
    }
}

fn round_pk_digest(batch_id: u64, round: u64, pk_packed: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"RTA-BEACON-PKE-PK-V1|");
    h.update(batch_id.to_be_bytes());
    h.update(round.to_be_bytes());
    h.update((pk_packed.len() as u32).to_be_bytes());
    h.update(pk_packed);
    h.finalize().into()
}

/// On-chain manifest committing a batch of ephemeral `StrongBeacon` public keys `[start_round, end_round)`
/// plus per-member share commitment roots (`H(pack(S_{r,i}) || pack(E_{r,i}))`) for 0-STARK reveal auditing.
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
    /// Optional SHA3-256 digest of the verified `(params, pk_contributions, dealer_proof)` transcript
    /// across all dealers (`P1-4`), ensuring every signer of the manifest verified the exact same
    /// dealer commitments and STARK shortness proofs during `BeaconAccept`.
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dealer_transcript_root: Option<ByteArray<32>>,
    /// Row-major image digests. One row per member and one digest per round.
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub member_image_digests: BTreeMap<NodeId, Vec<ByteArray<32>>>,
    /// Post-commitment masked polynomial evaluations in round order.
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub member_checks: BTreeMap<NodeId, ByteBuf>,
}

impl BeaconPkBatchManifest {
    pub fn has_complete_images(&self) -> bool {
        self.round_count().is_ok_and(|n| {
            self.member_image_digests
                .keys()
                .eq(self.member_share_roots.keys())
                && self
                    .member_image_digests
                    .values()
                    .all(|row| row.len() == n as usize)
        })
    }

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
        h.update(b"RTA-BEACON-PK-BATCH-MANIFEST-V1|");
        h.update((chain_id.len() as u32).to_be_bytes());
        h.update(chain_id.as_bytes());
        h.update(&raw);
        Ok(h.finalize().into())
    }
}

/// Committee-signed ephemeral `StrongBeacon` PK batch stored in `NS_BEACON`, carrying every
/// round's packed public key (`round_pks[i]` is round `start_round + i`, checked against
/// `manifest.batch_pk_root`) so any proposer can encrypt its seed from committed state.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct BeaconPkBatchRecord {
    #[cbor(key = 1)]
    pub manifest: BeaconPkBatchManifest,
    #[cbor(key = 2)]
    pub committee_signatures: BTreeMap<NodeId, ByteBuf>,
    #[cbor(key = 3)]
    #[serde(default)]
    pub round_pks: Vec<ByteBuf>,
}

impl BeaconPkBatchRecord {
    /// Public key of `round`, if this batch covers it.
    pub fn round_pk(&self, round: u64) -> Option<BeaconRoundPublicKey> {
        if !self.manifest.contains_round(round) {
            return None;
        }
        let raw = self
            .round_pks
            .get((round - self.manifest.start_round) as usize)?;
        Some(BeaconRoundPublicKey {
            batch_id: self.manifest.batch_id,
            round,
            pk_packed: raw.clone(),
        })
    }

    /// Public key of `round` with its inclusion proof under `manifest.batch_pk_root`.
    pub fn round_pk_with_proof(&self, round: u64) -> Option<(BeaconRoundPublicKey, BeaconMerkleProof)> {
        let pk = self.round_pk(round)?;
        let (_, proofs) = build_merkle_tree(PK_TREE_DOMAIN, &self.round_pk_leaves());
        let proof = proofs
            .into_iter()
            .nth((round - self.manifest.start_round) as usize)?;
        Some((pk, proof))
    }

    fn round_pk_leaves(&self) -> Vec<[u8; 32]> {
        let m = &self.manifest;
        self.round_pks
            .iter()
            .enumerate()
            .map(|(i, raw)| {
                let round = m.start_round + i as u64;
                merkle_leaf_hash(PK_TREE_DOMAIN, round, &round_pk_digest(m.batch_id, round, raw))
            })
            .collect()
    }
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
        h.update(b"RTA-BEACON-PKE-CT-DIGEST-V1|");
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
    #[cbor(key = 8)]
    #[serde(default)]
    pub binding_pad: ByteBuf,
}

impl BeaconRevealShare {
    pub fn signing_digest(&self, chain_id: &str) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"RTA-BEACON-PKE-REVEAL-V1|");
        h.update((chain_id.len() as u32).to_be_bytes());
        h.update(chain_id.as_bytes());
        h.update(self.batch_id.to_be_bytes());
        h.update(self.round.to_be_bytes());
        h.update(self.node_id.to_be_bytes());
        h.update((self.s_share_packed.len() as u32).to_be_bytes());
        h.update(self.s_share_packed.as_slice());
        h.update((self.e_share_packed.len() as u32).to_be_bytes());
        h.update(self.e_share_packed.as_slice());
        h.update((self.binding_pad.len() as u32).to_be_bytes());
        h.update(self.binding_pad.as_slice());
        // The Merkle path is signed too, so a failed opening is evidence against the member.
        h.update(self.share_pk_proof.leaf_index.to_be_bytes());
        h.update((self.share_pk_proof.siblings.len() as u32).to_be_bytes());
        for sib in &self.share_pk_proof.siblings {
            h.update(sib.as_slice());
        }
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
        h.update(b"RTA-BEACON-PKE-SK-DIGEST-V1|");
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
    share_root: [u8; 32],
    s_shares: BTreeMap<u64, [Poly; BEACON_PKE_K]>,
    e_shares: BTreeMap<u64, [Poly; BEACON_PKE_K]>,
    binding_pads: BTreeMap<u64, zeroize::Zeroizing<Vec<u8>>>,
    share_pk_proofs: BTreeMap<u64, BeaconMerkleProof>,
}

/// Checks one stored round and its inclusion proof against the member's committed batch root.
#[allow(clippy::too_many_arguments)]
pub fn verify_packed_round_share(
    node_id: NodeId,
    batch_id: u64,
    start_round: u64,
    end_round: u64,
    share_root: &[u8; 32],
    round: u64,
    packed_se: &[u8],
    proof: &BeaconMerkleProof,
) -> Result<(), String> {
    let count = end_round.saturating_sub(start_round);
    if node_id == 0
        || start_round == 0
        || count == 0
        || count > BEACON_PKE_MAX_BATCH_ROUNDS
        || round < start_round
        || round >= end_round
        || (packed_se.len() != PAIR_BYTES && packed_se.len() != PAIR_BYTES + BEACON_BIND_BYTES)
    {
        return Err("BEACON_VAULT_CORRUPT".into());
    }
    let (s_packed, e_packed) = packed_se.split_at(BEACON_PKE_VEC_PACKED_BYTES);
    let leaf = merkle_leaf_hash(
        SHARE_TREE_DOMAIN,
        round,
        &share_commitment(batch_id, round, node_id, s_packed, e_packed),
    );
    if !verify_merkle_proof(
        SHARE_TREE_DOMAIN,
        share_root,
        count,
        (round - start_round) as u32,
        &leaf,
        proof,
    ) {
        return Err(format!(
            "BEACON_VAULT_SHARE_COMMITMENT_MISMATCH: round {round}"
        ));
    }
    Ok(())
}

/// Checks the stored share and signs the reveal for a finalized frozen round.
#[allow(clippy::too_many_arguments)]
pub fn verify_and_sign_packed_round_reveal(
    chain_id: &str,
    node_id: NodeId,
    batch_id: u64,
    start_round: u64,
    end_round: u64,
    share_root: &[u8; 32],
    round: u64,
    packed_se: &[u8],
    proof: BeaconMerkleProof,
    auth_sk_seed: &[u8; 32],
) -> Result<BeaconRevealShare, String> {
    verify_packed_round_share(
        node_id,
        batch_id,
        start_round,
        end_round,
        share_root,
        round,
        packed_se,
        &proof,
    )?;
    let (s_packed, e_packed) = packed_se.split_at(BEACON_PKE_VEC_PACKED_BYTES);
    let mut share = BeaconRevealShare {
        batch_id,
        round,
        node_id,
        s_share_packed: ByteBuf::from(s_packed.to_vec()),
        e_share_packed: ByteBuf::from(e_packed[..BEACON_PKE_VEC_PACKED_BYTES].to_vec()),
        binding_pad: ByteBuf::from(packed_se[PAIR_BYTES..].to_vec()),
        share_pk_proof: proof,
        auth_sig: ByteBuf::new(),
    };
    let digest = share.signing_digest(chain_id);
    let (_, sk) = ml_dsa_65::KG::keygen_from_seed(auth_sk_seed);
    let sig = sk
        .try_sign(&digest, b"RTA-BEACON-PKE-REVEAL-SIG-V1")
        .map_err(|_| "BEACON_REVEAL_SIGN_FAILED".to_string())?;
    share.auth_sig = ByteBuf::from(sig.to_vec());
    Ok(share)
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
    // At most 16 entries: scan with the borrowed `chain_id` so cache hits allocate nothing.
    let hit = cache
        .read()
        .unwrap()
        .iter()
        .find(|((c, b), _)| *b == batch_id && c == chain_id)
        .map(|(_, (cell, t))| {
            t.store(TICK.fetch_add(1, Ordering::Relaxed), Ordering::Relaxed);
            Arc::clone(cell)
        });
    let cell = hit.unwrap_or_else(|| {
        let key = (chain_id.to_string(), batch_id);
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
                shake::Update::update(&mut h, b"RTA-BEACON-PKE-A-V1|");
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

const PK_TREE_DOMAIN: &[u8] = b"RTA-BEACON-PK-TREE-V1|";
const SHARE_TREE_DOMAIN: &[u8] = b"RTA-BEACON-SHARE-TREE-V2|";

/// Binding commitment to one member's packed Shamir share for `round`. Both packed vectors are
/// canonical fixed-length (`4,416 B`) encodings and the share is uniform mod `Q`, so the hash
/// hides it. A forged reveal can no longer satisfy the commitment and is always attributed.
fn share_commitment(
    batch_id: u64,
    round: u64,
    node_id: NodeId,
    s_packed: &[u8],
    e_packed: &[u8],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"RTA-BEACON-SHARE-COMMIT-V2|");
    h.update(batch_id.to_be_bytes());
    h.update(round.to_be_bytes());
    h.update(node_id.to_be_bytes());
    h.update(s_packed);
    h.update(e_packed);
    h.finalize().into()
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn beacon_pke_batch_keygen_encrypt_1round_reveal_and_attribution() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xBEA0_2026);
        let chain_id = "rta-beacon-pke-test";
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
            round_pks: pks.values().map(|(pk, _)| pk.pk_packed.clone()).collect(),
        };
        verify_beacon_batch_record(chain_id, &batch_record, &auth_pks).unwrap();
        let mut incomplete = batch_record.clone();
        incomplete.manifest.member_checks.remove(&1);
        assert_eq!(verify_beacon_batch_record(chain_id,&incomplete,&auth_pks).unwrap_err(),
            "BEACON_BATCH_INCOMPLETE_MEMBER_CHECKS");
        let mut inconsistent = batch_record.manifest.clone();
        inconsistent.member_checks.get_mut(&29).unwrap()[3] ^= 1;
        assert!(verify_beacon_member_checks(&inconsistent).is_err());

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
                .try_sign(&bad_digest, b"RTA-BEACON-PKE-REVEAL-SIG-V1")
                .unwrap()
                .to_vec(),
        );

        let reveals = vec![
            bad_share,
            vaults[&1].reveal_round(chain_id, 4, &auth_seeds[&1]).unwrap(),
            vaults[&7].reveal_round(chain_id, 4, &auth_seeds[&7]).unwrap(),
            vaults[&15].reveal_round(chain_id, 4, &auth_seeds[&15]).unwrap(),
        ];

        let stale = vaults[&2]
            .reveal_round(chain_id, 3, &auth_seeds[&2])
            .unwrap();
        let mut short = reveals[0].clone();
        short.s_share_packed = vec![0; 8].into();
        short.auth_sig = bad_sk
            .try_sign(
                &short.signing_digest(chain_id),
                b"RTA-BEACON-PKE-REVEAL-SIG-V1",
            )
            .unwrap()
            .to_vec()
            .into();
        assert!(
            matches!(verify_beacon_reveal_share(chain_id, &manifest, &short, &auth_pks[&29]),
            Err(e) if e.starts_with("BEACON_REVEAL_INVALID_SHARE_ATTRIBUTED") && e.contains("wrong length"))
        );
        let mut mixed = vec![stale];
        mixed.extend_from_slice(&reveals[1..]);
        let (_, faults) =
            reconstruct_beacon_round_secret(chain_id, &manifest, pk4, proof4, &mixed, &auth_pks)
                .unwrap();
        assert!(faults.is_empty());
        assert!(reconstruct_beacon_round_secret(
            chain_id,
            &manifest,
            pk4,
            proof4,
            &mixed[..3],
            &auth_pks
        )
        .err()
        .unwrap()
        .contains("INSUFFICIENT_VALID_SHARES"));

        let (sk4, accused) = reconstruct_beacon_round_secret(
            chain_id, &manifest, pk4, proof4, &reveals, &auth_pks,
        )
        .unwrap();
        assert_eq!(accused, vec![29], "Byzantine reveal share must be attributed");

        // Member 1 (lowest NodeId, always in the chosen subset) forges `(S + D, E - A D)`. It keeps
        // `A S' + E' == PK_{4,1}` exactly, which a linear-image commitment would accept, and would
        // push the reconstructed key out of the norm bound without attribution. It must be caught.
        let honest = vaults[&1].reveal_round(chain_id, 4, &auth_seeds[&1]).unwrap();
        let s_1 = unpack_vec_23(&honest.s_share_packed).unwrap();
        let e_1 = unpack_vec_23(&honest.e_share_packed).unwrap();
        let mut delta = [Poly::ZERO; BEACON_PKE_K];
        delta[0].0[0] = 1;
        let a_delta = mat_mul_a_plus_e(
            &expand_beacon_a_ntt(chain_id, manifest.batch_id),
            &delta,
            &[Poly::ZERO; BEACON_PKE_K],
        );
        let s_forged: [Poly; BEACON_PKE_K] = core::array::from_fn(|k| s_1[k].add(&delta[k]));
        let e_forged: [Poly; BEACON_PKE_K] = core::array::from_fn(|k| e_1[k].sub(&a_delta[k]));
        let a_hat = expand_beacon_a_ntt(chain_id, manifest.batch_id);
        assert!(
            mat_mul_a_plus_e(&a_hat, &s_forged, &e_forged) == mat_mul_a_plus_e(&a_hat, &s_1, &e_1),
            "forgery preserves the linear image"
        );
        let mut forged = honest.clone();
        forged.s_share_packed = ByteBuf::from(pack_vec_23(&s_forged));
        forged.e_share_packed = ByteBuf::from(pack_vec_23(&e_forged));
        let (_, sk_1) = ml_dsa_65::KG::keygen_from_seed(&auth_seeds[&1]);
        forged.auth_sig = ByteBuf::from(
            sk_1.try_sign(&forged.signing_digest(chain_id), b"RTA-BEACON-PKE-REVEAL-SIG-V1")
                .unwrap()
                .to_vec(),
        );
        let reveals_forged = vec![
            forged,
            vaults[&2].reveal_round(chain_id, 4, &auth_seeds[&2]).unwrap(),
            vaults[&7].reveal_round(chain_id, 4, &auth_seeds[&7]).unwrap(),
            vaults[&15].reveal_round(chain_id, 4, &auth_seeds[&15]).unwrap(),
        ];
        let (sk4_forged, accused_forged) = reconstruct_beacon_round_secret(
            chain_id,
            &manifest,
            pk4,
            proof4,
            &reveals_forged,
            &auth_pks,
        )
        .unwrap();
        assert_eq!(accused_forged, vec![1], "linear-image forgery must be attributed");
        assert_eq!(sk4_forged.sk_digest(), sk4.sk_digest());

        // A relayer swapping the (signed) Merkle path invalidates the member's signature
        // instead of framing it.
        let mut reframed = vaults[&7].reveal_round(chain_id, 4, &auth_seeds[&7]).unwrap();
        reframed.share_pk_proof.siblings[0] = ByteArray::new([0x5A; 32]);
        assert_eq!(
            verify_beacon_reveal_share(chain_id, &manifest, &reframed, &auth_pks[&7]).unwrap_err(),
            "BEACON_REVEAL_BAD_SIGNATURE"
        );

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

    #[test]
    fn beacon_distributed_keygen_vault_persistence_round_pks_and_bw_attribution() {
        let chain_id = "rta-beacon-dkg-test";
        let mut rng = ChaCha20Rng::seed_from_u64(0xD15C_0BEA);
        let params = BeaconBatchParams {
            batch_id: 3,
            epoch: 1,
            start_round: 10,
            count: 4,
            threshold: 3,
            members: vec![1, 2, 7, 15, 29],
        };
        assert_eq!(params.validate().unwrap(), 14);
        let mut auth_seeds = BTreeMap::new();
        let mut auth_pks = BTreeMap::new();
        for &id in &params.members {
            let mut seed = [0u8; 32];
            rng.fill(&mut seed);
            auth_pks.insert(id, ml_dsa_65::KG::keygen_from_seed(&seed).0.into_bytes());
            auth_seeds.insert(id, seed);
        }

        // Every member deals with its own private randomness.
        let mut contributions = BTreeMap::new();
        let mut dealt: BTreeMap<NodeId, Vec<zeroize::Zeroizing<Vec<u8>>>> = BTreeMap::new();
        for &dealer in &params.members {
            let mut own = ChaCha20Rng::seed_from_u64(0x5EED ^ u64::from(dealer));
            let dealing = beacon_deal_batch_inner(chain_id, &params, &mut own, false).unwrap();
            contributions.insert(dealer, dealing.pk_contributions);
            for (id, share) in dealing.shares {
                dealt.entry(id).or_default().push(share);
            }
        }
        // Member 1 receives one corrupted round-12 dealing (an off-polynomial share it still
        // commits to). Buffers hold `S || E` per round, so round 12 starts at offset `2 * 8,832`.
        dealt.get_mut(&1).unwrap()[0][2 * 2 * BEACON_PKE_VEC_PACKED_BYTES] ^= 0x01;
        let mut vaults = BTreeMap::new();
        for &id in &params.members {
            let bufs: Vec<&[u8]> = dealt[&id].iter().map(|b| b.as_slice()).collect();
            vaults.insert(id, BeaconMemberBatchVault::aggregate(&params, id, &bufs).unwrap());
        }
        let (pks, root, proofs) = assemble_beacon_round_pks(&params, &contributions).unwrap();
        let roots = vaults
            .iter()
            .map(|(&id, v)| (id, ByteArray::new(v.share_root())))
            .collect();
        let manifest = beacon_batch_manifest(&params, root, roots).unwrap();
        let mut record = BeaconPkBatchRecord {
            manifest: manifest.clone(),
            committee_signatures: params
                .members
                .iter()
                .map(|&id| (id, sign_beacon_batch_manifest(chain_id, &manifest, &auth_seeds[&id]).unwrap()))
                .collect(),
            round_pks: pks.iter().map(|pk| pk.pk_packed.clone()).collect(),
        };
        // An incomplete dealer transcript cannot be registered. Exercise the
        // lower-level round and attribution APIs independently below.
        assert_eq!(
            verify_beacon_batch_record(chain_id, &record, &auth_pks).unwrap_err(),
            "BEACON_BATCH_INCOMPLETE_MEMBER_IMAGES"
        );
        let (pk12, proof12) = record.round_pk_with_proof(12).unwrap();
        assert_eq!(pk12, pks[2]);
        assert_eq!(proof12, proofs[2]);
        assert!(record.round_pk(14).is_none());
        let mut swapped = record.clone();
        swapped.round_pks.swap(0, 1);
        assert_eq!(
            verify_beacon_batch_round_pks(&swapped).unwrap_err(),
            "BEACON_BATCH_ROUND_PKS_ROOT_MISMATCH"
        );
        record.round_pks.pop();
        assert!(verify_beacon_batch_round_pks(&record)
            .unwrap_err()
            .starts_with("BEACON_BATCH_ROUND_PKS_INCOMPLETE"));

        // Vaults survive a restart and reject a corrupted share.
        let bytes = vaults[&7].to_bytes().unwrap();
        let restored = BeaconMemberBatchVault::from_bytes(&bytes).unwrap();
        assert_eq!(restored.share_root(), vaults[&7].share_root());
        assert_eq!(restored.remaining_rounds().collect::<Vec<_>>(), vec![10, 11, 12, 13]);
        let mut corrupt = bytes.to_vec();
        let at = corrupt.len() / 2;
        corrupt[at] ^= 0x40;
        assert!(BeaconMemberBatchVault::from_bytes(&corrupt).is_err());
        vaults.insert(7, restored);

        // Reveal round 12: the lowest-t set {1, 2, 7} fails, Berlekamp-Welch blames member 1.
        let reveals: Vec<_> = vaults
            .values()
            .map(|v| v.reveal_round(chain_id, 12, &auth_seeds[&v.node_id]).unwrap())
            .collect();
        let (sk, accused) =
            reconstruct_beacon_round_secret(chain_id, &manifest, &pk12, &proof12, &reveals, &auth_pks)
                .unwrap();
        assert_eq!(accused, vec![1]);
        verify_opened_beacon_round_secret(chain_id, &manifest, &pk12, &proof12, &sk.pack_s(), &sk.pack_e())
            .unwrap();
        // With only `t` shares there is no spare evidence: the failure stays unattributed.
        assert_eq!(
            reconstruct_beacon_round_secret(chain_id, &manifest, &pk12, &proof12, &reveals[..3], &auth_pks)
                .err()
                .unwrap(),
            "BEACON_RECONSTRUCTED_KEY_NORM_EXCEEDED"
        );
        // Honest seeds encrypted under the on-chain round key decrypt with the opened key.
        let seed = [0x42u8; 32];
        let ct = beacon_pke_encrypt(chain_id, &pk12, &seed, &mut rng).unwrap();
        assert_eq!(beacon_pke_decrypt(chain_id, &pk12, &sk, &ct).unwrap(), seed);
    }

    #[test]
    fn leave_one_out_recovers_and_attributes_single_corrupt_share_at_t_plus_1() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xE10E_0001);
        let chain_id = "rta-beacon-loo-test";
        let params = BeaconBatchParams {
            batch_id: 2,
            epoch: 1,
            start_round: 1,
            count: 2,
            threshold: 2,
            members: vec![1, 2, 3], // m = t + 1 = 3 -> BW has e = (3 - 2) / 2 = 0
        };
        let mut auth_seeds = BTreeMap::new();
        let mut auth_pks = BTreeMap::new();
        for &id in &params.members {
            let seed = [id as u8 + 0x20; 32];
            let (pk, _) = ml_dsa_65::KG::keygen_from_seed(&seed);
            auth_seeds.insert(id, seed);
            auth_pks.insert(id, pk.into_bytes());
        }
        let mut contributions = BTreeMap::new();
        let mut dealt: BTreeMap<NodeId, Vec<zeroize::Zeroizing<Vec<u8>>>> = BTreeMap::new();
        for &dealer in &params.members {
            let dealing = beacon_deal_batch_inner(chain_id, &params, &mut rng, false).unwrap();
            contributions.insert(dealer, dealing.pk_contributions);
            for (id, share) in dealing.shares {
                dealt.entry(id).or_default().push(share);
            }
        }
        // Corrupt member 1's share BEFORE aggregation so member 1 commits to an off-polynomial share.
        dealt.get_mut(&1).unwrap()[0][0] ^= 0x05;

        let mut vaults = BTreeMap::new();
        for &id in &params.members {
            let bufs: Vec<&[u8]> = dealt[&id].iter().map(|b| b.as_slice()).collect();
            vaults.insert(id, BeaconMemberBatchVault::aggregate(&params, id, &bufs).unwrap());
        }
        let (pks, root, proofs) = assemble_beacon_round_pks(&params, &contributions).unwrap();
        let roots = vaults
            .iter()
            .map(|(&id, v)| (id, ByteArray::new(v.share_root())))
            .collect();
        let manifest = beacon_batch_manifest(&params, root, roots).unwrap();
        let reveals: Vec<_> = vaults
            .values()
            .map(|v| v.reveal_round(chain_id, 1, &auth_seeds[&v.node_id]).unwrap())
            .collect();

        // Exactly `t + 1` reveals with 1 corrupted share (lowest-t set {1, 2} fails, BW has e=0):
        // leave-one-out must recover the key and uniquely attribute member 1.
        let (sk, accused) = reconstruct_beacon_round_secret(
            chain_id,
            &manifest,
            &pks[0],
            &proofs[0],
            &reveals,
            &auth_pks,
        )
        .unwrap();
        assert_eq!(accused, vec![1]);
        verify_opened_beacon_round_secret(
            chain_id,
            &manifest,
            &pks[0],
            &proofs[0],
            &sk.pack_s(),
            &sk.pack_e(),
        )
        .unwrap();
    }

    #[test]
    fn large_beacon_rosters_check_images_before_interpolation() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xA180);
        for (n, t) in [(21u32, 15usize), (31, 21)] {
            let ids: Vec<_> = (1..=n).collect();
            let (mut manifest, keys, vaults) =
                run_beacon_batch_keygen("images", 1, 1, 1, 1, t, &ids, &mut rng).unwrap();
            let mut reveals = Vec::new();
            let mut pks = BTreeMap::new();
            let mut expected = Vec::new();
            for &id in &ids {
                let seed = [id as u8; 32];
                pks.insert(id, ml_dsa_65::KG::keygen_from_seed(&seed).0.into_bytes());
                let mut vault = vaults[&id].reveal_round("images", 1, &seed).unwrap();
                if id <= n - t as u32 {
                    expected.push(id);
                    // Simulate a signed opening matching a dishonest raw commitment.
                    // Exercise the independent check with the same public image.
                    let mut s = unpack_vec_23(&vault.s_share_packed).unwrap();
                    let mut e = unpack_vec_23(&vault.e_share_packed).unwrap();
                    let mut delta = [Poly::ZERO; BEACON_PKE_K];
                    delta[0].0[0] = 1;
                    let change = mat_mul_a_plus_e(
                        &expand_beacon_a_ntt("images", 1),
                        &delta,
                        &[Poly::ZERO; BEACON_PKE_K],
                    );
                    for i in 0..BEACON_PKE_K {
                        s[i] = s[i].add(&delta[i]);
                        e[i] = e[i].sub(&change[i]);
                    }
                    vault.s_share_packed = pack_vec_23(&s).into();
                    vault.e_share_packed = pack_vec_23(&e).into();
                    let mut raw = vault.e_share_packed.to_vec();
                    raw.extend_from_slice(&vault.binding_pad);
                    let leaf = share_commitment(1, 1, id, &vault.s_share_packed, &raw);
                    manifest
                        .member_share_roots
                        .insert(id, merkle_leaf_hash(SHARE_TREE_DOMAIN, 1, &leaf).into());
                    let (_, key) = ml_dsa_65::KG::keygen_from_seed(&seed);
                    vault.auth_sig = key
                        .try_sign(
                            &vault.signing_digest("images"),
                            b"RTA-BEACON-PKE-REVEAL-SIG-V1",
                        )
                        .unwrap()
                        .to_vec()
                        .into();
                    assert!(
                        verify_beacon_reveal_share("images", &manifest, &vault, &pks[&id])
                            .unwrap_err()
                            .contains("masked check mismatch")
                    );
                }
                reveals.push(vault);
            }
            // Recompute the response polynomial against the actual signed roots.
            bind_joint_vaults("images", &mut manifest, &vaults).unwrap();
            let (pk, proof) = &keys[&1];
            let (_, bad) =
                reconstruct_beacon_round_secret("images", &manifest, pk, proof, &reveals, &pks)
                    .unwrap();
            assert_eq!(bad, expected);
        }
    }

    #[test]
    fn non_canonical_committed_share_is_attributed_on_reveal() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xE10E_0002);
        let chain_id = "rta-beacon-noncanon-test";
        let (mut manifest, pks, vaults) =
            run_beacon_batch_keygen(chain_id, 3, 1, 1, 2, 2, &[1, 2, 3], &mut rng).unwrap();
        let mut auth_seeds = BTreeMap::new();
        let mut auth_pks = BTreeMap::new();
        for id in [1u32, 2, 3] {
            let seed = [id as u8 + 0x40; 32];
            let (pk, _) = ml_dsa_65::KG::keygen_from_seed(&seed);
            auth_seeds.insert(id, seed);
            auth_pks.insert(id, pk.into_bytes());
        }
        // Member 3 commits raw non-canonical 23-bit words (`0x7FFFFF = 8,388,607 >= Q_MLDSA`)
        // into `member_share_roots[3]` at keygen and signs the matching Merkle proof at reveal.
        let non_canon_s = vec![0xFFu8; BEACON_PKE_VEC_PACKED_BYTES];
        let zero_e = vec![0x00u8; BEACON_PKE_VEC_PACKED_BYTES];
        let leaves = vec![
            merkle_leaf_hash(
                SHARE_TREE_DOMAIN,
                1,
                &share_commitment(3, 1, 3, &non_canon_s, &zero_e),
            ),
            merkle_leaf_hash(
                SHARE_TREE_DOMAIN,
                2,
                &share_commitment(3, 2, 3, &non_canon_s, &zero_e),
            ),
        ];
        let (bad_root, bad_proofs) = build_merkle_tree(SHARE_TREE_DOMAIN, &leaves);
        manifest
            .member_share_roots
            .insert(3, ByteArray::new(bad_root));

        bind_joint_vaults(chain_id, &mut manifest, &vaults).unwrap();
        let mut bad_reveal = BeaconRevealShare {
            batch_id: 3,
            round: 1,
            node_id: 3,
            s_share_packed: ByteBuf::from(non_canon_s),
            e_share_packed: ByteBuf::from(zero_e),
            binding_pad: ByteBuf::new(),
            share_pk_proof: bad_proofs[0].clone(),
            auth_sig: ByteBuf::new(),
        };
        let digest = bad_reveal.signing_digest(chain_id);
        let (_, sk3) = ml_dsa_65::KG::keygen_from_seed(&auth_seeds[&3]);
        bad_reveal.auth_sig = ByteBuf::from(
            sk3.try_sign(&digest, b"RTA-BEACON-PKE-REVEAL-SIG-V1")
                .unwrap()
                .to_vec(),
        );

        let err = verify_beacon_reveal_share(chain_id, &manifest, &bad_reveal, &auth_pks[&3])
            .unwrap_err();
        assert!(
            err.starts_with("BEACON_REVEAL_INVALID_SHARE_ATTRIBUTED: node_id=3"),
            "non-canonical committed share must be attributed: {err}"
        );

        let r1 = vaults[&1].reveal_round(chain_id, 1, &auth_seeds[&1]).unwrap();
        let r2 = vaults[&2].reveal_round(chain_id, 1, &auth_seeds[&2]).unwrap();
        let (ref pk1, ref proof1) = pks[&1];
        let (_sk, bad_members) = reconstruct_beacon_round_secret(
            chain_id,
            &manifest,
            pk1,
            proof1,
            &[r1, r2, bad_reveal],
            &auth_pks,
        )
        .unwrap();
        assert_eq!(bad_members, vec![3]);
    }

    #[test]
    fn feldman_dealer_proof_rejects_poisoned_share_tampered_pk_kernel_degree_and_high_norm() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xFE1D_0001);
        let chain_id = "rta-beacon-feldman-test";
        let params = BeaconBatchParams {
            batch_id: 7,
            epoch: 1,
            start_round: 1,
            count: 4,
            threshold: 3,
            members: vec![1, 2, 3, 4, 5],
        };
        let dealing = beacon_deal_batch(chain_id, &params, &mut rng).unwrap();
        for (&id, share) in &dealing.shares {
            verify_beacon_dealer_share(
                chain_id,
                &params,
                id,
                share.as_slice(),
                dealing.mask_shares[&id].as_slice(),
                &dealing.pad_shares[&id],
                &dealing.pk_contributions,
                &dealing.dealer_proof,
            )
            .expect("honest dealing must verify short-norm STARK + degree-<t proof");
        }
        let mut altered = dealing.pad_shares[&2].clone();
        altered[3] ^= 1;
        assert_eq!(
            verify_beacon_dealer_share(
                chain_id,
                &params,
                2,
                &dealing.shares[&2],
                &dealing.mask_shares[&2],
                &altered,
                &dealing.pk_contributions,
                &dealing.dealer_proof,
            )
            .unwrap_err(),
            "BEACON_DEALER_SHARE_HASH_MISMATCH"
        );
        let mut bad_proof = dealing.dealer_proof.clone();
        bad_proof.pad_polynomials.as_mut_slice()[3] ^= 1;
        assert!(verify_beacon_dealer_share(
            chain_id,
            &params,
            2,
            &dealing.shares[&2],
            &dealing.mask_shares[&2],
            &dealing.pad_shares[&2],
            &dealing.pk_contributions,
            &bad_proof,
        )
        .is_err());
        // 1. 1-bit share tampering MUST be rejected!
        let mut bad_share = dealing.shares[&2].as_slice().to_vec();
        bad_share[19] ^= 0x04;
        assert!(verify_beacon_dealer_share(
            chain_id,
            &params,
            2,
            &bad_share,
            dealing.mask_shares[&2].as_slice(),
            &dealing.pad_shares[&2],
            &dealing.pk_contributions,
            &dealing.dealer_proof,
        )
        .is_err());

        // 2. 1-bit pk_contribution tampering MUST be rejected!
        let mut bad_pks = dealing.pk_contributions.clone();
        bad_pks[2].as_mut_slice()[7] ^= 0x01;
        assert!(verify_beacon_dealer_share(
            chain_id,
            &params,
            2,
            dealing.shares[&2].as_slice(),
            dealing.mask_shares[&2].as_slice(),
            &dealing.pad_shares[&2],
            &bad_pks,
            &dealing.dealer_proof,
        )
        .is_err());

        // 3. `[P1-3 Gap A]` Kernel degree-`>= t` attack (`S'_0(x) = S_0(x) + x^t \delta`,
        //    `E'_0(x) = E_0(x) - x^t (A \delta)`): preserves `A S'_0(x) + E'_0(x) == A S_0(x) + E_0(x)`
        //    identically at every point `x_i`, yet `S'_0` and `E'_0` have degree `t >= threshold`!
        //    Even if the malicious dealer recomputes `member_share_hashes` and `BeaconShortnessAir`
        //    (since constant terms `S'_0(0) == S_0(0), E'_0(0) == E_0(0)` are still in `[-4, 4]`),
        //    no degree-`< t` polynomial `(S^*_c(x), E^*_c(x))` can pass all `t` honest recipients!
        let a_hat = expand_beacon_a_ntt(chain_id, params.batch_id);
        let q = BEACON_PKE_Q as i64;
        let mut delta = [Poly::ZERO; BEACON_PKE_K];
        delta[0].0[0] = 1;
        let a_delta = mat_mul_a_plus_e(&a_hat, &delta, &[Poly::ZERO; BEACON_PKE_K]);
        let pair_len = 2 * BEACON_PKE_VEC_PACKED_BYTES;
        let mut kernel_shares: BTreeMap<NodeId, Vec<u8>> = BTreeMap::new();
        for &id in &params.members {
            let mut raw = dealing.shares[&id].as_slice().to_vec();
            let (mut s0, mut e0) = unpack_pair_23(&raw[..pair_len]).unwrap();
            let x = id as i64;
            let x_t = (x * x % q) * x % q; // x^3 (`t = 3`)
            for k in 0..BEACON_PKE_K {
                for m in 0..BEACON_PKE_N {
                    s0[k].0[m] = mod_q(s0[k].0[m] as i64 + x_t * (delta[k].0[m] as i64));
                    e0[k].0[m] = mod_q(e0[k].0[m] as i64 - x_t * (a_delta[k].0[m] as i64));
                }
            }
            // Linear image `A s'_0 + e'_0` is unchanged!
            let (orig_s0, orig_e0) = unpack_pair_23(&dealing.shares[&id][..pair_len]).unwrap();
            assert_eq!(
                mat_mul_a_plus_e(&a_hat, &s0, &e0),
                mat_mul_a_plus_e(&a_hat, &orig_s0, &orig_e0)
            );
            raw[..pair_len].copy_from_slice(&pack_pair_23(&s0, &e0));
            kernel_shares.insert(id, raw);
        }
        // Recompute `member_share_hashes` and re-prove `BeaconShortnessAir` for the new Stage-1
        // challenge, AND try interpolating degree-`< t` `masked_higher_degrees` through `{0, 1, 2}`:
        // honest recipient `3` MUST reject!
        let mut forged_proof = dealing.dealer_proof.clone();
        for &id in &params.members {
            forged_proof.member_share_hashes.insert(
                id,
                ByteArray::new(member_share_hash(
                    params.batch_id,
                    id,
                    &kernel_shares[&id],
                    dealing.mask_shares[&id].as_slice(),
                    &dealing.pad_shares[&id],
                )),
            );
        }
        // Recipient 3 rejects the forged proof!
        assert!(verify_beacon_dealer_share(
            chain_id,
            &params,
            3,
            &kernel_shares[&3],
            dealing.mask_shares[&3].as_slice(),
            &dealing.pad_shares[&3],
            &dealing.pk_contributions,
            &forged_proof,
        )
        .is_err());

        // 4. `[P1-3 Gap B]` Out-of-bound constant term (`||s_{0,0}||_\infty = 5 > 4`) MUST be
        //    rejected by `BeaconShortnessAir` commitment / prover!
        let bad_short = vec![[5i8; rta_zk::BEACON_AIR_COORDS]; 1];
        let dummy_masks = [[0u32; rta_zk::BEACON_AIR_COORDS]; BEACON_DEALER_MASK_COUNT];
        assert_eq!(
            rta_zk::compute_beacon_shortness_commitment(7, 0, &bad_short, &dummy_masks, &[0u8; 32])
                .unwrap_err(),
            "BEACON_DEALER_CONST_NORM_EXCEEDED"
        );
    }

    #[test]
    fn nine_of_thirteen_recovers_four_poisoners_without_outside_radius_false_attribution() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x9130_0004);
        let chain_id = "rta-beacon-9of13-byz4";
        let members: Vec<NodeId> = (1..=13).collect();
        let params = BeaconBatchParams {
            batch_id: 9,
            epoch: 2,
            start_round: 1,
            count: 2,
            threshold: 9,
            members: members.clone(),
        };
        let mut auth_seeds = BTreeMap::new();
        let mut auth_pks = BTreeMap::new();
        for &id in &members {
            let seed = [id as u8 + 0x50; 32];
            let (pk, _) = ml_dsa_65::KG::keygen_from_seed(&seed);
            auth_seeds.insert(id, seed);
            auth_pks.insert(id, pk.into_bytes());
        }
        let mut contributions = BTreeMap::new();
        let mut dealt: BTreeMap<NodeId, Vec<zeroize::Zeroizing<Vec<u8>>>> = BTreeMap::new();
        for &dealer in &members {
            let dealing = beacon_deal_batch_inner(chain_id, &params, &mut rng, false).unwrap();
            contributions.insert(dealer, dealing.pk_contributions);
            for (id, share) in dealing.shares {
                dealt.entry(id).or_default().push(share);
            }
        }
        let (pks, root, proofs) = assemble_beacon_round_pks(&params, &contributions).unwrap();

        // Case A: 2 Byzantine members (`k = 2 <= (13 - 9)/2 = 2`, within unique Reed-Solomon
        // decoding radius): key is recovered AND both culprits `[3, 11]` are uniquely attributed!
        let mut dealt_two = dealt.clone();
        for bad_id in [3u32, 11] {
            dealt_two.get_mut(&bad_id).unwrap()[0][0] ^= 0x05;
        }
        let mut vaults_two = BTreeMap::new();
        for &id in &members {
            let bufs: Vec<&[u8]> = dealt_two[&id].iter().map(|b| b.as_slice()).collect();
            vaults_two.insert(id, BeaconMemberBatchVault::aggregate(&params, id, &bufs).unwrap());
        }
        let roots_two = vaults_two
            .iter()
            .map(|(&id, v)| (id, ByteArray::new(v.share_root())))
            .collect();
        let manifest_two = beacon_batch_manifest(&params, root, roots_two).unwrap();
        let reveals_two: Vec<_> = vaults_two
            .values()
            .map(|v| v.reveal_round(chain_id, 1, &auth_seeds[&v.node_id]).unwrap())
            .collect();
        let (sk_two, accused_two) = reconstruct_beacon_round_secret(
            chain_id,
            &manifest_two,
            &pks[0],
            &proofs[0],
            &reveals_two,
            &auth_pks,
        )
        .unwrap();
        assert_eq!(accused_two, vec![3, 11]);

        // Case B (`[P2-2]`): 4 colluding Byzantine members `{1, 3, 7, 11}` (`k = 4 > (13 - 9)/2 = 2`)
        // evaluate a degree-8 perturbation `\Delta(x) = x * \prod_{h \in {2,4,5,6,8,9,10}} (x - h)`
        // that vanishes at `x = 0` AND at 7 honest nodes, creating a fake degree-8 polynomial with
        // support `7 + 4 = 11 > 9`! Norm-pruned subset recovery MUST still recover the exact true
        // `sk` AND emit ZERO polynomial accusations (never framing honest nodes `{12, 13}`)!
        let byzantine = [1u32, 3, 7, 11];
        let framed_honest_roots = [2i64, 4, 5, 6, 8, 9, 10];
        let q = BEACON_PKE_Q as i64;
        let pair_len = 2 * BEACON_PKE_VEC_PACKED_BYTES;
        for &bad_id in &byzantine {
            let x = bad_id as i64;
            let mut delta_eval = x;
            for &r_h in &framed_honest_roots {
                delta_eval = (delta_eval * mod_q(x - r_h) as i64) % q;
            }
            let raw = &mut dealt.get_mut(&bad_id).unwrap()[0];
            let (mut s0, e0) = unpack_pair_23(&raw[..pair_len]).unwrap();
            s0[0].0[0] = mod_q(s0[0].0[0] as i64 + delta_eval);
            raw[..pair_len].copy_from_slice(&pack_pair_23(&s0, &e0));
        }
        let mut vaults_four = BTreeMap::new();
        for &id in &members {
            let bufs: Vec<&[u8]> = dealt[&id].iter().map(|b| b.as_slice()).collect();
            vaults_four.insert(id, BeaconMemberBatchVault::aggregate(&params, id, &bufs).unwrap());
        }
        let roots_four = vaults_four
            .iter()
            .map(|(&id, v)| (id, ByteArray::new(v.share_root())))
            .collect();
        let manifest_four = beacon_batch_manifest(&params, root, roots_four).unwrap();
        let reveals_four: Vec<_> = vaults_four
            .values()
            .map(|v| v.reveal_round(chain_id, 1, &auth_seeds[&v.node_id]).unwrap())
            .collect();
        let (sk_four, accused_four) = reconstruct_beacon_round_secret(
            chain_id,
            &manifest_four,
            &pks[0],
            &proofs[0],
            &reveals_four,
            &auth_pks,
        )
        .expect("norm-pruned subset search must recover 9-of-13 round key despite 4 poisoners");
        assert_eq!(sk_four.pack_s(), sk_two.pack_s());
        assert_eq!(sk_four.pack_e(), sk_two.pack_e());
        assert!(
            accused_four.is_empty(),
            "outside unique decoding radius (4 > 2), polynomial attribution must be suppressed so honest nodes 12 & 13 are never framed: {accused_four:?}"
        );
        // Even if honest node 13 is offline (`m = 12 < n = 13`, leaving only 1 off-polynomial
        // share `12`), honest node 12 MUST STILL never be framed!
        let (_, accused_twelve) = reconstruct_beacon_round_secret(
            chain_id,
            &manifest_four,
            &pks[0],
            &proofs[0],
            &reveals_four[..12],
            &auth_pks,
        )
        .unwrap();
        assert!(
            accused_twelve.is_empty(),
            "honest node 12 must not be framed when node 13 is offline: {accused_twelve:?}"
        );
        let seed = [0xA7; 32];
        let ct = beacon_pke_encrypt(chain_id, &pks[0], &seed, &mut rng).unwrap();
        assert_eq!(beacon_pke_decrypt(chain_id, &pks[0], &sk_four, &ct).unwrap(), seed);
    }
}
