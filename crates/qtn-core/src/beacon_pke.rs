//! Batch Ephemeral Threshold RLWE-PKE for `StrongBeacon` (Phase 4 — Scheme A).
//!
//! Decouples periodic `StrongBeacon` seed-decryption completely from the `2^20`-budgeted
//! Module-MP12 `PQ-vetKD` trapdoor master key:
//! - **Zero MP12 trapdoor usage**: `StrongBeacon` can run indefinitely (decades / millions of
//!   rounds) without consuming a single `PQ-vetKD` master derivation slot.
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
    h.update(b"QTN-BEACON-PKE-PK-V1|");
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
        h.update((self.s_share_packed.len() as u32).to_be_bytes());
        h.update(self.s_share_packed.as_slice());
        h.update((self.e_share_packed.len() as u32).to_be_bytes());
        h.update(self.e_share_packed.as_slice());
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
    share_root: [u8; 32],
    s_shares: BTreeMap<u64, [Poly; BEACON_PKE_K]>,
    e_shares: BTreeMap<u64, [Poly; BEACON_PKE_K]>,
    share_pk_proofs: BTreeMap<u64, BeaconMerkleProof>,
}

/// Persisted form of a [`BeaconMemberBatchVault`]: per-round packed `S || E` (`8,832 B`) and
/// share-tree proofs for the rounds not yet revealed. Callers encrypt it at rest.
#[derive(Cbor)]
struct BeaconMemberBatchVaultRepr {
    #[cbor(key = 1)]
    node_id: NodeId,
    #[cbor(key = 2)]
    batch_id: u64,
    #[cbor(key = 3)]
    start_round: u64,
    #[cbor(key = 4)]
    end_round: u64,
    #[cbor(key = 5)]
    share_root: ByteArray<32>,
    #[cbor(key = 6)]
    rounds: Vec<u64>,
    #[cbor(key = 7)]
    shares: Vec<ByteBuf>,
    #[cbor(key = 8)]
    proofs: Vec<BeaconMerkleProof>,
}

impl Drop for BeaconMemberBatchVaultRepr {
    fn drop(&mut self) {
        for b in self.shares.iter_mut() {
            b.as_mut_slice().zeroize();
        }
    }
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
    /// Root of this member's per-round share commitments (`manifest.member_share_roots[node_id]`).
    pub fn share_root(&self) -> [u8; 32] {
        self.share_root
    }

    /// Rounds whose shares are still held (not yet revealed or discarded).
    pub fn remaining_rounds(&self) -> impl Iterator<Item = u64> + '_ {
        self.s_shares.keys().copied()
    }

    /// Sums the shares every dealer sent to `node_id` (one `count * 8,832 B` buffer per dealer, in
    /// any order) into `(S_{r,i}, E_{r,i})` and commits to each round's share.
    pub fn aggregate(
        params: &BeaconBatchParams,
        node_id: NodeId,
        dealt: &[&[u8]],
    ) -> Result<Self, String> {
        let end_round = params.validate()?;
        if !params.members.contains(&node_id) {
            return Err("BEACON_MEMBER_NOT_IN_BATCH".into());
        }
        if dealt.len() != params.members.len() {
            return Err("BEACON_DEALINGS_INCOMPLETE".into());
        }
        let count = params.count as usize;
        let share_len = 2 * BEACON_PKE_VEC_PACKED_BYTES;
        if dealt.iter().any(|d| d.len() != count * share_len) {
            return Err("INVALID_BEACON_DEALING_LEN".into());
        }
        let mut s_shares = BTreeMap::new();
        let mut e_shares = BTreeMap::new();
        let mut leaves = Vec::with_capacity(count);
        for off in 0..count {
            let round = params.start_round + off as u64;
            let mut s_sum = [Poly::ZERO; BEACON_PKE_K];
            let mut e_sum = [Poly::ZERO; BEACON_PKE_K];
            for d in dealt {
                let chunk = &d[off * share_len..(off + 1) * share_len];
                let mut s = unpack_vec_23(&chunk[..BEACON_PKE_VEC_PACKED_BYTES])?;
                let mut e = unpack_vec_23(&chunk[BEACON_PKE_VEC_PACKED_BYTES..])?;
                for k in 0..BEACON_PKE_K {
                    s_sum[k] = s_sum[k].add(&s[k]);
                    e_sum[k] = e_sum[k].add(&e[k]);
                    s[k].zeroize();
                    e[k].zeroize();
                }
            }
            let mut s_packed = pack_vec_23(&s_sum);
            let mut e_packed = pack_vec_23(&e_sum);
            let commitment = share_commitment(params.batch_id, round, node_id, &s_packed, &e_packed);
            s_packed.zeroize();
            e_packed.zeroize();
            leaves.push(merkle_leaf_hash(SHARE_TREE_DOMAIN, round, &commitment));
            s_shares.insert(round, s_sum);
            e_shares.insert(round, e_sum);
        }
        let (share_root, proofs) = build_merkle_tree(SHARE_TREE_DOMAIN, &leaves);
        let share_pk_proofs = proofs
            .into_iter()
            .enumerate()
            .map(|(i, p)| (params.start_round + i as u64, p))
            .collect();
        Ok(Self {
            node_id,
            batch_id: params.batch_id,
            start_round: params.start_round,
            end_round,
            share_root,
            s_shares,
            e_shares,
            share_pk_proofs,
        })
    }

    /// Canonical CBOR of the remaining shares (zeroized on drop; encrypt it at rest).
    pub fn to_bytes(&self) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
        let mut repr = BeaconMemberBatchVaultRepr {
            node_id: self.node_id,
            batch_id: self.batch_id,
            start_round: self.start_round,
            end_round: self.end_round,
            share_root: ByteArray::new(self.share_root),
            rounds: Vec::with_capacity(self.s_shares.len()),
            shares: Vec::with_capacity(self.s_shares.len()),
            proofs: Vec::with_capacity(self.s_shares.len()),
        };
        for (&round, s) in &self.s_shares {
            let e = self.e_shares.get(&round).ok_or("BEACON_VAULT_INCONSISTENT")?;
            let proof = self
                .share_pk_proofs
                .get(&round)
                .ok_or("BEACON_VAULT_INCONSISTENT")?;
            let mut buf = pack_vec_23(s);
            let mut e_packed = pack_vec_23(e);
            buf.extend_from_slice(&e_packed);
            e_packed.zeroize();
            repr.rounds.push(round);
            repr.shares.push(ByteBuf::from(buf));
            repr.proofs.push(proof.clone());
        }
        cbor2::to_canonical_vec(&repr)
            .map(zeroize::Zeroizing::new)
            .map_err(|e| format!("BEACON_VAULT_CBOR: {e}"))
    }

    /// Restores a vault from [`Self::to_bytes`], re-checking every share against `share_root`.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, String> {
        let repr: BeaconMemberBatchVaultRepr =
            cbor2::from_slice(raw).map_err(|e| format!("BEACON_VAULT_CBOR: {e}"))?;
        let count = repr.end_round.saturating_sub(repr.start_round);
        if repr.node_id == 0
            || repr.start_round == 0
            || count == 0
            || count > BEACON_PKE_MAX_BATCH_ROUNDS
            || repr.rounds.len() != repr.shares.len()
            || repr.rounds.len() != repr.proofs.len()
            || repr.rounds.windows(2).any(|w| w[0] >= w[1])
        {
            return Err("BEACON_VAULT_CORRUPT".into());
        }
        let mut s_shares = BTreeMap::new();
        let mut e_shares = BTreeMap::new();
        let mut share_pk_proofs = BTreeMap::new();
        for ((&round, buf), proof) in repr.rounds.iter().zip(&repr.shares).zip(&repr.proofs) {
            if round < repr.start_round
                || round >= repr.end_round
                || buf.len() != 2 * BEACON_PKE_VEC_PACKED_BYTES
            {
                return Err("BEACON_VAULT_CORRUPT".into());
            }
            let (s_packed, e_packed) = buf.split_at(BEACON_PKE_VEC_PACKED_BYTES);
            let leaf = merkle_leaf_hash(
                SHARE_TREE_DOMAIN,
                round,
                &share_commitment(repr.batch_id, round, repr.node_id, s_packed, e_packed),
            );
            if !verify_merkle_proof(
                SHARE_TREE_DOMAIN,
                &repr.share_root,
                count,
                (round - repr.start_round) as u32,
                &leaf,
                proof,
            ) {
                return Err(format!("BEACON_VAULT_SHARE_COMMITMENT_MISMATCH: round {round}"));
            }
            s_shares.insert(round, unpack_vec_23(s_packed)?);
            e_shares.insert(round, unpack_vec_23(e_packed)?);
            share_pk_proofs.insert(round, proof.clone());
        }
        Ok(Self {
            node_id: repr.node_id,
            batch_id: repr.batch_id,
            start_round: repr.start_round,
            end_round: repr.end_round,
            share_root: *repr.share_root,
            s_shares,
            e_shares,
            share_pk_proofs,
        })
    }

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

    /// Exports each held round as packed `(s_packed, e_packed, share_pk_proof)` (`2 * 4,416 B` +
    /// depth-`<=7` Merkle path) for per-round sharded encrypted storage (`Opt-2`).
    pub fn export_packed_rounds(
        &self,
    ) -> Result<Vec<(u64, zeroize::Zeroizing<Vec<u8>>, BeaconMerkleProof)>, String> {
        let mut out = Vec::with_capacity(self.s_shares.len());
        for (&round, s) in &self.s_shares {
            let e = self
                .e_shares
                .get(&round)
                .ok_or("BEACON_VAULT_INCONSISTENT")?;
            let proof = self
                .share_pk_proofs
                .get(&round)
                .ok_or("BEACON_VAULT_INCONSISTENT")?
                .clone();
            let mut buf = Vec::with_capacity(2 * BEACON_PKE_VEC_PACKED_BYTES);
            let mut sp = pack_vec_23(s);
            let mut ep = pack_vec_23(e);
            buf.extend_from_slice(&sp);
            buf.extend_from_slice(&ep);
            sp.zeroize();
            ep.zeroize();
            out.push((round, zeroize::Zeroizing::new(buf), proof));
        }
        Ok(out)
    }
}

/// Verifies a single packed round share `(s_packed || e_packed)` against `share_root` and signs a
/// [`BeaconRevealShare`] without unpacking/repacking all rounds in the batch (`Opt-2`).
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
    let count = end_round.saturating_sub(start_round);
    if node_id == 0
        || start_round == 0
        || count == 0
        || count > BEACON_PKE_MAX_BATCH_ROUNDS
        || round < start_round
        || round >= end_round
        || packed_se.len() != 2 * BEACON_PKE_VEC_PACKED_BYTES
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
        &proof,
    ) {
        return Err(format!("BEACON_VAULT_SHARE_COMMITMENT_MISMATCH: round {round}"));
    }
    let mut share = BeaconRevealShare {
        batch_id,
        round,
        node_id,
        s_share_packed: ByteBuf::from(s_packed.to_vec()),
        e_share_packed: ByteBuf::from(e_packed.to_vec()),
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
const SHARE_TREE_DOMAIN: &[u8] = b"QTN-BEACON-SHARE-TREE-V2|";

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
    h.update(b"QTN-BEACON-SHARE-COMMIT-V2|");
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

/// Public parameters of one ephemeral batch keygen. Every member checks them before dealing,
/// accepting shares, or signing the resulting manifest.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct BeaconBatchParams {
    #[cbor(key = 1)]
    pub batch_id: u64,
    #[cbor(key = 2)]
    pub epoch: u64,
    #[cbor(key = 3)]
    pub start_round: u64,
    #[cbor(key = 4)]
    pub count: u64,
    #[cbor(key = 5)]
    pub threshold: u32,
    /// Strictly ascending dealer / share-holder `NodeId`s.
    #[cbor(key = 6)]
    pub members: Vec<NodeId>,
}

impl BeaconBatchParams {
    /// Validates the parameters and returns `end_round`.
    pub fn validate(&self) -> Result<u64, String> {
        if self.batch_id == 0
            || self.epoch == 0
            || self.start_round == 0
            || self.count == 0
            || self.count > BEACON_PKE_MAX_BATCH_ROUNDS
        {
            return Err("INVALID_BEACON_BATCH_PARAMS".into());
        }
        let n = self.members.len();
        if self.threshold < 2 || self.threshold as usize > n || n > BEACON_PKE_MAX_DEALERS {
            return Err("INVALID_BEACON_BATCH_THRESHOLD".into());
        }
        if self.members.first() == Some(&0) || self.members.windows(2).any(|w| w[0] >= w[1]) {
            return Err("INVALID_OR_DUPLICATE_BEACON_NODE_ID".into());
        }
        self.start_round
            .checked_add(self.count)
            .ok_or_else(|| "BEACON_BATCH_ROUND_OVERFLOW".into())
    }
}

/// Number of independent Fiat-Shamir linear-combination challenges over `F_Q` (`Q = 8,380,417`)
/// used to batch-verify a dealer's Shamir degree linear images (`(1 / Q)^6 < 2^{-138}` soundness).
pub const BEACON_FELDMAN_FS_CHALLENGES: usize = 6;

/// Compact `O(t)` batched Feldman linear-image consistency proof for one dealer's batch dealing.
///
/// Binds every recipient `i`'s per-round share images `Y_{r,i} = A S_r(x_i) + E_r(x_i)` via
/// `member_image_hashes[i]` BEFORE deriving `BEACON_FELDMAN_FS_CHALLENGES` Fiat-Shamir challenges
/// `\alpha_{c,r} \in F_Q`, then proves `\sum_r \alpha_{c,r} Y_{r,i} == \sum_r \alpha_{c,r} pk_r +
/// \sum_{d=1}^{t-1} x_i^d C^*_{c,d}` across all `count` rounds simultaneously (`< 2^{-138}` error).
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct BeaconDealerProof {
    #[cbor(key = 1)]
    pub member_image_hashes: BTreeMap<NodeId, ByteArray<32>>,
    #[cbor(key = 2)]
    pub batched_degree_images: Vec<ByteBuf>,
}

fn derive_feldman_fs_alphas(
    chain_id: &str,
    params: &BeaconBatchParams,
    pk_contributions: &[ByteBuf],
    member_image_hashes: &BTreeMap<NodeId, ByteArray<32>>,
) -> Result<Vec<[i64; BEACON_FELDMAN_FS_CHALLENGES]>, String> {
    let params_raw = cbor2::to_canonical_vec(params).map_err(|e| e.to_string())?;
    let mut h = Shake256::default();
    shake::Update::update(&mut h, b"QTN-BEACON-FELDMAN-FS-V1|");
    shake::Update::update(&mut h, &(chain_id.len() as u32).to_be_bytes());
    shake::Update::update(&mut h, chain_id.as_bytes());
    shake::Update::update(&mut h, &(params_raw.len() as u32).to_be_bytes());
    shake::Update::update(&mut h, &params_raw);
    shake::Update::update(&mut h, &(pk_contributions.len() as u32).to_be_bytes());
    for pk in pk_contributions {
        shake::Update::update(&mut h, &(pk.len() as u32).to_be_bytes());
        shake::Update::update(&mut h, pk.as_slice());
    }
    shake::Update::update(&mut h, &(member_image_hashes.len() as u32).to_be_bytes());
    for (&id, digest) in member_image_hashes {
        shake::Update::update(&mut h, &id.to_be_bytes());
        shake::Update::update(&mut h, digest.as_slice());
    }
    let mut xof = h.finalize_xof();
    let count = params.count as usize;
    let q = BEACON_PKE_Q as u64;
    let mut out = vec![[0i64; BEACON_FELDMAN_FS_CHALLENGES]; count];
    let mut buf = [0u8; 8];
    for row in &mut out {
        for slot in row.iter_mut() {
            shake::XofReader::read(&mut xof, &mut buf);
            *slot = (u64::from_le_bytes(buf) % q) as i64;
        }
    }
    Ok(out)
}

/// Verifies one dealer's private batch share for `recipient_id` against its public
/// `pk_contributions` and [`BeaconDealerProof`] (`> 1 - 2^{-138}` soundness across all rounds).
pub fn verify_beacon_dealer_share(
    chain_id: &str,
    params: &BeaconBatchParams,
    recipient_id: NodeId,
    share_bytes: &[u8],
    pk_contributions: &[ByteBuf],
    proof: &BeaconDealerProof,
) -> Result<(), String> {
    params.validate()?;
    let t = params.threshold as usize;
    let count = params.count as usize;
    let share_len = 2 * BEACON_PKE_VEC_PACKED_BYTES;
    if !params.members.contains(&recipient_id)
        || share_bytes.len() != count * share_len
        || pk_contributions.len() != count
        || !proof.member_image_hashes.keys().eq(params.members.iter())
        || proof.batched_degree_images.len() != BEACON_FELDMAN_FS_CHALLENGES * (t - 1)
    {
        return Err("INVALID_BEACON_DEALER_PROOF_SHAPE".into());
    }
    let a_hat = expand_beacon_a_ntt(chain_id, params.batch_id);
    let q = BEACON_PKE_Q as i64;
    let alphas = derive_feldman_fs_alphas(
        chain_id,
        params,
        pk_contributions,
        &proof.member_image_hashes,
    )?;
    let mut img_hasher = Sha3_256::new();
    img_hasher.update(b"QTN-BEACON-DEALER-IMG-V1|");
    img_hasher.update(params.batch_id.to_be_bytes());
    img_hasher.update(recipient_id.to_be_bytes());

    let mut lhs = [[Poly::ZERO; BEACON_PKE_K]; BEACON_FELDMAN_FS_CHALLENGES];
    let mut rhs = [[Poly::ZERO; BEACON_PKE_K]; BEACON_FELDMAN_FS_CHALLENGES];
    for r in 0..count {
        let chunk = &share_bytes[r * share_len..(r + 1) * share_len];
        let mut s_i = unpack_vec_23(&chunk[..BEACON_PKE_VEC_PACKED_BYTES])?;
        let mut e_i = unpack_vec_23(&chunk[BEACON_PKE_VEC_PACKED_BYTES..])?;
        let y_i = mat_mul_a_plus_e(&a_hat, &s_i, &e_i);
        for p in s_i.iter_mut().chain(e_i.iter_mut()) {
            p.zeroize();
        }
        img_hasher.update(pack_vec_23(&y_i));
        let pk_r = unpack_vec_23(&pk_contributions[r])?;
        for c in 0..BEACON_FELDMAN_FS_CHALLENGES {
            let alpha = alphas[r][c];
            for k in 0..BEACON_PKE_K {
                for m in 0..BEACON_PKE_N {
                    lhs[c][k].0[m] =
                        ((lhs[c][k].0[m] as i64 + alpha * (y_i[k].0[m] as i64)) % q) as i32;
                    rhs[c][k].0[m] =
                        ((rhs[c][k].0[m] as i64 + alpha * (pk_r[k].0[m] as i64)) % q) as i32;
                }
            }
        }
    }
    let actual_img_hash: [u8; 32] = img_hasher.finalize().into();
    if !ct_eq_bytes(
        &actual_img_hash,
        proof.member_image_hashes[&recipient_id].as_ref(),
    ) {
        return Err("BEACON_DEALER_SHARE_IMAGE_HASH_MISMATCH".into());
    }

    let x_i = mod_q(recipient_id as i64) as i64;
    for c in 0..BEACON_FELDMAN_FS_CHALLENGES {
        let mut x_pow = x_i;
        for d in 1..t {
            let c_cd = unpack_vec_23(&proof.batched_degree_images[c * (t - 1) + (d - 1)])?;
            for k in 0..BEACON_PKE_K {
                for m in 0..BEACON_PKE_N {
                    rhs[c][k].0[m] =
                        ((rhs[c][k].0[m] as i64 + x_pow * (c_cd[k].0[m] as i64)) % q) as i32;
                }
            }
            x_pow = (x_pow * x_i) % q;
        }
        if lhs[c] != rhs[c] {
            return Err("BEACON_DEALER_FELDMAN_VERIFICATION_FAILED".into());
        }
    }
    Ok(())
}

/// One dealer's contribution to a batch: the public `pk_{r,j} = A s_{r,j} + e_{r,j}` of every
/// round, a compact [`BeaconDealerProof`] proving polynomial consistency across all rounds, and
/// for every member the concatenated packed Shamir shares `(s_{r,j}(i) || e_{r,j}(i))` of all
/// rounds (`count * 8,832 B`), to be delivered privately.
pub struct BeaconDealing {
    pub pk_contributions: Vec<ByteBuf>,
    pub dealer_proof: BeaconDealerProof,
    pub shares: BTreeMap<NodeId, zeroize::Zeroizing<Vec<u8>>>,
}

/// Runs ONE dealer of a batch with the dealer's own private `rng`: draws short
/// `(s_{r,j}, e_{r,j}) <- CBD_4^6` per round and Shamir-shares them at degree `threshold - 1` over
/// `F_{Q_MLDSA}`. The round secret `s_r = sum_j s_{r,j}` stays hidden while at least one dealer
/// is honest and keeps its randomness private (`208.2b` classical / `188.9b` quantum).
pub fn beacon_deal_batch<R: rand::Rng>(
    chain_id: &str,
    params: &BeaconBatchParams,
    rng: &mut R,
) -> Result<BeaconDealing, String> {
    params.validate()?;
    let a_hat = expand_beacon_a_ntt(chain_id, params.batch_id);
    let q = BEACON_PKE_Q as i64;
    let t = params.threshold as usize;
    let n = params.members.len();
    let count = params.count as usize;
    let xs: Vec<i64> = params.members.iter().map(|&id| mod_q(id as i64) as i64).collect();
    let mut shares: BTreeMap<NodeId, zeroize::Zeroizing<Vec<u8>>> = params
        .members
        .iter()
        .map(|&id| {
            let buf = Vec::with_capacity(count * 2 * BEACON_PKE_VEC_PACKED_BYTES);
            (id, zeroize::Zeroizing::new(buf))
        })
        .collect();
    let mut img_hashers: Vec<Sha3_256> = params
        .members
        .iter()
        .map(|&id| {
            let mut h = Sha3_256::new();
            h.update(b"QTN-BEACON-DEALER-IMG-V1|");
            h.update(params.batch_id.to_be_bytes());
            h.update(id.to_be_bytes());
            h
        })
        .collect();
    let mut pk_contributions = Vec::with_capacity(count);
    let mut degree_images = Vec::with_capacity(count * (t - 1));
    let mut s_deg = vec![[Poly::ZERO; BEACON_PKE_K]; t - 1];
    let mut e_deg = vec![[Poly::ZERO; BEACON_PKE_K]; t - 1];
    let mut s_sh = vec![[Poly::ZERO; BEACON_PKE_K]; n];
    let mut e_sh = vec![[Poly::ZERO; BEACON_PKE_K]; n];
    for _ in 0..count {
        let mut dealer_seed = [0u8; 32];
        rng.fill(&mut dealer_seed);
        let mut h = Shake256::default();
        shake::Update::update(&mut h, b"QTN-BEACON-DEALER-CBD4-V1|");
        shake::Update::update(&mut h, &dealer_seed);
        dealer_seed.zeroize();
        let mut xof = h.finalize_xof();
        let mut s_j: [Poly; BEACON_PKE_K] = core::array::from_fn(|_| sample_cbd4_poly(&mut xof));
        let mut e_j: [Poly; BEACON_PKE_K] = core::array::from_fn(|_| sample_cbd4_poly(&mut xof));
        let pk_j = mat_mul_a_plus_e(&a_hat, &s_j, &e_j);
        pk_contributions.push(ByteBuf::from(pack_vec_23(&pk_j)));
        for (secret, deg_polys, out) in [
            (&s_j, &mut s_deg, &mut s_sh),
            (&e_j, &mut e_deg, &mut e_sh),
        ] {
            for k in 0..BEACON_PKE_K {
                for m in 0..BEACON_PKE_N {
                    for d_poly in deg_polys.iter_mut() {
                        d_poly[k].0[m] = rng.random_range(0..BEACON_PKE_Q) as i32;
                    }
                    let c0 = mod_q(secret[k].0[m] as i64) as i64;
                    for (idx, &x) in xs.iter().enumerate() {
                        let mut v = 0i64;
                        for d in (1..t).rev() {
                            v = (v * x + deg_polys[d - 1][k].0[m] as i64) % q;
                        }
                        v = (v * x + c0) % q;
                        out[idx][k].0[m] = v as i32;
                    }
                }
            }
        }
        let round_deg_start = degree_images.len();
        for d in 0..(t - 1) {
            degree_images.push(mat_mul_a_plus_e(&a_hat, &s_deg[d], &e_deg[d]));
        }
        let round_deg = &degree_images[round_deg_start..];
        for (idx, &x) in xs.iter().enumerate() {
            let mut y_i = [Poly::ZERO; BEACON_PKE_K];
            for k in 0..BEACON_PKE_K {
                for m in 0..BEACON_PKE_N {
                    let mut v = 0i64;
                    for d in (0..(t - 1)).rev() {
                        v = (v * x + round_deg[d][k].0[m] as i64) % q;
                    }
                    v = (v * x + pk_j[k].0[m] as i64) % q;
                    y_i[k].0[m] = v as i32;
                }
            }
            img_hashers[idx].update(pack_vec_23(&y_i));
        }
        for (idx, id) in params.members.iter().enumerate() {
            let buf = shares.get_mut(id).ok_or("BEACON_MEMBER_NOT_IN_BATCH")?;
            for v in [&s_sh[idx], &e_sh[idx]] {
                let mut packed = pack_vec_23(v);
                buf.extend_from_slice(&packed);
                packed.zeroize();
            }
        }
        for p in s_j.iter_mut().chain(e_j.iter_mut()) {
            p.zeroize();
        }
        for v in s_deg.iter_mut().chain(e_deg.iter_mut()) {
            for p in v.iter_mut() {
                p.zeroize();
            }
        }
    }
    for v in s_sh.iter_mut().chain(e_sh.iter_mut()) {
        for p in v.iter_mut() {
            p.zeroize();
        }
    }
    let member_image_hashes: BTreeMap<NodeId, ByteArray<32>> = params
        .members
        .iter()
        .copied()
        .zip(img_hashers)
        .map(|(id, h)| (id, ByteArray::new(h.finalize().into())))
        .collect();
    let alphas = derive_feldman_fs_alphas(
        chain_id,
        params,
        &pk_contributions,
        &member_image_hashes,
    )?;
    let mut batched_degree_images = Vec::with_capacity(BEACON_FELDMAN_FS_CHALLENGES * (t - 1));
    for c in 0..BEACON_FELDMAN_FS_CHALLENGES {
        for d in 0..(t - 1) {
            let mut acc = [Poly::ZERO; BEACON_PKE_K];
            for r in 0..count {
                let alpha = alphas[r][c];
                let c_rd = &degree_images[r * (t - 1) + d];
                for k in 0..BEACON_PKE_K {
                    for m in 0..BEACON_PKE_N {
                        acc[k].0[m] =
                            ((acc[k].0[m] as i64 + alpha * (c_rd[k].0[m] as i64)) % q) as i32;
                    }
                }
            }
            batched_degree_images.push(ByteBuf::from(pack_vec_23(&acc)));
        }
    }
    Ok(BeaconDealing {
        pk_contributions,
        dealer_proof: BeaconDealerProof {
            member_image_hashes,
            batched_degree_images,
        },
        shares,
    })
}

/// Sums every dealer's public contributions into the batch's round keys
/// (`pk_r = sum_j pk_{r,j}`) and returns them with `batch_pk_root` and their inclusion proofs.
pub fn assemble_beacon_round_pks(
    params: &BeaconBatchParams,
    contributions: &BTreeMap<NodeId, Vec<ByteBuf>>,
) -> Result<(Vec<BeaconRoundPublicKey>, [u8; 32], Vec<BeaconMerkleProof>), String> {
    params.validate()?;
    if !contributions.keys().eq(params.members.iter()) {
        return Err("BEACON_CONTRIBUTIONS_INCOMPLETE".into());
    }
    let count = params.count as usize;
    if contributions.values().any(|c| c.len() != count) {
        return Err("INVALID_BEACON_CONTRIBUTION_LEN".into());
    }
    let mut pks = Vec::with_capacity(count);
    let mut leaves = Vec::with_capacity(count);
    for off in 0..count {
        let round = params.start_round + off as u64;
        let mut sum = [Poly::ZERO; BEACON_PKE_K];
        for c in contributions.values() {
            let v = unpack_vec_23(&c[off])?;
            for k in 0..BEACON_PKE_K {
                sum[k] = sum[k].add(&v[k]);
            }
        }
        let pk = BeaconRoundPublicKey {
            batch_id: params.batch_id,
            round,
            pk_packed: ByteBuf::from(pack_vec_23(&sum)),
        };
        leaves.push(merkle_leaf_hash(PK_TREE_DOMAIN, round, &pk.digest()));
        pks.push(pk);
    }
    let (root, proofs) = build_merkle_tree(PK_TREE_DOMAIN, &leaves);
    Ok((pks, root, proofs))
}

/// The manifest a member signs for `params`, once it has recomputed `batch_pk_root` itself.
pub fn beacon_batch_manifest(
    params: &BeaconBatchParams,
    batch_pk_root: [u8; 32],
    member_share_roots: BTreeMap<NodeId, ByteArray<32>>,
) -> Result<BeaconPkBatchManifest, String> {
    let end_round = params.validate()?;
    if !member_share_roots.keys().eq(params.members.iter()) {
        return Err("BEACON_SHARE_ROOTS_INCOMPLETE".into());
    }
    Ok(BeaconPkBatchManifest {
        batch_id: params.batch_id,
        epoch: params.epoch,
        start_round: params.start_round,
        end_round,
        threshold: params.threshold,
        batch_pk_root: ByteArray::new(batch_pk_root),
        member_share_roots,
    })
}

/// Batch keygen with every dealer, share holder and the coordinator in one call.
///
/// Local simulation only: this single call plays every dealer from one `rng`, so whoever runs it
/// learns every round secret. Deployments run [`beacon_deal_batch`] inside each member with its own
/// private randomness, deliver the shares privately, and let each member
/// [`BeaconMemberBatchVault::aggregate`] its own share (see `qtn-signer --driver`).
#[allow(clippy::type_complexity)]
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
    let mut members = member_ids.to_vec();
    members.sort_unstable();
    let params = BeaconBatchParams {
        batch_id,
        epoch,
        start_round,
        count,
        threshold: u32::try_from(threshold).map_err(|_| "INVALID_BEACON_BATCH_THRESHOLD")?,
        members,
    };
    params.validate()?;
    let mut contributions = BTreeMap::new();
    let mut dealt: BTreeMap<NodeId, Vec<zeroize::Zeroizing<Vec<u8>>>> = BTreeMap::new();
    for &dealer in &params.members {
        let dealing = beacon_deal_batch(chain_id, &params, rng)?;
        contributions.insert(dealer, dealing.pk_contributions);
        for (id, share) in dealing.shares {
            dealt.entry(id).or_default().push(share);
        }
    }
    let (pks, batch_pk_root, proofs) = assemble_beacon_round_pks(&params, &contributions)?;
    let mut vaults = BTreeMap::new();
    for &id in &params.members {
        let bufs: Vec<&[u8]> = dealt[&id].iter().map(|b| b.as_slice()).collect();
        vaults.insert(id, BeaconMemberBatchVault::aggregate(&params, id, &bufs)?);
    }
    let roots = vaults
        .iter()
        .map(|(&id, v)| (id, ByteArray::new(v.share_root())))
        .collect();
    let manifest = beacon_batch_manifest(&params, batch_pk_root, roots)?;
    let pk_map = pks
        .into_iter()
        .zip(proofs)
        .map(|(pk, proof)| (pk.round, (pk, proof)))
        .collect();
    Ok((manifest, pk_map, vaults))
}

/// Checks that `record.round_pks` holds exactly one well-formed packed key per round and that
/// they hash to `manifest.batch_pk_root`.
pub fn verify_beacon_batch_round_pks(record: &BeaconPkBatchRecord) -> Result<(), String> {
    let count = record.manifest.round_count()?;
    if record.round_pks.len() as u64 != count {
        return Err(format!(
            "BEACON_BATCH_ROUND_PKS_INCOMPLETE: got {}, need {count}",
            record.round_pks.len()
        ));
    }
    for raw in &record.round_pks {
        if raw.len() != BEACON_PKE_VEC_PACKED_BYTES {
            return Err("INVALID_BEACON_ROUND_PK_LEN".into());
        }
        unpack_vec_23(raw)?;
    }
    let (root, _) = build_merkle_tree(PK_TREE_DOMAIN, &record.round_pk_leaves());
    if !ct_eq_bytes(&root, record.manifest.batch_pk_root.as_ref()) {
        return Err("BEACON_BATCH_ROUND_PKS_ROOT_MISMATCH".into());
    }
    Ok(())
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
    verify_beacon_batch_round_pks(record)?;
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

/// Verifies a single L2 member's 1-round [`BeaconRevealShare`] (`0` STARK, two hashes).
///
/// The member signs its packed share together with its Merkle path, so if the signed
/// `(S'_i, E'_i)` does not open `manifest.member_share_roots[node_id]`, the fault is attributed
/// to that member with its own `ML-DSA-65` signature as evidence (a relayer cannot swap the path).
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
    if share.s_share_packed.len() != BEACON_PKE_VEC_PACKED_BYTES
        || share.e_share_packed.len() != BEACON_PKE_VEC_PACKED_BYTES
    {
        return Err("INVALID_BEACON_REVEAL_SHARE_LEN".into());
    }
    let commitment = share_commitment(
        manifest.batch_id,
        share.round,
        share.node_id,
        &share.s_share_packed,
        &share.e_share_packed,
    );
    let idx = (share.round - manifest.start_round) as u32;
    let leaf = merkle_leaf_hash(SHARE_TREE_DOMAIN, share.round, &commitment);
    if !verify_merkle_proof(
        SHARE_TREE_DOMAIN,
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
    // The member signed both the packed share and its Merkle inclusion path under
    // `manifest.member_share_roots[node_id]`, so any non-canonical coefficient (`>= Q`)
    // committed at keygen is provably attributable to this member.
    let s_i = unpack_vec_23(&share.s_share_packed).map_err(|e| {
        format!(
            "BEACON_REVEAL_INVALID_SHARE_ATTRIBUTED: node_id={} ({e})",
            share.node_id
        )
    })?;
    let e_i = unpack_vec_23(&share.e_share_packed).map_err(|e| {
        format!(
            "BEACON_REVEAL_INVALID_SHARE_ATTRIBUTED: node_id={} ({e})",
            share.node_id
        )
    })?;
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
        // Late responses from other rounds are neither votes nor fault evidence.
        if share.round != pk.round || share.batch_id != pk.batch_id {
            continue;
        }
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
    let ids: Vec<NodeId> = valid_shares.keys().copied().collect();
    let max_unique_errors = (ids.len() - threshold) / 2;
    let first_err = match interpolate_round_secret(
        chain_id,
        manifest,
        pk,
        pk_proof,
        &valid_shares,
        &ids[..threshold],
    ) {
        Ok(sk) => {
            if ids.len() > threshold {
                let initial_bad =
                    attribute_off_polynomial_shares(&valid_shares, &ids, &ids[..threshold])?;
                if initial_bad.len() <= max_unique_errors {
                    bad_members.extend(initial_bad);
                } else {
                    bad_members.extend(unanimous_max_support_off_polynomial_shares(
                        &sk,
                        &valid_shares,
                        &ids,
                        threshold,
                        initial_bad,
                    )?);
                }
            }
            return Ok((sk, bad_members.into_iter().collect()));
        }
        Err(e) => e,
    };
    // Failure path: one or more members committed (at keygen) to shares off the unique degree-
    // `(t - 1)` polynomial opening `pk_r`.
    // 1. Try Berlekamp-Welch first (`O(m^3)` when corrupted count `k <= (m - t) / 2`).
    // 2. Fall back to a 4-coefficient norm-pruned subset search (`||s_r||, ||e_r|| <= 124`,
    //    false-positive rate `(249 / 8,380,417)^4 < 10^{-18}`, zero modular inversions per subset,
    //    `~15 µs` across all `C(13, 9) = 715` subsets), recovering `(s_r, e_r)` for ANY
    //    `k <= m - t` corrupted shares (e.g. `2..=4` Byzantine signers in a `9-of-13` committee)
    //    and attributing only shares that lie off EVERY maximum-support valid polynomial opening
    //    `pk_r` (preventing Lagrange-nullspace framing of honest nodes).
    if ids.len() > threshold {
        let off = locate_inconsistent_shares(manifest.batch_id, pk.round, &valid_shares, threshold);
        if !off.is_empty() {
            let good: Vec<NodeId> = ids.iter().copied().filter(|id| !off.contains(id)).collect();
            if good.len() >= threshold {
                if let Ok(sk) = interpolate_round_secret(
                    chain_id,
                    manifest,
                    pk,
                    pk_proof,
                    &valid_shares,
                    &good[..threshold],
                ) {
                    let initial_bad =
                        attribute_off_polynomial_shares(&valid_shares, &ids, &good[..threshold])?;
                    if initial_bad.len() <= max_unique_errors {
                        bad_members.extend(initial_bad);
                    } else {
                        bad_members.extend(unanimous_max_support_off_polynomial_shares(
                            &sk,
                            &valid_shares,
                            &ids,
                            threshold,
                            initial_bad,
                        )?);
                    }
                    return Ok((sk, bad_members.into_iter().collect()));
                }
            }
        }
        if let Some((sk, attributed)) = recover_round_secret_by_norm_filter(
            chain_id,
            manifest,
            pk,
            pk_proof,
            &valid_shares,
            &ids,
            threshold,
        )? {
            bad_members.extend(attributed);
            return Ok((sk, bad_members.into_iter().collect()));
        }
    }
    Err(first_err)
}

/// Hard cap on 4-coeff norm-pruned subset evaluations (`C(16, 8) = 12,870 < 16,384`, `< 0.4 ms`).
const MAX_BEACON_SUBSET_TRIALS: usize = 16_384;

/// Evaluates the unique degree-`< t` polynomial defined by `honest_subset` at every remaining
/// `id` in `all_ids` and returns all members whose revealed share deviates from it.
fn attribute_off_polynomial_shares(
    valid_shares: &RevealedShares,
    all_ids: &[NodeId],
    honest_subset: &[NodeId],
) -> Result<BTreeSet<NodeId>, String> {
    let q = BEACON_PKE_Q as i64;
    let t = honest_subset.len();
    let xs: Vec<i64> = honest_subset
        .iter()
        .map(|&id| mod_q(id as i64) as i64)
        .collect();
    let mut bad = BTreeSet::new();
    for &target_id in all_ids {
        if honest_subset.contains(&target_id) {
            continue;
        }
        let xt = mod_q(target_id as i64) as i64;
        let mut weights = Vec::with_capacity(t);
        for i in 0..t {
            let mut num = 1i64;
            let mut den = 1i64;
            for j in 0..t {
                if i == j {
                    continue;
                }
                num = (num * mod_q(xt - xs[j]) as i64) % q;
                den = (den * mod_q(xs[i] - xs[j]) as i64) % q;
            }
            let den_inv = pow_mod_q(den, (BEACON_PKE_Q - 2) as u64) as i64;
            weights.push((num * den_inv) % q);
        }
        let (ref target_s, ref target_e) = valid_shares[&target_id];
        let mut mismatch = false;
        'outer: for k in 0..BEACON_PKE_K {
            for m in 0..BEACON_PKE_N {
                let mut exp_s = 0i64;
                let mut exp_e = 0i64;
                for (i, &hid) in honest_subset.iter().enumerate() {
                    let w = weights[i];
                    let (ref hs, ref he) = valid_shares[&hid];
                    exp_s = (exp_s + w * (hs[k].0[m] as i64)) % q;
                    exp_e = (exp_e + w * (he[k].0[m] as i64)) % q;
                }
                if exp_s as i32 != target_s[k].0[m] || exp_e as i32 != target_e[k].0[m] {
                    mismatch = true;
                    break 'outer;
                }
            }
        }
        if mismatch {
            bad.insert(target_id);
        }
    }
    Ok(bad)
}

fn binomial_exceeds(m: usize, t: usize, cap: usize) -> bool {
    let k = t.min(m - t);
    let mut acc = 1usize;
    for i in 1..=k {
        acc = acc.saturating_mul(m - k + i) / i;
        if acc > cap {
            return true;
        }
    }
    false
}

/// Checks whether `subset_ids` interpolates at `x = 0` to the already-verified `sk` across all
/// `3,072` coefficients (`0` NTTs).
fn subset_matches_known_round_secret(
    sk: &BeaconRoundSecretKey,
    valid_shares: &RevealedShares,
    subset_ids: &[NodeId],
    lambdas: &[i64],
) -> bool {
    let q = BEACON_PKE_Q as i64;
    for k in 0..BEACON_PKE_K {
        for m in 0..BEACON_PKE_N {
            let mut acc_s = 0i64;
            let mut acc_e = 0i64;
            for (idx, id) in subset_ids.iter().enumerate() {
                let lam = lambdas[idx];
                let (ref s_i, ref e_i) = valid_shares[id];
                acc_s = (acc_s + lam * (s_i[k].0[m] as i64)) % q;
                acc_e = (acc_e + lam * (e_i[k].0[m] as i64)) % q;
            }
            if center_mod(mod_q(acc_s)) != sk.s_signed[k][m] as i32
                || center_mod(mod_q(acc_e)) != sk.e_signed[k][m] as i32
            {
                return false;
            }
        }
    }
    true
}

/// When `k > (m - t) / 2` (beyond Reed-Solomon unique decoding radius), colluding Byzantine shares
/// could potentially cancel in `\sum \lambda_i \Delta_i = 0` for a non-honest `t`-subset so two
/// distinct degree-`< t` polynomials both open the true `(s_r, e_r)`. To prevent framing honest
/// members, we find the maximum revealed-share support across all `t`-subsets opening `sk` and
/// accuse ONLY members that lie off **every** maximum-support valid polynomial.
fn unanimous_max_support_off_polynomial_shares(
    sk: &BeaconRoundSecretKey,
    valid_shares: &RevealedShares,
    ids: &[NodeId],
    threshold: usize,
    initial_bad: BTreeSet<NodeId>,
) -> Result<BTreeSet<NodeId>, String> {
    let m = ids.len();
    if m <= threshold || binomial_exceeds(m, threshold, MAX_BEACON_SUBSET_TRIALS) {
        // Above `MAX_BEACON_SUBSET_TRIALS`, never risk non-unique attribution outside BW radius.
        return Ok(if initial_bad.len() <= (m - threshold) / 2 {
            initial_bad
        } else {
            BTreeSet::new()
        });
    }
    let q = BEACON_PKE_Q as i64;
    let target_samples = [
        mod_q(sk.s_signed[0][0] as i64) as i64,
        mod_q(sk.s_signed[0][1] as i64) as i64,
        mod_q(sk.e_signed[0][0] as i64) as i64,
        mod_q(sk.e_signed[0][1] as i64) as i64,
    ];
    let xs: Vec<i64> = ids.iter().map(|&id| mod_q(id as i64) as i64).collect();
    let neg_xs: Vec<i64> = xs.iter().map(|&x| mod_q(-x) as i64).collect();
    let mut inv_diff = vec![0i64; m * m];
    for i in 0..m {
        for j in 0..m {
            if i != j {
                let d = mod_q(xs[i] - xs[j]) as i64;
                if d == 0 {
                    return Err("BEACON_DUPLICATE_MEMBER_COORDINATE".into());
                }
                inv_diff[i * m + j] = pow_mod_q(d, (BEACON_PKE_Q - 2) as u64) as i64;
            }
        }
    }
    let samples: Vec<[i64; 4]> = ids
        .iter()
        .map(|id| {
            let (ref s, ref e) = valid_shares[id];
            [
                s[0].0[0] as i64,
                s[0].0[1] as i64,
                e[0].0[0] as i64,
                e[0].0[1] as i64,
            ]
        })
        .collect();

    let mut min_bad_len = initial_bad.len();
    let mut unanimous_bad = initial_bad;
    let mut lambdas = vec![0i64; threshold];
    let mut subset_ids = vec![0 as NodeId; threshold];
    let mut comb: Vec<usize> = (0..threshold).collect();
    loop {
        for a in 0..threshold {
            let ia = comb[a];
            let mut w = 1i64;
            for (b, &ib) in comb.iter().enumerate() {
                if a != b {
                    let term = (neg_xs[ib] * inv_diff[ia * m + ib]) % q;
                    w = (w * term) % q;
                }
            }
            lambdas[a] = w;
        }
        let mut match_4 = true;
        for coeff_idx in 0..4 {
            let mut acc = 0i64;
            for a in 0..threshold {
                acc = (acc + lambdas[a] * samples[comb[a]][coeff_idx]) % q;
            }
            if acc != target_samples[coeff_idx] {
                match_4 = false;
                break;
            }
        }
        if match_4 {
            for (dst, &idx) in subset_ids.iter_mut().zip(comb.iter()) {
                *dst = ids[idx];
            }
            if subset_matches_known_round_secret(sk, valid_shares, &subset_ids, &lambdas) {
                let bad = attribute_off_polynomial_shares(valid_shares, ids, &subset_ids)?;
                if bad.len() < min_bad_len {
                    min_bad_len = bad.len();
                    unanimous_bad = bad;
                    if min_bad_len <= (m - threshold) / 2 {
                        return Ok(unanimous_bad);
                    }
                } else if bad.len() == min_bad_len {
                    unanimous_bad.retain(|id| bad.contains(id));
                }
            }
        }
        let Some(pos) = (0..threshold).rev().find(|&i| comb[i] < m - threshold + i) else {
            break;
        };
        comb[pos] += 1;
        for next in (pos + 1)..threshold {
            comb[next] = comb[next - 1] + 1;
        }
    }
    Ok(unanimous_bad)
}

/// Recovers `(s_r, e_r)` from any `t` honest shares among `m` revealed shares (`k <= m - t`
/// arbitrary off-polynomial corruptions) using a 4-coefficient short-norm filter with precomputed
/// pairwise inverse differences (`0` modular inversions per subset, `< 10^{-18}` false positives),
/// returning `(sk, unanimous_off_polynomial_members)`.
fn recover_round_secret_by_norm_filter(
    chain_id: &str,
    manifest: &BeaconPkBatchManifest,
    pk: &BeaconRoundPublicKey,
    pk_proof: &BeaconMerkleProof,
    valid_shares: &RevealedShares,
    ids: &[NodeId],
    threshold: usize,
) -> Result<Option<(BeaconRoundSecretKey, BTreeSet<NodeId>)>, String> {
    let m = ids.len();
    if m <= threshold || threshold == 0 {
        return Ok(None);
    }
    let q = BEACON_PKE_Q as i64;
    let xs: Vec<i64> = ids.iter().map(|&id| mod_q(id as i64) as i64).collect();
    let neg_xs: Vec<i64> = xs.iter().map(|&x| mod_q(-x) as i64).collect();
    let mut inv_diff = vec![0i64; m * m];
    for i in 0..m {
        for j in 0..m {
            if i != j {
                let d = mod_q(xs[i] - xs[j]) as i64;
                if d == 0 {
                    return Err("BEACON_DUPLICATE_MEMBER_COORDINATE".into());
                }
                inv_diff[i * m + j] = pow_mod_q(d, (BEACON_PKE_Q - 2) as u64) as i64;
            }
        }
    }
    let samples: Vec<[i64; 4]> = ids
        .iter()
        .map(|id| {
            let (ref s, ref e) = valid_shares[id];
            [
                s[0].0[0] as i64,
                s[0].0[1] as i64,
                e[0].0[0] as i64,
                e[0].0[1] as i64,
            ]
        })
        .collect();

    let mut lambdas = vec![0i64; threshold];
    let mut subset_ids = vec![0 as NodeId; threshold];
    let mut test_subset = |comb: &[usize]| -> Option<(BeaconRoundSecretKey, Vec<NodeId>)> {
        for a in 0..threshold {
            let ia = comb[a];
            let mut w = 1i64;
            for (b, &ib) in comb.iter().enumerate() {
                if a != b {
                    let term = (neg_xs[ib] * inv_diff[ia * m + ib]) % q;
                    w = (w * term) % q;
                }
            }
            lambdas[a] = w;
        }
        for coeff_idx in 0..4 {
            let mut acc = 0i64;
            for a in 0..threshold {
                acc = (acc + lambdas[a] * samples[comb[a]][coeff_idx]) % q;
            }
            if center_mod(acc as i32).abs() > BEACON_PKE_MAX_NORM {
                return None;
            }
        }
        for (dst, &idx) in subset_ids.iter_mut().zip(comb.iter()) {
            *dst = ids[idx];
        }
        interpolate_round_secret(chain_id, manifest, pk, pk_proof, valid_shares, &subset_ids)
            .ok()
            .map(|sk| (sk, subset_ids.clone()))
    };

    if !binomial_exceeds(m, threshold, MAX_BEACON_SUBSET_TRIALS) {
        let mut comb: Vec<usize> = (0..threshold).collect();
        let mut is_first = true;
        loop {
            if !is_first {
                if let Some((sk, subset)) = test_subset(&comb) {
                    let initial_bad = attribute_off_polynomial_shares(valid_shares, ids, &subset)?;
                    let bad = if initial_bad.len() <= (m - threshold) / 2 {
                        initial_bad
                    } else {
                        unanimous_max_support_off_polynomial_shares(
                            &sk,
                            valid_shares,
                            ids,
                            threshold,
                            initial_bad,
                        )?
                    };
                    return Ok(Some((sk, bad)));
                }
            }
            is_first = false;
            let Some(pos) = (0..threshold).rev().find(|&i| comb[i] < m - threshold + i) else {
                break;
            };
            comb[pos] += 1;
            for next in (pos + 1)..threshold {
                comb[next] = comb[next - 1] + 1;
            }
        }
    } else {
        // Deterministic Fiat-Shamir random subset sampling fallback when `C(m, t) > 16,384`.
        let mut h = Shake256::default();
        shake::Update::update(&mut h, b"QTN-BEACON-SUBSET-SAMPLE-V1|");
        shake::Update::update(&mut h, &manifest.batch_id.to_be_bytes());
        shake::Update::update(&mut h, &pk.round.to_be_bytes());
        for &id in ids {
            shake::Update::update(&mut h, &id.to_be_bytes());
        }
        let mut xof = h.finalize_xof();
        let mut perm: Vec<usize> = (0..m).collect();
        let mut comb = vec![0usize; threshold];
        let mut buf = [0u8; 4];
        for _ in 0..MAX_BEACON_SUBSET_TRIALS {
            for i in 0..threshold {
                shake::XofReader::read(&mut xof, &mut buf);
                let j = i + (u32::from_le_bytes(buf) as usize % (m - i));
                perm.swap(i, j);
            }
            comb.copy_from_slice(&perm[..threshold]);
            comb.sort_unstable();
            if let Some((sk, subset)) = test_subset(&comb) {
                let initial_bad = attribute_off_polynomial_shares(valid_shares, ids, &subset)?;
                let bad = if initial_bad.len() <= (m - threshold) / 2 {
                    initial_bad
                } else {
                    BTreeSet::new()
                };
                return Ok(Some((sk, bad)));
            }
        }
    }
    Ok(None)
}

type RevealedShares = BTreeMap<NodeId, ([Poly; BEACON_PKE_K], [Poly; BEACON_PKE_K])>;

fn interpolate_round_secret(
    chain_id: &str,
    manifest: &BeaconPkBatchManifest,
    pk: &BeaconRoundPublicKey,
    pk_proof: &BeaconMerkleProof,
    valid_shares: &RevealedShares,
    chosen_ids: &[NodeId],
) -> Result<BeaconRoundSecretKey, String> {
    let lambdas = lagrange_mldsa_q_at_zero(chosen_ids)?;
    let q = BEACON_PKE_Q as i64;
    let mut s_signed = [[0i8; BEACON_PKE_N]; BEACON_PKE_K];
    let mut e_signed = [[0i8; BEACON_PKE_N]; BEACON_PKE_K];
    for k in 0..BEACON_PKE_K {
        for m in 0..BEACON_PKE_N {
            let mut acc_s = 0i64;
            let mut acc_e = 0i64;
            for id in chosen_ids {
                let lam = lambdas[id] as i64;
                let (ref s_i, ref e_i) = valid_shares[id];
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
    Ok(sk)
}

/// Members whose revealed share is off the polynomial interpolating the others: Berlekamp-Welch
/// on one Fiat-Shamir random linear combination of every share coefficient (a nonzero share error
/// survives the combination except with probability `<= 3,072 / Q`).
fn locate_inconsistent_shares(
    batch_id: u64,
    round: u64,
    shares: &RevealedShares,
    threshold: usize,
) -> BTreeSet<NodeId> {
    let q = BEACON_PKE_Q as i64;
    let mut h = Sha3_256::new();
    h.update(b"QTN-BEACON-RS-AUDIT-V1|");
    h.update(batch_id.to_be_bytes());
    h.update(round.to_be_bytes());
    for (id, (s, e)) in shares {
        h.update(id.to_be_bytes());
        h.update(pack_vec_23(s));
        h.update(pack_vec_23(e));
    }
    let digest: [u8; 32] = h.finalize().into();
    let rho = (u64::from_be_bytes(digest[..8].try_into().unwrap_or([0; 8])) % (q as u64 - 1)) as i64 + 1;
    let ids: Vec<NodeId> = shares.keys().copied().collect();
    let xs: Vec<i64> = ids.iter().map(|&id| mod_q(id as i64) as i64).collect();
    let ys: Vec<i64> = shares
        .values()
        .map(|(s, e)| {
            s.iter()
                .chain(e.iter())
                .flat_map(|p| p.0.iter())
                .fold(0i64, |acc, &c| (acc * rho + c as i64) % q)
        })
        .collect();
    berlekamp_welch_errors(&xs, &ys, threshold)
        .map(|pos| pos.into_iter().map(|i| ids[i]).collect())
        .unwrap_or_default()
}

/// Berlekamp-Welch over `F_Q`: positions of the points off the unique polynomial of degree
/// `< t` that agrees with all but at most `(m - t) / 2` of them, or `None` if none exists.
fn berlekamp_welch_errors(xs: &[i64], ys: &[i64], t: usize) -> Option<Vec<usize>> {
    let q = BEACON_PKE_Q as i64;
    let m = xs.len();
    if m < t || t == 0 || ys.len() != m {
        return None;
    }
    let e = (m - t) / 2;
    // Unknowns: E_0..E_{e-1} (E monic of degree e), then Q_0..Q_{e+t-1}.
    let n = 2 * e + t;
    let mut rows = vec![vec![0i64; n + 1]; m];
    for (row, (&x, &y)) in rows.iter_mut().zip(xs.iter().zip(ys)) {
        let mut pw = 1i64;
        for k in 0..e + t {
            if k < e {
                row[k] = (q - y * pw % q) % q;
            }
            row[e + k] = pw;
            pw = pw * x % q;
        }
        // `pw` skipped past x^e when e + t > e; recompute the right-hand side `y * x^e`.
        row[n] = y * (pow_mod_q(x, e as u64) as i64) % q;
    }
    let sol = solve_mod_q(rows, n)?;
    let mut e_poly: Vec<i64> = sol[..e].to_vec();
    e_poly.push(1);
    let mut rem: Vec<i64> = sol[e..].to_vec();
    let mut p_poly = vec![0i64; t];
    for d in (e..e + t).rev() {
        let coef = rem[d];
        p_poly[d - e] = coef;
        if coef != 0 {
            for (k, &ek) in e_poly.iter().enumerate() {
                let idx = d - e + k;
                rem[idx] = ((rem[idx] - coef * ek) % q + q) % q;
            }
        }
    }
    if rem[..e].iter().any(|&c| c != 0) {
        return None;
    }
    let errors: Vec<usize> = (0..m)
        .filter(|&i| {
            let v = p_poly.iter().rev().fold(0i64, |acc, &c| (acc * xs[i] + c) % q);
            v != ys[i]
        })
        .collect();
    (errors.len() <= e).then_some(errors)
}

/// Gauss-Jordan elimination of an `m x (n + 1)` augmented system over `F_Q` (free variables = 0).
fn solve_mod_q(mut a: Vec<Vec<i64>>, n: usize) -> Option<Vec<i64>> {
    let q = BEACON_PKE_Q as i64;
    let rows = a.len();
    let mut pivot_row = vec![usize::MAX; n];
    let mut r = 0;
    for c in 0..n {
        if r == rows {
            break;
        }
        let Some(p) = (r..rows).find(|&i| a[i][c] != 0) else {
            continue;
        };
        a.swap(r, p);
        let inv = inv_mod_q(a[r][c] as i32).ok()? as i64;
        for j in c..=n {
            a[r][j] = a[r][j] * inv % q;
        }
        for i in 0..rows {
            if i != r && a[i][c] != 0 {
                let f = a[i][c];
                for j in c..=n {
                    a[i][j] = ((a[i][j] - f * a[r][j]) % q + q) % q;
                }
            }
        }
        pivot_row[c] = r;
        r += 1;
    }
    if a[r..].iter().any(|row| row[n] != 0) {
        return None;
    }
    Some(
        (0..n)
            .map(|c| if pivot_row[c] == usize::MAX { 0 } else { a[pivot_row[c]][n] })
            .collect(),
    )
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
            round_pks: pks.values().map(|(pk, _)| pk.pk_packed.clone()).collect(),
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

        let stale = vaults[&2]
            .reveal_round(chain_id, 3, &auth_seeds[&2])
            .unwrap();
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
            sk_1.try_sign(&forged.signing_digest(chain_id), b"QTN-BEACON-PKE-REVEAL-SIG-V1")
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
        let chain_id = "qtn-beacon-dkg-test";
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
            let dealing = beacon_deal_batch(chain_id, &params, &mut own).unwrap();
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
        verify_beacon_batch_record(chain_id, &record, &auth_pks).unwrap();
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
        assert!(verify_beacon_batch_record(chain_id, &record, &auth_pks)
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
        let chain_id = "qtn-beacon-loo-test";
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
            let dealing = beacon_deal_batch(chain_id, &params, &mut rng).unwrap();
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
    fn non_canonical_committed_share_is_attributed_on_reveal() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xE10E_0002);
        let chain_id = "qtn-beacon-noncanon-test";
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

        let mut bad_reveal = BeaconRevealShare {
            batch_id: 3,
            round: 1,
            node_id: 3,
            s_share_packed: ByteBuf::from(non_canon_s),
            e_share_packed: ByteBuf::from(zero_e),
            share_pk_proof: bad_proofs[0].clone(),
            auth_sig: ByteBuf::new(),
        };
        let digest = bad_reveal.signing_digest(chain_id);
        let (_, sk3) = ml_dsa_65::KG::keygen_from_seed(&auth_seeds[&3]);
        bad_reveal.auth_sig = ByteBuf::from(
            sk3.try_sign(&digest, b"QTN-BEACON-PKE-REVEAL-SIG-V1")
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
    fn feldman_dealer_proof_rejects_poisoned_share_and_tampered_pk() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xFE1D_0001);
        let chain_id = "qtn-beacon-feldman-test";
        let params = BeaconBatchParams {
            batch_id: 7,
            epoch: 1,
            start_round: 1,
            count: 8,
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
                &dealing.pk_contributions,
                &dealing.dealer_proof,
            )
            .expect("honest dealing must verify batched Feldman proof");
        }
        // 1-bit share tampering (committed poisoned share attack) MUST be rejected at keygen!
        let mut bad_share = dealing.shares[&2].as_slice().to_vec();
        bad_share[19] ^= 0x04;
        assert!(verify_beacon_dealer_share(
            chain_id,
            &params,
            2,
            &bad_share,
            &dealing.pk_contributions,
            &dealing.dealer_proof,
        )
        .is_err());
        // 1-bit pk_contribution tampering MUST also be rejected!
        let mut bad_pks = dealing.pk_contributions.clone();
        bad_pks[3].as_mut_slice()[7] ^= 0x01;
        assert!(verify_beacon_dealer_share(
            chain_id,
            &params,
            2,
            dealing.shares[&2].as_slice(),
            &bad_pks,
            &dealing.dealer_proof,
        )
        .is_err());
    }

    #[test]
    fn nine_of_thirteen_recovers_and_attributes_four_byzantine_off_polynomial_shares() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x9130_0004);
        let chain_id = "qtn-beacon-9of13-byz4";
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
            let dealing = beacon_deal_batch(chain_id, &params, &mut rng).unwrap();
            contributions.insert(dealer, dealing.pk_contributions);
            for (id, share) in dealing.shares {
                dealt.entry(id).or_default().push(share);
            }
        }
        // Case A: 4 Byzantine members (`k = 4 > (13 - 9)/2 = 2`, beyond Berlekamp-Welch radius)
        // with independent multi-coefficient off-polynomial corruptions: all 4 MUST be attributed!
        let byzantine = [1u32, 3, 7, 11];
        let mut dealt_generic = dealt.clone();
        for &bad_id in &byzantine {
            let slot = dealt_generic.get_mut(&bad_id).unwrap();
            slot[0][0] ^= 0x05;
            slot[0][(bad_id as usize) * 3] ^= 0x03;
        }
        let mut vaults = BTreeMap::new();
        for &id in &members {
            let bufs: Vec<&[u8]> = dealt_generic[&id].iter().map(|b| b.as_slice()).collect();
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

        let (sk, accused) = reconstruct_beacon_round_secret(
            chain_id,
            &manifest,
            &pks[0],
            &proofs[0],
            &reveals,
            &auth_pks,
        )
        .expect("norm-pruned subset recovery must recover 9-of-13 round key despite 4 poisoners");
        assert_eq!(accused, byzantine);
        let seed = [0xA7; 32];
        let ct = beacon_pke_encrypt(chain_id, &pks[0], &seed, &mut rng).unwrap();
        assert_eq!(beacon_pke_decrypt(chain_id, &pks[0], &sk, &ct).unwrap(), seed);

        // Case B: Colluding Lagrange-nullspace perturbation (`7*(+9) + 9*(-7) = 0` on 1 coeff for
        // nodes 3 & 7): recovery MUST still succeed AND must NEVER falsely accuse honest nodes!
        for &bad_id in &byzantine {
            dealt.get_mut(&bad_id).unwrap()[0][0] ^= 0x09;
        }
        let mut vaults_null = BTreeMap::new();
        for &id in &members {
            let bufs: Vec<&[u8]> = dealt[&id].iter().map(|b| b.as_slice()).collect();
            vaults_null.insert(id, BeaconMemberBatchVault::aggregate(&params, id, &bufs).unwrap());
        }
        let roots_null = vaults_null
            .iter()
            .map(|(&id, v)| (id, ByteArray::new(v.share_root())))
            .collect();
        let manifest_null = beacon_batch_manifest(&params, root, roots_null).unwrap();
        let reveals_null: Vec<_> = vaults_null
            .values()
            .map(|v| v.reveal_round(chain_id, 1, &auth_seeds[&v.node_id]).unwrap())
            .collect();
        let (sk_null, accused_null) = reconstruct_beacon_round_secret(
            chain_id,
            &manifest_null,
            &pks[0],
            &proofs[0],
            &reveals_null,
            &auth_pks,
        )
        .unwrap();
        assert_eq!(sk_null.pack_s(), sk.pack_s());
        assert_eq!(sk_null.pack_e(), sk.pack_e());
        assert!(
            accused_null.iter().all(|id| byzantine.contains(id)),
            "unanimous max-support attribution must NEVER accuse an honest node: {accused_null:?}"
        );
        assert_eq!(accused_null, vec![1, 11]);
    }
}
