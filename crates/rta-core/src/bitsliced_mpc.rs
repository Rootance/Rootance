//! Unified Honest-Majority Malicious-Secure 128-Way Bit-Sliced MPC & Zero-`z`-Leakage Dispute
//! Attribution Engine (`RTA-REFACTOR-TSS-V4`, `TS-01`, `TS-02`, `TS-03`, `TS-05`, `TS-06`,
//! `TS-08`, `X-01`).
//!
//! Single production engine shared across:
//! 1. Multi-host `rta-signer --worker` (`rta_mpc::active::signing`),
//! 2. Multi-actor AEAD ceremonies (`rta_mpc::offline` & `rta_mpc::online`), and
//! 3. Single-host multi-process TCP replica daemons (`rta_core::p2p_node`).
//!
//! Core cryptographic guarantees:
//! - **Honest-Majority Degree-`f` Shamir Wire Sharing over `GF(2^8) ⊂ GF(2^128)` (`TS-01`)**:
//!   Every 128-way bit-sliced Boolean wire vector (`[u128; 8]` per 128 parallel gates) is shared
//!   as a degree-`f` Shamir polynomial across all `m_core = 2f + 1` parties (`d_min = f + 1`),
//!   eliminating the 0-redundancy `f + 1` additive split.
//! - **Pre-Open Sublinear `BGIN19` `dZK` + Pairwise Beaver Sacrifice (`TS-01`)**:
//!   Every dealt Boolean wire `(U, U, U)` (`U^2 = U <=> U in {0, 1}`) and every `and_batch_packed`
//!   gate `(X, Y, Z)` is recorded and verified in `GF(2^128)` strictly **before** opening any
//!   output bit (`0.0` output bits revealed if any `<= f` parties modify wires or gate outputs).
//! - **Zero-`z`-Leakage Dispute Attribution & Single-Party Pairwise Seed Exoneration (`TS-02`, `TS-06`)**:
//!   Dispute packets never carry `masked_z`, `v_pub`, or plaintext `WirePairwiseMaskOpening`.
//!   Signers prove consistency via `ZkSignDisputeProofV4` over hiding commitments `(V_i, B_i)`
//!   and uniformly blinded `F_{q^6}` evaluations; pairwise mismatches resolve against committed
//!   pairwise seeds so innocent peers are never collateral-blamed.
//! - **Full 256-bit `WireSlotAcceptPermit` (`TS-05`) & Pinned Peer Transport Keys (`TS-08`)**:
//!   Release permits sign the full 32-byte transcript `echo_digest` (`version = 4`), and replica
//!   AEAD handshakes verify `peer_endpoints` against locally pinned `ML-DSA-65` keys.

/// Maximum threshold `t` supported by the `GF(2^4)` bit-sliced active MPC core (`m_core = 2f + 1 <= 15`,
/// `f = (t - 1) / 2 <= 7`, `R2-TS-02` / `S02`). Committees with `t > 15` must be rejected at
/// registration / DKG rather than failing mid-signing.
pub const MAX_SIGNING_THRESHOLD: usize = 15;
/// Maximum honest-majority MPC fault budget `f` supported by the `GF(2^4)` core (`2f + 1 <= 15`).
pub const MAX_SIGNING_MPC_DEGREE: usize = 7;

mod attribution;
pub use attribution::*;
mod broadcast;
mod ceremony;
pub use ceremony::*;
mod circuits;
mod dispute;
mod field;
pub use field::*;
mod gates;
mod masks;
mod mesh;
pub use mesh::*;
mod opening;
mod preprocessing;

mod prss;
mod signing_intervals;
use prss::PrssStream;

/// Deterministically permutes `roster` using `session_id` (Fisher-Yates over SHA3-256) so the
/// active `2f + 1` core subset and `f + 1` dealers rotate across sessions instead of concentrating
/// privacy risk permanently on the lowest `NodeId`s (`R2-TS-05`).
pub fn rotate_mpc_roster_for_session(roster: &[NodeId], session_id: &[u8; 32]) -> Vec<NodeId> {
    let mut out = roster.to_vec();
    if out.len() <= 1 {
        return out;
    }
    let mut h = Sha3_256::new();
    h.update(b"RTA-MPC-CORE-ROTATION-V1|");
    h.update(session_id);
    h.update((out.len() as u32).to_be_bytes());
    for &id in &out {
        h.update(id.to_be_bytes());
    }
    let mut rng = ChaCha20Rng::from_seed(h.finalize().into());
    for i in (1..out.len()).rev() {
        let j = rng.random_range(0..=i);
        out.swap(i, j);
    }
    out
}

/// Cryptographic attribution result from a signing dispute (`S04`, `R2-TS-03`):
/// - `confirmed_culprits`: signers with cryptographically attributable misbehavior (invalid signed
///   attestation / verified `ZkSignDisputeProofV4` failure / committed pairwise-seed contradiction)
///   eligible for permanent quarantine and slashing.
/// - `unverified_participants`: signers whose dispute packet was absent or incomplete (e.g. due to
///   timeout, mixed replies, or transient local error), eligible ONLY for temporary exclusion.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DisputeAttribution {
    pub confirmed_culprits: Vec<NodeId>,
    pub unverified_participants: Vec<NodeId>,
}

use crate::dkg::{PqKeyTranscript, ReplicaState};
use crate::p2p_node::slot_nonce_manifest_digest;
use crate::ring::{
    compute_c_tilde, compute_mu, mat_vec_mul, mod_q, os_seeded_rng, poly_mul, sample_in_ball,
    vec_inf_norm, w1_decode, w1_encode, Poly, BETA, GAMMA1, GAMMA2, K, L, OMEGA, PK_BYTES, Q,
    SIG_BYTES, W1_BYTES,
};
use crate::shamir::{
    compute_pairwise_seed_commitment, derive_pair_slot_mask_from_seed, inv_mod_q,
    lagrange_coefficients, validate_signer_set, NodeId,
};
use crate::signer::{replica_create_single_slot_share, SingleSlotSigShare};
use crate::stash::{
    compute_slot_nonce_poseidon_commitment, PreSignatureBundlePublic, ReplicaNonceBundleShare,
    PRESIG_BUNDLE_SLOTS_V3,
};
use cbor2::Cbor;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use rta_zk::field_ext::{lagrange_weights_at, Fq6};
use rta_zk::{
    compute_sign_blind_commitment, compute_sign_v_commitment, decrypt_arbitrary_payload,
    encrypt_arbitrary_payload_deterministic, verify_zk_sign_dispute_v4, ZkSignDisputeStatementV4,
    ZkSignDisputeWitnessV4, ML_KEM_768_CT_BYTES, ML_KEM_768_DK_BYTES, ML_KEM_768_EK_BYTES, Q_MLDSA,
};
use rand::{Rng, RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

const PEER_KEM_HANDSHAKE_SIG_CTX: &[u8] = b"rta-p2p-peer-kem-hs-v3";
const PEER_SLOT_PERMIT_SIG_CTX: &[u8] = b"rta-p2p-slot-permit-v4";
const ZK_DISPUTE_ATTEST_SIG_CTX: &[u8] = b"rta-zk-dispute-attest-v4";
pub const SLOT_ACCEPT_PERMIT_VERSION_V4: u8 = 4;
const MAX_PEER_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const SHAMIR_SUBFIELD_PLANES: usize = 4;
const WORD_WIRE_BYTES: usize = SHAMIR_SUBFIELD_PLANES * 16; // 64 B per 128-lane GF(2^4) word
/// Default maximum 128-lane words (`3,072 * 64 B = 192 KiB < 256 KiB` transport packet limit) per round.
const DEFAULT_MAX_WORDS_PER_MPC_ROUND: usize = 3_072;
const MULTI_KING_MIN_WORDS: usize = 8_000;
const BGIN19_R0_WORDS: usize = 16;
const BGIN19_R0_QUOT_COEFFS: usize = BGIN19_R0_WORDS - 1; // 15
const BGIN19_FAN_IN_R1: usize = 8;
const BGIN19_COEFFS_R1: usize = 2 * BGIN19_FAN_IN_R1 - 1; // 15
const BGIN19_FAN_IN_LATE: usize = 64;
const BGIN19_MAX_DIRECT_SACRIFICE: usize = 3_200;

/// Mailbox routing inbound peer-to-peer ceremony TCP connections by `(session_id, sender_node_id)`.
pub type PeerStreamMailbox = Arc<(Mutex<BTreeMap<([u8; 32], NodeId), TcpStream>>, Condvar)>;

/// Public peer-to-peer MPC endpoint advertised by each isolated replica daemon.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PeerMpcEndpoint {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub peer_addr: String,
    #[cbor(key = 3)]
    pub auth_pk: ByteArray<PK_BYTES>,
    #[cbor(key = 4)]
    pub kem_ek: ByteBuf,
}

/// Replica-signed `ML-DSA-65` quorum permit authorizing release of the winning slot's `masked_z`.
///
/// Signs the full 32-byte `echo_digest` with explicit wire version `4` (`105` bytes total, `TS-05`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct WireSlotAcceptPermit {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub signer_id: NodeId,
    #[cbor(key = 3)]
    pub bundle_id: u64,
    #[cbor(key = 4)]
    pub slot_idx: u32,
    #[cbor(key = 5)]
    pub echo_digest: ByteArray<32>,
    #[cbor(key = 6)]
    pub signature: ByteBuf,
}

impl WireSlotAcceptPermit {
    pub fn signing_bytes(
        version: u8,
        session_id: &[u8; 32],
        signer_id: NodeId,
        bundle_id: u64,
        slot_idx: u32,
        echo_digest: &[u8; 32],
    ) -> [u8; 105] {
        let mut buf = [0u8; 105];
        buf[..24].copy_from_slice(b"RTA-P2P-SLOT-PERMIT-V4||");
        buf[24] = version;
        buf[25..57].copy_from_slice(session_id);
        buf[57..61].copy_from_slice(&signer_id.to_be_bytes());
        buf[61..69].copy_from_slice(&bundle_id.to_be_bytes());
        buf[69..73].copy_from_slice(&slot_idx.to_be_bytes());
        buf[73..105].copy_from_slice(echo_digest);
        buf
    }

    pub fn sign(
        session_id: &[u8; 32],
        signer_id: NodeId,
        bundle_id: u64,
        slot_idx: u32,
        echo_digest: [u8; 32],
        sk_bytes: &[u8; ml_dsa_65::SK_LEN],
    ) -> Result<Self, String> {
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(*sk_bytes)
            .map_err(|_| "INVALID_REPLICA_AUTH_SK".to_string())?;
        let msg = Self::signing_bytes(
            SLOT_ACCEPT_PERMIT_VERSION_V4,
            session_id,
            signer_id,
            bundle_id,
            slot_idx,
            &echo_digest,
        );
        let sig = sk
            .try_sign(&msg, PEER_SLOT_PERMIT_SIG_CTX)
            .map_err(|_| "SIGN_SLOT_PERMIT_FAILED".to_string())?;
        Ok(Self {
            version: SLOT_ACCEPT_PERMIT_VERSION_V4,
            signer_id,
            bundle_id,
            slot_idx,
            echo_digest: ByteArray::new(echo_digest),
            signature: ByteBuf::from(sig.to_vec()),
        })
    }

    pub fn verify(&self, session_id: &[u8; 32], pk_bytes: &[u8; PK_BYTES]) -> bool {
        if self.version != SLOT_ACCEPT_PERMIT_VERSION_V4 {
            return false;
        }
        let Ok(sig_arr) = <[u8; SIG_BYTES]>::try_from(self.signature.as_slice()) else {
            return false;
        };
        let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(*pk_bytes) else {
            return false;
        };
        let msg = Self::signing_bytes(
            self.version,
            session_id,
            self.signer_id,
            self.bundle_id,
            self.slot_idx,
            &self.echo_digest,
        );
        pk.verify(&msg, &sig_arr, PEER_SLOT_PERMIT_SIG_CTX)
    }
}

/// Signed zero-`z`-leakage dispute attestation emitted by each signer when `!env_ok` triggers
/// (`TS-02`, `TS-06`). Contains **zero** `masked_z`, `v_pub`, or `z` polynomial coefficients.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct WireZeroKnowledgeDisputeAttestation {
    #[cbor(key = 1)]
    pub signer_id: NodeId,
    #[cbor(key = 2)]
    pub key_slot_tag: u8,
    #[cbor(key = 3)]
    pub epoch: u64,
    #[cbor(key = 4)]
    pub bundle_id: u64,
    #[cbor(key = 5)]
    pub slot_idx: u32,
    #[cbor(key = 6)]
    pub signer_set: Vec<NodeId>,
    #[cbor(key = 7)]
    pub tbs_sha3: ByteArray<32>,
    #[cbor(key = 8)]
    pub ctx_sha3: ByteArray<32>,
    #[cbor(key = 9)]
    pub w1_digest: ByteArray<32>,
    #[cbor(key = 10)]
    pub nonce_manifest_digest: ByteArray<32>,
    #[cbor(key = 11)]
    pub alpha_d: [u64; 6],
    #[cbor(key = 12)]
    pub gamma_d: [u64; 6],
    #[cbor(key = 13)]
    pub rho_d: [u64; 6],
    #[cbor(key = 14)]
    pub v_commitment: ByteArray<32>,
    #[cbor(key = 15)]
    pub blind_commitment: ByteArray<32>,
    /// `e_{m, signer_id, peer} = E_{alpha_d, gamma_d}(m_{signer_id, peer}) in F_{q^6}`.
    #[cbor(key = 16)]
    pub pairwise_mask_evals: BTreeMap<NodeId, [u64; 6]>,
    /// Reconstructed uniformly-blinded scalar `\tilde{e}_j in F_{q^6}` for each `j in signer_set`.
    #[cbor(key = 17)]
    pub blinded_evals: BTreeMap<NodeId, [u64; 6]>,
    #[cbor(key = 18)]
    pub signature: ByteBuf,
}

impl WireZeroKnowledgeDisputeAttestation {
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"RTA-ZK-DISPUTE-ATTEST-V4|");
        h.update(self.signer_id.to_be_bytes());
        h.update([self.key_slot_tag]);
        h.update(self.epoch.to_be_bytes());
        h.update(self.bundle_id.to_be_bytes());
        h.update(self.slot_idx.to_be_bytes());
        h.update((self.signer_set.len() as u32).to_be_bytes());
        for &id in &self.signer_set {
            h.update(id.to_be_bytes());
        }
        h.update(&*self.tbs_sha3);
        h.update(&*self.ctx_sha3);
        h.update(&*self.w1_digest);
        h.update(&*self.nonce_manifest_digest);
        for &x in self
            .alpha_d
            .iter()
            .chain(self.gamma_d.iter())
            .chain(self.rho_d.iter())
        {
            h.update(x.to_le_bytes());
        }
        h.update(&*self.v_commitment);
        h.update(&*self.blind_commitment);
        h.update((self.pairwise_mask_evals.len() as u32).to_be_bytes());
        for (&peer, ev) in &self.pairwise_mask_evals {
            h.update(peer.to_be_bytes());
            for &x in ev {
                h.update(x.to_le_bytes());
            }
        }
        h.update((self.blinded_evals.len() as u32).to_be_bytes());
        for (&target, ev) in &self.blinded_evals {
            h.update(target.to_be_bytes());
            for &x in ev {
                h.update(x.to_le_bytes());
            }
        }
        h.finalize().into()
    }

    pub fn sign_in_place(&mut self, sk_bytes: &[u8; ml_dsa_65::SK_LEN]) -> Result<(), String> {
        self.sign_with_rng(sk_bytes, &mut rand::rngs::SysRng)
    }

    fn sign_with_rng(
        &mut self,
        sk_bytes: &[u8; ml_dsa_65::SK_LEN],
        rng: &mut impl rand::TryCryptoRng,
    ) -> Result<(), String> {
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(*sk_bytes)
            .map_err(|_| "INVALID_DISPUTE_ATTEST_AUTH_SK".to_string())?;
        let digest = self.signing_digest();
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.try_fill_bytes(&mut *seed)
            .map_err(|_| "SIGN_DISPUTE_ATTEST_FAILED".to_string())?;
        let sig = sk
            .try_sign_with_seed(&seed, &digest, ZK_DISPUTE_ATTEST_SIG_CTX)
            .map_err(|_| "SIGN_DISPUTE_ATTEST_FAILED".to_string())?;
        self.signature = ByteBuf::from(sig.to_vec());
        Ok(())
    }

    pub fn verify_signature(&self, pk_bytes: &[u8; PK_BYTES]) -> bool {
        let Ok(sig_arr) = <[u8; SIG_BYTES]>::try_from(self.signature.as_slice()) else {
            return false;
        };
        let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(*pk_bytes) else {
            return false;
        };
        pk.verify(&self.signing_digest(), &sig_arr, ZK_DISPUTE_ATTEST_SIG_CTX)
    }
}

/// Zero-`z`-leakage dispute packet returned when `!env_ok` detects share tampering on `disputed_slot`
/// (`TS-02`, `TS-06`).
///
/// Carries **no** `masked_z`, **no** `v_pub`, and **no** `WirePairwiseMaskOpening`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct WireReplicaSlotDisputePacket {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub bundle_id: u64,
    #[cbor(key = 3)]
    pub disputed_slot: u32,
    #[cbor(key = 4)]
    pub attestation: WireZeroKnowledgeDisputeAttestation,
    #[cbor(key = 5)]
    pub zk_sign_dispute_proof: ByteBuf,
    /// Populated ONLY for a specific peer `b` whose `e_{m, a, b} + e_{m, b, a} != 0`, allowing
    /// deterministic verification against `compute_pairwise_seed_commitment` so only the lying
    /// peer is blamed (`TS-06`).
    #[cbor(key = 6)]
    pub revealed_broken_pair_seeds: BTreeMap<NodeId, ByteArray<32>>,
}

/// Outcome returned by a replica after executing `run_replica_peer_online_sign`.
pub enum ReplicaOnlineSignOutcome {
    Winner {
        winning_slot: usize,
        rejected_slots_zeroized: usize,
        masked_z: [Poly; L],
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

// ============================================================================
// 128-Way Bit-Sliced Degree-`f` `GF(2^8)` Shamir Wires & Pre-Open `BGIN19` `dZK`
// ============================================================================

#[inline(always)]
fn tail_mask(bit_len: usize) -> u128 {
    let rem = bit_len & 127;
    if rem == 0 {
        u128::MAX
    } else {
        (1u128 << rem) - 1
    }
}

/// 128-way bit-sliced vector of `bit_len` Boolean wires shared as degree-`f` Shamir polynomials
/// over `GF(2^4) ⊂ GF(2^128)` across all `m_core = 2f + 1` core parties (`TS-01`).
///
/// Each element of `planes` is `[u128; 4]` (`4` bit-planes = `64 B` for `128` parallel `GF(2^4)` shares).
/// Zeroized on drop.
#[derive(Clone, Debug, Default)]
pub struct PackedShareBits {
    pub planes: Vec<[u128; SHAMIR_SUBFIELD_PLANES]>,
    pub bit_len: usize,
}

impl Drop for PackedShareBits {
    fn drop(&mut self) {
        self.planes.zeroize();
    }
}

impl PackedShareBits {
    #[inline]
    pub fn zeros(bit_len: usize, is_core: bool) -> Self {
        let word_len = if is_core { bit_len.div_ceil(128) } else { 0 };
        Self {
            planes: vec![[0u128; SHAMIR_SUBFIELD_PLANES]; word_len],
            bit_len,
        }
    }

    #[inline]
    pub fn mask_tail(&mut self) {
        if self.bit_len > 0 && !self.planes.is_empty() {
            let m = tail_mask(self.bit_len);
            if let Some(last) = self.planes.last_mut() {
                for p in last.iter_mut() {
                    *p &= m;
                }
            }
        }
    }

    /// Packs local unshared Boolean bits into plane `0` (`GF(2) ⊂ GF(2^4)`) prior to dealing.
    #[inline]
    pub fn from_local_bits<F>(bit_len: usize, active: bool, mut getter: F) -> Self
    where
        F: FnMut(usize) -> bool,
    {
        if !active || bit_len == 0 {
            return Self {
                planes: Vec::new(),
                bit_len,
            };
        }
        let wlen = bit_len.div_ceil(128);
        let mut planes = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; wlen];
        for i in 0..bit_len {
            if getter(i) {
                planes[i >> 7][0] |= 1u128 << (i & 127);
            }
        }
        Self { planes, bit_len }
    }

    #[inline]
    pub fn get_local_bit(&self, idx: usize) -> u8 {
        if self.planes.is_empty() {
            0
        } else {
            ((self.planes[idx >> 7][0] >> (idx & 127)) & 1) as u8
        }
    }

    pub fn slice(&self, start: usize, len: usize) -> Self {
        assert!(start + len <= self.bit_len);
        if len == 0 || self.planes.is_empty() {
            return Self {
                planes: Vec::new(),
                bit_len: len,
            };
        }
        let out_words = len.div_ceil(128);
        let word_off = start >> 7;
        let bit_off = start & 127;
        let mut planes = Vec::with_capacity(out_words);
        if bit_off == 0 {
            planes.extend_from_slice(&self.planes[word_off..word_off + out_words]);
        } else {
            for w in 0..out_words {
                let mut dst = [0u128; SHAMIR_SUBFIELD_PLANES];
                let lo_src = &self.planes[word_off + w];
                let hi_src = self.planes.get(word_off + w + 1);
                for j in 0..SHAMIR_SUBFIELD_PLANES {
                    let lo = lo_src[j] >> bit_off;
                    let hi = hi_src.map_or(0, |h| h[j] << (128 - bit_off));
                    dst[j] = lo | hi;
                }
                planes.push(dst);
            }
        }
        let mut out = Self {
            planes,
            bit_len: len,
        };
        out.mask_tail();
        out
    }

    pub fn concat(parts: &[&Self], is_core: bool) -> Self {
        let total_bits: usize = parts.iter().map(|p| p.bit_len).sum();
        if !is_core || total_bits == 0 {
            return Self {
                planes: Vec::new(),
                bit_len: total_bits,
            };
        }
        let mut planes = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; total_bits.div_ceil(128)];
        let mut cursor = 0usize;
        for part in parts {
            if part.bit_len == 0 {
                continue;
            }
            let dst_word = cursor >> 7;
            let dst_shift = cursor & 127;
            let p_words = part.bit_len.div_ceil(128);
            if dst_shift == 0 {
                for w in 0..p_words {
                    for j in 0..SHAMIR_SUBFIELD_PLANES {
                        planes[dst_word + w][j] |= part.planes[w][j];
                    }
                }
            } else {
                for w in 0..p_words {
                    for j in 0..SHAMIR_SUBFIELD_PLANES {
                        let v = part.planes[w][j];
                        planes[dst_word + w][j] |= v << dst_shift;
                        if dst_word + w + 1 < planes.len() {
                            planes[dst_word + w + 1][j] |= v >> (128 - dst_shift);
                        }
                    }
                }
            }
            cursor += part.bit_len;
        }
        let mut out = Self {
            planes,
            bit_len: total_bits,
        };
        out.mask_tail();
        out
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.planes.len() * WORD_WIRE_BYTES);
        extend_le_bytes_from_planes(&mut out, &self.planes);
        out
    }

    fn from_bytes(bytes: &[u8], bit_len: usize) -> Result<Self, String> {
        let words = bit_len.div_ceil(128);
        if bytes.len() != words * WORD_WIRE_BYTES {
            return Err("INVALID_PACKED_GF16_SHARE_BYTE_LEN".into());
        }
        let planes = planes_vec_from_le_bytes(bytes);
        let mut out = Self { planes, bit_len };
        out.mask_tail();
        Ok(out)
    }
}

#[inline]
fn extend_le_bytes_from_planes(dst: &mut Vec<u8>, planes: &[[u128; SHAMIR_SUBFIELD_PLANES]]) {
    #[cfg(target_endian = "little")]
    {
        let byte_slice = unsafe {
            core::slice::from_raw_parts(
                planes.as_ptr() as *const u8,
                planes.len() * WORD_WIRE_BYTES,
            )
        };
        dst.extend_from_slice(byte_slice);
    }
    #[cfg(not(target_endian = "little"))]
    {
        dst.reserve(planes.len() * WORD_WIRE_BYTES);
        for pl in planes {
            for &w in pl {
                dst.extend_from_slice(&w.to_le_bytes());
            }
        }
    }
}

#[inline]
fn planes_vec_from_le_bytes(bytes: &[u8]) -> Vec<[u128; SHAMIR_SUBFIELD_PLANES]> {
    debug_assert_eq!(bytes.len() % WORD_WIRE_BYTES, 0);
    let words = bytes.len() / WORD_WIRE_BYTES;
    #[cfg(target_endian = "little")]
    {
        let mut out = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; words];
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                out.as_mut_ptr() as *mut u8,
                bytes.len(),
            );
        }
        out
    }
    #[cfg(not(target_endian = "little"))]
    {
        let mut out = Vec::with_capacity(words);
        for chunk in bytes.chunks_exact(WORD_WIRE_BYTES) {
            let mut pl = [0u128; SHAMIR_SUBFIELD_PLANES];
            for j in 0..SHAMIR_SUBFIELD_PLANES {
                pl[j] = u128::from_le_bytes(chunk[j * 16..(j + 1) * 16].try_into().unwrap());
            }
            out.push(pl);
        }
        out
    }
}

fn enumerate_k_subsets(n: usize, k: usize) -> Vec<u32> {
    let mut out = Vec::new();
    for mask in 0u32..(1u32 << n) {
        if (mask.count_ones() as usize) == k {
            out.push(mask);
        }
    }
    out
}

/// Seed-expanded pseudorandom `DN07` subset over `GF(2^128)` (used exclusively for
/// sublinear `BGIN19` `dZK` degree reductions and Beaver sacrifice).
struct LocalDn07Gf128Subset {
    psi_f_gf128: u128,
    psi_2f_extra_gf128: Vec<u128>,
    rng_gf128: PrssStream,
}

#[derive(Clone)]
struct RecordedMulWordBatch {
    lhs: PackedShareBits,
    rhs: PackedShareBits,
    out: PackedShareBits,
    is_squaring: bool,
}

/// Round-by-round transport abstraction for [`MaliciousBitslicedMpcEngine`].
///
/// Implemented automatically for every synchronous `FnMut(u8, BTreeMap<NodeId, Vec<u8>>) -> ...`
/// closure (resolving immediately with zero suspension overhead) as well as for pure Sans-I/O
/// stackless coroutine drivers (`rta_mpc::protocol_core`) that suspend at each round boundary
/// until inbound peer frames arrive via `SansIoParty::step`.
pub trait BitslicedMpcExchange {
    fn exchange_round(
        &mut self,
        phase: u8,
        outbound: BTreeMap<NodeId, Vec<u8>>,
    ) -> impl core::future::Future<Output = Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String>>;

    /// Refreshes the engine's private RNG after a round completes so step-driven transports
    /// propagate inbound per-step entropy into subsequent MPC randomness draws.
    #[inline]
    fn refresh_rng(&mut self, _rng: &mut ChaCha20Rng) {}
}

impl<F> BitslicedMpcExchange for F
where
    F: FnMut(u8, BTreeMap<NodeId, Vec<u8>>) -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String>,
{
    #[inline]
    fn exchange_round(
        &mut self,
        phase: u8,
        outbound: BTreeMap<NodeId, Vec<u8>>,
    ) -> impl core::future::Future<Output = Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String>>
    {
        core::future::ready((self)(phase, outbound))
    }
}

/// Evaluates a non-suspending stackless MPC future synchronously in place using
/// [`core::task::Waker::noop`] (zero threads, zero heap allocation, zero runtime dependencies).
#[inline]
pub fn poll_ready_mpc_future<F: core::future::Future>(fut: F) -> F::Output {
    let mut pinned = core::pin::pin!(fut);
    let waker = core::task::Waker::noop();
    let mut cx = core::task::Context::from_waker(waker);
    match pinned.as_mut().poll(&mut cx) {
        core::task::Poll::Ready(out) => out,
        core::task::Poll::Pending => {
            unreachable!("synchronous MPC exchange closure never returns Poll::Pending")
        }
    }
}

/// Unified Honest-Majority Malicious-Secure 128-Way Bit-Sliced MPC Engine (`TS-01`, `TS-03`, `X-01`).
pub struct MaliciousBitslicedMpcEngine<'a, FExchange> {
    pub my_id: NodeId,
    pub my_idx: usize,
    pub roster: std::borrow::Cow<'a, [NodeId]>,
    pub f: usize,
    pub m_core: usize,
    pub num_dealers: usize,
    pub fq_ctx: FqShamirContext,
    pub rng: ChaCha20Rng,
    max_words_per_round: usize,
    core_xs_gf16: Vec<u8>,
    core_xs_gf128: Vec<u128>,
    rec_f_gf16: Vec<u8>,
    check_f_gf16: Vec<(usize, Vec<u8>)>,
    rec_2f_gf16: Vec<u8>,
    vandermonde_gf16: Vec<Vec<u8>>,
    rec_f_gf128: Vec<u128>,
    check_f_gf128: Vec<(usize, Vec<u128>)>,
    rec_2f_gf128: Vec<u128>,
    prss_subsets_gf128: Vec<LocalDn07Gf128Subset>,
    prss_commit_echo: [u8; 32],
    dzk_coin0_seed: Option<[u8; 32]>,
    dzk_coin0_revealed: Option<Vec<[u8; 32]>>,
    dzk_coin0_coms: Vec<[u8; 32]>,
    dn07_gf16_r_f: Vec<[u128; SHAMIR_SUBFIELD_PLANES]>,
    dn07_gf16_r_2f: Vec<[u128; SHAMIR_SUBFIELD_PLANES]>,
    dn07_gf16_cursor: usize,
    dn07_gf16_avail: usize,
    extra_base_sharings: Vec<PackedShareBits>,
    cached_sw_h_pairs: Option<(usize, PackedShareBits)>,
    mul_tape: Vec<RecordedMulWordBatch>,
    phase_seq: u8,
    /// Test-only fault-injection mask applied consistently to the party's next gate output (`TS-01`).
    pub test_corrupt_gate_mask: Option<u128>,
    pub exchange_fn: FExchange,
}

impl<'a, FExchange> MaliciousBitslicedMpcEngine<'a, FExchange> {
    /// Returns `true` iff this participant is one of the `2f + 1` active Shamir core parties.
    #[inline]
    pub fn is_core(&self) -> bool {
        self.my_idx < self.m_core
    }

    #[inline]
    fn next_phase(&mut self) -> u8 {
        let p = self.phase_seq;
        self.phase_seq = self.phase_seq.wrapping_add(1);
        p
    }

    #[inline]
    fn max_bcast_bytes(&self) -> usize {
        self.max_words_per_round
            .saturating_mul(WORD_WIRE_BYTES)
            .clamp(192 * 1024, 8 * 1024 * 1024)
    }

    fn construct_uninitialized(
        my_id: NodeId,
        roster: std::borrow::Cow<'a, [NodeId]>,
        mpc_degree: usize,
        max_words_per_round: usize,
        rng: ChaCha20Rng,
        exchange_fn: FExchange,
    ) -> Result<Self, String> {
        let m = roster.len();
        let f = mpc_degree.max(1);
        let m_core = 2 * f + 1;
        if m < m_core {
            return Err("MALICIOUS_BITSLICED_MPC_REQUIRES_2F_PLUS_1".into());
        }
        if m_core > 15 {
            return Err("MPC_CORE_EXCEEDS_GF16_EVALUATION_POINTS_15".into());
        }
        let my_idx = roster
            .iter()
            .position(|&id| id == my_id)
            .ok_or_else(|| "PARTICIPANT_NOT_IN_MPC_ROSTER".to_string())?;
        // Always include at least `f + 1` independent dealers (`R2-TS-02` / `S02`): never truncate
        // below `f + 1` (which at `f = 7, t = 15` would allow `f` corrupt parties to control `y`).
        let num_dealers = f + 1;
        let fq_ctx = FqShamirContext::new(&roster, f)?;

        let core_xs_gf16: Vec<u8> = (0..m_core).map(|p| (p + 1) as u8).collect();
        let core_xs_gf128: Vec<u128> = core_xs_gf16
            .iter()
            .map(|&x| phi_gf16_to_gf128(x))
            .collect();

        let rec_f_gf16 = gf16_lagrange_weights_at(&core_xs_gf16[..=f], 0);
        let mut check_f_gf16 = Vec::with_capacity(f);
        for k in (f + 1)..m_core {
            check_f_gf16.push((
                k,
                gf16_lagrange_weights_at(&core_xs_gf16[..=f], core_xs_gf16[k]),
            ));
        }
        let rec_2f_gf16 = gf16_lagrange_weights_at(&core_xs_gf16, 0);

        let batch_out = f + 1;
        let mut vandermonde_gf16 = vec![vec![0u8; m_core]; batch_out];
        for c in 0..batch_out {
            for d in 0..m_core {
                vandermonde_gf16[c][d] = gf16_pow(core_xs_gf16[d], c);
            }
        }

        let rec_f_gf128 = gf128_lagrange_weights_at(&core_xs_gf128[..=f], 0);
        let mut check_f_gf128 = Vec::with_capacity(f);
        for k in (f + 1)..m_core {
            check_f_gf128.push((
                k,
                gf128_lagrange_weights_at(&core_xs_gf128[..=f], core_xs_gf128[k]),
            ));
        }
        let rec_2f_gf128 = gf128_lagrange_weights_at(&core_xs_gf128, 0);

        Ok(Self {
            my_id,
            my_idx,
            roster,
            f,
            m_core,
            num_dealers,
            fq_ctx,
            rng,
            max_words_per_round: max_words_per_round.max(64),
            core_xs_gf16,
            core_xs_gf128,
            rec_f_gf16,
            check_f_gf16,
            rec_2f_gf16,
            vandermonde_gf16,
            rec_f_gf128,
            check_f_gf128,
            rec_2f_gf128,
            prss_subsets_gf128: Vec::new(),
            prss_commit_echo: [0u8; 32],
            dzk_coin0_seed: None,
            dzk_coin0_revealed: None,
            dzk_coin0_coms: Vec::new(),
            dn07_gf16_r_f: Vec::new(),
            dn07_gf16_r_2f: Vec::new(),
            dn07_gf16_cursor: 0,
            dn07_gf16_avail: 0,
            extra_base_sharings: Vec::new(),
            mul_tape: Vec::new(),
            phase_seq: 0x40,
            test_corrupt_gate_mask: None,
            cached_sw_h_pairs: None,
            exchange_fn,
        })
    }
}

impl<'a, FExchange: BitslicedMpcExchange> MaliciousBitslicedMpcEngine<'a, FExchange> {
    #[inline]
    pub async fn exchange_round_async(
        &mut self,
        phase: u8,
        outbound: BTreeMap<NodeId, Vec<u8>>,
    ) -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String> {
        let inbound = self.exchange_fn.exchange_round(phase, outbound).await?;
        self.exchange_fn.refresh_rng(&mut self.rng);
        Ok(inbound)
    }

    pub async fn bootstrap_async_with_rng(
        my_id: NodeId,
        roster: std::borrow::Cow<'a, [NodeId]>,
        mpc_degree: usize,
        initial_gates: usize,
        max_words_per_round: usize,
        rng: ChaCha20Rng,
        exchange_fn: FExchange,
    ) -> Result<Self, String> {
        let mut engine = Self::construct_uninitialized(
            my_id,
            roster,
            mpc_degree,
            max_words_per_round,
            rng,
            exchange_fn,
        )?;
        if initial_gates > 0 {
            let prss_out = engine.prepare_committed_dn07_gf128_prss_outbound();
            let prss_in = engine
                .refill_dn07_gf16_pool_with_piggyback_async(
                    initial_gates.div_ceil(128),
                    Some(prss_out),
                )
                .await?
                .expect("piggyback inbound present");
            engine.finalize_committed_dn07_gf128_prss_inbound(&prss_in)?;
        } else {
            engine.init_committed_dn07_gf128_prss_seeds_async().await?;
        }
        Ok(engine)
    }
}

impl<'a, FExchange> MaliciousBitslicedMpcEngine<'a, FExchange>
where
    FExchange:
        FnMut(u8, BTreeMap<NodeId, Vec<u8>>) -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String>,
{
    pub fn bootstrap(
        my_id: NodeId,
        roster: &'a [NodeId],
        mpc_degree: usize,
        initial_gates: usize,
        exchange_fn: FExchange,
    ) -> Result<Self, String> {
        Self::bootstrap_with_max_words(
            my_id,
            roster,
            mpc_degree,
            initial_gates,
            DEFAULT_MAX_WORDS_PER_MPC_ROUND,
            exchange_fn,
        )
    }

    pub fn bootstrap_with_max_words(
        my_id: NodeId,
        roster: &'a [NodeId],
        mpc_degree: usize,
        initial_gates: usize,
        max_words_per_round: usize,
        exchange_fn: FExchange,
    ) -> Result<Self, String> {
        poll_ready_mpc_future(Self::bootstrap_async_with_rng(
            my_id,
            std::borrow::Cow::Borrowed(roster),
            mpc_degree,
            initial_gates,
            max_words_per_round,
            os_seeded_rng(),
            exchange_fn,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkg::run_distributed_keygen;
    use fips204::traits::KeyGen;
    use std::sync::mpsc;

    // A fast sender can enter the next phase before a slower sender finishes this one.
    // Keep a FIFO per directed link and give the sender sole ownership of its endpoint
    // so that exiting a worker also wakes peers waiting for it.
    #[derive(Default)]
    struct TestPeer {
        tx: BTreeMap<NodeId, mpsc::Sender<(u8, Vec<u8>)>>,
        rx: BTreeMap<NodeId, mpsc::Receiver<(u8, Vec<u8>)>>,
    }

    fn in_memory_peers(roster: &[NodeId]) -> BTreeMap<NodeId, TestPeer> {
        let mut peers = BTreeMap::<NodeId, TestPeer>::new();
        for &from in roster {
            for &to in roster {
                let (tx, rx) = mpsc::channel();
                peers.entry(from).or_default().tx.insert(to, tx);
                peers.entry(to).or_default().rx.insert(from, rx);
            }
        }
        peers
    }

    impl TestPeer {
        fn exchange(
            &self,
            phase: u8,
            out: BTreeMap<NodeId, Vec<u8>>,
        ) -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String> {
            for (to, bytes) in out {
                self.tx[&to]
                    .send((phase, bytes))
                    .map_err(|e| format!("phase {phase:#x} send to {to}: {e}"))?;
            }
            let mut rows = BTreeMap::new();
            for (&from, rx) in &self.rx {
                let (got, bytes) = rx
                    .recv_timeout(Duration::from_secs(30))
                    .map_err(|e| format!("phase {phase:#x} receive from {from}: {e}"))?;
                if got != phase {
                    return Err(format!(
                        "PHASE_DESYNC from {from}: expected {phase:#x}, got {got:#x}"
                    ));
                }
                rows.insert(from, Zeroizing::new(bytes));
            }
            Ok(rows)
        }
    }

    #[test]
    fn in_memory_exchange_keeps_early_echo_for_next_phase() {
        let roster = [1, 2, 3];
        let peers = in_memory_peers(&roster);
        // Force 2's echo to arrive before 3's broadcast, independent of thread scheduling.
        for from in [2, 3] {
            for phase in [0x41, 0x42] {
                peers[&from].tx[&1]
                    .send((phase, vec![from as u8, phase]))
                    .unwrap();
            }
        }
        for phase in [0x41, 0x42] {
            let out = roster.map(|to| (to, vec![1, phase])).into();
            let rows = peers[&1].exchange(phase, out).unwrap();
            for from in roster {
                assert_eq!(rows[&from].as_slice(), &[from as u8, phase]);
            }
        }
    }

    #[test]
    fn in_memory_exchange_rejects_skipped_phase_and_disconnects_on_exit() {
        let mut peers = in_memory_peers(&[1, 2, 3]);
        peers[&2].tx[&1].send((0x42, vec![])).unwrap();
        let out = [1, 2, 3].map(|to| (to, vec![])).into();
        let err = peers[&1].exchange(0x41, out).unwrap_err();
        assert!(err.contains("PHASE_DESYNC from 2"), "{err}");
        peers.remove(&2);
        assert_eq!(
            peers[&3].rx[&2].try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        );
    }

    fn run_in_memory_3_party_circuit<F>(
        corrupt_party0_gate: bool,
        circuit_fn: F,
    ) -> Result<Vec<Vec<u8>>, String>
    where
        F: FnMut(&mut MaliciousBitslicedMpcEngine<'_, Box<dyn FnMut(u8, BTreeMap<NodeId, Vec<u8>>) -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String> + '_>>) -> Result<Vec<u8>, String>
            + Send
            + Clone,
    {
        let roster = [1u32, 2, 3];
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for (my_id, peer) in in_memory_peers(&roster) {
                let mut f_cl = circuit_fn.clone();
                handles.push(s.spawn(move || -> Result<Vec<u8>, String> {
                    let ex: Box<
                        dyn FnMut(
                                u8,
                                BTreeMap<NodeId, Vec<u8>>,
                            )
                                -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String>
                            + '_,
                    > = Box::new(|phase, out| peer.exchange(phase, out));
                    let mut eng =
                        MaliciousBitslicedMpcEngine::bootstrap(my_id, &roster, 1, 0, ex)?;
                    if corrupt_party0_gate && my_id == 1 {
                        eng.test_corrupt_gate_mask = Some(1);
                    }
                    f_cl(&mut eng)
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Result<Vec<_>, _>>()
        })
    }

    #[test]
    fn signing_intervals_match_reference_and_strict_edges() {
        let mut cases = Vec::new();
        let q = Q as u32;
        for bit in 0..23 {
            let edge = 1 << bit;
            for x in [edge - 1, edge, edge + 1] {
                cases.push((x, 0, edge));
            }
        }
        for h in 0..16 {
            let center = h * 2 * GAMMA2;
            for radius in [GAMMA2 - BETA, GAMMA1 - BETA] {
                let shift = mod_q(i64::from(radius - 1 - center)) as u32;
                for side in [-radius, -radius + 1, radius - 1, radius] {
                    cases.push((
                        mod_q(i64::from(center + side)) as u32,
                        shift,
                        (2 * radius - 1) as u32,
                    ));
                }
            }
        }
        for i in 0..512u32 {
            cases.push(((i * 16351) % q, i * 7, 512 - i));
        }
        cases.extend([
            (0, 0, 0),
            (0, 0, q),
            (q - 1, 1, 1),
            (q - 1, q - 1, q),
            (1, 1, 0),
        ]);
        let n = cases.len();
        let expected: Vec<u8> = cases
            .iter()
            .map(|&(x, d, b)| u8::from((x + d) % q < b))
            .collect();
        let outputs = run_in_memory_3_party_circuit(false, |eng| {
            let input: Vec<_> = (0..24)
                .map(|j| PackedShareBits::from_local_bits(n, true, |i| cases[i].0 >> j & 1 != 0))
                .collect();
            let dealt = eng.deal_core_bit_planes(
                (eng.my_idx < eng.num_dealers).then_some(input.as_slice()),
                24,
                n,
            )?;
            let d: Vec<_> = cases.iter().map(|c| c.1).collect();
            let b: Vec<_> = cases.iter().map(|c| c.2).collect();
            let old = eng.secret_shared_modular_interval_lt(&dealt[0], &d, &b)?;
            let new = eng.signing_interval_lt(&dealt[0], &d, &b)?;
            let both = PackedShareBits::concat(&[&old, &new], eng.is_core());
            eng.authenticate_and_open_bits_with_spdz_mac([76; 32], 1, &both, false)
        })
        .unwrap();
        for bits in outputs {
            assert_eq!(bits[..n], expected);
            assert_eq!(bits[n..], expected);
        }
    }

    #[test]
    fn signing_reductions_preserve_envelope_norm_and_hint_limit() {
        let outputs = run_in_memory_3_party_circuit(false, |eng| {
            let mut trees = Vec::new();
            let mut slots = Vec::new();
            for (s, weight) in [0, 55, 56, K * 256].into_iter().enumerate() {
                trees.push(PackedShareBits::from_local_bits(K * 256, true, |i| {
                    s != 1 || i != 1535
                }));
                trees.push(PackedShareBits::from_local_bits((K + L) * 256, true, |i| {
                    s != 2 || i != 2815
                }));
                slots.push(PackedShareBits::from_local_bits(K * 256, true, |i| {
                    i < weight
                }));
            }
            let (t, h) = eng.signing_reductions(trees, &slots, OMEGA as u32)?;
            let results = PackedShareBits::concat(&[&t, &h], eng.is_core());
            eng.authenticate_and_open_bits_with_spdz_mac([77; 32], 2, &results, false)
        })
        .unwrap();
        for bits in outputs {
            assert_eq!(bits, [1, 1, 0, 1, 1, 0, 1, 1, 1, 1, 0, 0]);
        }
    }

    #[test]
    fn signing_intervals_for_batch_matches_reference_on_shared_v_and_z() {
        let q = Q as u32;
        let mut z_cases = Vec::new();
        let mut v_cases = Vec::new();
        // Cover all 64 pairs of 3-bit digits across every 3-bit position plus wrap/edge cases.
        for a in 0..8u32 {
            for b in 0..8u32 {
                let shift = ((a * 3) % 7) * 3;
                let x = (a << shift) % q;
                let bound = ((b << shift) + 1).min(q);
                v_cases.push((x, (0, bound), (q - 1, bound), (bound.min(q - 1), q - bound)));
                z_cases.push((x, (a * 131) % q, bound));
            }
        }
        for h in 0..16i32 {
            let center = h * 2 * GAMMA2;
            let env_w = (3 * 2 * GAMMA2) as u32;
            let r0_rad = GAMMA2 - BETA;
            let r0_sh = mod_q(i64::from(r0_rad - 1 - center)) as u32;
            let r0_lim = (2 * r0_rad - 1) as u32;
            let env_sh = mod_q(i64::from(3 * GAMMA2 - 1 - center)) as u32;
            let hint_sh = mod_q(i64::from(GAMMA2 - 1 - center)) as u32;
            let hint_lim = (2 * GAMMA2) as u32;
            for side in [-r0_rad, -r0_rad + 1, 0, r0_rad - 1, r0_rad, GAMMA2, -GAMMA2] {
                let x = mod_q(i64::from(center + side)) as u32;
                v_cases.push((x, (env_sh, env_w), (r0_sh, r0_lim), (hint_sh, hint_lim)));
                z_cases.push((x, (GAMMA1 - BETA - 1) as u32, (2 * (GAMMA1 - BETA) - 1) as u32));
            }
        }
        v_cases.extend([
            (0, (0, 0), (0, q), (q - 1, 1)),
            (q - 1, (1, 1), (q - 1, q), (1, 0)),
        ]);
        z_cases.extend([(0, 0, 0), (0, 0, q), (q - 1, 1, 1), (1, 1, 0)]);

        let nz = z_cases.len();
        let nv = v_cases.len();
        let exp_z: Vec<u8> = z_cases.iter().map(|&(x, d, b)| u8::from((x + d) % q < b)).collect();
        let exp_env: Vec<u8> = v_cases.iter().map(|&(x, (d, b), _, _)| u8::from((x + d) % q < b)).collect();
        let exp_r0: Vec<u8> = v_cases.iter().map(|&(x, _, (d, b), _)| u8::from((x + d) % q < b)).collect();
        let exp_hint: Vec<u8> = v_cases.iter().map(|&(x, _, _, (d, b))| u8::from((x + d) % q < b)).collect();

        let outputs = run_in_memory_3_party_circuit(false, |eng| {
            let z_in: Vec<_> = (0..23)
                .map(|j| PackedShareBits::from_local_bits(nz, true, |i| (z_cases[i].0 >> j) & 1 != 0))
                .collect();
            let v_in: Vec<_> = (0..23)
                .map(|j| PackedShareBits::from_local_bits(nv, true, |i| (v_cases[i].0 >> j) & 1 != 0))
                .collect();
            let z_dealt = eng.deal_core_bit_planes((eng.my_idx < eng.num_dealers).then_some(z_in.as_slice()), 23, nz)?;
            let v_dealt = eng.deal_core_bit_planes((eng.my_idx < eng.num_dealers).then_some(v_in.as_slice()), 23, nv)?;
            let zd: Vec<_> = z_cases.iter().map(|c| c.1).collect();
            let zb: Vec<_> = z_cases.iter().map(|c| c.2).collect();
            let ed: Vec<_> = v_cases.iter().map(|c| c.1 .0).collect();
            let eb: Vec<_> = v_cases.iter().map(|c| c.1 .1).collect();
            let rd: Vec<_> = v_cases.iter().map(|c| c.2 .0).collect();
            let rb: Vec<_> = v_cases.iter().map(|c| c.2 .1).collect();
            let hd: Vec<_> = v_cases.iter().map(|c| c.3 .0).collect();
            let hb: Vec<_> = v_cases.iter().map(|c| c.3 .1).collect();
            let (z_lt, env_lt, r0_lt, hint_lt) = eng.signing_intervals_for_batch(
                &z_dealt[0], &zd, &zb, &v_dealt[0], &ed, &eb, &rd, &rb, &hd, &hb,
            )?;
            let all = PackedShareBits::concat(&[&z_lt, &env_lt, &r0_lt, &hint_lt], eng.is_core());
            eng.authenticate_and_open_bits_with_spdz_mac([78; 32], 3, &all, false)
        })
        .unwrap();
        for bits in outputs {
            assert_eq!(bits[..nz], exp_z);
            assert_eq!(bits[nz..nz + nv], exp_env);
            assert_eq!(bits[nz + nv..nz + 2 * nv], exp_r0);
            assert_eq!(bits[nz + 2 * nv..], exp_hint);
        }
    }

    #[test]
    fn signing_reductions_depth2_popcount_matches_exact_boundaries() {
        let weights = [0usize, 1, 6, 7, 8, 54, 55, 56, 57, 512, 1535, 1536];
        let expected: Vec<u8> = weights.iter().map(|&w| u8::from(w <= OMEGA)).collect();
        let outputs = run_in_memory_3_party_circuit(false, |eng| {
            let slots: Vec<_> = weights
                .iter()
                .map(|&w| PackedShareBits::from_local_bits(K * 256, true, |i| i < w))
                .collect();
            let res = eng.popcount_le_public_multi(&slots, OMEGA as u32)?;
            eng.authenticate_and_open_bits_with_spdz_mac([79; 32], 4, &res, false)
        })
        .unwrap();
        for bits in outputs {
            assert_eq!(bits, expected);
        }
    }

    #[test]
    fn subfield_homomorphism_phi_preserves_gf256_addition_and_multiplication() {
        for a in [0u8, 1, 2, 7, 0x53, 0xCA, 0xFF] {
            for b in [0u8, 1, 3, 19, 0x53, 0x8E, 0xFF] {
                assert_eq!(
                    phi_gf256_to_gf128(a ^ b),
                    phi_gf256_to_gf128(a) ^ phi_gf256_to_gf128(b)
                );
                assert_eq!(
                    phi_gf256_to_gf128(gf256_mul(a, b)),
                    gf2_128_mul(phi_gf256_to_gf128(a), phi_gf256_to_gf128(b))
                );
            }
        }
        for a in 0u8..16 {
            for b in 0u8..16 {
                assert_eq!(
                    phi_gf16_to_gf128(a ^ b),
                    phi_gf16_to_gf128(a) ^ phi_gf16_to_gf128(b)
                );
                assert_eq!(
                    phi_gf16_to_gf128(gf16_mul(a, b)),
                    gf2_128_mul(phi_gf16_to_gf128(a), phi_gf16_to_gf128(b))
                );
                let pa: [u128; 4] =
                    core::array::from_fn(|j| if ((a >> j) & 1) != 0 { u128::MAX } else { 0 });
                let pb: [u128; 4] =
                    core::array::from_fn(|j| if ((b >> j) & 1) != 0 { u128::MAX } else { 0 });
                let prod = gf16_mul_bitsliced(&pa, &pb);
                let scaled = gf16_scale_bitsliced(&pa, b);
                assert_eq!(prod, scaled);
                let mut got = 0u8;
                for j in 0..4 {
                    if (prod[j] & 1) != 0 {
                        got |= 1u8 << j;
                    }
                }
                assert_eq!(got, gf16_mul(a, b));
            }
        }
    }

    #[test]
    fn ts01_malicious_core_party_consistent_wire_modification_aborts_before_open() {
        // 1. Honest run computes exact AND + NOT + Kogge-Stone circuit output:
        let honest = run_in_memory_3_party_circuit(false, |eng| {
            let my_planes = if eng.my_idx < eng.num_dealers {
                let p0 = PackedShareBits::from_local_bits(64, true, |i| i % 2 == 0);
                let p1 = PackedShareBits::from_local_bits(64, true, |i| i % 3 == 0);
                Some(vec![p0, p1])
            } else {
                None
            };
            let dealt = eng.deal_core_bit_planes(my_planes.as_deref(), 2, 64)?;
            let prod = eng.and_batch_packed(&dealt[0][0], &dealt[1][1])?;
            eng.authenticate_and_open_bits_with_spdz_mac([0x42; 32], 1, &prod, false)
        })
        .expect("honest 2f+1 dZK circuit must succeed");
        assert_eq!(honest[0], honest[1]);
        assert_eq!(honest[1], honest[2]);
        for i in 0..64 {
            let expected = u8::from(i % 2 == 0 && i % 3 == 0);
            assert_eq!(honest[0][i], expected);
        }

        // 2. Adversarial run (`TS-01`): core party #1 consistently flips gate wire values (without
        //    corrupting any tag separately) -> MUST abort in Pre-Open `dZK` BEFORE opening any bit!
        let tampered = run_in_memory_3_party_circuit(true, |eng| {
            let my_planes = if eng.my_idx < eng.num_dealers {
                let p0 = PackedShareBits::from_local_bits(64, true, |i| i % 2 == 0);
                let p1 = PackedShareBits::from_local_bits(64, true, |i| i % 3 == 0);
                Some(vec![p0, p1])
            } else {
                None
            };
            let dealt = eng.deal_core_bit_planes(my_planes.as_deref(), 2, 64)?;
            let prod = eng.and_batch_packed(&dealt[0][0], &dealt[1][1])?;
            eng.authenticate_and_open_bits_with_spdz_mac([0x42; 32], 1, &prod, false)
        });
        let err = tampered.expect_err("consistent wire modification by 1 core party MUST abort");
        assert!(
            err.contains("DZK_"),
            "expected Pre-Open dZK rejection, got: {err}"
        );
    }

    #[test]
    fn ts05_slot_accept_permit_binds_full_256bit_echo_digest_and_version() {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0x77; 32]);
        let pk_b = pk.into_bytes();
        let sk_b = sk.into_bytes();
        let sid = [0x33; 32];
        let digest = [0xAB; 32];

        let permit = WireSlotAcceptPermit::sign(&sid, 3, 9, 2, digest, &sk_b).unwrap();
        assert_eq!(permit.version, SLOT_ACCEPT_PERMIT_VERSION_V4);
        assert!(permit.verify(&sid, &pk_b));

        // Mutating byte 31 (tail outside the old 96-bit prefix!) MUST reject (`TS-05`)!
        let mut tail_mutated = permit.clone();
        let mut d2 = digest;
        d2[31] ^= 0x01;
        tail_mutated.echo_digest = ByteArray::new(d2);
        assert!(!tail_mutated.verify(&sid, &pk_b));

        // Downgrading version byte MUST reject!
        let mut bad_ver = permit;
        bad_ver.version = 3;
        assert!(!bad_ver.verify(&sid, &pk_b));
    }

    #[test]
    fn ts08_replica_mesh_rejects_unpinned_or_coordinator_mitm_peer_endpoints() {
        let (pk1, _) = ml_dsa_65::KG::keygen_from_seed(&[1; 32]);
        let (pk2, _) = ml_dsa_65::KG::keygen_from_seed(&[2; 32]);
        let (mitm_pk, _) = ml_dsa_65::KG::keygen_from_seed(&[99; 32]);
        let (ek2, _) = rta_zk::ml_kem_768_keygen_from_seed([2; 32], [12; 32]);

        let pinned = BTreeMap::from([(1u32, pk1.into_bytes()), (2u32, pk2.into_bytes())]);
        let mut eps = BTreeMap::from([
            (
                1u32,
                PeerMpcEndpoint {
                    node_id: 1,
                    peer_addr: "127.0.0.1:10001".into(),
                    auth_pk: ByteArray::new(pinned[&1]),
                    kem_ek: ByteBuf::from(ek2.to_vec()),
                },
            ),
            (
                2u32,
                PeerMpcEndpoint {
                    node_id: 2,
                    peer_addr: "127.0.0.1:10002".into(),
                    auth_pk: ByteArray::new(pinned[&2]),
                    kem_ek: ByteBuf::from(ek2.to_vec()),
                },
            ),
        ]);
        verify_peer_endpoints_against_pins(1, &[1, 2], &eps, &pinned).unwrap();

        // Empty pin map fails closed:
        assert!(verify_peer_endpoints_against_pins(1, &[1, 2], &eps, &BTreeMap::new()).is_err());

        // Coordinator substituting peer #2's `auth_pk` with `mitm_pk` fails closed (`TS-08`):
        eps.get_mut(&2).unwrap().auth_pk = ByteArray::new(mitm_pk.into_bytes());
        let err = verify_peer_endpoints_against_pins(1, &[1, 2], &eps, &pinned).unwrap_err();
        assert!(err.contains("PEER_ENDPOINT_AUTH_PK_PIN_MISMATCH_2"), "{err}");
    }

    #[test]
    fn ts02_and_ts06_zero_z_dispute_exonerates_innocent_peer_and_leaks_zero_z_or_vpub() {
        let mut rng = ChaCha20Rng::seed_from_u64(2026);
        let (tr, reps) = run_distributed_keygen("dispute-v4", 3, 3, &mut rng);
        let roster = [1u32, 2, 3];
        let (pub_b, nonces) = crate::stash::PqPreSignatureStash::generate_bundle_with_id(
            7,
            &tr,
            2,
            crate::stash::NonceSamplingMode::UniformFipsBaseline,
            &mut rng,
        );
        let mut auth_pks = BTreeMap::new();
        let mut auth_sks = BTreeMap::new();
        for &id in &roster {
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[id as u8 + 40; 32]);
            auth_pks.insert(id, pk.into_bytes());
            auth_sks.insert(id, sk.into_bytes());
        }

        let tbs = b"zero-z dispute regression";
        let mu = compute_mu(&tr.tr, tbs, b"");
        let c_tilde = compute_c_tilde(&mu, &pub_b.slots_w1_encoded[0]);
        let c_poly = sample_in_ball(&c_tilde);

        // Simulate slot 0 where signer #2 poisoned `blind_z_2` by `+12345`:
        let pkts_vec = std::thread::scope(|s| {
            let mut handles = Vec::new();
            for (my_id, peer) in in_memory_peers(&roster) {
                let tr_ref = &tr;
                let rep = reps[&my_id].clone();
                let pb_ref = &pub_b;
                let nonce = nonces[&my_id].clone();
                let sk = auth_sks[&my_id];
                handles.push(s.spawn(move || -> WireReplicaSlotDisputePacket {
                    let ex = |phase, out| peer.exchange(phase, out);
                    let mut eng =
                        MaliciousBitslicedMpcEngine::bootstrap(my_id, &roster, 1, 0, ex).unwrap();
                    let (my_m, _) = eng.deal_online_23bit_masks(L * 256).unwrap();
                    let my_mz_sh = if eng.my_idx < eng.num_dealers {
                        let sec: Vec<i32> = my_m.iter().map(|&v| v as i32).collect();
                        Some(eng.fq_ctx.share_vec(&sec, 1, &mut eng.rng))
                    } else {
                        None
                    };
                    let mut out_mz: BTreeMap<NodeId, Vec<u8>> =
                        roster.iter().map(|&id| (id, Vec::new())).collect();
                    if let Some(ref sh) = my_mz_sh {
                        for (p_idx, &tid) in roster.iter().enumerate() {
                            let buf = out_mz.get_mut(&tid).unwrap();
                            for &v in &sh[p_idx] {
                                buf.extend_from_slice(&(v as u32).to_le_bytes()[..3]);
                            }
                        }
                    }
                    let pmz = eng.next_phase();
                    let in_mz = (eng.exchange_fn)(pmz, out_mz).unwrap();
                    let mut dealer_mz = vec![0i32; eng.num_dealers * L * 256];
                    for d in 0..eng.num_dealers {
                        for (i, chunk) in in_mz[&roster[d]].chunks_exact(3).enumerate() {
                            dealer_mz[d * (L * 256) + i] = (chunk[0] as i32)
                                | ((chunk[1] as i32) << 8)
                                | ((chunk[2] as i32) << 16);
                        }
                    }

                    let mut single = replica_create_single_slot_share(
                        tr_ref, &rep, pb_ref, &nonce, &roster, 0, tbs, b"",
                    )
                    .unwrap();
                    if my_id == 2 {
                        single.masked_z[0].0[0] = mod_q(single.masked_z[0].0[0] as i64 + 12345);
                    }
                    let mut my_blind_bytes = Vec::with_capacity(3 * L * 256);
                    for j in 0..L {
                        for n in 0..256 {
                            let idx = j * 256 + n;
                            let mut val = single.masked_z[j].0[n] as i64;
                            if eng.my_idx < eng.num_dealers {
                                val -= my_m[idx] as i64;
                            }
                            my_blind_bytes
                                .extend_from_slice(&(mod_q(val) as u32).to_le_bytes()[..3]);
                        }
                    }
                    let rows = eng.broadcast_vec(&my_blind_bytes).unwrap();
                    let mut blind_map = BTreeMap::new();
                    for (p_idx, r) in rows.iter().enumerate() {
                        let mut vz = Vec::with_capacity(L * 256);
                        for chunk in r.chunks_exact(3) {
                            vz.push(
                                (chunk[0] as i32)
                                    | ((chunk[1] as i32) << 8)
                                    | ((chunk[2] as i32) << 16),
                            );
                        }
                        blind_map.insert(roster[p_idx], vz);
                    }
                    let (my_pkt, _) = eng
                        .run_zero_z_online_dispute_ceremony(
                            [0x99; 32],
                            tr_ref,
                            &rep,
                            pb_ref,
                            &nonce,
                            &sk,
                            &roster,
                            0,
                            &c_poly,
                            tbs,
                            b"",
                            &blind_map,
                            &dealer_mz,
                        )
                        .unwrap();
                    my_pkt
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });

        let mut packets: BTreeMap<NodeId, WireReplicaSlotDisputePacket> =
            pkts_vec.into_iter().map(|p| (p.node_id, p)).collect();
        // Replaying a step with the same private RNG state reproduces its attestation.
        let mut attestation = packets[&1].attestation.clone();
        let mut replay_rng = rng.clone();
        attestation.sign_with_rng(&auth_sks[&1], &mut rng).unwrap();
        let signature = attestation.signature.clone();
        attestation
            .sign_with_rng(&auth_sks[&1], &mut replay_rng)
            .unwrap();
        assert_eq!(attestation.signature, signature);
        assert!(attestation.verify_signature(&auth_pks[&1]));

        // Verify packet CBOR wire size contains NO 1,280-coeff `masked_z` / `v_pub` polynomials
        // (`WireReplicaSlotDisputePacket` attestation is < 4.5 KiB including 3,309B ML-DSA-65 sig!):
        let att_cbor = cbor2::to_canonical_vec(&packets[&1].attestation).unwrap();
        assert!(
            att_cbor.len() < 4_200,
            "attestation must NOT embed 1280-coeff polynomials, got {} B",
            att_cbor.len()
        );

        let culprits = identify_culprits_from_dispute_packets(
            &tr, &pub_b, &roster, 0, tbs, b"", &auth_pks, &packets,
        );
        assert_eq!(culprits, vec![2], "ONLY share poisoner #2 must be blamed");

        // `TS-06` regression: suppose malicious #2 ALSO lies about `pairwise_mask_evals[&3]` to try
        // dragging innocent #3 into `culprits`, while #3 reveals `seed_{2,3}` against `pairwise_seed_commitments`:
        let mut forged_p2 = packets[&2].clone();
        forged_p2
            .attestation
            .pairwise_mask_evals
            .get_mut(&3)
            .unwrap()[0] ^= 1;
        forged_p2.attestation.sign_in_place(&auth_sks[&2]).unwrap();
        packets.insert(2, forged_p2);
        let seed_23 = *reps[&3].prf_book.peer_seed(2).unwrap();
        packets
            .get_mut(&3)
            .unwrap()
            .revealed_broken_pair_seeds
            .insert(2, ByteArray::new(seed_23));

        let culprits_ts06 = identify_culprits_from_dispute_packets(
            &tr, &pub_b, &roster, 0, tbs, b"", &auth_pks, &packets,
        );
        assert_eq!(
            culprits_ts06,
            vec![2],
            "innocent peer #3 MUST NOT be collateral-blamed when #2 forges pairwise mask"
        );
    }

    #[test]
    fn test_r2_ts_02_dealer_count_and_t15_8_dealer_modq_and_reject_t16() {
        use crate::account_id::AccountId;
        use crate::committee::{validate_committee_membership_for_slot, ThresholdKeySlot};
        use crate::dkg::run_distributed_keygen_for_ids;
        use rand::SeedableRng;

        // 1. For EVERY `3 <= t <= 15`, `f = (t - 1) / 2` satisfies `2f + 1 <= 15` and `num_dealers == f + 1`:
        for t in 3..=MAX_SIGNING_THRESHOLD {
            let f = ((t - 1) / 2).max(1);
            let m_core = 2 * f + 1;
            assert!(m_core <= 15, "t={t} m_core={m_core} must fit GF(2^4)");
            let num_dealers = f + 1;
            assert!(
                num_dealers > f,
                "t={t} f={f} MUST have num_dealers={num_dealers} >= f+1"
            );
        }

        // 2. `t >= 16` MUST be rejected at committee registration AND DKG (`R2-TS-02` / `S02`):
        let mut members16 = BTreeMap::new();
        for i in 1..=16u32 {
            members16.insert(i, AccountId::from_u128((u32::MAX as u128) + 10_000 + i as u128));
        }
        assert!(validate_committee_membership_for_slot(
            ThresholdKeySlot::Ica,
            &members16,
            16
        )
        .is_err());
        assert!(validate_committee_membership_for_slot(
            ThresholdKeySlot::Root,
            &members16,
            16
        )
        .is_err());
        assert!(validate_committee_membership_for_slot(
            ThresholdKeySlot::Tkd,
            &members16,
            16
        )
        .is_err());
        assert!(validate_committee_membership_for_slot(
            ThresholdKeySlot::Tkd,
            &members16,
            11
        )
        .is_ok());

        let ids16: Vec<u32> = (1..=16).collect();
        let mut rng = ChaCha20Rng::seed_from_u64(0x5431_3600);
        assert!(run_distributed_keygen_for_ids("rej-t16", 2, 16, &ids16, &mut rng).is_err());

        // 3. Exact 8-dealer (`k = 8`, `H in 0..=7`) `reconstruct_masked_mod_q_bits` verification:
        //    Specifically exercise `H = 7` (`sum of 8 shares = 7 * 2^23 + r`) where `h0 & h1 & h2 == 1`!
        let n = 16usize;
        let dealer_vals: Vec<Vec<u32>> = (0..8)
            .map(|d| {
                (0..n)
                    .map(|i| {
                        if i == 0 {
                            (Q - 1) as u32 // 8 * (Q - 1) -> H = 7!
                        } else if i == 1 {
                            (Q - 100 - d as i32) as u32 // H = 7!
                        } else {
                            ((d as u32 * 1_048_573 + i as u32 * 777_777) % (Q as u32)) as u32
                        }
                    })
                    .collect()
            })
            .collect();
        let delta: Vec<u32> = (0..n).map(|i| ((i as u32) * 123_457) % (Q as u32)).collect();
        let expected: Vec<u32> = (0..n)
            .map(|i| {
                let mut s: u64 = delta[i] as u64;
                for d in 0..8 {
                    s += dealer_vals[d][i] as u64;
                }
                (s % (Q as u64)) as u32
            })
            .collect();

        let opened_all = run_in_memory_3_party_circuit(false, |eng| {
            let mut dealer_bit_vecs = Vec::with_capacity(8);
            for d in 0..8 {
                let mut planes = Vec::with_capacity(23);
                for b in 0..23 {
                    let mut w = 0u128;
                    for i in 0..n {
                        if ((dealer_vals[d][i] >> b) & 1) != 0 {
                            w |= 1u128 << i;
                        }
                    }
                    let zero = PackedShareBits::zeros(n, eng.is_core());
                    planes.push(eng.xor_public_packed(&zero, &[w]));
                }
                dealer_bit_vecs.push(planes);
            }
            let z_bits = eng.reconstruct_masked_mod_q_bits(dealer_bit_vecs, &delta)?;
            let refs: Vec<&PackedShareBits> = z_bits.iter().collect();
            let packed = PackedShareBits::concat(&refs, eng.is_core());
            eng.authenticate_and_open_bits_with_spdz_mac([0xA8; 32], 8, &packed, false)
        })
        .expect("8-dealer H=7 mod Q reconstruction must succeed");

        let opened = &opened_all[0];
        for i in 0..n {
            let mut got = 0u32;
            for b in 0..24 {
                got |= (opened[b * n + i] as u32) << b;
            }
            assert_eq!(got, expected[i], "mismatch at wire {i} (8-dealer H=7 check)");
        }
    }

    #[test]
    fn test_r2_ts_01_04_coin_not_piggybacked_and_echo_equivocation_aborts() {
        // 1. `R2-TS-01`: Verify `dzk_coin0_seed` is NOT revealed during `c_prod` inside
        //    `reconstruct_sum_high_bits_mod_q_with_delta_bcast` (remains `Some` until post-mul dZK).
        let still_unrevealed = run_in_memory_3_party_circuit(false, |eng| {
            let n = 4usize;
            let s_w_26 = vec![PackedShareBits::zeros(n, eng.is_core()); 26];
            let _w1 = eng.reconstruct_sum_high_bits_mod_q_with_delta_bcast(
                &s_w_26,
                2,
                n,
                &[0u8; 4],
                |_, _| Ok(vec![0u32; n]),
            )?;
            // `dzk_coin0_seed` MUST still be unrevealed and `dzk_coin0_revealed` MUST be None!
            assert!(
                eng.dzk_coin0_seed.is_some(),
                "R2-TS-01: dzk_coin0_seed MUST NOT be revealed during c_prod"
            );
            assert!(
                eng.dzk_coin0_revealed.is_none(),
                "R2-TS-01: dzk_coin0_revealed MUST be None before authenticate_and_open"
            );
            Ok(vec![1u8])
        })
        .unwrap();
        assert_eq!(still_unrevealed, vec![vec![1u8]; 3]);

        // 2. `R2-TS-04`: Equivocating sender sends different bytes to party 1 vs party 2 -> echo aborts!
        let roster = [1u32, 2, 3];
        let results: Vec<Result<(), String>> = std::thread::scope(|s| {
            let mut hs = Vec::new();
            for (my_id, peer) in in_memory_peers(&roster) {
                hs.push(s.spawn(move || {
                    let equivocate = std::cell::Cell::new(false);
                    let mut eng = MaliciousBitslicedMpcEngine::bootstrap(
                        my_id,
                        &roster,
                        1,
                        0,
                        |phase, mut out| {
                            if equivocate.replace(false) {
                                out.get_mut(&2).unwrap()[0] ^= 0xFF;
                            }
                            peer.exchange(phase, out)
                        },
                    )?;
                    // Only party 3's first post-bootstrap broadcast to party 2 differs.
                    equivocate.set(my_id == 3);
                    let rows = eng.broadcast_vec(&[my_id as u8; 8])?;
                    eng.verify_broadcast_echo(b"EQUIV-TEST", &rows)
                }));
            }
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for (id, result) in roster.iter().zip(&results).take(2) {
            assert_eq!(
                result.as_ref().unwrap_err(),
                "MPC_ECHO_EQUIVOCATION_DETECTED",
                "R2-TS-04: honest party {id} must detect equivocation"
            );
        }
    }

    #[test]
    fn test_r2_ts_03_s04_no_global_abort_and_mixed_dispute_not_permanent() {
        use crate::p2p_node::NetworkedP2pCluster;
        use rand::SeedableRng;

        let mut rng = ChaCha20Rng::seed_from_u64(0x5232_5403);
        let (tr, reps) = run_distributed_keygen("dispute-s04", 3, 3, &mut rng);
        let roster = vec![1u32, 2, 3];
        let mut auth_pks = BTreeMap::new();
        for &id in &roster {
            let (pk, _sk) = ml_dsa_65::KG::try_keygen().unwrap();
            auth_pks.insert(id, pk.into_bytes());
        }
        let pub_b = PreSignatureBundlePublic {
            bundle_id: 1,
            bundle_width: 1,
            slots_w1_encoded: vec![[0u8; W1_BYTES]],
            slots_w1_polys: vec![[Poly::ZERO; K]],
            nonce_poseidon_commitments: vec![roster.iter().map(|&id| (id, [id as u8; 32])).collect()],
        };
        let _ = reps;

        // `S04`: Empty / missing dispute packets must go to `unverified_participants`, NEVER `confirmed_culprits`!
        let empty_packets = BTreeMap::new();
        let attr = identify_dispute_attribution(
            &tr,
            &pub_b,
            &roster,
            0,
            b"tbs",
            b"",
            &auth_pks,
            &empty_packets,
        );
        assert!(
            attr.confirmed_culprits.is_empty(),
            "S04: missing packets MUST NOT be permanently blamed"
        );
        assert_eq!(attr.unverified_participants, roster);

        // `R2-TS-03`: More than 4 unattributed disputes MUST NOT trigger a permanent global kill-switch!
        let (_coord_pk, coord_sk) = ml_dsa_65::KG::try_keygen().unwrap();
        let cluster = NetworkedP2pCluster::new(BTreeMap::new(), auth_pks, coord_sk.into_bytes());
        for i in 0..12 {
            assert!(
                cluster.note_unattributed_signing_dispute().is_ok(),
                "R2-TS-03: unattributed dispute #{i} MUST NOT globally abort CA/CRL signing"
            );
            cluster.note_unattributed_signing_dispute_for(&[1, 2]);
        }
        assert!(cluster.unattributed_suspicion_score(1) > 0);
        assert_eq!(cluster.unattributed_suspicion_score(3), 0);
        assert!(
            cluster.quarantined_replicas().is_empty(),
            "unattributed disputes must not permanently quarantine replicas"
        );
    }
}
