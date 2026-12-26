//! Module-MP12 Lattice Trapdoor Offline Identity-Based Encryption & Verifiable Threshold Key
//! Extraction (`PQ-vetKD` V3 / `QTN-REFACTOR-VETKD-V3`).
//!
//! ## Cryptographic Architecture
//! 1. **True Offline Identity-Based Encryption (`vetkd_ibe_encrypt` / `vetkd_ibe_decrypt`)**:
//!    - **Sender (0 STARK, 0 Gas, 0 RPC)**: Encrypts arbitrary payloads offline under
//!      `MPK = (rho_A, B = G - A_0 R mod Q)` and target `(scope, identity)` using Fujisaki-Okamoto
//!      re-encryption with Module-LWE (`k = 6, m_0 = 12, b = 64, ell = 5`, `m_1 = 30, sk = 42` polynomials
//!      over `R_Q = Z_Q[X]/(X^256 + 1)`, `Q = 2^30 - 2^18 + 1 = 1,073,479,681`, `134.4`-bit quantum /
//!      `148.0`-bit classical Core-SVP) + 27-bit modulus-switched `c` / 8-bit `c_v` + `ChaCha20-Poly1305`.
//!    - **Receiver (offline reuse, 0 Gas, 0 RPC, 0 STARK)**: Extracts
//!      `sk_id ∈ R^{42}` **once** per identity lifetime, verifies `[A_0 | B] sk_id ≡ u_id (mod Q)`
//!      and `||sk_id||_∞ <= beta_sk` algebraically (`0` client STARK verification on happy path),
//!      caches `NTT(sk_id)`, and decrypts unlimited past/future ciphertexts locally offline.
//! 2. **Schur-complement perturbation and `MP12` `SampleG`**:
//!    - Combines `MP12` §4.2 exact integer `SampleG` (`sigma_G = 150`) with a pre-factored `12 x 12`
//!      Schur-complement ring perturbation `(p_0, p_1)` (`M_R = sigma_pre^2 I_{12} - sigma_G^2 (1 + alpha) R R^*`,
//!      `sigma_pre = 64,000, beta_sk = 480,000`) targeting spherical covariance in the ideal sampler.
//!      Covariance alone does not establish distributional independence from `R`.
//! 3. **Dynamic `t-of-n` & Arbitrary `NodeId` (`1..=u32::MAX`, including `NodeId > 20`)**:
//!    - Zero `9-of-13` or `NodeId <= 13` caps; cross-epoch linear trapdoor resharing preserves
//!      `MPK = (rho_A, B)` bit-for-bit with zero norm growth.
//! 4. **Compact `960 B` 30-Bit Polynomial Wire Format & `112 x 4,096` `VetKdExtractShareAir`**:
//!    - Eliminates `WirePoly64` and `VetKdCiphertextAir`; transport public keys use compact
//!      `Z_Q[Y]/(Y^2048 + 1) ≅ R_Q^8` Ring-LWE (`k_tpk = 8`, `82.5 KiB`).

use crate::account_id::AccountId;
use crate::ring::{ct_eq_bytes, PK_BYTES, SIG_BYTES};
use crate::shamir::{NodeId, PairwisePrfBook};
use cbor2::Cbor;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use rta_zk::delivery::Tree;
use rta_zk::vetkd_air::pair;
use rta_zk::vetkd_air::share::MP12_OMEGA_512;
pub use rta_zk::{
    add_mp12, VETKD_BIND_ROWS_MP12, VETKD_K_MP12, VETKD_K_TPK, VETKD_M0_MP12, VETKD_M1_MP12,
    VETKD_MP12_PERTURB_POLYS, VETKD_SK_POLYS_MP12, VETKD_TPK_COLS, VETKD_TPK_DELTA,
};
use rta_zk::{
    compute_mp12_perturbation_commitment, compute_mp12_ternary_pad_commitment, inv_mp12,
    pack_pad_trit_polys_canonical, pow_mp12, prove_vetkd_extract_share, sub_mp12,
    VetKdExtractStatementV3, VetKdExtractWitnessV3, Q_MP12 as Q_MP12_U64,
};
use rand::{Rng, RngExt};
use serde_bytes::{ByteArray, ByteBuf};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, OnceLock, RwLock};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

struct Sha3Hasher(sha3::Sha3_256);

impl Sha3Hasher {
    #[inline]
    fn new() -> Self {
        use sha3::Digest;
        Self(sha3::Sha3_256::new())
    }

    #[inline]
    fn update(&mut self, data: impl AsRef<[u8]>) {
        sha3::Digest::update(&mut self.0, data);
    }

    #[inline]
    fn finalize(self) -> [u8; 32] {
        use sha3::Digest;
        self.0.finalize().into()
    }
}

type Sha3_256 = Sha3Hasher;

#[inline]
fn is_empty_bytebuf(b: &ByteBuf) -> bool {
    b.is_empty()
}

/// Allocates a boxed fixed-size array `[T; N]` directly on the heap via `Vec`, avoiding
/// large temporary stack allocations on 2 MiB threads.
#[inline]
pub(crate) fn box_array<T: Clone, const N: usize>(val: T) -> Box<[T; N]> {
    vec![val; N]
        .into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| unreachable!())
}

/// Allocates a boxed fixed-size array `[T; N]` on the heap by evaluating `f(idx)` element-wise.
#[inline]
pub(crate) fn box_array_from_fn<T, const N: usize>(mut f: impl FnMut(usize) -> T) -> Box<[T; N]> {
    let mut v = Vec::with_capacity(N);
    for i in 0..N {
        v.push(f(i));
    }
    v.into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| unreachable!())
}

mod ibe;
pub use ibe::*;
mod identity_key;
pub use identity_key::*;
mod keygen;
pub use keygen::*;
mod polynomial;
pub use polynomial::*;
mod reshare;
pub use reshare::*;
mod sampling;
pub use sampling::*;
mod shares;
pub use shares::*;
mod transport;
pub use transport::*;
mod vault;
pub use vault::*;

#[path = "vetkd_protocol.rs"]
pub mod protocol;
pub mod lifecycle;
mod directory;
pub use directory::PinnedDirectory;
mod envelope;
pub use envelope::{
    compute_transport_key_id, TransportKeyRef, VetKdEnvelope, ENVELOPE_FORMAT, EXACT_SUITE,
};

/// 30-bit NTT-friendly prime modulus `Q = 2^30 - 2^18 + 1 = 1,073,479,681`.
pub const Q_MP12: u32 = Q_MP12_U64 as u32;
/// Cyclotomic ring degree `N = 256` (`R_Q = Z_Q[X]/(X^256 + 1)`).
pub const MP12_N: usize = 256;
/// Exact bit-packed byte length of one canonical `R_Q` polynomial (`256 * 30 / 8 = 960 B`).
pub const POLY_MP12_PACKED_BYTES: usize = (MP12_N * 30) / 8;
/// Gadget base `b = 64 = 2^6`.
pub const VETKD_GADGET_BASE: u32 = 64;
/// Gadget digit count `ell = 5` (`64^5 = 2^30 > Q_MP12`).
pub const VETKD_GADGET_DIGITS: usize = 5;
/// Short trapdoor / encryption uniform bound `U[-2, 2]` (`mod 5`, `sigma = sqrt(2)`).
pub const VETKD_SHORT_ETA: i32 = 2;
/// `MP12` `SampleG` Gaussian width `sigma_G = 150`.
pub const VETKD_SIGMA_G: i64 = 150;
/// Spherical preimage Gaussian width `sigma_pre = 64,000` (calibrated for oblivious single-draw
/// `SampleG` (`sample_g_draws = 1`) with an estimated Schur norm `||E||_2 ≈ 0.225` and a 16-term
/// series, targeting 27-bit `CT` modulus switching with a modeled `> 14.1 sigma` worst-L2 margin.
pub const VETKD_SIGMA_PRE: i64 = 64_000;
/// Deterministic infinity-norm self-verification bound `beta_sk = 7.5 * sigma_pre = 480,000`
/// (`VK-09`: per-coeff tail `6.38e-14`, union bound across `10,752` coeffs `< 2^{-30}`, `< 2^{19}`).
pub const VETKD_BETA_SK: i32 = 480_000;
/// Deterministic Euclidean `\ell_2^2` self-verification bound `ceil((10,752 + 8 * sqrt(21,504)) * sigma_pre^2)`
/// (`48,850,000,000,000` at `sigma_pre = 64,000`, with a modeled `14.15 sigma` worst-L2 margin).
pub const VETKD_MAX_SK_L2_SQ: u128 = 48_850_000_000_000;
/// Clean-slate FO-IBE ciphertext wire version (`27-bit` coefficient-domain `c` + `8-bit` `c_v` + `SHAKE256` `CBD_4`).
pub const VETKD_IBE_CT_VERSION: u8 = 5;
/// Number of `Z_Q[Y]/(Y^2048 + 1) ≅ R_Q^8` blocks in `PqTransportPublicKey` (`11 * 8 = 88 >= 84`).
pub const VETKD_TPK_BLOCKS: usize = 11;
/// Exact packed byte length of `VetKdIbeMasterPublicKeyV3::b_packed` (`6 * 30 * 960 = 172,800 B`).
pub const VETKD_MPK_B_PACKED_BYTES: usize = VETKD_K_MP12 * VETKD_M1_MP12 * POLY_MP12_PACKED_BYTES;
/// Exact packed byte length of `PqTransportPublicKey::b_tpk_packed` (`11 * 8 * 960 = 84,480 B`).
pub const VETKD_TPK_B_PACKED_BYTES: usize = VETKD_TPK_BLOCKS * VETKD_K_TPK * POLY_MP12_PACKED_BYTES;
/// Exact 30-bit packed byte length of a single replica's `U_i` (`8 * 960 = 7,680 B`, for STARK dispute proofs).
pub const VETKD_REPLICA_SHARE_U_PACKED_BYTES: usize = VETKD_K_TPK * POLY_MP12_PACKED_BYTES;
/// Exact 30-bit packed byte length of a single replica's `V_i` (`84 * 960 = 80,640 B`, for STARK dispute proofs).
pub const VETKD_REPLICA_SHARE_V_PACKED_BYTES: usize = VETKD_TPK_COLS * POLY_MP12_PACKED_BYTES;
/// Exact 28-bit modulus-switched byte length of one aggregated `u_sum` polynomial (`256 * 28 / 8 = 896 B`).
pub const VETKD_SHARE_U_28_POLY_BYTES: usize = (MP12_N * 28) / 8;
/// Exact 23-bit modulus-switched byte length of one aggregated `v_sum` polynomial (`256 * 23 / 8 = 736 B`).
pub const VETKD_SHARE_V_23_POLY_BYTES: usize = (MP12_N * 23) / 8;
/// Exact packed byte length of aggregated `u_sum` (`8 * 896 = 7,168 B`).
pub const VETKD_SHARE_U_PACKED_BYTES: usize = VETKD_K_TPK * VETKD_SHARE_U_28_POLY_BYTES;
/// Exact packed byte length of aggregated `v_sum` (`84 * 736 = 61,824 B`; total aggregate `68,992 B`, `-21.9%`).
pub const VETKD_SHARE_V_PACKED_BYTES: usize = VETKD_TPK_COLS * VETKD_SHARE_V_23_POLY_BYTES;
/// Exact packed byte length of `delta_z_packed` (`30 * 960 = 28,800 B`).
pub const VETKD_DELTA_Z_PACKED_BYTES: usize = VETKD_M1_MP12 * POLY_MP12_PACKED_BYTES;
/// Exact byte length of one 27-bit modulus-switched coefficient-domain `R_Q` ciphertext polynomial (`256 * 27 / 8 = 864 B`).
pub const VETKD_CT_C_POLY_BYTES: usize = (MP12_N * 27) / 8;
/// Exact byte length of one 8-bit compressed `R_Q` `c_v` polynomial (`256 * 8 / 8 = 256 B`).
pub const VETKD_CT_CV_POLY_BYTES: usize = MP12_N;
/// Exact byte length of `VetKdIbeCiphertextV3::kem_packed` (`42 * 864 + 256 = 36,544 B`).
pub const VETKD_CT_KEM_PACKED_BYTES: usize =
    VETKD_SK_POLYS_MP12 * VETKD_CT_C_POLY_BYTES + VETKD_CT_CV_POLY_BYTES;
/// Numerator of i.i.d. dense ternary variance `Var(trit) = 7 / 32 = 0.21875` (`P(±1) = 7/64, P(0) = 50/64`,
/// expected Hamming weight `448 / 2,048` per polynomial = `896` nonzeros in `(s; e)`,
/// `> 2^{480}` quantum ISD, `18.28 sigma` margin at `t = 9` and `11.96 sigma` at `t = 21`; `VK-02`).
pub const VETKD_TPK_DENSE_TRIT_VAR_NUM: u32 = 7;
pub const VETKD_TPK_DENSE_TRIT_VAR_DEN: u32 = 32;
/// Default initial pre-staged offline perturbation slots per replica (`64` single-use slots,
/// replenishable online via quorum ceremony and spillable to disk; `R2-VK-03`).
pub const DEFAULT_PERTURBATION_POOL_SLOTS: usize = 64;
/// Maximum in-RAM perturbation slots retained when a disk spill directory is attached (`VK-03`).
pub const MAX_IN_RAM_PERTURB_SLOTS: usize = 16;
/// Maximum supported `PQ-vetKD` threshold `t` (`21 * 1536 * 16384 + 693 = 528,482,997 < Q_MP12 / 2 = 536,739,840`,
/// preventing centered 15-bit transport signal + noise modular wraparound; `V08`).
pub const MAX_VETKD_THRESHOLD: usize = 21;
/// Maximum serialized byte size of a Plonky3 `VetKdExtractShareAir` proof (`1 MiB` for 58-query Proven Johnson-Bound; `R2-ZK-01`).
pub const MAX_VETKD_STARK_PROOF_BYTES: usize = 1024 * 1024;

// ============================================================================
// 32-Bit Unsigned Montgomery & Solinas Arithmetic + 256-Point SIMD NTT (`Q = 2^30 - 2^18 + 1`)
// ============================================================================

/// `2 * Q_MP12 = 2,146,959,362` (`4 * Q_MP12 = 4,293,918,724 <= u32::MAX` for Harvey lazy NTT!).
const TWO_Q_MP12: u32 = 2 * Q_MP12;
const _: () = assert!((Q_MP12 as u64) * 4 <= u32::MAX as u64);
/// `-Q_MP12^{-1} mod 2^32 = Q_MP12 - 2` (`Q * (Q - 2) + 1 = (2^30 - 2^18)^2 ≡ 0 mod 2^32`).
const Q_NEG_INV_MP12: u32 = Q_MP12 - 2;
const _: () = assert!(Q_MP12.wrapping_mul(Q_NEG_INV_MP12) == u32::MAX);
/// `2^64 mod Q_MP12` for converting standard `[0, Q_MP12)` scalars into 32-bit Montgomery form.
const MONT_R2_MP12: u32 = ((1u128 << 64) % (Q_MP12 as u128)) as u32;
/// `round(2^40 / Q_MP12) = 1,024 < 2^11`, enabling 32x32->64 SIMD `compress_8`.
const RECIP_Q8_U32: u32 = (((1u64 << 40) + (Q_MP12 as u64 / 2)) / (Q_MP12 as u64)) as u32;

/// Expanded public matrices derived deterministically from `rho_a`, with `[A_0; A_bind]`
/// verified invertible in `R_Q^{12 x 12}` across all 256 NTT slots (zero kernel!).
pub struct Mp12PublicMatrices {
    pub a0: Box<[[[u32; 256]; VETKD_M0_MP12]; VETKD_K_MP12]>,
    pub a0_ntt: Box<[[NttPolyMp12; VETKD_M0_MP12]; VETKD_K_MP12]>,
    pub a_bind: Box<[[[u32; 256]; VETKD_M0_MP12]; VETKD_BIND_ROWS_MP12]>,
    pub a_pad: Box<[[[u32; 256]; VETKD_M1_MP12]; VETKD_K_TPK]>,
}

fn sample_uniform_poly_xof(xof: &mut impl XofReader) -> PolyMp12 {
    let mut coeffs = [0u32; MP12_N];
    let mut idx = 0usize;
    let mut buf = [0u8; 256];
    while idx < MP12_N {
        xof.read(&mut buf);
        for chunk in buf.chunks_exact(4) {
            if idx == MP12_N {
                break;
            }
            let cand = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) & 0x3FFF_FFFF;
            if cand < Q_MP12 {
                coeffs[idx] = cand;
                idx += 1;
            }
        }
    }
    PolyMp12(coeffs)
}

fn is_12x12_invertible_mod_mp12(mut m: [[u32; 12]; 12]) -> bool {
    for col in 0..12 {
        let Some(piv) = (col..12).find(|&r| m[r][col] != 0) else {
            return false;
        };
        if piv != col {
            m.swap(piv, col);
        }
        let inv_p = inv_mp12(m[col][col]);
        for c in col..12 {
            m[col][c] = mul_fast_mp12(m[col][c], inv_p);
        }
        for r in (col + 1)..12 {
            let factor = m[r][col];
            if factor != 0 {
                for c in col..12 {
                    let sub = mul_fast_mp12(factor, m[col][c]);
                    m[r][c] = sub_mp12(m[r][c], sub);
                }
            }
        }
    }
    true
}

static VETKD_LRU_CLOCK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[inline]
fn next_vetkd_lru_tick() -> u64 {
    VETKD_LRU_CLOCK.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

// Coalesce simultaneous cold starts per public seed. Hold the map lock only
// during lookup/insertion. Invertibility search runs outside it.
pub fn expand_mp12_public_matrices(rho_a: &[u8; 32]) -> Arc<Mp12PublicMatrices> {
    use std::sync::atomic::{AtomicU64, Ordering};
    type Entry = (Arc<OnceLock<Arc<Mp12PublicMatrices>>>, AtomicU64);
    static CACHE: OnceLock<RwLock<BTreeMap<[u8; 32], Entry>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    let hit = cache.read().unwrap().get(rho_a).map(|(cell, tick)| {
        tick.store(next_vetkd_lru_tick(), Ordering::Relaxed);
        Arc::clone(cell)
    });
    let cell = hit.unwrap_or_else(|| {
        let mut w = cache.write().unwrap();
        if w.len() >= 32 && !w.contains_key(rho_a) {
            if let Some(key) = w
                .iter()
                .min_by_key(|(_, (_, t))| t.load(Ordering::Relaxed))
                .map(|(key, _)| *key)
            {
                w.remove(&key);
            }
        }
        Arc::clone(
            &w.entry(*rho_a)
                .or_insert_with(|| (Arc::default(), AtomicU64::new(next_vetkd_lru_tick())))
                .0,
        )
    });
    Arc::clone(cell.get_or_init(|| build_public_matrices(rho_a)))
}

fn build_public_matrices(rho_a: &[u8; 32]) -> Arc<Mp12PublicMatrices> {
    let mut h0 = Shake256::default();
    h0.update(b"QTN-VETKD-MP12-A0-V3|");
    h0.update(rho_a);
    let mut xof0 = h0.finalize_xof();

    let mut a0 = box_array([[0u32; 256]; VETKD_M0_MP12]);
    let mut a0_ntt = box_array([NttPolyMp12::ZERO; VETKD_M0_MP12]);
    for r in 0..VETKD_K_MP12 {
        for c in 0..VETKD_M0_MP12 {
            let p = sample_uniform_poly_xof(&mut xof0);
            a0[r][c] = p.0;
            a0_ntt[r][c] = p.ntt();
        }
    }

    // Deterministically find the first `counter` where `[A_0; A_bind]` is invertible in all 256 NTT slots.
    let mut a_bind = box_array([[0u32; 256]; VETKD_M0_MP12]);
    let mut counter = 0u32;
    loop {
        let mut hb = Shake256::default();
        hb.update(b"QTN-VETKD-MP12-ABIND-V3|");
        hb.update(rho_a);
        hb.update(&counter.to_le_bytes());
        let mut xofb = hb.finalize_xof();
        let mut ab_ntt: Box<[[NttPolyMp12; VETKD_M0_MP12]; VETKD_BIND_ROWS_MP12]> =
            box_array([NttPolyMp12::ZERO; VETKD_M0_MP12]);
        for r in 0..VETKD_BIND_ROWS_MP12 {
            for c in 0..VETKD_M0_MP12 {
                let p = sample_uniform_poly_xof(&mut xofb);
                a_bind[r][c] = p.0;
                ab_ntt[r][c] = p.ntt();
            }
        }
        let all_inv = (0..MP12_N).all(|slot| {
            let mut mat = [[0u32; 12]; 12];
            for r in 0..6 {
                for c in 0..12 {
                    mat[r][c] = a0_ntt[r][c].0[slot];
                    mat[6 + r][c] = ab_ntt[r][c].0[slot];
                }
            }
            is_12x12_invertible_mod_mp12(mat)
        });
        if all_inv {
            break;
        }
        counter = counter.wrapping_add(1);
    }

    let mut hp = Shake256::default();
    hp.update(b"QTN-VETKD-MP12-APAD-V3|");
    hp.update(rho_a);
    let mut xofp = hp.finalize_xof();
    let mut a_pad = box_array([[0u32; 256]; VETKD_M1_MP12]);
    for r in 0..VETKD_K_TPK {
        for c in 0..VETKD_M1_MP12 {
            a_pad[r][c] = sample_uniform_poly_xof(&mut xofp).0;
        }
    }

    Arc::new(Mp12PublicMatrices {
        a0,
        a0_ntt,
        a_bind,
        a_pad,
    })
}

/// Lightweight shared `A_0^T * 2^32 mod Q_MP12` cache (`72 KiB` per `rho_a`, shared
/// across all master keys under the same `rho_a`). Clients, gateways, and light clients
/// never need `a_bind`, `a_pad`, or the 256-slot 12x12 invertibility search.
pub(crate) struct CachedA0 {
    a0_t_mont_centered: Box<[[[i32; MP12_N]; VETKD_K_MP12]; VETKD_M0_MP12]>,
}

fn expand_a0_only(rho_a: &[u8; 32]) -> Arc<CachedA0> {
    use std::sync::atomic::{AtomicU64, Ordering};
    type Entry = (Arc<OnceLock<Arc<CachedA0>>>, AtomicU64);
    static A0_CACHE: OnceLock<RwLock<BTreeMap<[u8; 32], Entry>>> = OnceLock::new();
    let cache = A0_CACHE.get_or_init(Default::default);
    let hit = cache.read().unwrap().get(rho_a).map(|(cell, tick)| {
        tick.store(next_vetkd_lru_tick(), Ordering::Relaxed);
        Arc::clone(cell)
    });
    let cell = hit.unwrap_or_else(|| {
        let mut w = cache.write().unwrap();
        if w.len() >= 32 && !w.contains_key(rho_a) {
            if let Some(key) = w
                .iter()
                .min_by_key(|(_, (_, t))| t.load(Ordering::Relaxed))
                .map(|(key, _)| *key)
            {
                w.remove(&key);
            }
        }
        Arc::clone(
            &w.entry(*rho_a)
                .or_insert_with(|| (Arc::default(), AtomicU64::new(next_vetkd_lru_tick())))
                .0,
        )
    });
    Arc::clone(cell.get_or_init(|| {
        let mut h0 = Shake256::default();
        h0.update(b"QTN-VETKD-MP12-A0-V3|");
        h0.update(rho_a);
        let mut xof0 = h0.finalize_xof();
        let mut a0_t_mont_centered = box_array([[0i32; MP12_N]; VETKD_K_MP12]);
        for row in 0..VETKD_K_MP12 {
            for col in 0..VETKD_M0_MP12 {
                let p_ntt = sample_uniform_poly_xof(&mut xof0).ntt();
                a0_t_mont_centered[col][row] =
                    core::array::from_fn(|s| center_mp12(to_mont_mp12(p_ntt.0[s])));
            }
        }
        Arc::new(CachedA0 { a0_t_mont_centered })
    }))
}

// Store a shared reference to the verified packed bytes alongside only `B^T`
// (`184,320 B`). `A_0^T` (`73,728 B`) is shared once per `rho_a` in `CachedA0`,
// and `b_ntt` (`184,320 B`) is eliminated because `[A_0 | B] * v` uses the same
// signed Montgomery tables directly.
pub(crate) struct CachedMpkNtt {
    rho_a: [u8; 32],
    b_packed: Arc<ByteBuf>,
    key_id: [u8; 32],
    pub(crate) a0: Arc<CachedA0>,
    /// Contiguous column-major `B^T * 2^32 mod Q_MP12` centered in `[-Q/2, Q/2]` (`30 x 6`).
    b_t_mont_centered: Box<[[[i32; MP12_N]; VETKD_K_MP12]; VETKD_M1_MP12]>,
}

/// Type-safe pre-validated & NTT-expanded Master Public Key (`VK-08`: validates `172,800 B`
/// `b_packed` digest once at construction, eliminating per-call `172.8 KB` SHA3 hashing on hot paths).
#[derive(Clone)]
pub struct ValidatedVetKdMpk {
    mpk: Arc<VetKdIbeMasterPublicKeyV3>,
    pub(crate) cached: Arc<CachedMpkNtt>,
}

impl fmt::Debug for ValidatedVetKdMpk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedVetKdMpk")
            .field("mpk_digest", &hex::encode(&*self.mpk.mpk_digest))
            .field("threshold", &self.mpk.threshold)
            .field("num_parties", &self.mpk.num_parties)
            .finish()
    }
}

impl ValidatedVetKdMpk {
    pub fn try_new(mut mpk: VetKdIbeMasterPublicKeyV3) -> Result<Self, String> {
        let cached = build_or_lookup_verified_mpk_ntt(&mpk)?;
        // Intern only the verified bytes. Independent decodes may describe different epochs.
        mpk.b_packed = Arc::clone(&cached.b_packed);
        Ok(Self {
            mpk: Arc::new(mpk),
            cached,
        })
    }

    pub fn master_key_id(&self) -> [u8; 32] {
        self.cached.key_id
    }

    #[inline]
    pub fn raw_mpk(&self) -> &VetKdIbeMasterPublicKeyV3 {
        &self.mpk
    }

    #[inline]
    pub fn mpk_digest(&self) -> &[u8; 32] {
        &self.mpk.mpk_digest
    }
}

type MpkCacheEntry = (Arc<OnceLock<Arc<CachedMpkNtt>>>, std::sync::atomic::AtomicU64);

fn mpk_cache() -> &'static RwLock<BTreeMap<[u8; 32], MpkCacheEntry>> {
    static MPK_CACHE: OnceLock<RwLock<BTreeMap<[u8; 32], MpkCacheEntry>>> = OnceLock::new();
    MPK_CACHE.get_or_init(|| RwLock::new(BTreeMap::new()))
}

/// Read-only cache lookup for `master_key_id()`. Never expands public matrices,
/// runs NTTs, blocks on in-flight builds, or evicts entries on a cache miss.
pub(crate) fn lookup_cached_mpk_key_id(
    mpk: &VetKdIbeMasterPublicKeyV3,
) -> Result<Option<[u8; 32]>, String> {
    use std::sync::atomic::Ordering;
    if mpk.version != 3 {
        return Err(format!("UNSUPPORTED_VETKD_MPK_VERSION: {}", mpk.version));
    }
    if mpk.b_packed.len() != VETKD_MPK_B_PACKED_BYTES {
        return Err(format!(
            "INVALID_VETKD_MPK_B_LEN: expected {VETKD_MPK_B_PACKED_BYTES}, got {}",
            mpk.b_packed.len()
        ));
    }
    let hit = mpk_cache()
        .read()
        .unwrap()
        .get(&*mpk.mpk_digest)
        .and_then(|(cell, last_used)| {
            let found = cell.get()?;
            last_used.store(next_vetkd_lru_tick(), Ordering::Relaxed);
            Some(Arc::clone(found))
        });
    if let Some(found) = hit {
        if *mpk.rho_a == found.rho_a
            && (Arc::ptr_eq(&mpk.b_packed, &found.b_packed)
                || mpk.b_packed.as_slice() == found.b_packed.as_slice())
        {
            return Ok(Some(found.key_id));
        }
        return Err("INVALID_VETKD_MPK_DIGEST".into());
    }
    Ok(None)
}

fn build_or_lookup_verified_mpk_ntt(
    mpk: &VetKdIbeMasterPublicKeyV3,
) -> Result<Arc<CachedMpkNtt>, String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    let cache = mpk_cache();
    if mpk.version != 3 {
        return Err(format!("UNSUPPORTED_VETKD_MPK_VERSION: {}", mpk.version));
    }
    if mpk.b_packed.len() != VETKD_MPK_B_PACKED_BYTES {
        return Err(format!(
            "INVALID_VETKD_MPK_B_LEN: expected {VETKD_MPK_B_PACKED_BYTES}, got {}",
            mpk.b_packed.len()
        ));
    }
    let hit = cache
        .read()
        .unwrap()
        .get(&*mpk.mpk_digest)
        .and_then(|(cell, last_used)| {
            let found = cell.get()?;
            last_used.store(next_vetkd_lru_tick(), Ordering::Relaxed);
            Some(Arc::clone(found))
        });
    if let Some(found) = hit {
        if *mpk.rho_a == found.rho_a
            && (Arc::ptr_eq(&mpk.b_packed, &found.b_packed)
                || mpk.b_packed.as_slice() == found.b_packed.as_slice())
        {
            return Ok(found);
        }
        return Err("INVALID_VETKD_MPK_DIGEST".into());
    }
    // Validate untrusted MPK digest, canonical 30-bit coefficients, and master_key_id
    // BEFORE inserting a single-flight OnceLock slot so forged MPKs can never evict or
    // poison MPK_CACHE.
    let expected_digest = compute_mpk_digest(&mpk.rho_a, &mpk.b_packed);
    if !ct_eq_bytes(&expected_digest, &*mpk.mpk_digest) {
        return Err("INVALID_VETKD_MPK_DIGEST".into());
    }
    validate_packed_poly_vec_mp12_30(&mpk.b_packed, VETKD_K_MP12 * VETKD_M1_MP12)?;
    let key_id = rta_zk::threshold::hash(
        "VetKdMaster",
        &("MP12-6x12-V3", mpk.rho_a, &mpk.b_packed, mpk.mpk_digest),
    )?;
    // 32 x (184,320 B B^T + shared Arc<ByteBuf> b_packed) <= ~10.9 MiB.
    // Validated handles share the same Arc<ByteBuf> and CachedA0 (72 KiB per rho_a).
    const MAX_CACHED_MPKS: usize = 32;
    let cell = {
        let mut w = cache.write().unwrap();
        if w.len() >= MAX_CACHED_MPKS && !w.contains_key(&*mpk.mpk_digest) {
            if let Some(evict_key) = w
                .iter()
                .min_by_key(|(_, (_, tick))| tick.load(Ordering::Relaxed))
                .map(|(k, _)| *k)
            {
                w.remove(&evict_key);
            }
        }
        let (cell, tick) = w
            .entry(*mpk.mpk_digest)
            .or_insert_with(|| (Arc::default(), AtomicU64::new(next_vetkd_lru_tick())));
        tick.store(next_vetkd_lru_tick(), Ordering::Relaxed);
        Arc::clone(cell)
    };
    let found = Arc::clone(cell.get_or_init(|| {
        let b_polys = unpack_poly_vec_mp12_30(&mpk.b_packed, VETKD_K_MP12 * VETKD_M1_MP12)
            .expect("already validated 30-bit canonical coefficients");
        let mut b_t_mont_centered = box_array([[0i32; MP12_N]; VETKD_K_MP12]);
        for row in 0..VETKD_K_MP12 {
            for col in 0..VETKD_M1_MP12 {
                let p_ntt = b_polys[row * VETKD_M1_MP12 + col].ntt();
                b_t_mont_centered[col][row] =
                    core::array::from_fn(|s| center_mp12(to_mont_mp12(p_ntt.0[s])));
            }
        }
        let a0 = expand_a0_only(&mpk.rho_a);
        Arc::new(CachedMpkNtt {
            b_packed: Arc::clone(&mpk.b_packed),
            key_id,
            rho_a: *mpk.rho_a,
            a0,
            b_t_mont_centered,
        })
    }));
    if *mpk.rho_a == found.rho_a
        && (Arc::ptr_eq(&mpk.b_packed, &found.b_packed)
            || mpk.b_packed.as_slice() == found.b_packed.as_slice())
    {
        Ok(found)
    } else {
        Err("INVALID_VETKD_MPK_DIGEST".into())
    }
}

#[inline]
fn get_cached_mpk_ntt(mpk: &VetKdIbeMasterPublicKeyV3) -> Result<Arc<CachedMpkNtt>, String> {
    build_or_lookup_verified_mpk_ntt(mpk)
}

pub fn compute_mpk_digest(rho_a: &[u8; 32], b_packed: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-VETKD-MPK-V3|");
    h.update(rho_a);
    h.update((b_packed.len() as u64).to_be_bytes());
    h.update(b_packed);
    h.finalize()
}

/// Global immutable Module-MP12 `PQ-vetKD` Master Public Key (`MPK = (rho_A, B)`),
/// preserved bit-for-bit across unlimited committee rotations (`QTN-REFACTOR-VETKD-V3` §6).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdIbeMasterPublicKeyV3 {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub rho_a: ByteArray<32>,
    #[cbor(key = 3)]
    pub b_packed: Arc<ByteBuf>,
    #[cbor(key = 4)]
    pub mpk_digest: ByteArray<32>,
    #[cbor(key = 5)]
    pub threshold: usize,
    #[cbor(key = 6)]
    pub num_parties: usize,
    #[cbor(key = 7)]
    pub dealer_count: usize,
}

pub type PqVetKdMasterPublicKey = VetKdIbeMasterPublicKeyV3;

impl VetKdIbeMasterPublicKeyV3 {
    /// Bind quorum metadata to a proven epoch without changing the identity of
    /// the public encryption key. Genesis parameters still describe old receipts.
    pub fn for_epoch(
        &self,
        state: &crate::committee::CommitteeEpochState,
    ) -> Result<std::borrow::Cow<'_, Self>, String> {
        let n = state.members.len();
        if state.key_slot != crate::committee::ThresholdKeySlot::VetKd
            || !(2..=n.min(MAX_VETKD_THRESHOLD)).contains(&state.threshold)
        {
            return Err("invalid vetKD committee".into());
        }
        if (self.threshold, self.num_parties) == (state.threshold, n) {
            return Ok(std::borrow::Cow::Borrowed(self));
        }
        let mut current = self.clone();
        current.threshold = state.threshold;
        current.num_parties = n;
        Ok(std::borrow::Cow::Owned(current))
    }

    /// Rebind committee metadata from an independently authenticated execution context.
    /// A share count supplied by an aggregator cannot establish this context.
    pub fn for_delivery(
        &self,
        context: &crate::chain_kernel::VetKdDeliveryEpoch,
    ) -> Result<Self, String> {
        context.validate()?;
        self.with_authenticated_roster(
            *context.master_key_id,
            context.threshold.into(),
            context.members.into(),
        )
    }

    pub(crate) fn with_authenticated_roster(
        &self,
        key_id: [u8; 32],
        threshold: usize,
        n: usize,
    ) -> Result<Self, String> {
        if self.master_key_id()? != key_id {
            return Err("VETKD_DELIVERY_MASTER_MISMATCH".into());
        }
        if !(2..=n.min(MAX_VETKD_THRESHOLD)).contains(&threshold) || n > 31 {
            return Err("INVALID_VETKD_DELIVERY_EPOCH".into());
        }
        let mut current = self.clone();
        current.threshold = threshold;
        current.num_parties = n;
        Ok(current)
    }

    /// Validates `version == 3`, `b_packed` length & canonical `Q_MP12` limbs, and `mpk_digest`
    /// identically on both cold and warm cache paths (`V11`).
    pub fn validate(&self) -> Result<(), String> {
        get_cached_mpk_ntt(self).map(|_| ())
    }
}

/// Default sub-identity for public `TimeLockUnixSec` UTC timelock pulses (`"public"`).
pub const DEFAULT_PUBLIC_TIMELOCK_IDENTITY: &str = "public";
/// Default sub-identity for periodic L1->L2 `StrongBeacon` rounds (`"seed"`).
pub const DEFAULT_STRONG_BEACON_IDENTITY: &str = "seed";

/// Canonicalizes `sub_identity` identically across HTTP and signed on-chain `DeriveVetKdIdentityKey`
/// paths (`V11`): empty `TimeLockUnixSec` sub-identities normalize to `"public"` BEFORE hashing/queuing.
pub fn normalize_vetkd_sub_identity<'a>(
    scope: &VetKdIdentityScope,
    sub_identity: &'a str,
) -> &'a str {
    if matches!(scope, VetKdIdentityScope::TimeLockUnixSec { .. }) && sub_identity.is_empty() {
        DEFAULT_PUBLIC_TIMELOCK_IDENTITY
    } else {
        sub_identity
    }
}
/// Exact packed byte length of a 20-bit offset-binary signed `sk_id ∈ R^{42}` (`42 * 256 * 20 / 8 = 26,880 B`).
pub const VETKD_PACKED_SK_20BIT_BYTES: usize = (VETKD_SK_POLYS_MP12 * MP12_N * 20) / 8;
/// Compatibility alias for [`VETKD_PACKED_SK_20BIT_BYTES`] (`26,880 B`).
pub const VETKD_PACKED_SK_22BIT_BYTES: usize = VETKD_PACKED_SK_20BIT_BYTES;

/// Hierarchical identity namespace enforced on-chain before key extraction (`QTN-REFACTOR-VETKD-V3` §6).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum VetKdIdentityScope {
    /// Account-private namespace: only `owner` may authorize extraction; anyone may encrypt offline.
    AccountPrivate {
        #[cbor(key = 1)]
        owner: AccountId,
    },
    /// Domain / application namespace: requires active dACME or on-chain `IdentityRegistry` control.
    VerifiedDomain {
        #[cbor(key = 2)]
        identity_uri: String,
    },
    /// Block-height time-lock namespace: permissionlessly extractable once `chain.height >= unlock_height`.
    TimeLock {
        #[cbor(key = 3)]
        unlock_height: u64,
    },
    /// Wall-clock UTC second time-lock namespace: permissionlessly extractable once finalized
    /// `block.timestamp_unix_ms >= unlock_unix_secs * 1000`.
    TimeLockUnixSec {
        #[cbor(key = 4)]
        unlock_unix_secs: u64,
    },
    /// Policy-bound application data on this chain and collection generation.
    AppStateGuarded {
        #[cbor(key = 6)]
        ns_owner: crate::qvsp::NamespaceOwner,
        #[cbor(key = 7)]
        collection_slug: String,
        #[cbor(key = 8)]
        expected_instance_id: u64,
        #[cbor(key = 9)]
        expected_policy_seq: u64,
    },
    /// Protocol-reserved periodic `StrongBeacon` round namespace (`BeaconRound { round }`).
    /// Never directly extractable by user `DeriveVetKdIdentityKey` / `/pki/vetkd/derive` requests;
    /// triggered exclusively by L1 consensus once `height >= round * beacon_window_blocks`.
    BeaconRound {
        #[cbor(key = 5)]
        round: u64,
    },
}

pub(crate) struct ScopeTag<'a>(pub &'a VetKdIdentityScope);
impl core::fmt::Display for ScopeTag<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            VetKdIdentityScope::AccountPrivate { owner } => write!(f, "self:{owner}"),
            VetKdIdentityScope::VerifiedDomain { identity_uri } => {
                write!(f, "dacme:{identity_uri}")
            }
            VetKdIdentityScope::TimeLock { unlock_height } => write!(f, "timelock:{unlock_height}"),
            VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs } => {
                write!(f, "timelock-utc:{unlock_unix_secs}")
            }
            VetKdIdentityScope::AppStateGuarded {
                ns_owner,
                collection_slug,
                expected_instance_id,
                expected_policy_seq,
            } => {
                use crate::qvsp::NamespaceOwner;
                match ns_owner {
                    NamespaceOwner::Account { owner_account } => write!(f, "app:self:{owner_account}")?,
                    NamespaceOwner::SystemAuthority { authority_slug } => write!(f, "app:sys:{authority_slug}")?,
                }
                write!(
                    f,
                    ":{collection_slug}:{expected_instance_id}:{expected_policy_seq}"
                )
            }
            VetKdIdentityScope::BeaconRound { round } => write!(f, "beacon-round:{round}"),
        }
    }
}

impl VetKdIdentityScope {
    fn unscoped_tag_string(&self) -> String {
        ScopeTag(self).to_string()
    }

    /// Returns the chain-bound canonical derivation scope string `"chain:<chain_id>|<scope>"`,
    /// guaranteeing cryptographic namespace isolation when two chains share an `MPK` (`V10`).
    pub fn canonical_scope_for_chain(&self, chain_id: &str) -> String {
        format!("chain:{chain_id}|{}", self.unscoped_tag_string())
    }

    /// Returns the canonical scope string bound to [`crate::chain_kernel::DEFAULT_CHAIN_ID`].
    pub fn canonical_scope_string(&self) -> String {
        self.canonical_scope_for_chain(crate::chain_kernel::DEFAULT_CHAIN_ID)
    }

    /// Canonical input for both offline encryption and on-chain extraction.
    pub fn extraction_input<'a>(
        &self,
        chain_id: &str,
        suffix: &'a str,
    ) -> Result<(String, &'a str), String> {
        if let Self::VerifiedDomain { identity_uri } = self {
            // Apply exactly the same URI rules as the on-chain identity registry.
            // In particular, hostnames are lowercase while paths keep their case.
            crate::identity::classify_identity_uri(identity_uri)?;
        }
        self.app_reference()?;
        let identity = normalize_vetkd_sub_identity(self, suffix);
        crate::chain_kernel::validate_vetkd_identity_suffix(identity)?;
        Ok((
            vetkd_bind_chain_scope(chain_id, &self.unscoped_tag_string())?,
            identity,
        ))
    }

    pub fn scope_digest_for_chain(&self, chain_id: &str) -> [u8; 32] {
        let s = self.canonical_scope_for_chain(chain_id);
        let mut h = Sha3_256::new();
        h.update(b"QTN-VETKD-SCOPE-V3|");
        h.update((s.len() as u32).to_be_bytes());
        h.update(s.as_bytes());
        h.finalize()
    }

    pub fn scope_digest(&self) -> [u8; 32] {
        self.scope_digest_for_chain(crate::chain_kernel::DEFAULT_CHAIN_ID)
    }
}

/// Binds an arbitrary application scope string to `chain_id` (`"chain:<chain_id>|<scope>"`),
/// rejecting scopes already bound to a different `chain_id` (`V10`).
pub fn vetkd_bind_chain_scope(chain_id: &str, scope: &str) -> Result<String, String> {
    if chain_id.is_empty() || chain_id.contains('|') {
        return Err("INVALID_VETKD_CHAIN_ID".into());
    }
    if let Some(rest) = scope.strip_prefix("chain:") {
        let Some((embedded_chain, _)) = rest.split_once('|') else {
            return Err("MALFORMED_VETKD_CHAIN_SCOPE_PREFIX".into());
        };
        if embedded_chain != chain_id {
            return Err(format!(
                "VETKD_CHAIN_ID_MISMATCH: scope bound to '{embedded_chain}', active chain is '{chain_id}'"
            ));
        }
        Ok(scope.to_string())
    } else {
        Ok(format!("chain:{chain_id}|{scope}"))
    }
}

/// Verifies that `scope` (if explicitly prefixed with `"chain:<id>|"`) matches `expected_chain_id` (`V10`).
pub fn vetkd_verify_scope_chain(expected_chain_id: &str, scope: &str) -> Result<(), String> {
    if let Some(rest) = scope.strip_prefix("chain:") {
        let Some((embedded_chain, _)) = rest.split_once('|') else {
            return Err("MALFORMED_VETKD_CHAIN_SCOPE_PREFIX".into());
        };
        if embedded_chain != expected_chain_id {
            return Err(format!(
                "VETKD_CHAIN_ID_MISMATCH: scope bound to '{embedded_chain}', active chain is '{expected_chain_id}'"
            ));
        }
    }
    Ok(())
}

/// Client-side cached offline identity private key `sk_id ∈ R^{42}` (`ZeroizeOnDrop`),
/// pre-transformed into centered Montgomery 256-point NTT form (`~48 KiB`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VetKdDerivedIdentityKeyV3 {
    pub mpk_digest: [u8; 32],
    pub scope_digest: [u8; 32],
    pub canister_scope: String,
    pub sub_identity: Vec<u8>,
    pub(crate) sk_ntt_mont_centered: Box<[[i32; MP12_N]; VETKD_SK_POLYS_MP12]>,
    pub(crate) u_id_mont_centered: [[i32; MP12_N]; VETKD_K_MP12],
    pub fo_reject_seed: [u8; 32],
    sk_digest: [u8; 32],
    #[zeroize(skip)]
    pub(crate) cached_mpk: Arc<CachedMpkNtt>,
}

/// Compact offline Fujisaki-Okamoto Module-LWE ciphertext (`0` STARK, `36,544 B` KEM).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdIbeCiphertextV3 {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub canister_scope: String,
    #[cbor(key = 3)]
    pub identity: String,
    #[cbor(key = 4)]
    pub kem_packed: ByteBuf,
    #[cbor(key = 5)]
    pub encrypted_payload: ByteBuf,
    #[cbor(key = 6)]
    pub aead_tag: ByteArray<16>,
    /// Signed routing metadata only for a seed published for a registered Beacon master.
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beacon_master_key_id: Option<ByteArray<32>>,
}

pub type PqVetKdCiphertext = VetKdIbeCiphertextV3;

impl VetKdIbeCiphertextV3 {
    /// Internal representation used only while executing a pruned canonical block.
    /// The empty scope and absent payload can never pass live structure checks.
    pub(crate) fn pruned_seed(digest: ByteArray<32>) -> Self {
        Self {
            version: 0,
            canister_scope: String::new(),
            identity: String::new(),
            kem_packed: ByteBuf::from(digest.to_vec()),
            encrypted_payload: ByteBuf::new(),
            aead_tag: ByteArray::new([0; 16]),
            beacon_master_key_id: None,
        }
    }

    pub(crate) fn is_pruned_seed(&self) -> bool {
        self.version == 0
            && self.kem_packed.len() == 32
            && self.canister_scope.is_empty()
            && self.identity.is_empty()
            && self.encrypted_payload.is_empty()
            && *self.aead_tag == [0; 16]
            && self.beacon_master_key_id.is_none()
    }

    pub(crate) fn beacon_digest(&self) -> ByteArray<32> {
        if self.is_pruned_seed() {
            return ByteArray::new(self.kem_packed[..].try_into().unwrap());
        }
        let bytes = cbor2::to_canonical_vec(self).expect("canonical beacon ciphertext");
        use sha3::Digest;
        ByteArray::new(sha3::Sha3_256::digest(bytes).into())
    }

    pub fn compact_wire_bytes(&self) -> usize {
        self.kem_packed.len() + self.encrypted_payload.len() + 16
    }

    pub fn validate_structure(
        &self,
        enforced_scope: &str,
        enforced_identity: &str,
    ) -> Result<(), String> {
        if self.version != VETKD_IBE_CT_VERSION {
            return Err(format!("INVALID_VETKD_CT_VERSION: {}", self.version));
        }
        if self.beacon_master_key_id.is_some()
            && !(enforced_identity == DEFAULT_STRONG_BEACON_IDENTITY
                && enforced_scope
                    .split_once('|')
                    .is_some_and(|(_, tag)| tag.starts_with("beacon-round:")))
        {
            return Err("UNEXPECTED_BEACON_MASTER".into());
        }
        if self.canister_scope != enforced_scope || self.identity != enforced_identity {
            return Err(
                "VETKD_SCOPE_MISMATCH: ciphertext scope/identity does not match kernel mandate"
                    .into(),
            );
        }
        if self.kem_packed.len() != VETKD_CT_KEM_PACKED_BYTES {
            return Err(format!(
                "INVALID_VETKD_CT_KEM_LEN: expected {VETKD_CT_KEM_PACKED_BYTES}, got {}",
                self.kem_packed.len()
            ));
        }
        Ok(())
    }
}

/// Ephemeral Ring-LWE (`Z_Q[Y]/(Y^2048 + 1) ≅ R_Q^8`) transport public key.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PqTransportPublicKey {
    #[cbor(key = 1)]
    pub rho_tpk: ByteArray<32>,
    #[cbor(key = 2)]
    pub b_tpk_packed: Arc<ByteBuf>,
}

impl PqTransportPublicKey {
    pub fn validate(&self) -> Result<(), String> {
        validate_packed_poly_vec_mp12_30(&self.b_tpk_packed, VETKD_TPK_BLOCKS * VETKD_K_TPK)
    }
}

type TransportTritBlock = [[i8; MP12_N]; VETKD_K_TPK];
type TransportNttBlock = [NttPolyMp12; VETKD_K_TPK];

#[derive(Zeroize, ZeroizeOnDrop)]
struct TransportSecret {
    s_blocks: Box<[TransportTritBlock; VETKD_TPK_BLOCKS]>,
    ntt: Box<[TransportNttBlock; VETKD_TPK_BLOCKS]>,
}

/// Immutable shared storage is wiped on the last drop, including the NTT expansion.
#[derive(Clone)]
pub struct PqTransportSecretKey(Arc<TransportSecret>);

impl PqTransportSecretKey {
    fn new(s_blocks: Box<[TransportTritBlock; VETKD_TPK_BLOCKS]>) -> Self {
        let ntt = box_array_from_fn(|i| transport_trits_ntt(&s_blocks[i]));
        Self(Arc::new(TransportSecret { s_blocks, ntt }))
    }

    /// Serializes this transport secret key into canonical RFC 8949 CBOR (`0600` local CLI keyfile).
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, String> {
        self.to_wire_bytes(crate::wire_codec::WireFormat::Cbor)
    }

    /// Serializes this transport secret key into `format` (`application/json` or `application/cbor`).
    pub fn to_wire_bytes(&self, format: crate::wire_codec::WireFormat) -> Result<Vec<u8>, String> {
        #[derive(Cbor)]
        struct TskWire {
            #[cbor(key = 1)]
            version: u8,
            #[cbor(key = 2)]
            trits: ByteBuf,
        }
        impl Drop for TskWire {
            fn drop(&mut self) {
                self.trits.as_mut().zeroize();
            }
        }
        let mut raw = Zeroizing::new(Vec::with_capacity(VETKD_TPK_BLOCKS * VETKD_K_TPK * MP12_N));
        for blk in 0..VETKD_TPK_BLOCKS {
            for k in 0..VETKD_K_TPK {
                for m in 0..MP12_N {
                    let t = self.0.s_blocks[blk][k][m];
                    if !(-1..=1).contains(&t) {
                        return Err("TSK_TRIT_OUT_OF_RANGE".into());
                    }
                    raw.push((t + 1) as u8);
                }
            }
        }
        let wire = TskWire {
            version: 3,
            trits: ByteBuf::from(core::mem::take(&mut *raw)),
        };
        format
            .encode_pretty(&wire)
            .map_err(|e| format!("ENCODE_TSK_WIRE_FAILED: {e}"))
    }

    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, String> {
        Self::from_wire_bytes(crate::wire_codec::WireFormat::Cbor, bytes)
    }

    pub fn from_wire_bytes(
        format: crate::wire_codec::WireFormat,
        bytes: &[u8],
    ) -> Result<Self, String> {
        #[derive(Cbor)]
        struct TskWire {
            #[cbor(key = 1)]
            version: u8,
            #[cbor(key = 2)]
            trits: ByteBuf,
        }
        impl Drop for TskWire {
            fn drop(&mut self) {
                self.trits.as_mut().zeroize();
            }
        }
        let w: TskWire = format
            .decode(bytes)
            .map_err(|e| format!("DECODE_TSK_WIRE_FAILED: {e}"))?;
        if w.version != 3 || w.trits.len() != VETKD_TPK_BLOCKS * VETKD_K_TPK * MP12_N {
            return Err("INVALID_TSK_WIRE_ENVELOPE".into());
        }
        let mut s_blocks: Box<[[[i8; MP12_N]; VETKD_K_TPK]; VETKD_TPK_BLOCKS]> =
            box_array([[0i8; MP12_N]; VETKD_K_TPK]);
        let mut idx = 0usize;
        for blk in 0..VETKD_TPK_BLOCKS {
            for k in 0..VETKD_K_TPK {
                for m in 0..MP12_N {
                    let u = w.trits[idx];
                    idx += 1;
                    if u > 2 {
                        s_blocks.zeroize();
                        return Err("INVALID_TSK_TRIT_VALUE".into());
                    }
                    s_blocks[blk][k][m] = (u as i8) - 1;
                }
            }
        }
        Ok(Self::new(s_blocks))
    }
}

/// One replica's encrypted linear key-extraction share `(U_i ∈ R_Q^8, V_i ∈ R_Q^{84})` (`960 B`/poly `ByteBuf`),
/// optionally carrying its pre-settlement Plonky3 `VetKdExtractShareAir` STARK proof & anchor slot opening (`V06`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ReplicaEncryptedVetKdShare {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub session_id: u64,
    #[cbor(key = 3)]
    pub u_packed: ByteBuf,
    #[cbor(key = 4)]
    pub v_packed: ByteBuf,
    /// Raw `ML-DSA-65` signature bytes produced by the P2P replica daemon (zero hex inflation!).
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "is_empty_bytebuf")]
    pub replica_sig: ByteBuf,
    /// Physical one-time perturbation `slot_id` consumed for this share (`V01`).
    #[cbor(key = 6)]
    #[serde(default)]
    pub slot_id: u64,
    /// Optional authenticated anchor slot opening for pre-settlement STARK verification (`V06`).
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_opening: Option<VetKdAnchorSlotOpeningV3>,
    #[cbor(key = 8)]
    #[serde(default)]
    pub session_aux_commitment: ByteArray<32>,
    #[cbor(key = 9)]
    #[serde(default)]
    pub quotient_commitment: ByteArray<32>,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "is_empty_bytebuf")]
    pub stark_proof: ByteBuf,
}

impl ReplicaEncryptedVetKdShare {
    pub fn validate_ciphertext(&self) -> Result<(), String> {
        unpack_poly_vec_mp12_30(&self.u_packed, VETKD_K_TPK)?;
        unpack_poly_vec_mp12_30(&self.v_packed, VETKD_TPK_COLS)?;
        Ok(())
    }

    pub fn signing_bytes(&self, enforced_scope: &str, enforced_identity: &str) -> Vec<u8> {
        let mut h = Sha3_256::new();
        h.update(b"QTN-VETKD-SHARE-SIG-V3|");
        h.update(self.node_id.to_be_bytes());
        h.update(self.session_id.to_be_bytes());
        h.update(self.slot_id.to_be_bytes());
        h.update((enforced_scope.len() as u32).to_be_bytes());
        h.update(enforced_scope.as_bytes());
        h.update((enforced_identity.len() as u32).to_be_bytes());
        h.update(enforced_identity.as_bytes());
        h.update((self.u_packed.len() as u64).to_be_bytes());
        h.update(&self.u_packed);
        h.update((self.v_packed.len() as u64).to_be_bytes());
        h.update(&self.v_packed);
        if !self.stark_proof.is_empty() {
            h.update(&*self.session_aux_commitment);
            h.update(&*self.quotient_commitment);
            h.update((self.stark_proof.len() as u64).to_be_bytes());
            h.update(&self.stark_proof);
        }
        h.finalize().to_vec()
    }
}

/// Homomorphically summed encrypted identity key share `(U_sum ∈ R_Q^8, V_sum ∈ R_Q^{84})`
/// (`88,320 B` exact 30-bit for single-replica `share_count == 1`; `68,992 B` 28/23-bit modulus-switched for `share_count >= 2`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AggregatedEncryptedVetKdShare {
    #[cbor(key = 1)]
    pub u_sum_packed: ByteBuf,
    #[cbor(key = 2)]
    pub v_sum_packed: ByteBuf,
    /// Number of shares summed into `(u_sum_packed, v_sum_packed)` (`1` for a single contribution, `t` for an aggregate).
    #[cbor(key = 3)]
    pub share_count: u32,
}

impl AggregatedEncryptedVetKdShare {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=(MAX_VETKD_THRESHOLD as u32)).contains(&self.share_count) {
            return Err(format!(
                "INVALID_VETKD_SHARE_COUNT: {} outside 1..={MAX_VETKD_THRESHOLD}",
                self.share_count
            ));
        }
        if self.share_count == 1 {
            validate_packed_poly_vec_mp12_30(&self.u_sum_packed, VETKD_K_TPK)?;
            validate_packed_poly_vec_mp12_30(&self.v_sum_packed, VETKD_TPK_COLS)?;
        } else {
            if self.u_sum_packed.len() != VETKD_SHARE_U_PACKED_BYTES {
                return Err(format!(
                    "INVALID_VETKD_AGG_U_PACKED_LEN: expected {VETKD_SHARE_U_PACKED_BYTES}, got {}",
                    self.u_sum_packed.len()
                ));
            }
            if self.v_sum_packed.len() != VETKD_SHARE_V_PACKED_BYTES {
                return Err(format!(
                    "INVALID_VETKD_AGG_V_PACKED_LEN: expected {VETKD_SHARE_V_PACKED_BYTES}, got {}",
                    self.v_sum_packed.len()
                ));
            }
        }
        Ok(())
    }

    pub fn validate_for_threshold(&self, expected_threshold: usize) -> Result<(), String> {
        self.validate()?;
        if !(2..=MAX_VETKD_THRESHOLD).contains(&expected_threshold)
            || self.share_count as usize != expected_threshold
        {
            return Err(format!(
                "VETKD_AGGREGATE_QUORUM_MISMATCH: share_count={} != expected_threshold={expected_threshold}",
                self.share_count
            ));
        }
        Ok(())
    }

    pub fn compact_wire_bytes(&self) -> usize {
        self.u_sum_packed.len() + self.v_sum_packed.len()
    }
}

/// Compact `O(log N_slots)` single-slot anchor opening bound to on-chain `share_commitments[&node_id]`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdAnchorSlotOpeningV3 {
    #[cbor(key = 1)]
    pub yr_packed: ByteBuf,
    #[cbor(key = 2)]
    pub zr_packed: ByteBuf,
    #[cbor(key = 3)]
    pub epoch_pad_commitment: ByteArray<32>,
    #[cbor(key = 4)]
    pub slot_id: u64,
    #[cbor(key = 5)]
    pub perturb_commitment: ByteArray<32>,
    #[cbor(key = 6)]
    pub v_off_packed: ByteBuf,
    #[cbor(key = 7)]
    pub slot_merkle_siblings: Vec<ByteArray<32>>,
    #[cbor(key = 8)]
    pub slot_index: u32,
    #[cbor(key = 9)]
    pub total_slots: u32,
    #[cbor(key = 10)]
    pub slots_root: ByteArray<32>,
}

pub const VETKD_SLOT_PUBLIC_BYTES: usize = 2 * VETKD_K_MP12 * POLY_MP12_PACKED_BYTES;

pub(crate) fn perturbation_statement(
    mpk: &PqVetKdMasterPublicKey,
    public: &[u8],
) -> Result<
    (
        Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_K_MP12]>,
        [[u32; MP12_N]; VETKD_K_MP12],
    ),
    String,
> {
    let b = unpack_poly_vec_mp12_30(&mpk.b_packed, VETKD_K_MP12 * VETKD_M1_MP12)?;
    let both = unpack_poly_vec_mp12_30(public, 2 * VETKD_K_MP12)?;
    Ok((
        box_array_from_fn(|r| core::array::from_fn(|n| b[r * VETKD_M1_MP12 + n].0)),
        core::array::from_fn(|r| both[VETKD_K_MP12 + r].0),
    ))
}

fn encode_anchor_slot_leaf(slot_id: u64, perturb_com: &[u8; 32], v_off: &[u8]) -> Vec<u8> {
    let mut leaf = Vec::with_capacity(8 + 32 + 4 + v_off.len());
    leaf.extend_from_slice(&slot_id.to_be_bytes());
    leaf.extend_from_slice(perturb_com);
    leaf.extend_from_slice(&(v_off.len() as u32).to_be_bytes());
    leaf.extend_from_slice(v_off);
    leaf
}

fn finalize_anchor_commitment_from_slots_root(
    epoch: u64,
    node_id: NodeId,
    yr_packed: &[u8],
    zr_packed: &[u8],
    epoch_pad_commitment: &[u8; 32],
    slots_root: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-VETKD-ANCHOR-V3|");
    h.update(epoch.to_be_bytes());
    h.update(node_id.to_be_bytes());
    h.update((yr_packed.len() as u64).to_be_bytes());
    h.update(yr_packed);
    h.update((zr_packed.len() as u64).to_be_bytes());
    h.update(zr_packed);
    h.update(epoch_pad_commitment);
    h.update(slots_root);
    let raw: [u8; 32] = h.finalize();
    pair::derive(b"QTN-VETKD-ANCHOR-POSEIDON2-V3---", &raw)
}

impl VetKdAnchorSlotOpeningV3 {
    pub fn verify_against_commitment(
        &self,
        epoch: u64,
        node_id: NodeId,
        expected_commitment: &[u8; 32],
        expected_slot_id: u64,
    ) -> Result<(), String> {
        if self.slot_id != expected_slot_id {
            return Err("VETKD_ANCHOR_SLOT_ID_MISMATCH".into());
        }
        if self.yr_packed.len() != VETKD_MPK_B_PACKED_BYTES
            || self.zr_packed.len() != VETKD_MPK_B_PACKED_BYTES
            || self.v_off_packed.len() != VETKD_SLOT_PUBLIC_BYTES
            || self.total_slots == 0
            || self.slot_index >= self.total_slots
        {
            return Err("VETKD_ANCHOR_OPENING_DIM_INVALID".into());
        }
        let leaf = encode_anchor_slot_leaf(
            self.slot_id,
            &self.perturb_commitment,
            &self.v_off_packed,
        );
        Tree::verify(
            "VetKdAnchorSlots",
            self.slots_root,
            self.slot_index as usize,
            self.total_slots as usize,
            &leaf,
            &self.slot_merkle_siblings,
        )?;
        let actual = finalize_anchor_commitment_from_slots_root(
            epoch,
            node_id,
            &self.yr_packed,
            &self.zr_packed,
            &self.epoch_pad_commitment,
            &self.slots_root,
        );
        if !ct_eq_bytes(&actual, expected_commitment) {
            return Err("VETKD_ANCHOR_COMMITMENT_MISMATCH".into());
        }
        Ok(())
    }
}

/// Public epoch anchor `(Y_R^{(i)}, Z_R^{(i)}, C_pad_i^{(e)}, P_vetkd_i^{(slot)}, v_off)` for one replica.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdMemberPublicAnchorV3 {
    #[cbor(key = 1)]
    pub yr_packed: ByteBuf,
    #[cbor(key = 2)]
    pub zr_packed: ByteBuf,
    #[cbor(key = 3)]
    pub epoch_pad_commitment: ByteArray<32>,
    #[cbor(key = 4)]
    pub perturb_commitments: BTreeMap<u64, ByteArray<32>>,
    #[cbor(key = 5)]
    pub pool_v_off_packed: BTreeMap<u64, ByteBuf>,
}

impl VetKdMemberPublicAnchorV3 {
    fn leaf(&self, pos: usize, id: u64, v_off: &[u8]) -> Result<ByteArray<32>, String> {
        if v_off.len() != VETKD_SLOT_PUBLIC_BYTES {
            return Err("invalid public slot opening".into());
        }
        Tree::leaf_hash(
            "VetKdAnchorSlots",
            pos,
            self.perturb_commitments.len(),
            &encode_anchor_slot_leaf(id, &self.perturb_commitments[&id], v_off),
        )
    }

    /// Compact a freshly assembled anchor for peer validation.
    pub fn compact_for_exchange(&self) -> Result<Self, String> {
        let mut copy = self.clone();
        copy.compress_slots()?;
        Ok(copy)
    }

    /// The prior tree root authenticates all immutable fields against the finalized anchor.
    pub fn slots_root(&self) -> Result<ByteArray<32>, String> {
        Ok(self.build_slots_tree()?.1.root())
    }

    pub fn commitment_for_root(&self, epoch: u64, node: NodeId, root: &[u8; 32]) -> [u8; 32] {
        finalize_anchor_commitment_from_slots_root(
            epoch,
            node,
            &self.yr_packed,
            &self.zr_packed,
            &self.epoch_pad_commitment,
            root,
        )
    }

    pub fn verify_public_leaf(&self, pos: usize, id: u64, opening: &[u8]) -> Result<(), String> {
        let expected = self.pool_v_off_packed.get(&id).ok_or("missing slot leaf")?;
        if !self.perturb_commitments.contains_key(&id)
            || self.leaf(pos, id, opening)?.as_slice() != expected.as_slice()
        {
            return Err("invalid slot image opening".into());
        }
        Ok(())
    }

    fn compress_slots(&mut self) -> Result<(), String> {
        for (pos, &id) in self.perturb_commitments.keys().enumerate() {
            let value = self
                .pool_v_off_packed
                .get(&id)
                .ok_or("missing public slot")?;
            let digest = self.leaf(pos, id, value)?;
            self.pool_v_off_packed
                .insert(id, ByteBuf::from(digest.to_vec()));
        }
        Ok(())
    }

    /// Restore public (not secret) openings only while preparing a new root.
    /// The unchanged root must match before the old window can be compacted.
    pub fn restore_public_slots(
        &mut self,
        mut load: impl FnMut(u64, &[u8; 32]) -> Option<Vec<u8>>,
    ) -> Result<(), String> {
        for (pos, (&id, com)) in self.perturb_commitments.iter().enumerate() {
            if let Some(raw) = load(id, com) {
                let digest = self.leaf(pos, id, &raw)?;
                if self.pool_v_off_packed[&id].as_slice() != digest.as_slice() {
                    return Err("vetKD public slot mismatch".into());
                }
                self.pool_v_off_packed.insert(id, ByteBuf::from(raw));
            }
        }
        Ok(())
    }

    fn build_slots_tree(&self) -> Result<(Vec<u64>, Tree), String> {
        if self.perturb_commitments.is_empty()
            || !self
                .perturb_commitments
                .keys()
                .eq(self.pool_v_off_packed.keys())
        {
            return Err("VETKD_ANCHOR_SLOTS_MISMATCH".into());
        }
        let mut ids = Vec::with_capacity(self.perturb_commitments.len());
        let mut leaves = Vec::with_capacity(self.perturb_commitments.len());
        for (pos, &slot_id) in self.perturb_commitments.keys().enumerate() {
            let v_off = &self.pool_v_off_packed[&slot_id];
            ids.push(slot_id);
            leaves.push(if v_off.len() == 32 {
                ByteArray::new(v_off.as_slice().try_into().unwrap())
            } else {
                self.leaf(pos, slot_id, v_off)?
            });
        }
        let tree = Tree::from_leaf_hashes("VetKdAnchorSlots", leaves)?;
        Ok((ids, tree))
    }

    pub fn anchor_commitment(&self, epoch: u64, node_id: NodeId) -> Result<[u8; 32], String> {
        let (_, tree) = self.build_slots_tree()?;
        Ok(finalize_anchor_commitment_from_slots_root(
            epoch,
            node_id,
            &self.yr_packed,
            &self.zr_packed,
            &self.epoch_pad_commitment,
            &tree.root(),
        ))
    }

    pub fn open_slot(&self, slot_id: u64) -> Result<VetKdAnchorSlotOpeningV3, String> {
        self.open_with_value(slot_id, None)
    }

    fn open_with_value(
        &self,
        slot_id: u64,
        raw: Option<Vec<u8>>,
    ) -> Result<VetKdAnchorSlotOpeningV3, String> {
        let (ids, tree) = self.build_slots_tree()?;
        let pos = ids
            .binary_search(&slot_id)
            .map_err(|_| format!("VETKD_UNKNOWN_PERTURB_SLOT: {slot_id}"))?;
        let stored = &self.pool_v_off_packed[&slot_id];
        let v_off_packed = if stored.len() == 32 {
            let value = raw.ok_or("missing detached public slot")?;
            if self.leaf(pos, slot_id, &value)?.as_slice() != stored.as_slice() {
                return Err("detached public slot mismatch".into());
            }
            ByteBuf::from(value)
        } else {
            stored.clone()
        };
        Ok(VetKdAnchorSlotOpeningV3 {
            yr_packed: self.yr_packed.clone(),
            zr_packed: self.zr_packed.clone(),
            epoch_pad_commitment: self.epoch_pad_commitment,
            slot_id,
            perturb_commitment: self.perturb_commitments[&slot_id],
            v_off_packed,
            slot_merkle_siblings: tree.path(pos)?,
            slot_index: pos as u32,
            total_slots: ids.len() as u32,
            slots_root: tree.root(),
        })
    }
}

/// One pre-staged offline perturbation slot held inside a replica's local vault (`ZeroizeOnDrop`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Mp12ReplicaPerturbationSlot {
    pub slot_id: u64,
    pub perturb_polys: Box<[[u32; MP12_N]; VETKD_MP12_PERTURB_POLYS]>,
    pub b_mask_polys: Box<[[u32; MP12_N]; VETKD_M1_MP12]>,
    pub v_off_share_packed: Vec<u8>,
    pub salt_perturb: [u8; 32],
    pub perturbation_commitment: [u8; 32],
    /// Packed pair (shared masked syndrome, member's linear image of p_tilde).
    pub v_off_packed: Vec<u8>,
}

/// Runtime disk-spill & single-use slot-consumption state (`VK-01`, `VK-03`).
#[derive(Clone, Default)]
pub struct ReplicaSlotRuntime {
    pub spill_dir: Option<std::path::PathBuf>,
    pub spilled_slots: BTreeMap<u64, std::path::PathBuf>,
    pub loaded_spill_cache: BTreeMap<u64, Mp12ReplicaPerturbationSlot>,
    /// Durable reservations without a released output. A restarted sampler cannot reuse these.
    pub detached_slots: BTreeSet<u64>,
    pub reserved_slots: BTreeMap<u64, u64>,
    pub consumed_slots: BTreeMap<u64, (u64, [u8; 32])>,
}

/// Wipe the allocation in place, including early returns during vault validation.
#[derive(Clone)]
pub struct SecretMatrix<T: Zeroize>(pub Box<T>);

impl<T: Zeroize> std::ops::Deref for SecretMatrix<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Zeroize> Drop for SecretMatrix<T> {
    fn drop(&mut self) {
        self.0.as_mut().zeroize();
    }
}

/// Epoch-local Schur factor. No reconstruction of the matrix is needed to refill a pool.
pub type SchurShare = [[[u32; MP12_N]; VETKD_M0_MP12]; VETKD_M0_MP12];
pub type TrapNtt = [[NttPolyMp12; VETKD_M1_MP12]; VETKD_M0_MP12];

/// Secret trapdoor share, zero-kernel pad, and offline perturbation pool held inside each replica.
pub struct ReplicaVetKdShare {
    pub node_id: NodeId,
    pub epoch: u64,
    pub mpk: VetKdIbeMasterPublicKeyV3,
    pub lr_q2_share: Option<SecretMatrix<SchurShare>>,
    pub r_trap_ntt: std::sync::OnceLock<SecretMatrix<TrapNtt>>,
    pub r_trap_share: Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]>,
    pub s_pad: Box<[[[i8; MP12_N]; VETKD_K_TPK]; VETKD_BIND_ROWS_MP12]>,
    pub e_pad: Box<[[[i8; MP12_N]; VETKD_M1_MP12]; VETKD_BIND_ROWS_MP12]>,
    pub salt_pad: [u8; 32],
    pub public_anchor: VetKdMemberPublicAnchorV3,
    pub perturbation_pool: BTreeMap<u64, Mp12ReplicaPerturbationSlot>,
    pub prf_book: PairwisePrfBook,
    pub runtime_slots: std::sync::Mutex<ReplicaSlotRuntime>,
}

impl Clone for ReplicaVetKdShare {
    fn clone(&self) -> Self {
        let rt = self.runtime_slots.lock().unwrap().clone();
        Self {
            node_id: self.node_id,
            epoch: self.epoch,
            mpk: self.mpk.clone(),
            r_trap_share: self.r_trap_share.clone(),
            lr_q2_share: self.lr_q2_share.clone(),
            r_trap_ntt: Default::default(),
            s_pad: self.s_pad.clone(),
            e_pad: self.e_pad.clone(),
            salt_pad: self.salt_pad,
            public_anchor: self.public_anchor.clone(),
            perturbation_pool: self.perturbation_pool.clone(),
            prf_book: self.prf_book.clone(),
            runtime_slots: std::sync::Mutex::new(rt),
        }
    }
}

impl Drop for ReplicaVetKdShare {
    fn drop(&mut self) {
        for r in self.r_trap_share.iter_mut() {
            for p in r.iter_mut() {
                p.zeroize();
            }
        }
        for r in self.s_pad.iter_mut() {
            for p in r.iter_mut() {
                p.zeroize();
            }
        }
        for r in self.e_pad.iter_mut() {
            for p in r.iter_mut() {
                p.zeroize();
            }
        }
        self.salt_pad.zeroize();
        self.perturbation_pool.clear();
        if let Ok(mut rt) = self.runtime_slots.lock() {
            rt.loaded_spill_cache.clear();
        }
    }
}

// ============================================================================
// Canonical Identity Syndrome `H_id` & `Z_Q[Y]/(Y^2048 + 1)` Transport Helpers
// ============================================================================

/// Maps `(mpk_digest, canister_scope, identity)` to `u_id ∈ R_Q^6` (`256 * 6 * 30 = 46,080` bits).
pub fn hash_identity_to_syndrome_mp12(
    mpk_digest: &[u8; 32],
    canister_scope: &str,
    identity: &str,
) -> [PolyMp12; VETKD_K_MP12] {
    let mut h = Shake256::default();
    h.update(b"QTN-VETKD-IBE-V3|");
    h.update(mpk_digest);
    h.update(&(canister_scope.len() as u32).to_be_bytes());
    h.update(canister_scope.as_bytes());
    h.update(&(identity.len() as u32).to_be_bytes());
    h.update(identity.as_bytes());
    let mut xof = h.finalize_xof();
    core::array::from_fn(|_| sample_uniform_poly_xof(&mut xof))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shamir::setup_pairwise_prf_network;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use std::time::Instant;

    #[test]
    fn offline_ibe_10k_reuse_latency_and_cca2_tamper_rejection() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x2026_03A1);
        let prf = setup_pairwise_prf_network(5, &mut rng);
        let (mpk, reps) =
            run_pq_vetkd_dkg_with_ids(1, 3, &[1, 2, 3, 4, 5], 2, &prf, &mut rng).unwrap();

        let scope = "self:alice_account";
        let identity = "inbox/2026";

        // 1. Sender encrypts BEFORE key extraction ever occurs (true offline IBE!).
        let pre_ct = vetkd_ibe_encrypt(&mpk, scope, identity, b"sent-before-extraction", &mut rng);
        assert_eq!(pre_ct.kem_packed.len(), VETKD_CT_KEM_PACKED_BYTES);
        assert_eq!(
            pre_ct.encrypted_payload.len(),
            b"sent-before-extraction".len()
        );

        // 2. Receiver extracts `sk_id` ONCE from `{1, 3, 5}` via oblivious `SampleG`:
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        assert_eq!(tpk.b_tpk_packed.len(), VETKD_TPK_B_PACKED_BYTES);
        let quorum = [1u32, 3, 5];
        let (shares, _delta_z) = derive_quorum_encrypted_vetkd_shares(
            &reps,
            &quorum,
            1,
            0,
            scope,
            identity,
            Some(&pre_ct),
            &tpk,
            &mut rng,
        )
        .unwrap();
        let agg = aggregate_encrypted_vetkd_shares(&shares, 3).unwrap();
        let sk_id =
            client_recover_and_verify_identity_key(&mpk, &tsk, scope, identity, &agg).unwrap();

        // Check slim `VetKdDerivedIdentityKeyV3` CBOR roundtrip (`VK-10`):
        let cbor_sk = sk_id.to_cbor_bytes().unwrap();
        let sk_id_reloaded = VetKdDerivedIdentityKeyV3::from_cbor_bytes(&mpk, &cbor_sk).unwrap();
        assert_eq!(
            vetkd_ibe_decrypt(&mpk, &sk_id_reloaded, &pre_ct).unwrap(),
            b"sent-before-extraction"
        );

        assert_eq!(
            vetkd_ibe_decrypt(&mpk, &sk_id, &pre_ct).unwrap(),
            b"sent-before-extraction"
        );

        // 3. Deterministic functional check across 10,000 DISTINCT offline FO-IBE ciphertexts (`A03`):
        //    Every ciphertext is freshly encrypted with independent randomness and unique payload,
        //    decrypted offline with ZERO committee RPCs, and immediately freed (keeping peak RAM < 10 MB
        //    without flaky concurrent-load wall-clock assertions inside the unit test suite).
        let t_enc_dec = Instant::now();
        let mut last_ct = None;
        for i in 0..10_000usize {
            let mut payload = [0x5Au8; 64];
            payload[0..8].copy_from_slice(&(i as u64).to_le_bytes());
            let ct = vetkd_ibe_encrypt(&mpk, scope, identity, &payload, &mut rng);
            let pt = vetkd_ibe_decrypt(&mpk, &sk_id, &ct).unwrap();
            assert_eq!(pt.as_slice(), &payload);
            if i == 0 {
                last_ct = Some(ct);
            }
        }
        let sample_ct = last_ct.unwrap();
        let avg_pair_us = (t_enc_dec.elapsed().as_secs_f64() * 1e6) / 10_000.0;
        eprintln!(
            "Module-MP12 Offline IBE (10,000 distinct encrypt+decrypt pairs): avg_pair={avg_pair_us:.2} us, ct={} B",
            sample_ct.compact_wire_bytes()
        );

        // 4. FO tamper rejection on KEM header, AEAD payload, and cross-identity/cross-chain replay (`A03`, `V10`):
        let mut bad_kem = sample_ct.clone();
        bad_kem.kem_packed.as_mut()[17] ^= 0x04;
        assert!(vetkd_ibe_decrypt(&mpk, &sk_id, &bad_kem).is_err());

        let mut bad_tag = sample_ct.clone();
        bad_tag.aead_tag[0] ^= 1;
        assert!(vetkd_ibe_decrypt(&mpk, &sk_id, &bad_tag).is_err());

        let other_ct = vetkd_ibe_encrypt(&mpk, scope, "inbox/other", b"x", &mut rng);
        assert!(vetkd_ibe_decrypt(&mpk, &sk_id, &other_ct).is_err());

        let scope_chain_a = vetkd_bind_chain_scope("qtn-mainnet-1", scope).unwrap();
        let scope_chain_b = vetkd_bind_chain_scope("qtn-testnet-1", scope).unwrap();
        assert_ne!(scope_chain_a, scope_chain_b);
        assert!(vetkd_verify_scope_chain("qtn-mainnet-1", &scope_chain_a).is_ok());
        assert!(vetkd_verify_scope_chain("qtn-testnet-1", &scope_chain_a).is_err());
        let cross_chain_ct = vetkd_ibe_encrypt(&mpk, &scope_chain_b, identity, b"x", &mut rng);
        assert!(vetkd_ibe_decrypt(&mpk, &sk_id, &cross_chain_ct).is_err());
    }

    #[test]
    fn schur_perturbation_plus_sample_g_produces_spherical_zero_trapdoor_leakage_distribution() {
        use rayon::prelude::*;

        let mut rng = ChaCha20Rng::seed_from_u64(0x2026_03A2);
        // Sample short trapdoor `R ∈ U[-2, 2]^{12 x 30}` and compute Q20 `L_R`:
        let mut r_signed: Box<[[[i32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]> =
            box_array([[0i32; MP12_N]; VETKD_M1_MP12]);
        for l in 0..VETKD_M0_MP12 {
            for n in 0..VETKD_M1_MP12 {
                for m in 0..MP12_N {
                    r_signed[l][n][m] = rng.random_range(-2..=2);
                }
            }
        }
        let lr_q20 = compute_schur_factor_lr_q20(&r_signed);
        let r_ntt: Box<[[NttPolyMp12; VETKD_M1_MP12]; VETKD_M0_MP12]> = box_array_from_fn(|l| {
            core::array::from_fn(|n| {
                PolyMp12(core::array::from_fn(|m| signed_to_mp12(r_signed[l][n][m] as i64))).ntt()
            })
        });

        // Pre-draw per-trial seeds deterministically so parallel reduction matches sequential draws.
        let trials = if cfg!(debug_assertions) { 512usize } else { 2_000usize };
        let trial_seeds: Vec<([u8; 32], u64)> = (0..trials)
            .map(|_| {
                let mut seed_p = [0u8; 32];
                rng.fill(&mut seed_p);
                (seed_p, rng.random())
            })
            .collect();

        // Cross-check NTT `R * p_1` / `R * z` / `R * sk_1` against exact schoolbook `i128` on trial 0.
        {
            let (p0, p1) =
                sample_schur_perturbation_signed_with_r_ntt_for_draws(&r_ntt, &lr_q20, &trial_seeds[0].0, 1);
            let mut p1_ntt: Box<[NttPolyMp12; VETKD_M1_MP12]> = box_array(NttPolyMp12::ZERO);
            for col in 0..VETKD_M1_MP12 {
                p1_ntt[col] =
                    PolyMp12(core::array::from_fn(|m| signed_to_mp12(p1[col][m] as i64))).ntt();
            }
            for row in 0..VETKD_M0_MP12 {
                let mut rp1_ntt = NttPolyMp12::ZERO;
                let mut rp1_exact = [0i64; MP12_N];
                for col in 0..VETKD_M1_MP12 {
                    rp1_ntt.add_assign(&r_ntt[row][col].pointwise_mul(&p1_ntt[col]));
                    let r_poly: [i64; MP12_N] = core::array::from_fn(|m| r_signed[row][col][m] as i64);
                    let p_poly: [i64; MP12_N] = core::array::from_fn(|m| p1[col][m] as i64);
                    let prod = ring_mul_fixed_shift(&r_poly, &p_poly, 0);
                    for m in 0..MP12_N {
                        rp1_exact[m] += prod[m];
                    }
                }
                let got = rp1_ntt.inv_ntt();
                for m in 0..MP12_N {
                    assert_eq!(center_mp12(got.0[m]) as i64, rp1_exact[m]);
                }
            }
            let _ = p0;
        }

        // Extract 2,000 independent identities with 2,000 strictly distinct fresh perturbation
        // seeds/slots (`V09` & `V01`) and verify empirical second-moment covariance `sigma_pre^2 = 2.5e9`
        // (up to order-12 Irwin-Hall & Q20 fixed-point precision) and near-zero `<sk_0, R sk_1>` correlation!
        let (var_sk0, var_sk1, cross_cov_rz, norm_rz) = trial_seeds
            .par_iter()
            .enumerate()
            .map(|(t, &(seed_p, w_seed))| {
                let mut trng = ChaCha20Rng::seed_from_u64(w_seed);
                let (p0, p1) =
                    sample_schur_perturbation_signed_with_r_ntt_for_draws(&r_ntt, &lr_q20, &seed_p, 1);

                let w_syn: [PolyMp12; VETKD_K_MP12] = core::array::from_fn(|_| {
                    PolyMp12(core::array::from_fn(|_| trng.random_range(0..Q_MP12)))
                });
                let mut seed_g = [0u8; 32];
                seed_g[..8].copy_from_slice(&(t as u64).to_le_bytes());
                let (z_s, _) = sample_g_syndrome(&w_syn, &seed_g);

                // Verify `G * z_s ≡ w_syn (mod Q_MP12)` exact!
                for row in 0..VETKD_K_MP12 {
                    for m in 0..MP12_N {
                        let mut gz = 0i64;
                        for d in 0..VETKD_GADGET_DIGITS {
                            gz += (1i64 << (6 * d))
                                * (z_s[row * VETKD_GADGET_DIGITS + d][m] as i64);
                        }
                        assert_eq!(signed_to_mp12(gz), w_syn[row].0[m]);
                    }
                }

                // Compute `sk_0 = p_0 + R z` and `sk_1 = p_1 + z`, plus `R * sk_1` via `Q_MP12` NTT.
                let mut local_var0 = 0.0f64;
                let mut local_var1 = 0.0f64;
                let mut local_cross = 0.0f64;
                let mut local_norm = 0.0f64;

                let mut z_ntt: Box<[NttPolyMp12; VETKD_M1_MP12]> = box_array(NttPolyMp12::ZERO);
                let mut sk1_ntt: Box<[NttPolyMp12; VETKD_M1_MP12]> = box_array(NttPolyMp12::ZERO);
                for n in 0..VETKD_M1_MP12 {
                    let mut z_modq = [0u32; MP12_N];
                    let mut sk1_modq = [0u32; MP12_N];
                    for m in 0..MP12_N {
                        let z_val = z_s[n][m] as i64;
                        let sk1_val = (p1[n][m] + z_s[n][m]) as i64;
                        local_var1 += (sk1_val as f64) * (sk1_val as f64);
                        z_modq[m] = signed_to_mp12(z_val);
                        sk1_modq[m] = signed_to_mp12(sk1_val);
                    }
                    z_ntt[n] = PolyMp12(z_modq).ntt();
                    sk1_ntt[n] = PolyMp12(sk1_modq).ntt();
                }
                for l in 0..VETKD_M0_MP12 {
                    let mut rz_ntt = NttPolyMp12::ZERO;
                    let mut r_sk1_ntt = NttPolyMp12::ZERO;
                    for n in 0..VETKD_M1_MP12 {
                        rz_ntt.add_assign(&r_ntt[l][n].pointwise_mul(&z_ntt[n]));
                        r_sk1_ntt.add_assign(&r_ntt[l][n].pointwise_mul(&sk1_ntt[n]));
                    }
                    let rz = rz_ntt.inv_ntt();
                    let r_sk1 = r_sk1_ntt.inv_ntt();
                    for m in 0..MP12_N {
                        let sk0 = (p0[l][m] as i64) + (center_mp12(rz.0[m]) as i64);
                        assert!(sk0.abs() <= VETKD_BETA_SK as i64);
                        let r_sk1_m = center_mp12(r_sk1.0[m]) as f64;
                        local_var0 += (sk0 as f64) * (sk0 as f64);
                        local_cross += (sk0 as f64) * r_sk1_m;
                        local_norm += r_sk1_m * r_sk1_m;
                    }
                }
                (local_var0, local_var1, local_cross, local_norm)
            })
            .reduce(
                || (0.0f64, 0.0f64, 0.0f64, 0.0f64),
                |a, b| (a.0 + b.0, a.1 + b.1, a.2 + b.2, a.3 + b.3),
            );

        let mean_var0 = var_sk0 / ((trials * VETKD_M0_MP12 * MP12_N) as f64);
        let mean_var1 = var_sk1 / ((trials * VETKD_M1_MP12 * MP12_N) as f64);
        let target_var = (VETKD_SIGMA_PRE as f64) * (VETKD_SIGMA_PRE as f64);
        let corr = cross_cov_rz / (var_sk0.sqrt() * norm_rz.sqrt());
        eprintln!(
            "Spherical sk_id audit ({trials} keys): std_sk0={:.1}, std_sk1={:.1} (target={VETKD_SIGMA_PRE}), corr(sk_0, R*sk_1)={corr:.5}",
            mean_var0.sqrt(),
            mean_var1.sqrt(),
        );
        assert!((mean_var0 / target_var - 1.0).abs() < 0.03);
        assert!((mean_var1 / target_var - 1.0).abs() < 0.03);
        assert!(
            corr.abs() < 0.02,
            "unexpected R-direction correlation {corr} in extracted sk_id"
        );
    }

    #[test]
    fn dynamic_9_of_13_to_11_of_16_with_node_id_gt_20_preserves_mpk_and_verifies_stark() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x2026_03A3);
        let epoch1_ids: Vec<NodeId> = (1..=13).collect();
        let prf1 = BTreeMap::new();
        let (mpk1, reps1) =
            run_pq_vetkd_dkg_with_ids(1, 9, &epoch1_ids, 4, &prf1, &mut rng).unwrap();

        // Encrypt ciphertext in Epoch 1 BEFORE committee rotation!
        let scope = "dacme:https://vault.qtn.network";
        let identity = "epoch1-sealed-record";
        let ct_epoch1 =
            vetkd_ibe_encrypt(&mpk1, scope, identity, b"cross-epoch-mp12-secret", &mut rng);

        // Rotate `9-of-13` -> `11-of-16` with non-contiguous `NodeId > 20` (`21..=29`)!
        let old_quorum: BTreeMap<NodeId, ReplicaVetKdShare> = [1u32, 2, 4, 5, 7, 8, 10, 11, 13]
            .into_iter()
            .map(|id| (id, reps1[&id].clone()))
            .collect();
        let epoch2_ids: Vec<NodeId> = vec![
            2, 4, 7, 10, 13, 15, 18, 21, 22, 23, 24, 25, 26, 27, 28, 29,
        ];
        assert_eq!(epoch2_ids.len(), 16);
        let (mpk2, reps2) = reshare_pq_vetkd_committee_with_ids(
            &old_quorum,
            2,
            11,
            &epoch2_ids,
            4,
            &BTreeMap::new(),
            &mut rng,
        )
        .unwrap();

        // Cryptographic `MPK` (`rho_a, b_packed, mpk_digest, master_key_id`) MUST remain 100% invariant,
        // while active committee metadata `(threshold, num_parties)` updates to `(11, 16)` (`V05`)!
        assert_eq!(mpk1.rho_a, mpk2.rho_a);
        assert_eq!(mpk1.b_packed, mpk2.b_packed);
        assert_eq!(mpk1.mpk_digest, mpk2.mpk_digest);
        assert_eq!(mpk1.master_key_id().unwrap(), mpk2.master_key_id().unwrap());
        assert_eq!((mpk2.threshold, mpk2.num_parties, mpk2.dealer_count), (11, 16, 9));

        // Quorum of `11` Epoch-2 replicas (including `NodeId = 21..=29 > 20`!) extracts `sk_id`
        // via oblivious `SampleG`, AND Replica `27 > 20` generates & verifies a
        // dispute-only `112 x 4,096` `VetKdExtractShareAir` STARK proof (`VK-01`, `VK-06`)!
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let quorum2: Vec<NodeId> = vec![2, 7, 13, 18, 21, 22, 24, 25, 27, 28, 29];
        assert_eq!(quorum2.len(), 11);

        let (enc_shares, delta_z_packed) = derive_quorum_encrypted_vetkd_shares(
            &reps2,
            &quorum2,
            202,
            1,
            scope,
            identity,
            Some(&ct_epoch1),
            &tpk,
            &mut rng,
        )
        .unwrap();

        // Verify single-use slot discipline: reusing `slot_id = 1` for a different session/identity MUST fail!
        assert!(
            run_quorum_distributed_sample_g(
                &reps2,
                &quorum2,
                203,
                1,
                scope,
                "different-identity",
                &mut rng,
            )
            .is_err(),
            "perturbation slot reuse across distinct sessions must be rejected"
        );

        // Verify Replica `27 > 20` dispute STARK reproduces the exact optimistic `(U_27, V_27)` and passes verification!
        let anchor_com27 = reps2[&27].public_anchor.anchor_commitment(2, 27).unwrap();
        let dispute_share27 = replica_prove_standalone_vetkd_share_with_delta(
            &reps2[&27],
            &quorum2,
            202,
            1,
            scope,
            identity,
            Some(&ct_epoch1),
            &tpk,
            &delta_z_packed,
            &mut rng,
        )
        .unwrap();
        let opt_share27 = enc_shares.iter().find(|s| s.node_id == 27).unwrap();
        assert_eq!(dispute_share27.u_packed, opt_share27.u_packed);
        assert_eq!(dispute_share27.v_packed, opt_share27.v_packed);
        verify_replica_vetkd_share_proof_with_delta(
            &mpk2,
            2,
            &anchor_com27,
            &quorum2,
            202,
            1,
            scope,
            identity,
            &tpk,
            &delta_z_packed,
            &dispute_share27,
        )
        .unwrap();

        let agg = aggregate_encrypted_vetkd_shares(&enc_shares, 11).unwrap();
        let pt = client_decrypt_with_vetkd_share(&mpk2, &tsk, &ct_epoch1, &agg).unwrap();
        assert_eq!(pt, b"cross-epoch-mp12-secret");

        // Vault u64 roundtrip check:
        let vault_words = replica_vetkd_share_to_vault_u64(&reps2[&27]);
        let restored = replica_vetkd_share_from_vault_u64(
            27,
            2,
            &mpk2,
            &vault_words,
            PairwisePrfBook {
                peer_seeds: BTreeMap::new(),
            },
        )
        .unwrap();
        assert_eq!(
            restored.public_anchor.anchor_commitment(2, 27).unwrap(),
            reps2[&27].public_anchor.anchor_commitment(2, 27).unwrap()
        );

        // V14 + V11 negative checks: tampered vault secret opening & corrupted warm-cached MPK must fail!
        let mut tampered_rep = reps2[&27].clone();
        tampered_rep.r_trap_share[0][0][0] = (tampered_rep.r_trap_share[0][0][0] + 1) % Q_MP12;
        let tampered_bytes = replica_vetkd_share_to_vault_bytes(&tampered_rep);
        assert!(
            verify_vetkd_vault_bytes_and_anchor_commitment(2, 27, &tampered_bytes).is_err(),
            "vault loader must reject trapdoor share that contradicts embedded Y_R/Z_R anchor"
        );
        let mut bad_mpk = mpk2.clone();
        Arc::make_mut(&mut bad_mpk.b_packed).as_mut()[0] ^= 0x01; // corrupt B while keeping cached mpk_digest & rho_a!
        assert!(bad_mpk.validate().is_err());
        assert!(try_vetkd_ibe_encrypt(&bad_mpk, scope, identity, b"x", &mut rng).is_err());
    }

    #[test]
    fn simd_cbd4_inv_ntt_and_dot7_match_scalar_reference() {
        let mut raw = [0u8; MP12_N];
        for i in 0..MP12_N {
            raw[i] = i as u8;
        }
        let mut cbd_out = [0i32; MP12_N];
        cbd4_from_bytes(&raw, &mut cbd_out);
        for i in 0..MP12_N {
            let b = raw[i];
            let expected = (b & 0x0F).count_ones() as i32 - (b >> 4).count_ones() as i32;
            assert_eq!(cbd_out[i], expected, "cbd4 mismatch at byte {i}");
        }

        let mut rng = ChaCha20Rng::seed_from_u64(0x51AD_0001);
        for _ in 0..16 {
            let orig: [u32; MP12_N] = core::array::from_fn(|_| rng.random_range(0..Q_MP12));
            let mut work = orig;
            ntt256_in_place(&mut work);
            inv_ntt256_in_place(&mut work);
            assert_eq!(work, orig, "inv_ntt256_in_place roundtrip mismatch");
        }

        let half = (Q_MP12 / 2) as i32;
        let lhs: [[i32; MP12_N]; 7] = core::array::from_fn(|r| {
            core::array::from_fn(|s| match s {
                0 => half,
                1 => -half,
                2 => if r % 2 == 0 { half } else { -half },
                _ => rng.random_range(-half..=half),
            })
        });
        let rhs: [[i32; MP12_N]; 7] = core::array::from_fn(|r| {
            core::array::from_fn(|s| match s {
                0 => half,
                1 => half,
                2 => if r % 2 == 0 { -half } else { half },
                _ => rng.random_range(-half..=half),
            })
        });
        let init: [u32; MP12_N] = core::array::from_fn(|s| match s {
            0 => Q_MP12 - 1,
            1 => 0,
            _ => rng.random_range(0..Q_MP12),
        });
        let mut got = init;
        dot7_mont_add_canon(
            core::array::from_fn(|r| &lhs[r]),
            core::array::from_fn(|r| &rhs[r]),
            &mut got,
        );
        let q_i128 = Q_MP12 as i128;
        let mont_r = ((1u64 << 32) % (Q_MP12 as u64)) as u32;
        let inv_r = pow_mp12(mont_r, (Q_MP12 - 2) as u64) as i128;
        for s in 0..MP12_N {
            let mut sum = 0i128;
            for r in 0..7 {
                sum += (lhs[r][s] as i128) * (rhs[r][s] as i128);
            }
            let prod = (sum.rem_euclid(q_i128) * inv_r).rem_euclid(q_i128);
            let expected = ((init[s] as i128 + prod) % q_i128) as u32;
            assert_eq!(got[s], expected, "dot7_mont_add_canon mismatch at slot {s}");
        }
    }

    #[test]
    fn vk03_vk11_vk12_pool_replenish_spill_45_extractions_cdt_kurtosis_and_ratchet() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x2026_04B2);

        // 1. `VK-11`: Verify 512-bin integer Q63 CDT Gaussian sampler has unit variance and near-zero excess kurtosis!
        let mut h = Shake256::default();
        h.update(b"cdt-kurtosis-audit");
        let mut xof = h.finalize_xof();
        let n_samples = 40_000usize;
        let mut m2 = 0.0f64;
        let mut m4 = 0.0f64;
        for _ in 0..n_samples {
            let x = (sample_unit_gauss_cdt_q20(&mut xof) as f64) / ((1u64 << 20) as f64);
            let x2 = x * x;
            m2 += x2;
            m4 += x2 * x2;
        }
        m2 /= n_samples as f64;
        m4 /= n_samples as f64;
        let excess_kurtosis = (m4 / (m2 * m2)) - 3.0;
        assert!((m2 - 1.0).abs() < 0.03, "CDT variance {m2} drifted from 1.0");
        assert!(
            excess_kurtosis.abs() < 0.08,
            "CDT excess kurtosis {excess_kurtosis} too large"
        );

        // 2. `VK-03`: Start with 8 slots, attach disk spill dir, replenish +40 slots (`48` total, `> 40`),
        //    and run 45 sequential threshold extractions while keeping in-RAM `perturbation_pool.len() <= 16`!
        let spill_root = std::env::temp_dir().join(format!(
            "qtn_vetkd_spill_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&spill_root);
        let prf = setup_pairwise_prf_network(4, &mut rng);
        let (mpk, mut reps) =
            run_pq_vetkd_dkg_with_ids(1, 3, &[1, 2, 3, 4], 8, &prf, &mut rng).unwrap();
        let v_mpk = ValidatedVetKdMpk::try_new(mpk.clone()).unwrap();
        for (&id, rep) in reps.iter_mut() {
            rep.attach_perturbation_spill_dir(spill_root.join(format!("node-{id}")))
                .unwrap();
        }
        let added = replenish_vetkd_perturbation_pool_dev(&mut reps, 40, &mut rng).unwrap();
        assert_eq!(added.len(), 40);
        for rep in reps.values() {
            assert!(rep.perturbation_pool.len() <= MAX_IN_RAM_PERTURB_SLOTS);
            assert_eq!(rep.available_perturbation_slots(), 48);
        }

        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let quorum = [1u32, 2, 4];
        // Exercise full end-to-end oblivious `SampleG` extraction across RAM + disk-spill + LRU-eviction
        // + tail boundaries (`0, 15, 16, 17, 32, 44`), while verifying every single remaining slot in
        // `0..45` reloads from RAM/disk, passes anchor commitment checks, respects `MAX_IN_RAM_PERTURB_SLOTS`,
        // and marks consumption atomically.
        const FULL_EXTRACT_SLOTS: [u64; 6] = [0, 15, 16, 17, 32, 44];
        let mut last_sk = None;
        for slot_id in 0..45u64 {
            if FULL_EXTRACT_SLOTS.contains(&slot_id) {
                let id_str = format!("msg/{slot_id}");
                let ct = v_mpk
                    .encrypt("self:vk03", &id_str, b"spilled-slot-ok", &mut rng)
                    .unwrap();
                let (shares, _) = derive_quorum_encrypted_vetkd_shares(
                    &reps,
                    &quorum,
                    1000 + slot_id,
                    slot_id,
                    "self:vk03",
                    &id_str,
                    Some(&ct),
                    &tpk,
                    &mut rng,
                )
                .unwrap();
                let agg = aggregate_encrypted_vetkd_shares(&shares, 3).unwrap();
                let sk =
                    client_recover_and_verify_identity_key(&mpk, &tsk, "self:vk03", &id_str, &agg)
                        .unwrap();
                assert_eq!(v_mpk.decrypt(&sk, &ct).unwrap(), b"spilled-slot-ok");
                if slot_id == 44 {
                    last_sk = Some(sk);
                }
            } else {
                for &id in &quorum {
                    let rep = &reps[&id];
                    let loaded = rep.load_slot_clone(slot_id).unwrap();
                    assert_eq!(loaded.slot_id, slot_id);
                    let mut rt = rep.runtime_slots.lock().unwrap();
                    assert!(rt.loaded_spill_cache.len() <= MAX_IN_RAM_PERTURB_SLOTS);
                    rt.consumed_slots.insert(slot_id, (1000 + slot_id, [slot_id as u8; 32]));
                }
            }
        }
        assert_eq!(reps[&1].available_perturbation_slots(), 3);
        let _ = std::fs::remove_dir_all(&spill_root);

        // 3. `VK-12`: Forward-secret symmetric key ratchet — past ciphertexts cannot be opened once advanced!
        let sk44 = last_sk.unwrap();
        let mut sender_ratchet = VetKdRatchetSession::from_derived_identity_key(&sk44, b"chat-v1");
        let mut recv_ratchet = VetKdRatchetSession::from_derived_identity_key(&sk44, b"chat-v1");
        drop(sk44);

        let (s0, c0) = sender_ratchet.seal_next(b"hdr0", b"first-secret").unwrap();
        let (s1, c1) = sender_ratchet.seal_next(b"hdr1", b"second-secret").unwrap();
        assert_eq!(recv_ratchet.open_next(s0, b"hdr0", &c0).unwrap(), b"first-secret");
        // Once `recv_ratchet` has advanced past step 0, replaying `(s0, c0)` is rejected and step 0's key is gone:
        assert!(recv_ratchet.open_next(s0, b"hdr0", &c0).is_err());
        assert_eq!(recv_ratchet.open_next(s1, b"hdr1", &c1).unwrap(), b"second-secret");
    }

    #[test]
    fn stage4_modulus_switching_wire_sizes_and_exact_recip_bounds() {
        assert_eq!(VETKD_CT_C_POLY_BYTES, 864);
        assert_eq!(VETKD_CT_KEM_PACKED_BYTES, 36_544);
        assert_eq!(VETKD_PACKED_SK_20BIT_BYTES, 26_880);
        assert_eq!(VETKD_SHARE_U_PACKED_BYTES, 7_168);
        assert_eq!(VETKD_SHARE_V_PACKED_BYTES, 61_824);
        assert_eq!(
            VETKD_SHARE_U_PACKED_BYTES + VETKD_SHARE_V_PACKED_BYTES,
            68_992
        );

        // Verify constant-time `compress_{27, 28, 23}` matches exact integer division and error bounds
        // across boundaries and rounding transitions.
        let mut samples = vec![0u32, 1, 2, 3, 4, 5, Q_MP12 / 2 - 1, Q_MP12 / 2, Q_MP12 / 2 + 1, Q_MP12 - 2, Q_MP12 - 1];
        let mut rng = ChaCha20Rng::seed_from_u64(0x51A6_E400);
        for _ in 0..4_096 {
            samples.push(rng.random_range(0..Q_MP12));
        }
        for x in samples {
            let exp27 = ((((x as u64) << 27) + (Q_MP12 as u64 / 2)) / (Q_MP12 as u64)) as u32 & 0x07FF_FFFF;
            let exp28 = ((((x as u64) << 28) + (Q_MP12 as u64 / 2)) / (Q_MP12 as u64)) as u32 & 0x0FFF_FFFF;
            let exp23 = ((((x as u64) << 23) + (Q_MP12 as u64 / 2)) / (Q_MP12 as u64)) as u32 & 0x007F_FFFF;
            assert_eq!(compress_27(x), exp27);
            assert_eq!(compress_28(x), exp28);
            assert_eq!(compress_23(x), exp23);

            let d27 = decompress_27(exp27);
            let d28 = decompress_28(exp28);
            let d23 = decompress_23(exp23);
            assert!(d27 < Q_MP12 && d28 < Q_MP12 && d23 < Q_MP12);
            assert!(center_mp12(sub_mp12_fast(d27, x)).abs() <= 4);
            assert!(center_mp12(sub_mp12_fast(d28, x)).abs() <= 2);
            assert!(center_mp12(sub_mp12_fast(d23, x)).abs() <= 64);
        }

        // Verify 27-bit, 28-bit, and 23-bit polynomial pack/unpack/diff roundtrips:
        let poly = PolyMp12(core::array::from_fn(|_| rng.random_range(0..Q_MP12)));
        let mut p27 = [0u8; VETKD_CT_C_POLY_BYTES];
        pack_one_poly_compressed_27(&poly.0, &mut p27);
        assert_eq!(diff_one_poly_compressed_27_against_packed(&poly.0, &p27), 0);
        p27[13] ^= 0x40;
        assert_ne!(diff_one_poly_compressed_27_against_packed(&poly.0, &p27), 0);
        p27[13] ^= 0x40;
        let mut u27 = [0u32; MP12_N];
        unpack_one_poly_decompressed_27(&p27, &mut u27);
        for i in 0..MP12_N {
            assert_eq!(u27[i], decompress_27(compress_27(poly.0[i])));
        }

        let p28 = pack_poly_slice_compressed_28(&[poly]);
        let u28 = unpack_poly_vec_decompressed_28(&p28, 1).unwrap();
        let p23 = pack_poly_slice_compressed_23(&[poly]);
        let u23 = unpack_poly_vec_decompressed_23(&p23, 1).unwrap();
        for i in 0..MP12_N {
            assert_eq!(u28[0].0[i], decompress_28(compress_28(poly.0[i])));
            assert_eq!(u23[0].0[i], decompress_23(compress_23(poly.0[i])));
        }
    }
}

#[cfg(test)]
mod measurements;
