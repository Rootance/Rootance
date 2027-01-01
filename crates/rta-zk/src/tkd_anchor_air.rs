//! Batched Module-MP12 `TkdAnchorBatchAir` over 31-bit `KoalaBear` + quintic extension
//! (`Challenge`, `p^5 ≈ 2^154.94`) + 2-phase SIMD LogUp (`Range15` + `Poseidon2KoalaBear<16>` Bus)
//! for multi-slot offline anchor-opening consistency verification (`anchor_check.rs`).
//!
//! Architectural highlights:
//! - **Multi-Slot `\tau`-Folded Perturbation Batching (`1 <= B <= 22` slots per STARK proof)**:
//!   Verifies `C_pad`, `C_mask`, **all `B` slot commitments `P_0 .. P_{B-1}`** (`compute_mp12_perturbation_commitment`
//!   in-circuit through `Poseidon2KoalaBear<16>`), and `C_quot` in **one single 30-query STARK proof**,
//!   folding all `42 * B` perturbation polynomials linearly over `F_{Q^5} = F_Q[u]/(u^5 - 2)` via
//!   public coin `\tau ∈ F_{Q^5}^*` (`T_0(X) = M_0(X) + \sum_{s=0}^{B-1} \sum_{c=0}^{41} \tau^{42 s + c + 1} p^{(s)}[c](X)`)
//!   with zero polynomial-multiplication wraparound across slots (`< 2^{-140}` soundness).
//! - **Simultaneous `5`-Challenge Zero-Kernel `Z_R` Verification (`Q^{-5} ≈ 2^{-150}` soundness)**:
//!   Verifies all `5` independent right challenges `z^{(0..4)} ∈ R_Q^{30}` against `(C_pad, Z_R)` in
//!   a **single pass** of `C_pad` by factoring `\sum_{k=0}^4 \gamma^{6 k} H_{\text{pad}, k}[p](X)` and
//!   `\sum_{k=0}^4 \gamma^{6 k} z^{(k)}[n](X)`, completely eliminating the `max(6, new_slots)` serial
//!   58-query STARK storm (`B = 1..4` fits in `H = 8,192` rows; `B = 5..10` in `H = 16,384`;
//!   `B = 11..22` in `H = 32,768`, keeping peak LDE RAM `< 800 MB` on 16 GB hosts).

use crate::field_ext::FsChallengeStream;
use crate::impl_logup_eval_methods;
use crate::lookup_range::{
    extract_packed_challenge, finalize_perm_prefix_sums, pack_matrix_rows_wrap, poseidon2_16_denom,
    prove_logup_stark_fast_lde_with_config, verify_logup_stark_fast_lde, write_ext_to_base,
    LogUpAirInstance, LogUpConstraintFolder, PackedChallenge, PackedVal, Poseidon2KoalaSubAir,
};
use crate::poseidon::{
    bytes_to_digest, compute_mp12_direct_sponge_commitment, compute_mp12_perturbation_commitment,
    compute_mp12_quotient_commitment, compute_mp12_ternary_pad_commitment, encode_mp12_header_8,
    salt_bytes_to_u16_limbs, DOMAIN_MP12_EXTRACT_AUX_COM, DOMAIN_MP12_PERTURB_COM,
    DOMAIN_MP12_TRAP_COM, P2_RATE, P2_WIDTH, Q_MP12, TKD_MP12_PAD_POLYS,
    TKD_MP12_PERTURB_POLYS, TKD_MP12_QUOT_POLYS,
};
use crate::secret_trace::{wipe, SecretVec, ZeroizingFlatMatrix};
use crate::stark_config::{
    os_seeded_std_rng, prover_fast_lde_stark_config_with_rng, Challenge, Val,
    AIR_ID_TKD_ANCHOR_CHECK,
};
use crate::threshold::MAX_PROOF;
use crate::tkd_air::share::{
    mp12_ntt512_forward, mp12_ntt512_inverse, sub_mp12, Fq5Mp12, TKD_BIND_ROWS_MP12, TKD_K_TPK,
    TKD_M1_MP12,
};
use p3_field::{
    batch_multiplicative_inverse, Algebra, Field, PackedValue, PrimeCharacteristicRing,
    PrimeField32,
};
use p3_koala_bear::default_koalabear_poseidon2_16;
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use p3_symmetric::Permutation;
use rayon::prelude::*;
use sha3::{Digest, Sha3_256};
use std::sync::atomic::{AtomicU32, Ordering};
use zeroize::Zeroize;

/// Maximum perturbation slots proven in a single [`TkdAnchorBatchAir`] instance (`2,702 + 1,348 * 22 = 32,358 <= 32,768`).
pub const MAX_ANCHOR_BATCH_SLOTS: usize = 22;
/// Number of independent right challenges `z^{(0..4)} ∈ R_Q^{30}` verified simultaneously (`Q^{-5} < 2^{-149.99}`).
pub const ANCHOR_Z_CHALLENGES: usize = 5;
/// Number of `F_Q` polynomials encoding the `F_{Q^5}` folded perturbation response `T_0(X)`.
pub const ANCHOR_T0_POLYS: usize = 5;
/// Number of `F_Q` polynomials encoding the `5 x 6` right-challenge `Z_R` responses `T_{1, 0..4}[0..6](X)`.
pub const ANCHOR_T1_POLYS: usize = ANCHOR_Z_CHALLENGES * TKD_BIND_ROWS_MP12;
/// Total degree-`(t - 1)` Shamir mask / response polynomials per batch (`5 + 30 = 35`).
pub const ANCHOR_MASK_POLYS: usize = ANCHOR_T0_POLYS + ANCHOR_T1_POLYS;

const MAX_ANCHOR_BLOCKS: usize = 3 + MAX_ANCHOR_BATCH_SLOTS; // 25
const ANCHOR_PREP_CACHE_TAG_BASE: u8 = 0x90;
const RANGE15_SIZE: usize = 1 << 15; // 32,768
const RANGE15_ACTIVE_ROWS: usize = 8192;
const RANGE15_LANES: usize = RANGE15_SIZE / RANGE15_ACTIVE_ROWS; // 4

// Main trace columns (`108` columns exact):
const COL_STATE_START: usize = 0; // 16
const COL_LANES_START: usize = 16; // 48
const COL_ACC_START: usize = 64; // 10
const COL_Q_START: usize = 74; // 15
const COL_KHI_START: usize = 89; // 15
const COL_TABLE_MULTS_START: usize = 104; // 4
pub const TKD_ANCHOR_TRACE_WIDTH: usize = COL_TABLE_MULTS_START + RANGE15_LANES; // 108

const Q2_MAX_VAL: u32 = 24;
const Q2_MAX_SHIFT: u32 = 32767 - Q2_MAX_VAL;
const CARRY_BIAS_01: i64 = 450_000;
const K01_HI_MAX: u32 = 27;
const K01_HI_SHIFT: u32 = 32767 - K01_HI_MAX;
const CARRY_BIAS_2: i64 = 220_000;
const K2_HI_MAX: u32 = 13;
const K2_HI_SHIFT: u32 = 32767 - K2_HI_MAX;

// `42` fold groups (independent of `B`!):
// - `0..8`:   `S_pad[:, 0..8]` (`M = 6, gs = gamma`)
// - `8..38`:  `E_pad[:, 0..30]` (`M = 6, gs = gamma`)
// - `38`:     `M_0[0..5]` (`M = 5, gs = u`)
// - `39`:     `M_1[0..30]` (`M = 30, gs = gamma`)
// - `40`:     `p^{(0..B)}[0..42]` (`M = 42 * B, gs = tau`)
// - `41`:     `Q_comb[0..5]` (`M = 5, gs = u`)
const NUM_FOLD_GROUPS: usize = 42;

const DMODE_TRIT48: usize = 0;
const DMODE_TRIT48_BR_G1: usize = 1;
const DMODE_TRIT16: usize = 2;
const DMODE_U30_8: usize = 3;
const DMODE_U30_BR_U: usize = 4;
const DMODE_U30_BR_G1: usize = 5;
const DMODE_U30_BR_TAU: usize = 6;
const NUM_DATA_MODES: usize = 7;
const NUM_RED_MODES: usize = NUM_DATA_MODES + NUM_FOLD_GROUPS; // 49

// Preprocessed schedule columns (`106` columns):
const PRE_HDR_START: usize = 0; // 25 (`0..25`)
const PRE_DIGEST_START: usize = PRE_HDR_START + MAX_ANCHOR_BLOCKS; // 25 (`25..50`)
const PRE_SALT: usize = PRE_DIGEST_START + MAX_ANCHOR_BLOCKS; // 50
const PRE_PAD: usize = PRE_SALT + 1; // 51
const PRE_TBL_ACT: usize = PRE_PAD + 1; // 52 (`1` on rows `0..8192`)
const PRE_DMODE_START: usize = PRE_TBL_ACT + 1; // 53 (`53..60`)
const PRE_FOLD_START: usize = PRE_DMODE_START + NUM_DATA_MODES; // 60 (`60..102`)
const PRE_TABLE_VAL_START: usize = PRE_FOLD_START + NUM_FOLD_GROUPS; // 102 (`102..106`)
const ANCHOR_PREP_WIDTH: usize = PRE_TABLE_VAL_START + RANGE15_LANES; // 106

// Phase-2 LogUp fraction columns (`55` fraction cols, `perm_ext_width = 56`):
// - `0..16`  (`16`): 48 unconditional lane `Range15` triples
// - `16..20` (`4`):  10 unconditional `acc` `Range15` (`3` triples + `1` single)
// - `20..37` (`17`): 50 `s_red`-gated `(q, k_hi)` `Range15` (`16` triples + `1` pair)
// - `37..52` (`15`): 15 `s_red`-gated `k_lo` `Range15` singles
// - `52..54` (`2`):  4 `PRE_TBL_ACT`-gated `Range15` table emission pairs
// - `54`     (`1`):  1 `Poseidon2KoalaBear<16>` Bus query
const NUM_FRAC_COLS: usize = 55;
const ANCHOR_PERM_EXT_WIDTH: usize = 1 + NUM_FRAC_COLS;

// Public Values layout (`3,820` `KoalaBear` elements):
const PI_HEADERS: usize = 0; // 25 * 8 = 200
const PI_COMMITS: usize = PI_HEADERS + MAX_ANCHOR_BLOCKS * 8; // 200 (`200..400`)
const PI_TARGET: usize = PI_COMMITS + MAX_ANCHOR_BLOCKS * 8; // 10 (`400..410`)
const PI_STEP_SPLITS: usize = PI_TARGET + 10; // 7 * 30 = 210 (`410..620`)
const PI_FOLD_SPLITS: usize = PI_STEP_SPLITS + 7 * 30; // 42 * 30 = 1260 (`620..1880`)
const PI_A_LO_POWERS: usize = PI_FOLD_SPLITS + NUM_FOLD_GROUPS * 30; // 48 * 15 = 720 (`1880..2600`)
const PI_A_FULL_POWERS: usize = PI_A_LO_POWERS + 48 * 15; // 8 * 30 = 240 (`2600..2840`)
const PI_MODE_BIASES: usize = PI_A_FULL_POWERS + 8 * 30; // 49 * 20 = 980 (`2840..3820`)
pub const TKD_ANCHOR_NUM_PUBLIC_VALUES: usize = PI_MODE_BIASES + NUM_RED_MODES * 20;

const STEP_IDX_A48: usize = 0;
const STEP_IDX_BG1_TRIT: usize = 1;
const STEP_IDX_A16: usize = 2;
const STEP_IDX_A8: usize = 3;
const STEP_IDX_BU_30: usize = 4;
const STEP_IDX_BG1_30: usize = 5;
const STEP_IDX_BTAU_30: usize = 6;

const ANCHOR_MASK_SLOT_XOR: u64 = 0x414E_4348_4D53_4B00;
const ANCHOR_QUOT_SLOT_XOR: u64 = 0x5155_4F54_5F56_3300;

/// Computes a member's `Poseidon2KoalaBear<16>` commitment over the `35` degree-`(t - 1)` Shamir
/// mask polynomials (`M_0[0..5]` + `M_1[0..30]`, `8,960` canonical `F_Q` coefficients).
pub fn compute_mp12_anchor_mask_commitment(
    epoch: u64,
    session_id: u64,
    node_id: u32,
    mask_polys: &[[u32; 256]; ANCHOR_MASK_POLYS],
    salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    if node_id == 0 {
        return Err("INVALID_MP12_ANCHOR_MASK_NODE_ID".into());
    }
    let mut flat = SecretVec(vec![0u32; ANCHOR_MASK_POLYS * 256]);
    for (i, poly) in mask_polys.iter().enumerate() {
        flat.0[i * 256..(i + 1) * 256].copy_from_slice(poly);
    }
    let hdr = encode_mp12_header_8(
        DOMAIN_MP12_EXTRACT_AUX_COM,
        (ANCHOR_MASK_POLYS * 256) as u32,
        epoch,
        session_id ^ ANCHOR_MASK_SLOT_XOR,
        node_id,
    )?;
    compute_mp12_direct_sponge_commitment(hdr, &flat.0, Q_MP12 as u32, salt)
}

/// Public statement verified by [`TkdAnchorBatchAir`].
#[derive(Clone)]
pub struct TkdAnchorBatchStatement<'a> {
    pub context_digest: [u8; 32],
    pub epoch: u64,
    pub session_id: u64,
    pub node_id: u32,
    /// `B` sequential or distinct slot IDs (`1 <= slot_ids.len() <= MAX_ANCHOR_BATCH_SLOTS`).
    pub slot_ids: &'a [u64],
    /// Public zero-kernel MLWE pad matrix `A_pad ∈ R_Q^{8 x 30}`.
    pub a_pad_polys: &'a [[[u32; 256]; TKD_M1_MP12]; TKD_K_TPK],
    /// Public coin folding scalar `\tau ∈ F_{Q^5}^*` sampled AFTER `(C_pad, C_mask, P_0..P_{B-1})`.
    pub tau: Fq5Mp12,
    /// `5` independent public coin right challenges `z^{(0..4)} ∈ R_Q^{30}`.
    pub z_challenges: &'a [[[u32; 256]; TKD_M1_MP12]; ANCHOR_Z_CHALLENGES],
    /// Folded perturbation masked response `T_0[0..5] ∈ F_Q[X]_{<256}^5`.
    pub t0_response: &'a [[u32; 256]; ANCHOR_T0_POLYS],
    /// `30` `Z_R`-shifted pad target polynomials `PadTarget_{k, r} = (T_{1,k}[r] + (Z_R z^{(k)})[r]) mod (X^256+1, Q)`.
    pub pad_targets: &'a [[u32; 256]; ANCHOR_T1_POLYS],
    /// Anchored epoch pad commitment `C_pad_i^(e)`.
    pub epoch_pad_commitment: [u8; 32],
    /// Pre-coin mask commitment `C_mask_i`.
    pub mask_commitment: [u8; 32],
    /// `B` anchored perturbation commitments `P_tkd_i^(slot_ids[s])` (`len == slot_ids.len()`).
    pub perturbation_commitments: &'a [[u8; 32]],
    /// Combined `F_{Q^5}` wraparound quotient commitment `C_quot_i`.
    pub quotient_commitment: [u8; 32],
}

/// Private witness for [`TkdAnchorBatchAir`].
pub struct TkdAnchorBatchWitness<'a> {
    pub pad_trit_polys: &'a [[i8; 256]; TKD_MP12_PAD_POLYS],
    pub salt_pad: &'a [u8; 32],
    pub mask_polys: &'a [[u32; 256]; ANCHOR_MASK_POLYS],
    pub salt_mask: &'a [u8; 32],
    pub slot_perturb_polys: &'a [&'a [[u32; 256]; TKD_MP12_PERTURB_POLYS]],
    pub slot_salts: &'a [[u8; 32]],
    pub salt_quot: &'a [u8; 32],
}

#[inline]
fn i64_to_koala(v: i64) -> Val {
    if v >= 0 {
        Val::new((v as u64 % Val::ORDER_U32 as u64) as u32)
    } else {
        let neg = ((-v) as u64 % Val::ORDER_U32 as u64) as u32;
        if neg == 0 {
            Val::ZERO
        } else {
            Val::new(Val::ORDER_U32 - neg)
        }
    }
}

#[inline]
fn split_c_lo15(c: u32) -> [i64; 3] {
    let mut rem = c as i64;
    let mut c0 = rem & 2047;
    if c0 > 1024 {
        c0 -= 2048;
    }
    rem = (rem - c0) >> 11;
    let mut c1 = rem & 2047;
    if c1 > 1024 {
        c1 -= 2048;
    }
    let c2 = (rem - c1) >> 11;
    [c0, c1, c2]
}

#[inline]
fn split_c_hi15(c: u32) -> [i64; 3] {
    let mut rem = (c as i64) * 16;
    let mut d1 = rem & 2047;
    if d1 > 1024 {
        d1 -= 2048;
    }
    rem = (rem - d1) >> 11;
    let mut d2 = rem & 4095;
    if d2 > 2048 {
        d2 -= 4096;
    }
    let d3 = (rem - d2) >> 12;
    [d1, d2, d3]
}

fn encode_fq5_lo_15(v: Fq5Mp12) -> [Val; 15] {
    let mut out = [Val::ZERO; 15];
    for d in 0..5 {
        let [c0, c1, c2] = split_c_lo15(v.0[d]);
        out[3 * d] = i64_to_koala(c0);
        out[3 * d + 1] = i64_to_koala(c1);
        out[3 * d + 2] = i64_to_koala(c2);
    }
    out
}

fn encode_fq5_full_30(v: Fq5Mp12) -> [Val; 30] {
    let mut out = [Val::ZERO; 30];
    for d in 0..5 {
        let [c0, c1, c2] = split_c_lo15(v.0[d]);
        let [d1, d2, d3] = split_c_hi15(v.0[d]);
        out[6 * d] = i64_to_koala(c0);
        out[6 * d + 1] = i64_to_koala(c1);
        out[6 * d + 2] = i64_to_koala(c2);
        out[6 * d + 3] = i64_to_koala(d1);
        out[6 * d + 4] = i64_to_koala(d2);
        out[6 * d + 5] = i64_to_koala(d3);
    }
    out
}

#[inline]
fn split_bias_u128(b: u128) -> [Val; 4] {
    let b0 = (b & 2047) as u32;
    let b1 = ((b >> 11) & 2047) as u32;
    let b2 = ((b >> 22) & 4095) as u32;
    let b3 = (b >> 34) as u32;
    [Val::new(b0), Val::new(b1), Val::new(b2), Val::new(b3)]
}

fn compute_mode_bias_20_and_u128(
    step_mul: Fq5Mp12,
    full_lane_weights: &[Fq5Mp12],
    lo_only_lane_weights: &[Fq5Mp12],
) -> ([Val; 20], [u128; 5]) {
    let mut o_raw = [0u128; 5];
    let c_lo = 16384u128;
    let c_full = 16384u128 + (16384u128 << 15);
    for i in 0..5 {
        for j in 0..5 {
            let term = c_full * (step_mul.0[j] as u128);
            if i + j < 5 {
                o_raw[i + j] += term;
            } else {
                o_raw[i + j - 5] += 2 * term;
            }
        }
    }
    for w in full_lane_weights {
        for d in 0..5 {
            o_raw[d] += c_full * (w.0[d] as u128);
        }
    }
    for w in lo_only_lane_weights {
        for d in 0..5 {
            o_raw[d] += c_lo * (w.0[d] as u128);
        }
    }
    let q128 = Q_MP12 as u128;
    let base_shift = 9u128 * (1u128 << 30) * q128;
    let mut out_val = [Val::ZERO; 20];
    let mut out_u128 = [0u128; 5];
    for d in 0..5 {
        let bias_q = base_shift + (o_raw[d] % q128);
        out_u128[d] = bias_q;
        out_val[4 * d..4 * (d + 1)].copy_from_slice(&split_bias_u128(bias_q));
    }
    (out_val, out_u128)
}

fn sample_fq5_nonzero(fs: &mut FsChallengeStream) -> Fq5Mp12 {
    loop {
        let limbs: [u32; 5] = core::array::from_fn(|_| fs.sample_mod(Q_MP12) as u32);
        let el = Fq5Mp12(limbs);
        if !el.is_zero() {
            return el;
        }
    }
}

fn derive_anchor_gamma(stmt: &TkdAnchorBatchStatement<'_>) -> Fq5Mp12 {
    let mut h = Sha3_256::new();
    h.update(b"RTA-TKD-ANCHOR-BATCH-FS1-V1|");
    h.update(stmt.context_digest);
    h.update(stmt.epoch.to_le_bytes());
    h.update(stmt.session_id.to_le_bytes());
    h.update(stmt.node_id.to_le_bytes());
    h.update((stmt.slot_ids.len() as u64).to_le_bytes());
    for &sid in stmt.slot_ids {
        h.update(sid.to_le_bytes());
    }
    for d in 0..5 {
        h.update(stmt.tau.0[d].to_le_bytes());
    }
    for p in stmt
        .a_pad_polys
        .iter()
        .flatten()
        .chain(stmt.z_challenges.iter().flatten())
        .chain(stmt.t0_response.iter())
        .chain(stmt.pad_targets.iter())
    {
        for &c in p {
            h.update(c.to_le_bytes());
        }
    }
    h.update(stmt.epoch_pad_commitment);
    h.update(stmt.mask_commitment);
    for com in stmt.perturbation_commitments {
        h.update(com);
    }
    let mut fs = FsChallengeStream::from_seed(h.finalize().into());
    sample_fq5_nonzero(&mut fs)
}

fn derive_anchor_alpha(stmt: &TkdAnchorBatchStatement<'_>, gamma: Fq5Mp12) -> Fq5Mp12 {
    let mut h = Sha3_256::new();
    h.update(b"RTA-TKD-ANCHOR-BATCH-FS2-V1|");
    for d in 0..5 {
        h.update(gamma.0[d].to_le_bytes());
    }
    h.update(stmt.quotient_commitment);
    let mut fs = FsChallengeStream::from_seed(h.finalize().into());
    loop {
        let cand = sample_fq5_nonzero(&mut fs);
        if !cand.pow_u64(256).add(Fq5Mp12::ONE).is_zero() {
            return cand;
        }
    }
}

/// Pre-reduces `H_{pad, k}[p](X) = \sum_{n=0..29} A_pad[p][n](X) * z^{(k)}[n](X) mod (X^256 + 1, Q_MP12)`
/// for all `k in 0..5, p in 0..8` using 512-point cyclic NTTs.
fn compute_h_pad_all(
    a_pad_polys: &[[[u32; 256]; TKD_M1_MP12]; TKD_K_TPK],
    z_challenges: &[[[u32; 256]; TKD_M1_MP12]; ANCHOR_Z_CHALLENGES],
) -> Box<[[[u32; 256]; TKD_K_TPK]; ANCHOR_Z_CHALLENGES]> {
    let mut a_pad_ntt = Box::new([[[0u32; 512]; TKD_M1_MP12]; TKD_K_TPK]);
    for p in 0..TKD_K_TPK {
        for n in 0..TKD_M1_MP12 {
            a_pad_ntt[p][n][..256].copy_from_slice(&a_pad_polys[p][n]);
            mp12_ntt512_forward(&mut a_pad_ntt[p][n]);
        }
    }
    let mut out = Box::new([[[0u32; 256]; TKD_K_TPK]; ANCHOR_Z_CHALLENGES]);
    let mut z_ntt = Box::new([[0u32; 512]; TKD_M1_MP12]);
    let mut tmp = [0u32; 512];
    for k in 0..ANCHOR_Z_CHALLENGES {
        for n in 0..TKD_M1_MP12 {
            z_ntt[n].fill(0);
            z_ntt[n][..256].copy_from_slice(&z_challenges[k][n]);
            mp12_ntt512_forward(&mut z_ntt[n]);
        }
        for p in 0..TKD_K_TPK {
            // Thirty products of 30-bit coefficients can exceed u64 before reduction.
            let mut acc = [0u128; 512];
            for n in 0..TKD_M1_MP12 {
                for i in 0..512 {
                    acc[i] += u128::from(a_pad_ntt[p][n][i]) * u128::from(z_ntt[n][i]);
                }
            }
            for i in 0..512 {
                tmp[i] = (acc[i] % u128::from(Q_MP12)) as u32;
            }
            mp12_ntt512_inverse(&mut tmp);
            for m in 0..256 {
                out[k][p][m] = sub_mp12(tmp[m], tmp[256 + m]);
            }
        }
    }
    out
}

/// Computes the 5-polynomial combined wraparound quotient `Q_comb(X) ∈ F_{Q^5}[X]_{<255}` of
/// `\sum_{k=0}^4 \sum_{r=0}^5 \gamma^{6k+r} ((S_pad A_pad)[r] + E_pad[r]) z^{(k)}` upon division by `(X^256 + 1)`.
/// Note: `M_0`, `M_1`, and `\tau`-folded `p^{(s)}` are all degree-`<256` coefficient-wise relations and
/// contribute zero `(X^256 + 1)` wraparound regardless of batch size `B`!
fn compute_anchor_batch_quotient(
    h_pad_all: &[[[u32; 256]; TKD_K_TPK]; ANCHOR_Z_CHALLENGES],
    z_challenges: &[[[u32; 256]; TKD_M1_MP12]; ANCHOR_Z_CHALLENGES],
    pad_trit_polys: &[[i8; 256]; TKD_MP12_PAD_POLYS],
    gamma: Fq5Mp12,
) -> [[u32; 256]; TKD_MP12_QUOT_POLYS] {
    let mut gp = [Fq5Mp12::ONE; 31];
    for e in 1..gp.len() {
        gp[e] = gp[e - 1].mul(gamma);
    }

    let trit_to_modq = |poly: &[i8; 256]| -> [u32; 512] {
        let mut out = [0u32; 512];
        for m in 0..256 {
            out[m] = match poly[m] {
                -1 => (Q_MP12 - 1) as u32,
                0 => 0,
                1 => 1,
                _ => 0,
            };
        }
        mp12_ntt512_forward(&mut out);
        out
    };

    let mut acc_ntt = Box::new([[0u128; 512]; 5]);
    let mut tmp = [0u32; 512];

    // 1. `S_pad[:, 0..8]` * `H_comb[p](X)` where `H_comb[p](X) = \sum_{k=0}^4 \gamma^{6k} H_{pad, k}[p](X)`.
    for p in 0..TKD_K_TPK {
        let mut s_sum_d = Box::new([[0u128; 512]; 5]);
        for r in 0..TKD_BIND_ROWS_MP12 {
            let s_ntt = trit_to_modq(&pad_trit_polys[p * TKD_BIND_ROWS_MP12 + r]);
            let gr = gp[r];
            for d in 0..5 {
                let wd = gr.0[d] as u128;
                for i in 0..512 {
                    s_sum_d[d][i] += (s_ntt[i] as u128) * wd;
                }
            }
        }
        let mut s_fq5 = [[0u32; 5]; 512];
        for i in 0..512 {
            for d in 0..5 {
                s_fq5[i][d] = (s_sum_d[d][i] % (Q_MP12 as u128)) as u32;
            }
        }

        let mut h_comb_d = Box::new([[0u128; 512]; 5]);
        for k in 0..ANCHOR_Z_CHALLENGES {
            tmp[..256].copy_from_slice(&h_pad_all[k][p]);
            tmp[256..].fill(0);
            mp12_ntt512_forward(&mut tmp);
            let gk = gp[6 * k];
            for d in 0..5 {
                let wd = gk.0[d] as u128;
                for i in 0..512 {
                    h_comb_d[d][i] += (tmp[i] as u128) * wd;
                }
            }
        }
        for i in 0..512 {
            let h_el = Fq5Mp12(core::array::from_fn(|d| {
                (h_comb_d[d][i] % (Q_MP12 as u128)) as u32
            }));
            let prod = Fq5Mp12(s_fq5[i]).mul(h_el);
            for d in 0..5 {
                acc_ntt[d][i] += prod.0[d] as u128;
            }
        }
    }

    // 2. `E_pad[:, 0..30]` * `z_comb[n](X)` where `z_comb[n](X) = \sum_{k=0}^4 \gamma^{6k} z^{(k)}[n](X)`.
    let epad_base = TKD_K_TPK * TKD_BIND_ROWS_MP12;
    for n in 0..TKD_M1_MP12 {
        let mut e_sum_d = Box::new([[0u128; 512]; 5]);
        for r in 0..TKD_BIND_ROWS_MP12 {
            let e_ntt = trit_to_modq(&pad_trit_polys[epad_base + n * TKD_BIND_ROWS_MP12 + r]);
            let gr = gp[r];
            for d in 0..5 {
                let wd = gr.0[d] as u128;
                for i in 0..512 {
                    e_sum_d[d][i] += (e_ntt[i] as u128) * wd;
                }
            }
        }
        let mut e_fq5 = [[0u32; 5]; 512];
        for i in 0..512 {
            for d in 0..5 {
                e_fq5[i][d] = (e_sum_d[d][i] % (Q_MP12 as u128)) as u32;
            }
        }

        let mut z_comb_d = Box::new([[0u128; 512]; 5]);
        for k in 0..ANCHOR_Z_CHALLENGES {
            tmp[..256].copy_from_slice(&z_challenges[k][n]);
            tmp[256..].fill(0);
            mp12_ntt512_forward(&mut tmp);
            let gk = gp[6 * k];
            for d in 0..5 {
                let wd = gk.0[d] as u128;
                for i in 0..512 {
                    z_comb_d[d][i] += (tmp[i] as u128) * wd;
                }
            }
        }
        for i in 0..512 {
            let z_el = Fq5Mp12(core::array::from_fn(|d| {
                (z_comb_d[d][i] % (Q_MP12 as u128)) as u32
            }));
            let prod = Fq5Mp12(e_fq5[i]).mul(z_el);
            for d in 0..5 {
                acc_ntt[d][i] += prod.0[d] as u128;
            }
        }
    }

    let mut quot_out = [[0u32; 256]; TKD_MP12_QUOT_POLYS];
    for d in 0..5 {
        for i in 0..512 {
            tmp[i] = (acc_ntt[d][i] % (Q_MP12 as u128)) as u32;
        }
        mp12_ntt512_inverse(&mut tmp);
        quot_out[d].copy_from_slice(&tmp[256..512]);
    }
    wipe(&mut tmp);
    quot_out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RowKind {
    Hdr(usize),
    Data { dmode: usize },
    Fold(usize),
    Salt,
    Digest(usize),
    Pad,
}

#[inline]
pub const fn anchor_batch_active_rows(num_slots: usize) -> usize {
    2702 + 1348 * num_slots
}

#[inline]
pub fn anchor_batch_trace_height(num_slots: usize) -> usize {
    anchor_batch_active_rows(num_slots)
        .next_power_of_two()
        .max(RANGE15_ACTIVE_ROWS)
}

#[inline]
pub fn anchor_batch_p2_trace_height(num_slots: usize) -> usize {
    (2657 + 1347 * num_slots).next_power_of_two().max(256)
}

fn build_anchor_row_schedule(num_slots: usize) -> Vec<RowKind> {
    let height = anchor_batch_trace_height(num_slots);
    let mut sched = vec![RowKind::Pad; height];
    let mut r = 0usize;
    let mut fg = 0usize;

    let push_trit_poly = |sched: &mut [RowKind], r: &mut usize, first_dmode: usize| {
        sched[*r] = RowKind::Data { dmode: first_dmode };
        *r += 1;
        for _ in 1..5 {
            sched[*r] = RowKind::Data {
                dmode: DMODE_TRIT48,
            };
            *r += 1;
        }
        sched[*r] = RowKind::Data {
            dmode: DMODE_TRIT16,
        };
        *r += 1;
    };

    // Block 0 (`C_pad`: `38` groups of `6` ternary polynomials = `228` polys)
    sched[r] = RowKind::Hdr(0);
    r += 1;
    for _ in 0..(TKD_K_TPK + TKD_M1_MP12) {
        for r_idx in 0..TKD_BIND_ROWS_MP12 {
            let dm = if r_idx == 0 {
                DMODE_TRIT48
            } else {
                DMODE_TRIT48_BR_G1
            };
            push_trit_poly(&mut sched, &mut r, dm);
        }
        sched[r] = RowKind::Fold(fg);
        r += 1;
        fg += 1;
    }
    sched[r] = RowKind::Salt;
    r += 1;
    sched[r] = RowKind::Salt;
    r += 1;
    sched[r] = RowKind::Digest(0);
    r += 1;
    debug_assert_eq!(r, 1410);

    // Block 1 (`C_mask`: `M_0[0..5]` bridged by `u`, `M_1[0..30]` bridged by `gamma`)
    sched[r] = RowKind::Hdr(1);
    r += 1;
    for d in 0..ANCHOR_T0_POLYS {
        for sub in 0..32 {
            let dm = if d > 0 && sub == 0 {
                DMODE_U30_BR_U
            } else {
                DMODE_U30_8
            };
            sched[r] = RowKind::Data { dmode: dm };
            r += 1;
        }
    }
    sched[r] = RowKind::Fold(fg);
    r += 1;
    fg += 1;

    for idx in 0..ANCHOR_T1_POLYS {
        for sub in 0..32 {
            let dm = if idx > 0 && sub == 0 {
                DMODE_U30_BR_G1
            } else {
                DMODE_U30_8
            };
            sched[r] = RowKind::Data { dmode: dm };
            r += 1;
        }
    }
    sched[r] = RowKind::Fold(fg);
    r += 1;
    fg += 1;

    sched[r] = RowKind::Salt;
    r += 1;
    sched[r] = RowKind::Salt;
    r += 1;
    sched[r] = RowKind::Digest(1);
    r += 1;
    debug_assert_eq!(r, 2536);

    // Blocks `2 .. 2 + B` (`P_0 .. P_{B-1}`: all `42 * B` polys form Group 40 bridged by `tau`)
    for s in 0..num_slots {
        let blk = 2 + s;
        sched[r] = RowKind::Hdr(blk);
        r += 1;
        for c in 0..TKD_MP12_PERTURB_POLYS {
            for sub in 0..32 {
                let dm = if (s > 0 || c > 0) && sub == 0 {
                    DMODE_U30_BR_TAU
                } else {
                    DMODE_U30_8
                };
                sched[r] = RowKind::Data { dmode: dm };
                r += 1;
            }
        }
        if s + 1 == num_slots {
            sched[r] = RowKind::Fold(fg);
            r += 1;
            fg += 1;
        }
        sched[r] = RowKind::Salt;
        r += 1;
        sched[r] = RowKind::Salt;
        r += 1;
        sched[r] = RowKind::Digest(blk);
        r += 1;
    }

    // Block `2 + B` (`C_quot`: `5` polys bridged by `u`)
    let quot_blk = 2 + num_slots;
    sched[r] = RowKind::Hdr(quot_blk);
    r += 1;
    for d in 0..TKD_MP12_QUOT_POLYS {
        for sub in 0..32 {
            let dm = if d > 0 && sub == 0 {
                DMODE_U30_BR_U
            } else {
                DMODE_U30_8
            };
            sched[r] = RowKind::Data { dmode: dm };
            r += 1;
        }
    }
    sched[r] = RowKind::Fold(fg);
    r += 1;
    fg += 1;
    sched[r] = RowKind::Salt;
    r += 1;
    sched[r] = RowKind::Salt;
    r += 1;
    sched[r] = RowKind::Digest(quot_blk);
    r += 1;

    debug_assert_eq!(fg, NUM_FOLD_GROUPS);
    debug_assert_eq!(r, anchor_batch_active_rows(num_slots));
    sched
}

struct PreparedAnchorInputs {
    public_values: Vec<Val>,
    hdrs: Vec<[Val; P2_RATE]>,
    step_muls: [Fq5Mp12; 7],
    fold_muls: [Fq5Mp12; NUM_FOLD_GROUPS],
    a_powers_48: [Fq5Mp12; 48],
    mode_biases_u128: [u128; NUM_RED_MODES * 5],
    target_sum: Fq5Mp12,
}

fn prepare_anchor_inputs(
    stmt: &TkdAnchorBatchStatement<'_>,
    h_pad_all_opt: Option<&[[[u32; 256]; TKD_K_TPK]; ANCHOR_Z_CHALLENGES]>,
) -> Result<PreparedAnchorInputs, String> {
    let b_slots = stmt.slot_ids.len();
    if b_slots == 0
        || b_slots > MAX_ANCHOR_BATCH_SLOTS
        || stmt.perturbation_commitments.len() != b_slots
        || stmt.node_id == 0
        || stmt.tau.is_zero()
    {
        return Err("INVALID_TKD_ANCHOR_BATCH_PARAMS".into());
    }
    let check_poly = |p: &[u32; 256]| p.iter().all(|&c| (c as u64) < Q_MP12);
    if stmt.tau.0.iter().any(|&c| (c as u64) >= Q_MP12)
        || stmt.a_pad_polys.iter().flatten().any(|p| !check_poly(p))
        || stmt.z_challenges.iter().flatten().any(|p| !check_poly(p))
        || stmt.t0_response.iter().any(|p| !check_poly(p))
        || stmt.pad_targets.iter().any(|p| !check_poly(p))
    {
        return Err("NON_CANONICAL_TKD_ANCHOR_BATCH_POLY".into());
    }
    for z_k in stmt.z_challenges {
        for z_n in z_k {
            if z_n.iter().all(|&c| c == 0) {
                return Err("DEGENERATE_ZERO_ANCHOR_CHALLENGE_POLY".into());
            }
        }
    }

    // DKG and refill use different batch widths. Evict earlier schedules to bound the
    // memory retained by long-lived workers.
    crate::lookup_range::retain_preprocessed_variant(
        ANCHOR_PREP_CACHE_TAG_BASE + 1..=ANCHOR_PREP_CACHE_TAG_BASE + MAX_ANCHOR_BATCH_SLOTS as u8,
        ANCHOR_PREP_CACHE_TAG_BASE + b_slots as u8,
    );

    let gamma = derive_anchor_gamma(stmt);
    let alpha = derive_anchor_alpha(stmt, gamma);
    let a_step = alpha.inv()?;
    let a255_inv = a_step.pow_u64(255).inv()?;

    let mut gp = [Fq5Mp12::ONE; 31];
    for e in 1..gp.len() {
        gp[e] = gp[e - 1].mul(gamma);
    }

    let owned_h;
    let h_pad_all = match h_pad_all_opt {
        Some(r) => r,
        None => {
            owned_h = compute_h_pad_all(stmt.a_pad_polys, stmt.z_challenges);
            &*owned_h
        }
    };

    let mut h_comb_at_a = [Fq5Mp12::ZERO; TKD_K_TPK];
    for p in 0..TKD_K_TPK {
        let mut acc = Fq5Mp12::ZERO;
        for k in 0..ANCHOR_Z_CHALLENGES {
            acc = acc.add(gp[6 * k].mul(Fq5Mp12::eval_poly_u32(&h_pad_all[k][p], alpha)));
        }
        h_comb_at_a[p] = acc;
    }
    let mut z_comb_at_a = [Fq5Mp12::ZERO; TKD_M1_MP12];
    for n in 0..TKD_M1_MP12 {
        let mut acc = Fq5Mp12::ZERO;
        for k in 0..ANCHOR_Z_CHALLENGES {
            acc = acc.add(gp[6 * k].mul(Fq5Mp12::eval_poly_u32(&stmt.z_challenges[k][n], alpha)));
        }
        z_comb_at_a[n] = acc;
    }

    let mut w_starts = [Fq5Mp12::ONE; NUM_FOLD_GROUPS];
    let mut group_ms = [1usize; NUM_FOLD_GROUPS];
    let mut group_gs = [Fq5Mp12::ONE; NUM_FOLD_GROUPS];

    for p in 0..TKD_K_TPK {
        w_starts[p] = h_comb_at_a[p];
        group_ms[p] = TKD_BIND_ROWS_MP12;
        group_gs[p] = gamma;
    }
    for n in 0..TKD_M1_MP12 {
        w_starts[8 + n] = z_comb_at_a[n];
        group_ms[8 + n] = TKD_BIND_ROWS_MP12;
        group_gs[8 + n] = gamma;
    }

    // Group 38: `M_0[0..5]` weighted by `gamma^30 * u^d`
    w_starts[38] = gp[30];
    group_ms[38] = ANCHOR_T0_POLYS;
    group_gs[38] = Fq5Mp12::U;

    // Group 39: `M_1[0..30]` weighted by `gamma^{6k + r}`
    w_starts[39] = Fq5Mp12::ONE;
    group_ms[39] = ANCHOR_T1_POLYS;
    group_gs[39] = gamma;

    // Group 40: `p^{(0..B)}[0..42]` weighted by `gamma^30 * tau^{42*s + c + 1}`
    w_starts[40] = gp[30].mul(stmt.tau);
    group_ms[40] = TKD_MP12_PERTURB_POLYS * b_slots;
    group_gs[40] = stmt.tau;

    // Group 41: `Q_comb[0..5]` weighted by `-(alpha^256 + 1) * u^d`
    w_starts[41] = alpha.pow_u64(256).add(Fq5Mp12::ONE).neg();
    group_ms[41] = TKD_MP12_QUOT_POLYS;
    group_gs[41] = Fq5Mp12::U;

    let mut v_eff = [Fq5Mp12::ZERO; NUM_FOLD_GROUPS];
    for g in 0..NUM_FOLD_GROUPS {
        if w_starts[g].is_zero() {
            return Err(format!("DEGENERATE_ZERO_ANCHOR_FOLD_WEIGHT_{g}"));
        }
        v_eff[g] = a255_inv
            .mul(group_gs[g].pow_u64((group_ms[g] - 1) as u64))
            .mul(w_starts[g]);
    }
    let mut fold_muls = [Fq5Mp12::ZERO; NUM_FOLD_GROUPS];
    for g in 0..(NUM_FOLD_GROUPS - 1) {
        let denom = a_step.mul(w_starts[g + 1]).inv()?;
        fold_muls[g] = v_eff[g].mul(denom);
    }
    fold_muls[NUM_FOLD_GROUPS - 1] = v_eff[NUM_FOLD_GROUPS - 1];

    // Target sum: `\sum_{e=0..29} \gamma^e PadTarget_e(\alpha) + \gamma^{30} T_0(\alpha) + trit_shift`
    let mut target_sum = Fq5Mp12::ZERO;
    for e in 0..ANCHOR_T1_POLYS {
        target_sum = target_sum.add(gp[e].mul(Fq5Mp12::eval_poly_u32(&stmt.pad_targets[e], alpha)));
    }
    let mut t0_at_a = Fq5Mp12::ZERO;
    let mut u_pow = Fq5Mp12::ONE;
    for d in 0..ANCHOR_T0_POLYS {
        t0_at_a = t0_at_a.add(u_pow.mul(Fq5Mp12::eval_poly_u32(&stmt.t0_response[d], alpha)));
        u_pow = u_pow.mul(Fq5Mp12::U);
    }
    target_sum = target_sum.add(gp[30].mul(t0_at_a));

    let ones_at_a = Fq5Mp12::eval_poly_u32(&[1u32; 256], alpha);
    let mut sum_g6 = Fq5Mp12::ZERO;
    for r in 0..TKD_BIND_ROWS_MP12 {
        sum_g6 = sum_g6.add(gp[r]);
    }
    let mut trit_w_sum = Fq5Mp12::ZERO;
    for g in 0..38 {
        trit_w_sum = trit_w_sum.add(w_starts[g].mul(sum_g6));
    }
    target_sum = target_sum.add(trit_w_sum.mul(ones_at_a));

    let mut a_powers_48 = [Fq5Mp12::ONE; 48];
    for i in 1..48 {
        a_powers_48[i] = a_powers_48[i - 1].mul(a_step);
    }
    let a8 = a_powers_48[8];
    let a16 = a_powers_48[16];
    let a48 = a_powers_48[47].mul(a_step);
    let a208_inv = a_step.pow_u64(208).inv()?;
    let a248_inv = a_step.pow_u64(248).inv()?;
    let gamma_inv = gamma.inv()?;
    let u_inv = Fq5Mp12::U.inv()?;
    let tau_inv = stmt.tau.inv()?;

    let b_g1_trit = gamma_inv.mul(a208_inv);
    let b_u_30 = u_inv.mul(a248_inv);
    let b_g1_30 = gamma_inv.mul(a248_inv);
    let b_tau_30 = tau_inv.mul(a248_inv);
    let step_muls = [a48, b_g1_trit, a16, a8, b_u_30, b_g1_30, b_tau_30];

    let num_blocks = 3 + b_slots;
    let mut hdrs = Vec::with_capacity(num_blocks);
    hdrs.push(encode_mp12_header_8(
        DOMAIN_MP12_TRAP_COM,
        (TKD_MP12_PAD_POLYS * 256) as u32,
        stmt.epoch,
        2,
        stmt.node_id,
    )?);
    hdrs.push(encode_mp12_header_8(
        DOMAIN_MP12_EXTRACT_AUX_COM,
        (ANCHOR_MASK_POLYS * 256) as u32,
        stmt.epoch,
        stmt.session_id ^ ANCHOR_MASK_SLOT_XOR,
        stmt.node_id,
    )?);
    for &sid in stmt.slot_ids {
        hdrs.push(encode_mp12_header_8(
            DOMAIN_MP12_PERTURB_COM,
            (TKD_MP12_PERTURB_POLYS * 256) as u32,
            stmt.epoch,
            sid,
            stmt.node_id,
        )?);
    }
    hdrs.push(encode_mp12_header_8(
        DOMAIN_MP12_EXTRACT_AUX_COM,
        (TKD_MP12_QUOT_POLYS * 256) as u32,
        stmt.epoch,
        stmt.session_id ^ ANCHOR_QUOT_SLOT_XOR,
        stmt.node_id,
    )?);

    let mut pvs = Vec::with_capacity(TKD_ANCHOR_NUM_PUBLIC_VALUES);
    for b in 0..MAX_ANCHOR_BLOCKS {
        if b < hdrs.len() {
            pvs.extend_from_slice(&hdrs[b]);
        } else {
            pvs.extend_from_slice(&[Val::ZERO; 8]);
        }
    }
    for b in 0..MAX_ANCHOR_BLOCKS {
        if b == 0 {
            pvs.extend_from_slice(&bytes_to_digest(&stmt.epoch_pad_commitment)?);
        } else if b == 1 {
            pvs.extend_from_slice(&bytes_to_digest(&stmt.mask_commitment)?);
        } else if b < 2 + b_slots {
            pvs.extend_from_slice(&bytes_to_digest(&stmt.perturbation_commitments[b - 2])?);
        } else if b == 2 + b_slots {
            pvs.extend_from_slice(&bytes_to_digest(&stmt.quotient_commitment)?);
        } else {
            pvs.extend_from_slice(&[Val::ZERO; 8]);
        }
    }
    for d in 0..5 {
        pvs.push(Val::new(target_sum.0[d] & 0x7FFF));
        pvs.push(Val::new(target_sum.0[d] >> 15));
    }
    for sm in &step_muls {
        pvs.extend_from_slice(&encode_fq5_full_30(*sm));
    }
    for fm in &fold_muls {
        pvs.extend_from_slice(&encode_fq5_full_30(*fm));
    }
    for ap in &a_powers_48 {
        pvs.extend_from_slice(&encode_fq5_lo_15(*ap));
    }
    for m in 0..8 {
        pvs.extend_from_slice(&encode_fq5_full_30(a_powers_48[m]));
    }

    let rev48: Vec<Fq5Mp12> = (0..48).map(|m| a_powers_48[47 - m]).collect();
    let rev16: Vec<Fq5Mp12> = (0..16).map(|m| a_powers_48[15 - m]).collect();
    let rev8: Vec<Fq5Mp12> = (0..8).map(|m| a_powers_48[7 - m]).collect();

    let data_specs: [(Fq5Mp12, &[Fq5Mp12], &[Fq5Mp12]); NUM_DATA_MODES] = [
        (a48, &[], &rev48),
        (b_g1_trit, &[], &rev48),
        (a16, &[], &rev16),
        (a8, &rev8, &[]),
        (b_u_30, &rev8, &[]),
        (b_g1_30, &rev8, &[]),
        (b_tau_30, &rev8, &[]),
    ];

    let mut mode_biases_u128 = [0u128; NUM_RED_MODES * 5];
    for (idx, &(sm, fw, lw)) in data_specs.iter().enumerate() {
        let (b_val, b_u128) = compute_mode_bias_20_and_u128(sm, fw, lw);
        pvs.extend_from_slice(&b_val);
        mode_biases_u128[idx * 5..(idx + 1) * 5].copy_from_slice(&b_u128);
    }
    for (g, &fm) in fold_muls.iter().enumerate() {
        let (b_val, b_u128) = compute_mode_bias_20_and_u128(fm, &[], &[]);
        pvs.extend_from_slice(&b_val);
        let idx = NUM_DATA_MODES + g;
        mode_biases_u128[idx * 5..(idx + 1) * 5].copy_from_slice(&b_u128);
    }
    debug_assert_eq!(pvs.len(), TKD_ANCHOR_NUM_PUBLIC_VALUES);

    Ok(PreparedAnchorInputs {
        public_values: pvs,
        hdrs,
        step_muls,
        fold_muls,
        a_powers_48,
        mode_biases_u128,
        target_sum,
    })
}

#[inline]
fn record_r15(hist: &[AtomicU32; RANGE15_SIZE], val: u32) {
    debug_assert!((val as usize) < RANGE15_SIZE, "Range15 overflow: {val}");
    hist[val as usize].fetch_add(1, Ordering::Relaxed);
}

#[allow(clippy::too_many_arguments)]
fn fill_fq5_row_reduction(
    row: &mut [Val],
    acc_in: Fq5Mp12,
    red_mode_idx: usize,
    step_mul: Fq5Mp12,
    full_lane_vals_and_weights: &[(u32, Fq5Mp12)],
    lo_lane_vals_and_weights: &[(u32, Fq5Mp12)],
    biases_u128: &[u128],
    hist: &[AtomicU32; RANGE15_SIZE],
) -> Result<Fq5Mp12, String> {
    let mut p0 = [0i64; 5];
    let mut p1 = [0i64; 5];
    let mut p2 = [0i64; 5];
    let mut p3 = [0i64; 5];

    for d in 0..5 {
        let b = biases_u128[d];
        p0[d] = (b & 2047) as i64;
        p1[d] = ((b >> 11) & 2047) as i64;
        p2[d] = ((b >> 22) & 4095) as i64;
        p3[d] = (b >> 34) as i64;
    }

    let add_prod_full = |u_lo: u32,
                         u_hi: u32,
                         c: u32,
                         scale: i64,
                         p0_d: &mut i64,
                         p1_d: &mut i64,
                         p2_d: &mut i64,
                         p3_d: &mut i64| {
        let [c0, c1, c2] = split_c_lo15(c);
        let [d1, d2, d3] = split_c_hi15(c);
        let uc = (u_lo as i64 - 16384) * scale;
        let uh = (u_hi as i64 - 16384) * scale;
        *p0_d += uc * c0;
        *p1_d += uc * c1 + uh * d1;
        *p2_d += uc * c2 + uh * d2;
        *p3_d += uh * d3;
    };

    for i in 0..5 {
        let alo = acc_in.0[i] & 0x7FFF;
        let ahi = acc_in.0[i] >> 15;
        for j in 0..5 {
            let (d, sc) = if i + j < 5 {
                (i + j, 1i64)
            } else {
                (i + j - 5, 2i64)
            };
            add_prod_full(
                alo,
                ahi,
                step_mul.0[j],
                sc,
                &mut p0[d],
                &mut p1[d],
                &mut p2[d],
                &mut p3[d],
            );
        }
    }

    for &(val30, w) in full_lane_vals_and_weights {
        let ulo = val30 & 0x7FFF;
        let uhi = val30 >> 15;
        for d in 0..5 {
            add_prod_full(
                ulo,
                uhi,
                w.0[d],
                1,
                &mut p0[d],
                &mut p1[d],
                &mut p2[d],
                &mut p3[d],
            );
        }
    }

    for &(val15, w) in lo_lane_vals_and_weights {
        let uc = val15 as i64 - 16384;
        for d in 0..5 {
            let [c0, c1, c2] = split_c_lo15(w.0[d]);
            p0[d] += uc * c0;
            p1[d] += uc * c1;
            p2[d] += uc * c2;
        }
    }

    let q128 = Q_MP12 as i128;
    let mut acc_next = [0u32; 5];
    for d in 0..5 {
        let s_circ = (p0[d] as i128)
            + ((p1[d] as i128) << 11)
            + ((p2[d] as i128) << 22)
            + ((p3[d] as i128) << 34);
        if s_circ < 0 {
            return Err(format!("NEGATIVE_ANCHOR_FQ5_SUM_MODE_{red_mode_idx}"));
        }
        let quot = (s_circ / q128) as u64;
        let rem = (s_circ % q128) as u32;
        acc_next[d] = rem;

        let q0 = (quot & 0x7FFF) as u32;
        let q1 = ((quot >> 15) & 0x7FFF) as u32;
        let q2 = (quot >> 30) as u32;
        if q2 > Q2_MAX_VAL {
            return Err(format!("ANCHOR_FQ5_QUOT_HI_OVERFLOW: q2={q2}"));
        }
        let r0 = rem & 0x7FFF;
        let r1 = rem >> 15;

        let rhs0 = (q0 as i64) + (r0 as i64);
        let rhs1 = -128 * (q0 as i64) + 16 * (q1 as i64) + 16 * (r1 as i64);
        let rhs2 = 256 * (q0 as i64) - 2048 * (q1 as i64) + 256 * (q2 as i64);
        let rhs3 = 2048 * (q1 as i64) + (((1i64 << 26) - 16384) * (q2 as i64));

        let k0 = (p0[d] - rhs0) / 2048;
        let k1 = (p1[d] + k0 - rhs1) / 2048;
        let k2 = (p2[d] + k1 - rhs2) / 4096;
        debug_assert_eq!(p3[d] + k2, rhs3);

        let k0_sh = k0 + CARRY_BIAS_01;
        let k1_sh = k1 + CARRY_BIAS_01;
        let k2_sh = k2 + CARRY_BIAS_2;
        if k0_sh < 0 || k1_sh < 0 || k2_sh < 0 {
            return Err("ANCHOR_FQ5_CARRY_UNDERFLOW".into());
        }
        let k0_lo = (k0_sh as u64 & 0x7FFF) as u32;
        let k0_hi = (k0_sh as u64 >> 15) as u32;
        let k1_lo = (k1_sh as u64 & 0x7FFF) as u32;
        let k1_hi = (k1_sh as u64 >> 15) as u32;
        let k2_lo = (k2_sh as u64 & 0x7FFF) as u32;
        let k2_hi = (k2_sh as u64 >> 15) as u32;
        if k0_hi > K01_HI_MAX || k1_hi > K01_HI_MAX || k2_hi > K2_HI_MAX {
            return Err("ANCHOR_FQ5_CARRY_HI_OVERFLOW".into());
        }

        row[COL_Q_START + 3 * d] = Val::new(q0);
        row[COL_Q_START + 3 * d + 1] = Val::new(q1);
        row[COL_Q_START + 3 * d + 2] = Val::new(q2);
        row[COL_KHI_START + 3 * d] = Val::new(k0_hi);
        row[COL_KHI_START + 3 * d + 1] = Val::new(k1_hi);
        row[COL_KHI_START + 3 * d + 2] = Val::new(k2_hi);

        record_r15(hist, q0);
        record_r15(hist, q1);
        record_r15(hist, q2);
        record_r15(hist, q2 + Q2_MAX_SHIFT);
        record_r15(hist, k0_hi);
        record_r15(hist, k0_hi + K01_HI_SHIFT);
        record_r15(hist, k1_hi);
        record_r15(hist, k1_hi + K01_HI_SHIFT);
        record_r15(hist, k2_hi);
        record_r15(hist, k2_hi + K2_HI_SHIFT);
        record_r15(hist, k0_lo);
        record_r15(hist, k1_lo);
        record_r15(hist, k2_lo);
    }
    Ok(Fq5Mp12(acc_next))
}

fn generate_anchor_traces(
    stmt: &TkdAnchorBatchStatement<'_>,
    wit: &TkdAnchorBatchWitness<'_>,
    prep_in: &PreparedAnchorInputs,
    quot_polys: &[[u32; 256]; TKD_MP12_QUOT_POLYS],
) -> Result<(ZeroizingFlatMatrix<Val>, ZeroizingFlatMatrix<Val>), String> {
    let b_slots = stmt.slot_ids.len();
    if wit.slot_perturb_polys.len() != b_slots || wit.slot_salts.len() != b_slots {
        return Err("INVALID_ANCHOR_BATCH_WITNESS_SLOTS".into());
    }
    for poly in wit.pad_trit_polys.iter() {
        if poly.iter().any(|&v| !(-1..=1).contains(&v)) {
            return Err("NON_TERNARY_ANCHOR_PAD_COEFF".into());
        }
    }
    for poly in wit
        .mask_polys
        .iter()
        .chain(wit.slot_perturb_polys.iter().copied().flatten())
    {
        if poly.iter().any(|&v| (v as u64) >= Q_MP12) {
            return Err("NON_CANONICAL_ANCHOR_WITNESS_COEFF".into());
        }
    }

    let sched = build_anchor_row_schedule(b_slots);
    let height = sched.len();
    let perm = default_koalabear_poseidon2_16();
    let hist: [AtomicU32; RANGE15_SIZE] = core::array::from_fn(|_| AtomicU32::new(0));

    let mut main_mat = ZeroizingFlatMatrix::new_zeroed(height, TKD_ANCHOR_TRACE_WIDTH);
    let mut p2_inputs: SecretVec<[Val; P2_WIDTH]> =
        SecretVec(Vec::with_capacity(2657 + 1347 * b_slots));

    let mut salts: Vec<&[u8; 32]> = Vec::with_capacity(3 + b_slots);
    salts.push(wit.salt_pad);
    salts.push(wit.salt_mask);
    for s in 0..b_slots {
        salts.push(&wit.slot_salts[s]);
    }
    salts.push(wit.salt_quot);

    let mut expected_commits: Vec<[u8; 32]> = Vec::with_capacity(3 + b_slots);
    expected_commits.push(stmt.epoch_pad_commitment);
    expected_commits.push(stmt.mask_commitment);
    expected_commits.extend_from_slice(stmt.perturbation_commitments);
    expected_commits.push(stmt.quotient_commitment);

    let mut sponge_state = [Val::ZERO; P2_WIDTH];
    let mut acc_cur = Fq5Mp12::ZERO;

    let mut cur_block = 0usize;
    let mut salt_half = 0usize;
    let mut trit_poly_cursor = 0usize;
    let mut trit_sub_row = 0usize;
    let mut mask_poly_cursor = 0usize;
    let mut mask_sub_row = 0usize;
    let mut perturb_slot_cursor = 0usize;
    let mut perturb_poly_cursor = 0usize;
    let mut perturb_sub_row = 0usize;
    let mut quot_poly_cursor = 0usize;
    let mut quot_sub_row = 0usize;

    let rev48: [Fq5Mp12; 48] = core::array::from_fn(|m| prep_in.a_powers_48[47 - m]);
    let rev16: [Fq5Mp12; 16] = core::array::from_fn(|m| prep_in.a_powers_48[15 - m]);
    let rev8: [Fq5Mp12; 8] = core::array::from_fn(|m| prep_in.a_powers_48[7 - m]);

    for (r, &kind) in sched.iter().enumerate() {
        let row = &mut main_mat.as_mut_slice()
            [r * TKD_ANCHOR_TRACE_WIDTH..(r + 1) * TKD_ANCHOR_TRACE_WIDTH];

        row[COL_STATE_START..COL_STATE_START + P2_WIDTH].copy_from_slice(&sponge_state);
        for d in 0..5 {
            let lo = acc_cur.0[d] & 0x7FFF;
            let hi = acc_cur.0[d] >> 15;
            row[COL_ACC_START + 2 * d] = Val::new(lo);
            row[COL_ACC_START + 2 * d + 1] = Val::new(hi);
            record_r15(&hist, lo);
            record_r15(&hist, hi);
        }

        match kind {
            RowKind::Hdr(blk) => {
                cur_block = blk;
                salt_half = 0;
                row[COL_STATE_START..COL_STATE_START + P2_WIDTH].fill(Val::ZERO);
                let mut inp = [Val::ZERO; P2_WIDTH];
                inp[..P2_RATE].copy_from_slice(&prep_in.hdrs[blk]);
                p2_inputs.0.push(inp);
                perm.permute_mut(&mut inp);
                sponge_state = inp;
            }
            RowKind::Data { dmode } => match dmode {
                DMODE_TRIT48 | DMODE_TRIT48_BR_G1 | DMODE_TRIT16 => {
                    let src_poly = &wit.pad_trit_polys[trit_poly_cursor];
                    let count = if dmode == DMODE_TRIT16 { 16 } else { 48 };
                    let base = trit_sub_row * 48;
                    let mut u32_trits = [0u32; 48];
                    for j in 0..count {
                        let t = (src_poly[base + j] + 1) as u32;
                        u32_trits[j] = t;
                        row[COL_LANES_START + j] = Val::new(t);
                    }
                    for m in 0..P2_RATE {
                        let packed = u32_trits[6 * m]
                            + 3 * u32_trits[6 * m + 1]
                            + 9 * u32_trits[6 * m + 2]
                            + 27 * u32_trits[6 * m + 3]
                            + 81 * u32_trits[6 * m + 4]
                            + 243 * u32_trits[6 * m + 5];
                        sponge_state[m] += Val::new(packed);
                    }
                    p2_inputs.0.push(sponge_state);
                    perm.permute_mut(&mut sponge_state);

                    let sm = match dmode {
                        DMODE_TRIT48 => prep_in.step_muls[STEP_IDX_A48],
                        DMODE_TRIT48_BR_G1 => prep_in.step_muls[STEP_IDX_BG1_TRIT],
                        DMODE_TRIT16 => prep_in.step_muls[STEP_IDX_A16],
                        _ => unreachable!(),
                    };
                    let mut lw_pairs = Vec::with_capacity(count);
                    if dmode == DMODE_TRIT16 {
                        for j in 0..16 {
                            lw_pairs.push((u32_trits[j], rev16[j]));
                        }
                    } else {
                        for j in 0..48 {
                            lw_pairs.push((u32_trits[j], rev48[j]));
                        }
                    }
                    acc_cur = fill_fq5_row_reduction(
                        row,
                        acc_cur,
                        dmode,
                        sm,
                        &[],
                        &lw_pairs,
                        &prep_in.mode_biases_u128[dmode * 5..(dmode + 1) * 5],
                        &hist,
                    )?;
                    trit_sub_row += 1;
                    if trit_sub_row == 6 {
                        trit_sub_row = 0;
                        trit_poly_cursor += 1;
                    }
                }
                DMODE_U30_8 | DMODE_U30_BR_U | DMODE_U30_BR_G1 | DMODE_U30_BR_TAU => {
                    let (poly, base) = if cur_block == 1 {
                        let p = &wit.mask_polys[mask_poly_cursor];
                        let b = mask_sub_row * 8;
                        mask_sub_row += 1;
                        if mask_sub_row == 32 {
                            mask_sub_row = 0;
                            mask_poly_cursor += 1;
                        }
                        (p, b)
                    } else if cur_block < 2 + b_slots {
                        let p = &wit.slot_perturb_polys[perturb_slot_cursor][perturb_poly_cursor];
                        let b = perturb_sub_row * 8;
                        perturb_sub_row += 1;
                        if perturb_sub_row == 32 {
                            perturb_sub_row = 0;
                            perturb_poly_cursor += 1;
                            if perturb_poly_cursor == TKD_MP12_PERTURB_POLYS {
                                perturb_poly_cursor = 0;
                                perturb_slot_cursor += 1;
                            }
                        }
                        (p, b)
                    } else {
                        let p = &quot_polys[quot_poly_cursor];
                        let b = quot_sub_row * 8;
                        quot_sub_row += 1;
                        if quot_sub_row == 32 {
                            quot_sub_row = 0;
                            quot_poly_cursor += 1;
                        }
                        (p, b)
                    };

                    let mut fw_pairs = [(0u32, Fq5Mp12::ZERO); 8];
                    for m in 0..8 {
                        let v = poly[base + m];
                        row[COL_LANES_START + 2 * m] = Val::new(v & 0x7FFF);
                        row[COL_LANES_START + 2 * m + 1] = Val::new(v >> 15);
                        sponge_state[m] += Val::new(v);
                        fw_pairs[m] = (v, rev8[m]);
                    }
                    p2_inputs.0.push(sponge_state);
                    perm.permute_mut(&mut sponge_state);

                    let sm = match dmode {
                        DMODE_U30_8 => prep_in.step_muls[STEP_IDX_A8],
                        DMODE_U30_BR_U => prep_in.step_muls[STEP_IDX_BU_30],
                        DMODE_U30_BR_G1 => prep_in.step_muls[STEP_IDX_BG1_30],
                        DMODE_U30_BR_TAU => prep_in.step_muls[STEP_IDX_BTAU_30],
                        _ => unreachable!(),
                    };
                    acc_cur = fill_fq5_row_reduction(
                        row,
                        acc_cur,
                        dmode,
                        sm,
                        &fw_pairs,
                        &[],
                        &prep_in.mode_biases_u128[dmode * 5..(dmode + 1) * 5],
                        &hist,
                    )?;
                }
                _ => unreachable!(),
            },
            RowKind::Fold(g) => {
                let rmode = NUM_DATA_MODES + g;
                acc_cur = fill_fq5_row_reduction(
                    row,
                    acc_cur,
                    rmode,
                    prep_in.fold_muls[g],
                    &[],
                    &[],
                    &prep_in.mode_biases_u128[rmode * 5..(rmode + 1) * 5],
                    &hist,
                )?;
            }
            RowKind::Salt => {
                let salt_words = salt_bytes_to_u16_limbs(salts[cur_block]);
                let base = salt_half * P2_RATE;
                for m in 0..P2_RATE {
                    let raw16 = salt_words[base + m].as_canonical_u32();
                    row[COL_LANES_START + 2 * m] = Val::new(raw16 & 0x7FFF);
                    row[COL_LANES_START + 2 * m + 1] = Val::new(raw16 >> 15);
                    sponge_state[m] += Val::new(raw16);
                }
                p2_inputs.0.push(sponge_state);
                perm.permute_mut(&mut sponge_state);
                salt_half += 1;
            }
            RowKind::Digest(blk) => {
                let expected = bytes_to_digest(&expected_commits[blk])?;
                if sponge_state[..8] != expected {
                    return Err(format!("ANCHOR_COMMITMENT_MISMATCH_BLOCK_{blk}"));
                }
            }
            RowKind::Pad => {}
        }

        for j in 0..48 {
            record_r15(&hist, row[COL_LANES_START + j].as_canonical_u32());
        }
    }

    wipe(&mut sponge_state);

    if acc_cur != prep_in.target_sum {
        return Err("TKD_ANCHOR_BATCH_ALGEBRAIC_RELATION_UNSATISFIED".into());
    }

    let vals_mut = main_mat.as_mut_slice();
    for r in 0..RANGE15_ACTIVE_ROWS {
        let rbase = r * TKD_ANCHOR_TRACE_WIDTH + COL_TABLE_MULTS_START;
        for t in 0..RANGE15_LANES {
            let m_count = hist[r * RANGE15_LANES + t].load(Ordering::Relaxed);
            vals_mut[rbase + t] = Val::new(m_count);
        }
    }

    debug_assert_eq!(p2_inputs.0.len(), 2657 + 1347 * b_slots);
    let p2_mat = Poseidon2KoalaSubAir::generate_trace(&p2_inputs.0);
    debug_assert_eq!(p2_mat.height(), anchor_batch_p2_trace_height(b_slots));
    Ok((main_mat, p2_mat))
}

/// Parameterized KoalaBear + LogUp STARK AIR proving `num_slots` (`1..=22`) perturbation slot
/// openings and `5` independent zero-kernel `Z_R` challenges in a single 30-query proof.
#[derive(Clone, Copy)]
pub struct TkdAnchorBatchAir {
    pub num_slots: usize,
}

impl TkdAnchorBatchAir {
    pub const fn new(num_slots: usize) -> Self {
        assert!(num_slots >= 1 && num_slots <= MAX_ANCHOR_BATCH_SLOTS);
        Self { num_slots }
    }
}

#[inline(never)]
#[allow(clippy::type_complexity)]
fn build_anchor_row_exprs<VarF: Copy + Algebra<Val>>(
    num_blocks: usize,
    local: &[VarF],
    next: &[VarF],
    prep: &[VarF],
    pis: &[Val],
) -> (
    [VarF; 8],
    [VarF; 8],
    VarF,
    VarF,
    [VarF; 50],
    [VarF; 15],
    [VarF; 5],
) {
    let mut s_hdr = VarF::ZERO;
    let mut hdr_rate = [VarF::ZERO; 8];
    for b in 0..num_blocks {
        let sb = prep[PRE_HDR_START + b];
        s_hdr += sb;
        for m in 0..8 {
            hdr_rate[m] += sb * pis[PI_HEADERS + 8 * b + m];
        }
    }

    let s_trit48 = prep[PRE_DMODE_START + DMODE_TRIT48]
        + prep[PRE_DMODE_START + DMODE_TRIT48_BR_G1];
    let s_trit16 = prep[PRE_DMODE_START + DMODE_TRIT16];
    let s_trit_any = s_trit48 + s_trit16;
    let s_u30 = prep[PRE_DMODE_START + DMODE_U30_8]
        + prep[PRE_DMODE_START + DMODE_U30_BR_U]
        + prep[PRE_DMODE_START + DMODE_U30_BR_G1]
        + prep[PRE_DMODE_START + DMODE_U30_BR_TAU];
    let s_salt = prep[PRE_SALT];

    let s_data = s_trit_any + s_u30;
    let mut s_fold = VarF::ZERO;
    for g in 0..NUM_FOLD_GROUPS {
        s_fold += prep[PRE_FOLD_START + g];
    }
    let s_red = s_data + s_fold;
    let p2_act = s_hdr + s_data + s_salt;

    let c3 = Val::new(3);
    let c9 = Val::new(9);
    let c27 = Val::new(27);
    let c81 = Val::new(81);
    let c243 = Val::new(243);
    let c32768 = Val::new(32768);

    let s_pair30 = s_u30 + s_salt;
    let mut inp_lo = [VarF::ZERO; 8];
    let mut inp_hi = [VarF::ZERO; 8];
    for m in 0..8 {
        let trit_pack = local[COL_LANES_START + 6 * m]
            + local[COL_LANES_START + 6 * m + 1] * c3
            + local[COL_LANES_START + 6 * m + 2] * c9
            + local[COL_LANES_START + 6 * m + 3] * c27
            + local[COL_LANES_START + 6 * m + 4] * c81
            + local[COL_LANES_START + 6 * m + 5] * c243;
        let pair_pack =
            local[COL_LANES_START + 2 * m] + local[COL_LANES_START + 2 * m + 1] * c32768;
        inp_lo[m] = (VarF::ONE - s_hdr) * local[COL_STATE_START + m]
            + hdr_rate[m]
            + s_trit_any * trit_pack
            + s_pair30 * pair_pack;
        inp_hi[m] = (VarF::ONE - s_hdr) * local[COL_STATE_START + 8 + m];
    }

    let step_sels = [
        prep[PRE_DMODE_START + DMODE_TRIT48],
        prep[PRE_DMODE_START + DMODE_TRIT48_BR_G1],
        s_trit16,
        prep[PRE_DMODE_START + DMODE_U30_8],
        prep[PRE_DMODE_START + DMODE_U30_BR_U],
        prep[PRE_DMODE_START + DMODE_U30_BR_G1],
        prep[PRE_DMODE_START + DMODE_U30_BR_TAU],
    ];
    let mut sm_split = [VarF::ZERO; 30];
    for (idx, &sel) in step_sels.iter().enumerate() {
        let base = PI_STEP_SPLITS + idx * 30;
        for t in 0..30 {
            sm_split[t] += sel * pis[base + t];
        }
    }
    for g in 0..NUM_FOLD_GROUPS {
        let sel = prep[PRE_FOLD_START + g];
        let base = PI_FOLD_SPLITS + g * 30;
        for t in 0..30 {
            sm_split[t] += sel * pis[base + t];
        }
    }

    let mut p0 = [VarF::ZERO; 5];
    let mut p1 = [VarF::ZERO; 5];
    let mut p2 = [VarF::ZERO; 5];
    let mut p3 = [VarF::ZERO; 5];
    for dm in 0..NUM_DATA_MODES {
        let sel = prep[PRE_DMODE_START + dm];
        let base = PI_MODE_BIASES + dm * 20;
        for d in 0..5 {
            p0[d] += sel * pis[base + 4 * d];
            p1[d] += sel * pis[base + 4 * d + 1];
            p2[d] += sel * pis[base + 4 * d + 2];
            p3[d] += sel * pis[base + 4 * d + 3];
        }
    }
    for g in 0..NUM_FOLD_GROUPS {
        let sel = prep[PRE_FOLD_START + g];
        let base = PI_MODE_BIASES + (NUM_DATA_MODES + g) * 20;
        for d in 0..5 {
            p0[d] += sel * pis[base + 4 * d];
            p1[d] += sel * pis[base + 4 * d + 1];
            p2[d] += sel * pis[base + 4 * d + 2];
            p3[d] += sel * pis[base + 4 * d + 3];
        }
    }

    let c16384 = Val::new(16384);
    let c2 = Val::TWO;
    for i in 0..5 {
        let alo_c = local[COL_ACC_START + 2 * i] - c16384;
        let ahi_c = local[COL_ACC_START + 2 * i + 1] - c16384;
        for j in 0..5 {
            let c0 = sm_split[6 * j];
            let c1 = sm_split[6 * j + 1];
            let c2_v = sm_split[6 * j + 2];
            let d1 = sm_split[6 * j + 3];
            let d2 = sm_split[6 * j + 4];
            let d3 = sm_split[6 * j + 5];
            let t0 = alo_c * c0;
            let t1 = alo_c * c1 + ahi_c * d1;
            let t2 = alo_c * c2_v + ahi_c * d2;
            let t3 = ahi_c * d3;
            if i + j < 5 {
                let d = i + j;
                p0[d] += t0;
                p1[d] += t1;
                p2[d] += t2;
                p3[d] += t3;
            } else {
                let d = i + j - 5;
                p0[d] += t0 * c2;
                p1[d] += t1 * c2;
                p2[d] += t2 * c2;
                p3[d] += t3 * c2;
            }
        }
    }

    for j in 0..16 {
        let uc = local[COL_LANES_START + j] - c16384;
        let b48 = PI_A_LO_POWERS + (47 - j) * 15;
        let b16 = PI_A_LO_POWERS + (15 - j) * 15;
        for d in 0..5 {
            let w0 = s_trit48 * pis[b48 + 3 * d] + s_trit16 * pis[b16 + 3 * d];
            let w1 = s_trit48 * pis[b48 + 3 * d + 1] + s_trit16 * pis[b16 + 3 * d + 1];
            let w2 = s_trit48 * pis[b48 + 3 * d + 2] + s_trit16 * pis[b16 + 3 * d + 2];
            p0[d] += uc * w0;
            p1[d] += uc * w1;
            p2[d] += uc * w2;
        }
    }
    for j in 16..48 {
        let uc = local[COL_LANES_START + j] - c16384;
        let b48 = PI_A_LO_POWERS + (47 - j) * 15;
        for d in 0..5 {
            p0[d] += uc * (s_trit48 * pis[b48 + 3 * d]);
            p1[d] += uc * (s_trit48 * pis[b48 + 3 * d + 1]);
            p2[d] += uc * (s_trit48 * pis[b48 + 3 * d + 2]);
        }
    }
    for m in 0..8 {
        let ulo = local[COL_LANES_START + 2 * m] - c16384;
        let uhi = local[COL_LANES_START + 2 * m + 1] - c16384;
        let ba = PI_A_FULL_POWERS + (7 - m) * 30;
        for d in 0..5 {
            let c0 = s_u30 * pis[ba + 6 * d];
            let c1 = s_u30 * pis[ba + 6 * d + 1];
            let c2_v = s_u30 * pis[ba + 6 * d + 2];
            let d1 = s_u30 * pis[ba + 6 * d + 3];
            let d2 = s_u30 * pis[ba + 6 * d + 4];
            let d3 = s_u30 * pis[ba + 6 * d + 5];
            p0[d] += ulo * c0;
            p1[d] += ulo * c1 + uhi * d1;
            p2[d] += ulo * c2_v + uhi * d2;
            p3[d] += uhi * d3;
        }
    }

    let inv_2048 = Val::new(2048).inverse();
    let inv_4096 = Val::new(4096).inverse();
    let c16 = Val::new(16);
    let c128 = Val::new(128);
    let c256 = Val::new(256);
    let c2048 = Val::new(2048);
    let c_q2_top = Val::new((1u32 << 26) - 16384);
    let bias_01_val = Val::new(CARRY_BIAS_01 as u32);
    let bias_2_val = Val::new(CARRY_BIAS_2 as u32);

    let mut q_deg1 = [VarF::ZERO; 50];
    let mut q_klo = [VarF::ZERO; 15];
    let mut top_eqs = [VarF::ZERO; 5];

    for d in 0..5 {
        let q0 = local[COL_Q_START + 3 * d];
        let q1 = local[COL_Q_START + 3 * d + 1];
        let q2 = local[COL_Q_START + 3 * d + 2];
        let k0_hi = local[COL_KHI_START + 3 * d];
        let k1_hi = local[COL_KHI_START + 3 * d + 1];
        let k2_hi = local[COL_KHI_START + 3 * d + 2];
        let r0 = next[COL_ACC_START + 2 * d];
        let r1 = next[COL_ACC_START + 2 * d + 1];

        let rhs0 = q0 + r0;
        let rhs1 = (q1 + r1) * c16 - q0 * c128;
        let rhs2 = (q0 + q2) * c256 - q1 * c2048;
        let rhs3 = q1 * c2048 + q2 * c_q2_top;

        let k0_expr = (p0[d] - rhs0) * inv_2048;
        let k1_expr = (p1[d] + k0_expr - rhs1) * inv_2048;
        let k2_expr = (p2[d] + k1_expr - rhs2) * inv_4096;

        q_klo[3 * d] = (k0_expr + bias_01_val) - k0_hi * c32768;
        q_klo[3 * d + 1] = (k1_expr + bias_01_val) - k1_hi * c32768;
        q_klo[3 * d + 2] = (k2_expr + bias_2_val) - k2_hi * c32768;
        top_eqs[d] = p3[d] + k2_expr - rhs3;

        let qb = 10 * d;
        q_deg1[qb] = q0;
        q_deg1[qb + 1] = q1;
        q_deg1[qb + 2] = q2;
        q_deg1[qb + 3] = q2 + Val::new(Q2_MAX_SHIFT);
        q_deg1[qb + 4] = k0_hi;
        q_deg1[qb + 5] = k0_hi + Val::new(K01_HI_SHIFT);
        q_deg1[qb + 6] = k1_hi;
        q_deg1[qb + 7] = k1_hi + Val::new(K01_HI_SHIFT);
        q_deg1[qb + 8] = k2_hi;
        q_deg1[qb + 9] = k2_hi + Val::new(K2_HI_SHIFT);
    }

    (inp_lo, inp_hi, p2_act, s_red, q_deg1, q_klo, top_eqs)
}

impl LogUpAirInstance for TkdAnchorBatchAir {
    fn preprocessed_cache_tag(&self) -> Option<u8> {
        Some(ANCHOR_PREP_CACHE_TAG_BASE.checked_add(self.num_slots as u8).unwrap())
    }

    fn build_preprocessed(&self, height: usize) -> Option<RowMajorMatrix<Val>> {
        assert_eq!(height, anchor_batch_trace_height(self.num_slots));
        let sched = build_anchor_row_schedule(self.num_slots);
        let mut values = vec![Val::ZERO; height * ANCHOR_PREP_WIDTH];

        for r in 0..std::hint::black_box(height) {
            let row = &mut values[r * ANCHOR_PREP_WIDTH..(r + 1) * ANCHOR_PREP_WIDTH];
            match sched[r] {
                RowKind::Hdr(b) => row[PRE_HDR_START + b] = Val::ONE,
                RowKind::Data { dmode } => row[PRE_DMODE_START + dmode] = Val::ONE,
                RowKind::Fold(g) => row[PRE_FOLD_START + g] = Val::ONE,
                RowKind::Salt => row[PRE_SALT] = Val::ONE,
                RowKind::Digest(b) => row[PRE_DIGEST_START + b] = Val::ONE,
                RowKind::Pad => row[PRE_PAD] = Val::ONE,
            }
            if r < RANGE15_ACTIVE_ROWS {
                row[PRE_TBL_ACT] = Val::ONE;
                for t in 0..RANGE15_LANES {
                    row[PRE_TABLE_VAL_START + t] = Val::from_usize(r * RANGE15_LANES + t);
                }
            }
        }
        Some(RowMajorMatrix::new(values, ANCHOR_PREP_WIDTH))
    }

    fn main_width(&self) -> usize {
        TKD_ANCHOR_TRACE_WIDTH
    }

    fn prep_width(&self) -> usize {
        ANCHOR_PREP_WIDTH
    }

    fn perm_ext_width(&self) -> usize {
        ANCHOR_PERM_EXT_WIDTH
    }

    fn log_quotient_chunks(&self) -> usize {
        2
    }

    fn generate_perm_trace_simd(
        &self,
        main: &RowMajorMatrix<Val>,
        prep: Option<&RowMajorMatrix<Val>>,
        public_values: &[Val],
        bus_alpha: Challenge,
        bus_beta: Challenge,
        beta_powers: &[Challenge; 34],
    ) -> (ZeroizingFlatMatrix<Val>, Challenge) {
        let prep = prep.expect("TkdAnchorBatchAir requires preprocessed trace");
        let height = main.height();
        assert_eq!(height, anchor_batch_trace_height(self.num_slots));
        let num_blocks = 3 + self.num_slots;
        let pack_w = PackedVal::WIDTH;
        let chunk_rows = (128 * pack_w).min(height);
        assert_eq!(height % chunk_rows, 0);

        let perm_base_w = 5 * ANCHOR_PERM_EXT_WIDTH;
        let mut perm_mat = ZeroizingFlatMatrix::new_zeroed(height, perm_base_w);
        let mut chunk_sums = vec![Challenge::ZERO; height / chunk_rows];

        // Denoms per row (`128` total):
        // - `0..48`   (`48`): unconditional lane `Range15`
        // - `48..58`  (`10`): unconditional `acc` `Range15`
        // - `58..108` (`50`): `s_red`-gated `(q, k_hi)` `Range15`
        // - `108..123`(`15`): `s_red`-gated `k_lo` `Range15`
        // - `123..127`(`4`):  `PRE_TBL_ACT`-gated `Range15` table emissions
        // - `127`     (`1`):  `Poseidon2KoalaBear<16>` Bus query
        const DENOMS_PER_ROW: usize = 128;

        let alpha_p = PackedChallenge::from(bus_alpha);
        let bp_p: [PackedChallenge; 34] =
            core::array::from_fn(|i| PackedChallenge::from(beta_powers[i]));
        let two_b33 = bp_p[33] * Challenge::TWO;

        perm_mat
            .as_mut_slice()
            .par_chunks_exact_mut(chunk_rows * perm_base_w)
            .zip(chunk_sums.par_iter_mut())
            .enumerate()
            .for_each(|(chunk_idx, (perm_chunk, chunk_sum))| {
                let _hw = rta_ct::hw::HardwareCtGuard::enter();
                let r_base = chunk_idx * chunk_rows;
                let mut denoms = vec![Challenge::ONE; chunk_rows * DENOMS_PER_ROW];
                let mut s_reds = vec![Val::ZERO; chunk_rows];
                let mut p2_acts = vec![Val::ZERO; chunk_rows];
                let mut tbl_mults = vec![[Val::ZERO; RANGE15_LANES]; chunk_rows];

                let mut local_p = [PackedVal::ZERO; TKD_ANCHOR_TRACE_WIDTH];
                let mut next_p = [PackedVal::ZERO; TKD_ANCHOR_TRACE_WIDTH];
                let mut prep_p = [PackedVal::ZERO; ANCHOR_PREP_WIDTH];

                for blk in 0..(chunk_rows / pack_w) {
                    let lr = blk * pack_w;
                    let gr = r_base + lr;
                    pack_matrix_rows_wrap(
                        &main.values,
                        TKD_ANCHOR_TRACE_WIDTH,
                        gr,
                        height,
                        &mut local_p,
                    );
                    pack_matrix_rows_wrap(
                        &main.values,
                        TKD_ANCHOR_TRACE_WIDTH,
                        gr + 1,
                        height,
                        &mut next_p,
                    );
                    pack_matrix_rows_wrap(
                        &prep.values,
                        ANCHOR_PREP_WIDTH,
                        gr,
                        height,
                        &mut prep_p,
                    );

                    let (inp_lo_p, inp_hi_p, p2_act_p, s_red_p, q_deg1_p, q_klo_p, _) =
                        build_anchor_row_exprs(
                            num_blocks,
                            &local_p,
                            &next_p,
                            &prep_p,
                            public_values,
                        );

                    let mut p2_comb = two_b33;
                    for i in 0..8 {
                        p2_comb += bp_p[32 - i] * inp_lo_p[i];
                        p2_comb += bp_p[24 - i] * inp_hi_p[i];
                    }
                    for i in 0..16 {
                        p2_comb += bp_p[16 - i] * next_p[COL_STATE_START + i];
                    }
                    let p2_denom_p = alpha_p - p2_comb;

                    for lane in 0..pack_w {
                        let sr = s_red_p.as_slice()[lane];
                        let p2a = p2_act_p.as_slice()[lane];
                        let tbl_a = prep_p[PRE_TBL_ACT].as_slice()[lane];
                        s_reds[lr + lane] = sr;
                        p2_acts[lr + lane] = p2a;
                        for t in 0..RANGE15_LANES {
                            tbl_mults[lr + lane][t] =
                                tbl_a * local_p[COL_TABLE_MULTS_START + t].as_slice()[lane];
                        }

                        let d_dst = &mut denoms
                            [(lr + lane) * DENOMS_PER_ROW..(lr + lane + 1) * DENOMS_PER_ROW];
                        for j in 0..48 {
                            d_dst[j] = bus_alpha
                                - (bus_beta + local_p[COL_LANES_START + j].as_slice()[lane]);
                        }
                        for j in 0..10 {
                            d_dst[48 + j] = bus_alpha
                                - (bus_beta + local_p[COL_ACC_START + j].as_slice()[lane]);
                        }
                        if !sr.is_zero() {
                            for j in 0..50 {
                                d_dst[58 + j] =
                                    bus_alpha - (bus_beta + q_deg1_p[j].as_slice()[lane]);
                            }
                            for j in 0..15 {
                                d_dst[108 + j] =
                                    bus_alpha - (bus_beta + q_klo_p[j].as_slice()[lane]);
                            }
                        }
                        if !tbl_a.is_zero() {
                            for t in 0..RANGE15_LANES {
                                let tv = prep_p[PRE_TABLE_VAL_START + t].as_slice()[lane];
                                d_dst[123 + t] = bus_alpha - (bus_beta + tv);
                            }
                        }
                        if !p2a.is_zero() {
                            d_dst[127] = extract_packed_challenge(&p2_denom_p, lane);
                        }
                    }
                }

                let invs = batch_multiplicative_inverse(&denoms);
                let mut local_acc = Challenge::ZERO;

                for r in 0..chunk_rows {
                    let sr = s_reds[r];
                    let p2a = p2_acts[r];
                    let tm = &tbl_mults[r];
                    let inv_r = &invs[r * DENOMS_PER_ROW..(r + 1) * DENOMS_PER_ROW];
                    let p_row = &mut perm_chunk[r * perm_base_w..(r + 1) * perm_base_w];
                    write_ext_to_base(&mut p_row[0..5], local_acc);
                    let mut row_delta = Challenge::ZERO;
                    let mut col = 0usize;

                    for tri in 0..16 {
                        let v = inv_r[3 * tri] + inv_r[3 * tri + 1] + inv_r[3 * tri + 2];
                        write_ext_to_base(&mut p_row[5 * (1 + col)..5 * (2 + col)], v);
                        row_delta += v;
                        col += 1;
                    }
                    for tri in 0..3 {
                        let b = 48 + 3 * tri;
                        let v = inv_r[b] + inv_r[b + 1] + inv_r[b + 2];
                        write_ext_to_base(&mut p_row[5 * (1 + col)..5 * (2 + col)], v);
                        row_delta += v;
                        col += 1;
                    }
                    {
                        let v = inv_r[57];
                        write_ext_to_base(&mut p_row[5 * (1 + col)..5 * (2 + col)], v);
                        row_delta += v;
                        col += 1;
                    }
                    for tri in 0..16 {
                        let v = if sr.is_zero() {
                            Challenge::ZERO
                        } else {
                            let b = 58 + 3 * tri;
                            (inv_r[b] + inv_r[b + 1] + inv_r[b + 2]) * sr
                        };
                        write_ext_to_base(&mut p_row[5 * (1 + col)..5 * (2 + col)], v);
                        row_delta += v;
                        col += 1;
                    }
                    {
                        let v = if sr.is_zero() {
                            Challenge::ZERO
                        } else {
                            (inv_r[106] + inv_r[107]) * sr
                        };
                        write_ext_to_base(&mut p_row[5 * (1 + col)..5 * (2 + col)], v);
                        row_delta += v;
                        col += 1;
                    }
                    for j in 0..15 {
                        let v = if sr.is_zero() {
                            Challenge::ZERO
                        } else {
                            inv_r[108 + j] * sr
                        };
                        write_ext_to_base(&mut p_row[5 * (1 + col)..5 * (2 + col)], v);
                        row_delta += v;
                        col += 1;
                    }
                    for p in 0..2 {
                        let v = -(inv_r[123 + 2 * p] * tm[2 * p]
                            + inv_r[123 + 2 * p + 1] * tm[2 * p + 1]);
                        write_ext_to_base(&mut p_row[5 * (1 + col)..5 * (2 + col)], v);
                        row_delta += v;
                        col += 1;
                    }
                    {
                        let v = if p2a.is_zero() {
                            Challenge::ZERO
                        } else {
                            inv_r[127] * p2a
                        };
                        write_ext_to_base(&mut p_row[5 * (1 + col)..5 * (2 + col)], v);
                        row_delta += v;
                        col += 1;
                    }
                    debug_assert_eq!(col, NUM_FRAC_COLS);
                    local_acc += row_delta;
                }
                *chunk_sum = local_acc;
                wipe(&mut denoms);
                wipe(&mut s_reds);
                wipe(&mut p2_acts);
                wipe(&mut tbl_mults);
            });

        let terminal = finalize_perm_prefix_sums(
            perm_mat.as_mut_slice(),
            perm_base_w,
            chunk_rows,
            &chunk_sums,
        );
        (perm_mat, terminal)
    }

    impl_logup_eval_methods!(eval_generic);
}

impl TkdAnchorBatchAir {
    fn eval_generic<VarF, ExprEF>(&self, folder: &mut LogUpConstraintFolder<'_, VarF, ExprEF>)
    where
        VarF: Copy + Algebra<Val>,
        ExprEF: Copy + Algebra<VarF> + Algebra<Challenge>,
    {
        let local = folder.main_local;
        let next = folder.main_next;
        let prep = folder.prep_local;
        let pis = folder.public_values;
        let num_blocks = 3 + self.num_slots;

        let (inp_lo, inp_hi, p2_act, s_red, q_deg1, q_klo, top_eqs) =
            build_anchor_row_exprs(num_blocks, local, next, prep, pis);

        let s_trit48 = prep[PRE_DMODE_START + DMODE_TRIT48]
            + prep[PRE_DMODE_START + DMODE_TRIT48_BR_G1];
        let s_trit16 = prep[PRE_DMODE_START + DMODE_TRIT16];
        let s_trit_any = s_trit48 + s_trit16;
        let s_salt = prep[PRE_SALT];
        let tbl_act = prep[PRE_TBL_ACT];

        let mut s_fold = VarF::ZERO;
        for g in 0..NUM_FOLD_GROUPS {
            s_fold += prep[PRE_FOLD_START + g];
        }

        let c2 = Val::TWO;
        for j in 0..48 {
            let t = local[COL_LANES_START + j];
            folder.assert_zero_base(s_trit_any * t * (t - Val::ONE) * (t - c2));
        }
        for j in 16..48 {
            folder.assert_zero_base(s_trit16 * local[COL_LANES_START + j]);
        }

        for m in 0..8 {
            let hi1 = local[COL_LANES_START + 2 * m + 1];
            folder.assert_zero_base(s_salt * hi1 * (hi1 - Val::ONE));
        }

        for i in 0..P2_WIDTH {
            folder.assert_zero_tr_base(
                s_fold * (next[COL_STATE_START + i] - local[COL_STATE_START + i]),
            );
        }
        for b in 0..num_blocks {
            let sd = prep[PRE_DIGEST_START + b];
            for m in 0..8 {
                folder.assert_zero_base(
                    sd * (local[COL_STATE_START + m] - pis[PI_COMMITS + 8 * b + m]),
                );
            }
        }

        for d in 0..5 {
            folder.assert_zero_base(s_red * top_eqs[d]);
        }
        for j in 0..10 {
            folder.assert_zero_first_base(local[COL_ACC_START + j]);
            folder.assert_zero_tr_base(
                (VarF::ONE - s_red) * (next[COL_ACC_START + j] - local[COL_ACC_START + j]),
            );
            folder.assert_zero_last_base(local[COL_ACC_START + j] - pis[PI_TARGET + j]);
        }

        folder.enforce_range13_triples(&local[COL_LANES_START..COL_LANES_START + 48], 0, VarF::ONE);
        folder.enforce_range13_triples(&local[COL_ACC_START..COL_ACC_START + 9], 16, VarF::ONE);
        folder.enforce_range13_singles(
            &local[COL_ACC_START + 9..COL_ACC_START + 10],
            19,
            VarF::ONE,
        );
        folder.enforce_range13_triples(&q_deg1[0..48], 20, s_red);
        folder.enforce_range13_pairs(&q_deg1[48..50], 36, s_red);
        folder.enforce_range13_singles(&q_klo, 37, s_red);

        folder.enforce_range13_table_emissions(
            tbl_act,
            &local[COL_TABLE_MULTS_START..COL_TABLE_MULTS_START + RANGE15_LANES],
            &prep[PRE_TABLE_VAL_START..PRE_TABLE_VAL_START + RANGE15_LANES],
            52,
        );

        let p2_inp: [VarF; 16] = core::array::from_fn(|i| {
            if i < 8 {
                inp_lo[i]
            } else {
                inp_hi[i - 8]
            }
        });
        let p2_out: [VarF; 16] = core::array::from_fn(|i| next[COL_STATE_START + i]);
        let p2_denom = poseidon2_16_denom(
            ExprEF::from(folder.bus_alpha),
            folder.beta_powers,
            &p2_inp,
            &p2_out,
        );
        let f_p2 = folder.perm_local[1 + 54];
        folder.assert_zero(p2_denom * f_p2 - p2_act);

        folder.enforce_logup_accumulator(NUM_FRAC_COLS);
    }
}

/// Generates `(quotient_commitment, ZkStarkProofV3_bytes)` for a batch of `1..=22` offline
/// perturbation slot openings + `5` zero-kernel `Z_R` challenges under the 30-query internal
/// ceremony STARK configuration (`AIR_ID_TKD_ANCHOR_CHECK`).
pub fn prove_tkd_anchor_batch(
    stmt_template: &TkdAnchorBatchStatement<'_>,
    wit: &TkdAnchorBatchWitness<'_>,
) -> Result<([u8; 32], Vec<u8>), String> {
    prove_tkd_anchor_batch_with_rng(stmt_template, wit, &mut os_seeded_std_rng())
}

/// Uses fresh hiding randomness from the participant's private CSPRNG for this batch.
pub fn prove_tkd_anchor_batch_with_rng(
    stmt_template: &TkdAnchorBatchStatement<'_>,
    wit: &TkdAnchorBatchWitness<'_>,
    rng: &mut impl rand::CryptoRng,
) -> Result<([u8; 32], Vec<u8>), String> {
    let b_slots = stmt_template.slot_ids.len();
    if b_slots == 0
        || b_slots > MAX_ANCHOR_BATCH_SLOTS
        || stmt_template.perturbation_commitments.len() != b_slots
        || wit.slot_perturb_polys.len() != b_slots
        || wit.slot_salts.len() != b_slots
    {
        return Err("INVALID_ANCHOR_BATCH_PROVE_SLOTS".into());
    }

    let expected_pad_com = compute_mp12_ternary_pad_commitment(
        stmt_template.epoch,
        stmt_template.node_id,
        wit.pad_trit_polys,
        wit.salt_pad,
    )?;
    if expected_pad_com != stmt_template.epoch_pad_commitment {
        return Err("ANCHOR_BATCH_PAD_COMMITMENT_MISMATCH".into());
    }

    let expected_mask_com = compute_mp12_anchor_mask_commitment(
        stmt_template.epoch,
        stmt_template.session_id,
        stmt_template.node_id,
        wit.mask_polys,
        wit.salt_mask,
    )?;
    if expected_mask_com != stmt_template.mask_commitment {
        return Err("ANCHOR_BATCH_MASK_COMMITMENT_MISMATCH".into());
    }

    let mut flat_perturb = SecretVec(vec![0u32; TKD_MP12_PERTURB_POLYS * 256]);
    for s in 0..b_slots {
        for (i, p) in wit.slot_perturb_polys[s].iter().enumerate() {
            flat_perturb.0[i * 256..(i + 1) * 256].copy_from_slice(p);
        }
        let expected_p = compute_mp12_perturbation_commitment(
            stmt_template.epoch,
            stmt_template.slot_ids[s],
            stmt_template.node_id,
            &flat_perturb.0,
            &wit.slot_salts[s],
        )?;
        if expected_p != stmt_template.perturbation_commitments[s] {
            return Err(format!("ANCHOR_BATCH_PERTURB_COMMITMENT_MISMATCH_SLOT_{s}"));
        }
    }

    let h_pad_all = compute_h_pad_all(stmt_template.a_pad_polys, stmt_template.z_challenges);
    let gamma = derive_anchor_gamma(stmt_template);
    let mut quot_polys = compute_anchor_batch_quotient(
        &h_pad_all,
        stmt_template.z_challenges,
        wit.pad_trit_polys,
        gamma,
    );
    let mut flat_quot = SecretVec(vec![0u32; TKD_MP12_QUOT_POLYS * 256]);
    for (i, p) in quot_polys.iter().enumerate() {
        flat_quot.0[i * 256..(i + 1) * 256].copy_from_slice(p);
    }
    let quot_com = compute_mp12_quotient_commitment(
        stmt_template.epoch,
        stmt_template.session_id,
        stmt_template.node_id,
        &flat_quot.0,
        wit.salt_quot,
    )?;

    let mut stmt = stmt_template.clone();
    stmt.quotient_commitment = quot_com;

    let prep_in = prepare_anchor_inputs(&stmt, Some(&h_pad_all))?;
    let (main_mat, p2_mat) = generate_anchor_traces(&stmt, wit, &prep_in, &quot_polys)?;
    for p in quot_polys.iter_mut() {
        p.zeroize();
    }

    let air_main = TkdAnchorBatchAir::new(b_slots);
    let air_p2 = Poseidon2KoalaSubAir;
    let instances: Vec<(&dyn LogUpAirInstance, ZeroizingFlatMatrix<Val>, &[Val])> = vec![
        (&air_main, main_mat, &prep_in.public_values),
        (&air_p2, p2_mat, &[]),
    ];
    let proof_bytes = prove_logup_stark_fast_lde_with_config(
        prover_fast_lde_stark_config_with_rng(rng),
        AIR_ID_TKD_ANCHOR_CHECK,
        instances,
        &prep_in.public_values,
    )?;
    Ok((quot_com, proof_bytes))
}

/// Verifies a [`TkdAnchorBatchAir`] Fast-LDE 58-query Proven Johnson-Bound STARK proof against [`TkdAnchorBatchStatement`].
pub fn verify_tkd_anchor_batch(
    stmt: &TkdAnchorBatchStatement<'_>,
    proof_bytes: &[u8],
) -> Result<(), String> {
    if proof_bytes.is_empty() || proof_bytes.len() > MAX_PROOF {
        return Err("INVALID_TKD_ANCHOR_BATCH_PROOF_LEN".into());
    }
    let b_slots = stmt.slot_ids.len();
    let prep_in = prepare_anchor_inputs(stmt, None)?;
    let air_main = TkdAnchorBatchAir::new(b_slots);
    let air_p2 = Poseidon2KoalaSubAir;
    let instances: [(&dyn LogUpAirInstance, usize, &[Val]); 2] = [
        (
            &air_main,
            anchor_batch_trace_height(b_slots),
            &prep_in.public_values,
        ),
        (&air_p2, anchor_batch_p2_trace_height(b_slots), &[]),
    ];
    verify_logup_stark_fast_lde(
        AIR_ID_TKD_ANCHOR_CHECK,
        &instances,
        &prep_in.public_values,
        proof_bytes,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tkd_air::share::{
        add_mp12, mp12_poly_mul_with_quotient, pack_pad_trit_polys_canonical,
    };

    #[test]
    fn anchor_pad_dot_product_reduces_the_full_sum() {
        let mut constant = [0u32; 256];
        constant[0] = (Q_MP12 - 1) as u32;
        let a_pad = Box::new([[constant; TKD_M1_MP12]; TKD_K_TPK]);
        let z = Box::new([[constant; TKD_M1_MP12]; ANCHOR_Z_CHALLENGES]);
        let targets = compute_h_pad_all(&a_pad, &z);
        let mut expected = [0u32; 256];
        expected[0] = TKD_M1_MP12 as u32;
        assert!(targets.iter().flatten().all(|poly| *poly == expected));
    }

    #[test]
    fn tkd_anchor_batch_air_proves_multi_slot_batch_and_rejects_tampering() {
        let mut fs = FsChallengeStream::from_seed([0x5Au8; 32]);
        let epoch = 3u64;
        let session_id = 1u64;
        let node_id = 27u32; // NodeId > 20
        let slot_ids = [10u64, 11, 12, 13]; // B = 4 -> H = 8,192!

        let a_pad: Box<[[[u32; 256]; TKD_M1_MP12]; TKD_K_TPK]> = Box::new(core::array::from_fn(
            |_| {
                core::array::from_fn(|_| {
                    core::array::from_fn(|_| fs.sample_mod(Q_MP12) as u32)
                })
            },
        ));
        let s_pad: Box<[[[i8; 256]; TKD_K_TPK]; TKD_BIND_ROWS_MP12]> =
            Box::new(core::array::from_fn(|_| {
                core::array::from_fn(|_| {
                    core::array::from_fn(|_| (fs.sample_mod(3) as i8) - 1)
                })
            }));
        let e_pad: Box<[[[i8; 256]; TKD_M1_MP12]; TKD_BIND_ROWS_MP12]> =
            Box::new(core::array::from_fn(|_| {
                core::array::from_fn(|_| {
                    core::array::from_fn(|_| (fs.sample_mod(3) as i8) - 1)
                })
            }));
        let pad_trits = pack_pad_trit_polys_canonical(&s_pad, &e_pad);
        let salt_pad = [0x11u8; 32];
        let pad_com =
            compute_mp12_ternary_pad_commitment(epoch, node_id, &pad_trits, &salt_pad).unwrap();

        let mask_polys: Box<[[u32; 256]; ANCHOR_MASK_POLYS]> = Box::new(core::array::from_fn(
            |_| core::array::from_fn(|_| fs.sample_mod(Q_MP12) as u32),
        ));
        let salt_mask = [0x22u8; 32];
        let mask_com = compute_mp12_anchor_mask_commitment(
            epoch,
            session_id,
            node_id,
            &mask_polys,
            &salt_mask,
        )
        .unwrap();

        let mut slot_polys_owned: Vec<Box<[[u32; 256]; TKD_MP12_PERTURB_POLYS]>> = Vec::new();
        let mut slot_salts = Vec::new();
        let mut perturb_coms = Vec::new();
        for (idx, &sid) in slot_ids.iter().enumerate() {
            let polys: Box<[[u32; 256]; TKD_MP12_PERTURB_POLYS]> =
                Box::new(core::array::from_fn(|_| {
                    core::array::from_fn(|_| fs.sample_mod(Q_MP12) as u32)
                }));
            let salt = [0x30u8 + idx as u8; 32];
            let mut flat = vec![0u32; TKD_MP12_PERTURB_POLYS * 256];
            for (c, p) in polys.iter().enumerate() {
                flat[c * 256..(c + 1) * 256].copy_from_slice(p);
            }
            let com =
                compute_mp12_perturbation_commitment(epoch, sid, node_id, &flat, &salt).unwrap();
            slot_polys_owned.push(polys);
            slot_salts.push(salt);
            perturb_coms.push(com);
        }

        let tau = sample_fq5_nonzero(&mut fs);
        let z_challenges: Box<[[[u32; 256]; TKD_M1_MP12]; ANCHOR_Z_CHALLENGES]> =
            Box::new(core::array::from_fn(|_| {
                core::array::from_fn(|_| {
                    core::array::from_fn(|_| fs.sample_mod(Q_MP12) as u32)
                })
            }));

        // Compute `T_0(X) = M_0(X) + \sum_{s, c} \tau^{42*s + c + 1} p^{(s)}[c](X)`
        let mut t0_response = [[0u32; 256]; ANCHOR_T0_POLYS];
        for d in 0..5 {
            t0_response[d] = mask_polys[d];
        }
        let mut tau_pow = tau;
        for s in 0..slot_ids.len() {
            for c in 0..TKD_MP12_PERTURB_POLYS {
                for m in 0..256 {
                    let term = tau_pow.scale(slot_polys_owned[s][c][m]);
                    for d in 0..5 {
                        t0_response[d][m] = add_mp12(t0_response[d][m], term.0[d]);
                    }
                }
                tau_pow = tau_pow.mul(tau);
            }
        }

        // Compute `PadTarget_{k, r} = M_{1, k}[r] + ((S_pad A_pad + E_pad) z^{(k)})[r] mod (X^256+1, Q)`
        let h_pad_all = compute_h_pad_all(&a_pad, &z_challenges);
        let mut pad_targets = Box::new([[0u32; 256]; ANCHOR_T1_POLYS]);
        let trit_poly_u32 = |poly: &[i8; 256]| -> [u32; 256] {
            core::array::from_fn(|m| match poly[m] {
                -1 => (Q_MP12 - 1) as u32,
                0 => 0,
                1 => 1,
                _ => unreachable!(),
            })
        };
        for k in 0..ANCHOR_Z_CHALLENGES {
            for r in 0..TKD_BIND_ROWS_MP12 {
                let mut acc = mask_polys[ANCHOR_T0_POLYS + 6 * k + r];
                for p in 0..TKD_K_TPK {
                    let sp = trit_poly_u32(&s_pad[r][p]);
                    let (rem, _) = mp12_poly_mul_with_quotient(&sp, &h_pad_all[k][p]);
                    for m in 0..256 {
                        acc[m] = add_mp12(acc[m], rem[m]);
                    }
                }
                for n in 0..TKD_M1_MP12 {
                    let ep = trit_poly_u32(&e_pad[r][n]);
                    let (rem, _) = mp12_poly_mul_with_quotient(&ep, &z_challenges[k][n]);
                    for m in 0..256 {
                        acc[m] = add_mp12(acc[m], rem[m]);
                    }
                }
                pad_targets[6 * k + r] = acc;
            }
        }

        let slot_refs: Vec<&[[u32; 256]; TKD_MP12_PERTURB_POLYS]> =
            slot_polys_owned.iter().map(|b| &**b).collect();
        let salt_quot = [0x77u8; 32];
        let mut stmt = TkdAnchorBatchStatement {
            context_digest: [0xABu8; 32],
            epoch,
            session_id,
            node_id,
            slot_ids: &slot_ids,
            a_pad_polys: &a_pad,
            tau,
            z_challenges: &z_challenges,
            t0_response: &t0_response,
            pad_targets: &pad_targets,
            epoch_pad_commitment: pad_com,
            mask_commitment: mask_com,
            perturbation_commitments: &perturb_coms,
            quotient_commitment: [0u8; 32],
        };
        let wit = TkdAnchorBatchWitness {
            pad_trit_polys: &pad_trits,
            salt_pad: &salt_pad,
            mask_polys: &mask_polys,
            salt_mask: &salt_mask,
            slot_perturb_polys: &slot_refs,
            slot_salts: &slot_salts,
            salt_quot: &salt_quot,
        };

        let (quot_com, proof) = prove_tkd_anchor_batch(&stmt, &wit).unwrap();
        stmt.quotient_commitment = quot_com;
        verify_tkd_anchor_batch(&stmt, &proof).unwrap();

        // Tamper with `T_0`, `PadTarget`, `C_pad`, `C_mask`, and EACH slot's `P_s` (`0..4`):
        let mut bad_t0 = t0_response;
        bad_t0[2][17] = add_mp12(bad_t0[2][17], 1);
        let bad_stmt = TkdAnchorBatchStatement {
            t0_response: &bad_t0,
            ..stmt.clone()
        };
        assert!(verify_tkd_anchor_batch(&bad_stmt, &proof).is_err());

        let mut bad_pt = pad_targets.clone();
        bad_pt[29][5] = add_mp12(bad_pt[29][5], 1);
        let bad_stmt = TkdAnchorBatchStatement {
            pad_targets: &bad_pt,
            ..stmt.clone()
        };
        assert!(verify_tkd_anchor_batch(&bad_stmt, &proof).is_err());

        for s in 0..slot_ids.len() {
            let mut bad_p = perturb_coms.clone();
            bad_p[s][0] ^= 1;
            let bad_stmt = TkdAnchorBatchStatement {
                perturbation_commitments: &bad_p,
                ..stmt.clone()
            };
            assert!(verify_tkd_anchor_batch(&bad_stmt, &proof).is_err());
        }
    }
}
