//! Plonky3 Proven Johnson-Bound Zero-Knowledge STARK (`BeaconShortnessAir`) for `StrongBeacon`
//! ephemeral batch dealer constant-term shortness & masked linear evaluation (`P1-3`).
//!
//! For each `<= 16`-round chunk of one dealer's ephemeral RLWE dealing:
//! - Binds all `3,072` secret constant-term coordinates `(s_{r,0}, e_{r,0}) \in [-4, 4]^{3072}`
//!   (`r = 0..chunk_rounds`) and `7` uniform masking constant terms `(u_{c,0}, v_{c,0}) \in [0, 2^{23})^{3072}`
//!   plus a 256-bit `hiding_salt` into a single 32-byte `Poseidon2KoalaBear<16>` commitment
//!   `const_commitment` fixed **before** Fiat-Shamir challenges `\alpha_{c,r} \in [0, 2^{20})` are drawn
//!   (**1 single row per coordinate -> `4,096` total rows**!).
//! - Enforces exact `[-4, 4]` infinity-norm bounds on every `(s_{r,0}, e_{r,0})` coordinate via the
//!   tight 4-bit boolean decomposition `u = b_0 + b_1 + 2 b_2 + 4 b_3 \in [0, 8]`, `x = u - 4 \in [-4, 4]`
//!   (zero slack, zero LogUp range tables, degree-2 boolean constraints).
//! - Enforces exact `\mathbb{Z}` / `\bmod Q_{MLDSA}` (`Q = 8,380,417`) linear consistency against the
//!   dealer's published masked degree-`< t` polynomial constant terms `(S^*_c(0), E^*_c(0))`:
//!   `m_{c,j} + \sum_{r=0}^{chunk_rounds-1} \alpha_{c,r} x_{r,j} - q_{c,j} \cdot Q == w_{c,j}`
//!   with `q_{c,j} \in [-16, 15]` AND canonical remainder `w_{c,j} \in [0, Q - 1]` enforced directly
//!   in-AIR (`23`-bit unsigned `w = w_{lo13} + 2^{13} w_{hi10}` with `(w_{hi10} == 1023) => (w_{lo13} == 0)`,
//!   uniquely fixing both `q_{c,j}` and `w_{c,j}` before Fiat-Shamir RLC challenges `\beta_0..\beta_8`
//!   are drawn; `max |LHS - w| <= 218M < (p_{KB} - 1) / 2 = 1,065.3M`, zero `KoalaBear` wraparound)
//!   folded across all `3,072 * 7 = 21,504` outputs via `9` independent `KoalaBear` RLC challenges
//!   (`< 2^{-149.3}` RLC error, `2^{-140.0}` `\alpha` error, `>= 131.8`-bit Proven Johnson-Bound
//!   composite soundness under `HidingFriPcs`).

use crate::lookup_range::{ab_assert_zero, ab_assert_zero_tr, eval_poseidon2_koala16_air};
use crate::poseidon::{
    ascii_tag4, bytes_to_digest, digest_to_bytes, salt_bytes_to_u16_limbs, P2_RATE, P2_WIDTH,
    Q_MLDSA,
};
use crate::secret_trace::{
    permutation_rows_koala16, wipe, SecretVec, ZeroizingFlatMatrix, P2_KOALA16_NUM_COLS,
};
use crate::stark_config::{
    prover_fast_lde_stark_config, verifier_fast_lde_stark_config, Val, ZkStarkProof,
    ZkStarkProofV3, AIR_ID_BEACON_SHORTNESS,
};
use crate::threshold::{strict_postcard, MAX_PROOF};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::default_koalabear_poseidon2_16;
use p3_symmetric::Permutation;
use p3_uni_stark::{prove, verify};
use rayon::prelude::*;

/// Coordinates per round (`6` polynomials of `s` + `6` polynomials of `e` = `12 * 256 = 3,072`).
pub const BEACON_AIR_COORDS: usize = 12 * 256;
/// Maximum rounds proven per 1-row-per-coordinate `BeaconShortnessAir` chunk (`16`).
pub const BEACON_AIR_CHUNK_ROUNDS: usize = 16;
/// Number of independent 20-bit Fiat-Shamir linear-combination challenges (`7 * 20 = 140`-bit soundness).
pub const BEACON_AIR_NUM_MASKS: usize = 7;
/// Challenge upper bound (`2^20 = 1,048,576 < Q_MLDSA = 8,380,417`).
pub const BEACON_AIR_ALPHA_BOUND: u32 = 1 << 20;
/// Number of independent `KoalaBear` RLC folding challenges (`(21,504 / p_KB)^9 < 2^{-149.3}`).
pub const BEACON_AIR_NUM_RLC: usize = 9;
/// Fixed trace height (`3,072 + 2 = 3,074` active rows padded to `4,096 = 2^12`).
pub const BEACON_AIR_ROWS: usize = 4096;

const DOMAIN_BEACON_SHORT: u32 = ascii_tag4(b"BSH1");
const P2_POST_OFFSET: usize = P2_KOALA16_NUM_COLS - P2_WIDTH;

// Selectors (4 mutually-exclusive booleans: `S_COORD`, `S_SALT0`, `S_SALT1`, `S_PAD`).
const SEL_START: usize = P2_KOALA16_NUM_COLS; // 164
const S_COORD: usize = SEL_START;
const S_SALT0: usize = SEL_START + 1;
const S_SALT1: usize = SEL_START + 2;
const S_PAD: usize = SEL_START + 3;
const NUM_SELS: usize = 4;

const COL_COORD_REM: usize = SEL_START + NUM_SELS; // 168

// Shared boolean bit pool:
// - `16 * 4 = 64` bits for `u_n \in [0, 8]` (`x_n = u_n - 4 \in [-4, 4]`)
// - `7 * 23 = 161` bits for `m_c \in [0, 2^{23})`
// - `7 * 5 = 35` bits for `q_c + 16 \in [0, 31]` (`q_c \in [-16, 15]`)
// - `7 * 23 = 161` bits for canonical remainder `w_c \in [0, 2^{23})`
// - `7 * 1 = 7` bits for `top_full_c \in {0, 1}` (`w_{hi10,c} == 1023` indicator, enforcing `w_c < Q_MLDSA`)
// Total boolean bits = `64 + 161 + 35 + 161 + 7 = 428` (`>= 8 * 16 = 128` salt bits).
const QUOT_BITS: usize = 5;
const QUOT_BIAS: i64 = 16; // `q_c in [-16, 15]` (actual honest range `[-9, 9]`)
const SHARED_BITS_LEN: usize = BEACON_AIR_CHUNK_ROUNDS * 4
    + BEACON_AIR_NUM_MASKS * 23
    + BEACON_AIR_NUM_MASKS * QUOT_BITS
    + BEACON_AIR_NUM_MASKS * 23
    + BEACON_AIR_NUM_MASKS; // 428
const BITS_START: usize = COL_COORD_REM + 1; // 169

// Auxiliary field witnesses `inv_hi_gap[c] = (1023 - w_{hi10,c})^{-1}` when `w_{hi10,c} < 1023` (`7` cols).
const INV_HI_GAP_START: usize = BITS_START + SHARED_BITS_LEN; // 597

// Running RLC accumulators across coordinates `j = 0..3071` (`9` cols).
const RLC_ACC_START: usize = INV_HI_GAP_START + BEACON_AIR_NUM_MASKS; // 604

/// Exact main-trace width of [`BeaconShortnessAir`] (`613` columns).
pub const BEACON_AIR_TRACE_WIDTH: usize = RLC_ACC_START + BEACON_AIR_NUM_RLC; // 613

// Public value layout (`8 + 8 + 7*16 + 9*7 + 9 = 200` `KoalaBear` elements):
const PI_CAP_IV: usize = 0; // 8
const PI_CONST_COM: usize = PI_CAP_IV + 8; // 8
const PI_ALPHAS: usize = PI_CONST_COM + 8; // 7 * 16 = 112
const PI_BETA_POWS: usize = PI_ALPHAS + BEACON_AIR_NUM_MASKS * BEACON_AIR_CHUNK_ROUNDS; // 9 * 7 = 63
const PI_RLC_TARGETS: usize = PI_BETA_POWS + BEACON_AIR_NUM_RLC * BEACON_AIR_NUM_MASKS; // 9
pub const BEACON_AIR_NUM_PUBLIC_VALUES: usize = PI_RLC_TARGETS + BEACON_AIR_NUM_RLC; // 200

#[inline]
fn split_u64_limbs(x: u64) -> [Val; 3] {
    [
        Val::new((x & 0x3FFF_FFFF) as u32),
        Val::new(((x >> 30) & 0x3FFF_FFFF) as u32),
        Val::new((x >> 60) as u32),
    ]
}

#[inline]
fn capacity_iv(batch_id: u64, chunk_idx: u32, chunk_rounds: u32) -> [Val; 8] {
    let b = split_u64_limbs(batch_id);
    [
        Val::new(DOMAIN_BEACON_SHORT),
        b[0],
        b[1],
        b[2],
        Val::new(chunk_idx),
        Val::new(chunk_rounds),
        Val::ZERO,
        Val::ZERO,
    ]
}

/// Decomposes `u \in [0, 8]` into 4 bits `(b0, b1, b2, b3)` such that `b0 + b1 + 2*b2 + 4*b3 == u`.
#[inline]
fn encode_nibble_0_to_8(u: u8) -> [u8; 4] {
    debug_assert!(u <= 8);
    if u == 8 {
        [1, 1, 1, 1]
    } else {
        [u & 1, 0, (u >> 1) & 1, (u >> 2) & 1]
    }
}

/// Packs `(m_{0..6}, u_{0..15})` injectively into `8` `KoalaBear` rate lanes:
/// - `lane[c] = m_c + (u_{2c} << 23) + (u_{2c + 1} << 27)` for `c = 0..6`
///   (`max = (2^23 - 1) + 8*2^23 + 8*2^27 = 1,149,239,295 < p_{KB} = 2,130,706,433`, bit-disjoint!).
/// - `lane[7] = u_{14} + (u_{15} << 4)` (`max = 136 < p_{KB}`).
#[inline]
fn pack_coord_rate_lanes(
    u: &[u32; BEACON_AIR_CHUNK_ROUNDS],
    m: &[u32; BEACON_AIR_NUM_MASKS],
) -> [Val; P2_RATE] {
    let mut out = [Val::ZERO; P2_RATE];
    for c in 0..BEACON_AIR_NUM_MASKS {
        out[c] = Val::new(m[c] + (u[2 * c] << 23) + (u[2 * c + 1] << 27));
    }
    out[7] = Val::new(u[14] + (u[15] << 4));
    out
}

/// Computes the 32-byte `Poseidon2KoalaBear<16>` commitment over one `<= 16`-round chunk's secret
/// constant terms `short_coeffs` (`chunk_rounds` entries of `[i8; 3072]` in `[-4, 4]`), masking
/// constant terms `mask_consts` (`7` entries of `[u32; 3072]` in `[0, Q_MLDSA)`), and `hiding_salt`.
pub fn compute_beacon_shortness_commitment(
    batch_id: u64,
    chunk_idx: u32,
    short_coeffs: &[[i8; BEACON_AIR_COORDS]],
    mask_consts: &[[u32; BEACON_AIR_COORDS]; BEACON_AIR_NUM_MASKS],
    hiding_salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    let chunk_rounds = short_coeffs.len();
    if chunk_rounds == 0 || chunk_rounds > BEACON_AIR_CHUNK_ROUNDS {
        return Err("INVALID_BEACON_SHORTNESS_CHUNK_ROUNDS".into());
    }
    for round_arr in short_coeffs {
        if round_arr.iter().any(|&v| !(-4..=4).contains(&v)) {
            return Err("BEACON_DEALER_CONST_NORM_EXCEEDED".into());
        }
    }
    for mask_arr in mask_consts {
        if mask_arr.iter().any(|&v| (v as u64) >= Q_MLDSA) {
            return Err("BEACON_DEALER_MASK_OUT_OF_RANGE".into());
        }
    }
    let perm = default_koalabear_poseidon2_16();
    let mut state = [Val::ZERO; P2_WIDTH];
    state[8..16].copy_from_slice(&capacity_iv(batch_id, chunk_idx, chunk_rounds as u32));

    for j in 0..BEACON_AIR_COORDS {
        let mut u = [4u32; BEACON_AIR_CHUNK_ROUNDS];
        for (r, round_arr) in short_coeffs.iter().enumerate() {
            u[r] = (round_arr[j] + 4) as u32;
        }
        let m: [u32; BEACON_AIR_NUM_MASKS] = core::array::from_fn(|c| mask_consts[c][j]);
        let rate = pack_coord_rate_lanes(&u, &m);
        for k in 0..P2_RATE {
            state[k] += rate[k];
        }
        perm.permute_mut(&mut state);
    }

    let mut salt_words = salt_bytes_to_u16_limbs(hiding_salt);
    for chunk in salt_words.chunks_exact(P2_RATE) {
        for k in 0..P2_RATE {
            state[k] += chunk[k];
        }
        perm.permute_mut(&mut state);
    }
    wipe(&mut salt_words);
    let out = digest_to_bytes(state[..8].try_into().unwrap());
    wipe(&mut state);
    Ok(out)
}

/// Public statement for verifying one chunk of [`BeaconShortnessAir`].
pub struct BeaconShortnessStatement<'a> {
    pub batch_id: u64,
    pub chunk_idx: u32,
    pub chunk_rounds: usize,
    pub const_commitment: [u8; 32],
    /// `alphas[c][r] \in [0, 2^20)` for `r < chunk_rounds` (`0` for `r >= chunk_rounds`).
    pub alphas: [[u32; BEACON_AIR_CHUNK_ROUNDS]; BEACON_AIR_NUM_MASKS],
    /// Distinct RLC evaluation points `\beta_0..\beta_8 \in \mathbb{F}_{p_{KB}}`.
    pub rlc_betas: [u32; BEACON_AIR_NUM_RLC],
    /// Public constant-term evaluations `W^*_{c, j} \in [0, Q_MLDSA)` (`S^*_c(0) || E^*_c(0)`).
    pub masked_const_evals: &'a [[u32; BEACON_AIR_COORDS]; BEACON_AIR_NUM_MASKS],
}

impl<'a> BeaconShortnessStatement<'a> {
    fn public_values(&self) -> Result<Vec<Val>, String> {
        if self.chunk_rounds == 0 || self.chunk_rounds > BEACON_AIR_CHUNK_ROUNDS {
            return Err("INVALID_BEACON_SHORTNESS_CHUNK_ROUNDS".into());
        }
        for c in 0..BEACON_AIR_NUM_MASKS {
            for r in 0..BEACON_AIR_CHUNK_ROUNDS {
                let a = self.alphas[c][r];
                if (r < self.chunk_rounds && a >= BEACON_AIR_ALPHA_BOUND)
                    || (r >= self.chunk_rounds && a != 0)
                {
                    return Err("INVALID_BEACON_SHORTNESS_ALPHA".into());
                }
            }
            if self.masked_const_evals[c]
                .iter()
                .any(|&w| (w as u64) >= Q_MLDSA)
            {
                return Err("NON_CANONICAL_BEACON_MASKED_CONST".into());
            }
        }
        if self
            .rlc_betas
            .iter()
            .any(|&b| b == 0 || b >= Val::ORDER_U32)
        {
            return Err("NON_CANONICAL_BEACON_RLC_BETA".into());
        }

        let mut pv = Vec::with_capacity(BEACON_AIR_NUM_PUBLIC_VALUES);
        pv.extend_from_slice(&capacity_iv(
            self.batch_id,
            self.chunk_idx,
            self.chunk_rounds as u32,
        ));
        pv.extend_from_slice(&bytes_to_digest(&self.const_commitment)?);
        for c in 0..BEACON_AIR_NUM_MASKS {
            for r in 0..BEACON_AIR_CHUNK_ROUNDS {
                pv.push(Val::new(self.alphas[c][r]));
            }
        }
        let mut beta_pows = [[Val::ZERO; BEACON_AIR_NUM_MASKS]; BEACON_AIR_NUM_RLC];
        for g in 0..BEACON_AIR_NUM_RLC {
            let beta = Val::new(self.rlc_betas[g]);
            let mut cur = Val::ONE;
            for p in 0..BEACON_AIR_NUM_MASKS {
                cur *= beta;
                beta_pows[g][p] = cur;
                pv.push(cur);
            }
        }
        let mut rlc_targets = [Val::ZERO; BEACON_AIR_NUM_RLC];
        for j in 0..BEACON_AIR_COORDS {
            for g in 0..BEACON_AIR_NUM_RLC {
                let mut acc = beta_pows[g][BEACON_AIR_NUM_MASKS - 1] * rlc_targets[g];
                for c in 0..BEACON_AIR_NUM_MASKS {
                    let pow = beta_pows[g][BEACON_AIR_NUM_MASKS - 1 - c];
                    acc += pow * Val::new(self.masked_const_evals[c][j]);
                }
                rlc_targets[g] = acc;
            }
        }
        pv.extend_from_slice(&rlc_targets);
        debug_assert_eq!(pv.len(), BEACON_AIR_NUM_PUBLIC_VALUES);
        Ok(pv)
    }
}

#[derive(Clone, Default)]
pub struct BeaconShortnessAir;

impl BaseAir<Val> for BeaconShortnessAir {
    fn width(&self) -> usize {
        BEACON_AIR_TRACE_WIDTH
    }

    fn num_public_values(&self) -> usize {
        BEACON_AIR_NUM_PUBLIC_VALUES
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl BeaconShortnessAir {
    #[inline]
    fn decode_nibble_var<V: Copy + Into<E>, E: PrimeCharacteristicRing>(
        bits: &[V],
        base: usize,
    ) -> E {
        bits[base].into()
            + bits[base + 1].into()
            + E::from_u32(2) * bits[base + 2].into()
            + E::from_u32(4) * bits[base + 3].into()
    }

    #[inline]
    fn decode_unsigned_var<V: Copy + Into<E>, E: PrimeCharacteristicRing>(
        bits: &[V],
        base: usize,
        nbits: usize,
    ) -> E {
        let mut acc = E::ZERO;
        for k in 0..nbits {
            acc += E::from_u32(1u32 << k) * bits[base + k].into();
        }
        acc
    }

    #[inline]
    fn coord_rate_exprs<V: Copy + Into<E>, E: PrimeCharacteristicRing + Clone>(
        row: &[V],
    ) -> [E; P2_RATE] {
        let bits = &row[BITS_START..BITS_START + SHARED_BITS_LEN];
        let u: [E; BEACON_AIR_CHUNK_ROUNDS] =
            core::array::from_fn(|n| Self::decode_nibble_var(bits, 4 * n));
        let m_base = BEACON_AIR_CHUNK_ROUNDS * 4;
        let mut out: [E; P2_RATE] = core::array::from_fn(|_| E::ZERO);
        for c in 0..BEACON_AIR_NUM_MASKS {
            let m_c = Self::decode_unsigned_var(bits, m_base + 23 * c, 23);
            out[c] = m_c
                + E::from_u32(1u32 << 23) * u[2 * c].clone()
                + E::from_u32(1u32 << 27) * u[2 * c + 1].clone();
        }
        out[7] = u[14].clone() + E::from_u32(16) * u[15].clone();
        out
    }

    #[inline]
    fn salt_rate_exprs<V: Copy + Into<E>, E: PrimeCharacteristicRing>(row: &[V]) -> [E; P2_RATE] {
        let bits = &row[BITS_START..BITS_START + SHARED_BITS_LEN];
        core::array::from_fn(|l| Self::decode_unsigned_var(bits, 16 * l, 16))
    }

    /// Zero-allocation SIMD constraint evaluator (`0` heap `Vec` allocations per row).
    #[inline(never)]
    fn eval_constraints<AB: AirBuilder<F = Val>>(b: &mut AB) {
        let pi: [AB::PublicVar; BEACON_AIR_NUM_PUBLIC_VALUES] =
            b.public_values().try_into().expect("public values length");
        let main = b.main();
        let local = main.current_slice();
        let next = main.next_slice();

        // 1. Boolean selectors & deterministic 4,096-row schedule:
        //    Rows 0..3072: `S_COORD = 1`, `COORD_REM = 3072..1`
        //    Row 3072:     `S_SALT0 = 1`, `COORD_REM = 0`
        //    Row 3073:     `S_SALT1 = 1`, `COORD_REM = 0`
        //    Rows 3074..:  `S_PAD = 1`,   `COORD_REM = 0`
        let mut sel_sum = AB::Expr::ZERO;
        for s in 0..NUM_SELS {
            let v: AB::Expr = local[SEL_START + s].into();
            ab_assert_zero(b, v.clone() * (v.clone() - AB::Expr::ONE));
            sel_sum += v;
        }
        ab_assert_zero(b, sel_sum - AB::Expr::ONE);

        let s_coord: AB::Expr = local[S_COORD].into();
        let s_salt0: AB::Expr = local[S_SALT0].into();
        let s_salt1: AB::Expr = local[S_SALT1].into();
        let s_pad: AB::Expr = local[S_PAD].into();

        let next_s_coord: AB::Expr = next[S_COORD].into();
        let next_s_salt0: AB::Expr = next[S_SALT0].into();
        let next_s_salt1: AB::Expr = next[S_SALT1].into();
        let next_s_pad: AB::Expr = next[S_PAD].into();

        let coord_rem: AB::Expr = local[COL_COORD_REM].into();
        let next_coord_rem: AB::Expr = next[COL_COORD_REM].into();

        b.when_first_row().assert_one(s_coord.clone());
        b.when_first_row().assert_eq(
            coord_rem.clone(),
            AB::Expr::from_u32(BEACON_AIR_COORDS as u32),
        );
        b.when_last_row().assert_one(s_pad.clone());
        b.when_last_row().assert_zero(coord_rem.clone());

        ab_assert_zero_tr(b, next_s_salt1.clone() - s_salt0);
        ab_assert_zero_tr(b, next_s_pad.clone() - s_salt1.clone() - s_pad);
        ab_assert_zero_tr(b, next_coord_rem.clone() - (coord_rem.clone() - s_coord.clone()));
        // `S_SALT0` may only start once `next_coord_rem == 0` (i.e. `coord_rem == 1` on row 3,071).
        ab_assert_zero_tr(b, s_coord.clone() * next_coord_rem * next_s_salt0.clone());

        // 2. Shared boolean bit pool (`bit in {0, 1}`).
        for idx in 0..SHARED_BITS_LEN {
            let bit: AB::Expr = local[BITS_START + idx].into();
            ab_assert_zero(b, bit.clone() * (bit - AB::Expr::ONE));
        }

        // 3. Poseidon2-16 sponge chaining & commitment assertion on `S_SALT1`.
        let local_coord_rate: [AB::Expr; P2_RATE] = Self::coord_rate_exprs(local);
        for k in 0..P2_RATE {
            b.when_first_row()
                .assert_eq(local[k].into(), local_coord_rate[k].clone());
            b.when_first_row()
                .assert_eq(local[8 + k].into(), pi[PI_CAP_IV + k].into());
            let post_k: AB::Expr = local[P2_POST_OFFSET + k].into();
            let com_k: AB::Expr = pi[PI_CONST_COM + k].into();
            ab_assert_zero(b, s_salt1.clone() * (post_k - com_k));
        }

        let next_coord_rate: [AB::Expr; P2_RATE] = Self::coord_rate_exprs(next);
        let next_salt_rate: [AB::Expr; P2_RATE] = Self::salt_rate_exprs(next);
        let keep_state = AB::Expr::ONE - next_s_pad;
        let next_is_salt = next_s_salt0 + next_s_salt1;
        for k in 0..P2_RATE {
            let absorbed = next_s_coord.clone() * next_coord_rate[k].clone()
                + next_is_salt.clone() * next_salt_rate[k].clone();
            let post_k: AB::Expr = local[P2_POST_OFFSET + k].into();
            let post_cap_k: AB::Expr = local[P2_POST_OFFSET + 8 + k].into();
            let next_k: AB::Expr = next[k].into();
            let next_cap_k: AB::Expr = next[8 + k].into();
            ab_assert_zero_tr(b, next_k - (keep_state.clone() * post_k + absorbed));
            ab_assert_zero_tr(b, next_cap_k - keep_state.clone() * post_cap_k);
        }

        // 4. Exact `[-4, 4]` inner-product, canonical `[0, Q_MLDSA)` remainder check (`P1-8`), &
        //    9-way RLC folding.
        //    Note `Q_MLDSA - 1 = 8,380,416 = 1023 * 2^{13}`, so a 23-bit unsigned integer
        //    `w_c = w_{lo13,c} + 2^{13} w_{hi10,c}` satisfies `0 <= w_c < Q_MLDSA` iff
        //    `(w_{hi10,c} == 1023) => (w_{lo13,c} == 0)`. Because `|acc_c - q_c * Q_MLDSA - w_c| < p_{KB}/2`,
        //    `acc_c - q_c * Q_MLDSA == w_c` uniquely fixes both `q_c` and `w_c` over `\mathbb{Z}`
        //    from the pre-`\beta` committed `(m_c, x_n)` and `\alpha_{c,n}`!
        let bits = &local[BITS_START..BITS_START + SHARED_BITS_LEN];
        let four = AB::Expr::from_u32(4);
        let x_rounds: [AB::Expr; BEACON_AIR_CHUNK_ROUNDS] = core::array::from_fn(|n| {
            Self::decode_nibble_var::<_, AB::Expr>(bits, 4 * n) - four.clone()
        });
        let m_base = BEACON_AIR_CHUNK_ROUNDS * 4;
        let q_base = m_base + BEACON_AIR_NUM_MASKS * 23;
        let w_base = q_base + BEACON_AIR_NUM_MASKS * QUOT_BITS;
        let top_full_base = w_base + BEACON_AIR_NUM_MASKS * 23;
        let q_mldsa = AB::Expr::from_u32(Q_MLDSA as u32);
        let q_bias = AB::Expr::from_u32(QUOT_BIAS as u32);
        let hi10_max = AB::Expr::from_u32(1023);
        let shift_13 = AB::Expr::from_u32(1u32 << 13);

        let w_star: [AB::Expr; BEACON_AIR_NUM_MASKS] = core::array::from_fn(|c| {
            let mut acc = Self::decode_unsigned_var::<_, AB::Expr>(bits, m_base + 23 * c, 23);
            for n in 0..BEACON_AIR_CHUNK_ROUNDS {
                let alpha_cn: AB::Expr = pi[PI_ALPHAS + c * BEACON_AIR_CHUNK_ROUNDS + n].into();
                acc += alpha_cn * x_rounds[n].clone();
            }
            let q_c =
                Self::decode_unsigned_var::<_, AB::Expr>(bits, q_base + QUOT_BITS * c, QUOT_BITS)
                    - q_bias.clone();
            let lhs = acc - q_c * q_mldsa.clone();

            let w_lo13 = Self::decode_unsigned_var::<_, AB::Expr>(bits, w_base + 23 * c, 13);
            let w_hi10 = Self::decode_unsigned_var::<_, AB::Expr>(bits, w_base + 23 * c + 13, 10);
            let w_c = w_lo13.clone() + shift_13.clone() * w_hi10.clone();

            let top_full_c: AB::Expr = bits[top_full_base + c].into();
            let inv_gap_c: AB::Expr = local[INV_HI_GAP_START + c].into();
            let gap_c = hi10_max.clone() - w_hi10;

            // Degree-2: exact integer equality `acc - q_c * Q_MLDSA == w_c`.
            ab_assert_zero(b, s_coord.clone() * (lhs - w_c.clone()));
            // Degree-3: if `gap_c == 0` (`w_hi10 == 1023`), `top_full_c` MUST equal `1`.
            ab_assert_zero(
                b,
                s_coord.clone() * ((AB::Expr::ONE - top_full_c.clone()) - gap_c * inv_gap_c),
            );
            // Degree-3: whenever `top_full_c == 1`, `w_lo13` MUST equal `0` (`w_c <= 8,380,416`).
            ab_assert_zero(b, s_coord.clone() * top_full_c * w_lo13);
            w_c
        });

        let not_coord = AB::Expr::ONE - s_coord.clone();
        for g in 0..BEACON_AIR_NUM_RLC {
            let acc_g: AB::Expr = local[RLC_ACC_START + g].into();
            let next_acc_g: AB::Expr = next[RLC_ACC_START + g].into();
            b.when_first_row().assert_zero(acc_g.clone());
            b.when_last_row()
                .assert_eq(acc_g.clone(), pi[PI_RLC_TARGETS + g].into());
            ab_assert_zero_tr(b, not_coord.clone() * (next_acc_g.clone() - acc_g.clone()));

            let base = PI_BETA_POWS + g * BEACON_AIR_NUM_MASKS;
            let top_pow: AB::Expr = pi[base + BEACON_AIR_NUM_MASKS - 1].into();
            let mut folded = top_pow * acc_g;
            for c in 0..BEACON_AIR_NUM_MASKS {
                let pow_c: AB::Expr = pi[base + BEACON_AIR_NUM_MASKS - 1 - c].into();
                folded += pow_c * w_star[c].clone();
            }
            ab_assert_zero_tr(b, s_coord.clone() * (next_acc_g - folded));
        }
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for BeaconShortnessAir {
    fn eval(&self, b: &mut AB) {
        eval_poseidon2_koala16_air(b);
        Self::eval_constraints(b);
    }
}

/// Generates a zero-knowledge 128-bit Proven Johnson-Bound [`BeaconShortnessAir`] STARK proof.
pub fn prove_beacon_shortness_chunk(
    stmt: &BeaconShortnessStatement<'_>,
    short_coeffs: &[[i8; BEACON_AIR_COORDS]],
    mask_consts: &[[u32; BEACON_AIR_COORDS]; BEACON_AIR_NUM_MASKS],
    hiding_salt: &[u8; 32],
) -> Result<Vec<u8>, String> {
    if short_coeffs.len() != stmt.chunk_rounds {
        return Err("BEACON_SHORTNESS_WITNESS_ROUND_MISMATCH".into());
    }
    let expected_com = compute_beacon_shortness_commitment(
        stmt.batch_id,
        stmt.chunk_idx,
        short_coeffs,
        mask_consts,
        hiding_salt,
    )?;
    if expected_com != stmt.const_commitment {
        return Err("BEACON_SHORTNESS_COMMITMENT_MISMATCH".into());
    }
    let public = stmt.public_values()?;

    let mut trace_mat =
        ZeroizingFlatMatrix::<Val>::new_zeroed(BEACON_AIR_ROWS, BEACON_AIR_TRACE_WIDTH);
    let mut p2_inputs = SecretVec(vec![[Val::ZERO; P2_WIDTH]; BEACON_AIR_ROWS]);

    let slice = trace_mat.as_mut_slice();
    let coord_rows_end = BEACON_AIR_COORDS * BEACON_AIR_TRACE_WIDTH;
    let m_base = BEACON_AIR_CHUNK_ROUNDS * 4;
    let q_base = m_base + BEACON_AIR_NUM_MASKS * 23;
    let w_base = q_base + BEACON_AIR_NUM_MASKS * QUOT_BITS;
    let top_full_base = w_base + BEACON_AIR_NUM_MASKS * 23;
    let q_i64 = Q_MLDSA as i64;

    slice[..coord_rows_end]
        .par_chunks_exact_mut(BEACON_AIR_TRACE_WIDTH)
        .enumerate()
        .try_for_each(|(j, row)| -> Result<(), String> {
            let _hw = rta_ct::hw::HardwareCtGuard::enter();
            row[S_COORD] = Val::ONE;
            row[COL_COORD_REM] = Val::new((BEACON_AIR_COORDS - j) as u32);

            let mut x_vals = [0i64; BEACON_AIR_CHUNK_ROUNDS];
            let mut u_vals = [4u8; BEACON_AIR_CHUNK_ROUNDS];
            for (r, round_arr) in short_coeffs.iter().enumerate() {
                let v = round_arr[j];
                x_vals[r] = v as i64;
                u_vals[r] = (v + 4) as u8;
            }
            for n in 0..BEACON_AIR_CHUNK_ROUNDS {
                let bits = encode_nibble_0_to_8(u_vals[n]);
                for k in 0..4 {
                    row[BITS_START + 4 * n + k] = Val::from_u8(bits[k]);
                }
            }
            for c in 0..BEACON_AIR_NUM_MASKS {
                let m = mask_consts[c][j];
                for k in 0..23 {
                    row[BITS_START + m_base + 23 * c + k] = Val::new((m >> k) & 1);
                }
                let mut full = m as i64;
                for n in 0..BEACON_AIR_CHUNK_ROUNDS {
                    full += (stmt.alphas[c][n] as i64) * x_vals[n];
                }
                let w = full.rem_euclid(q_i64) as u32;
                if w != stmt.masked_const_evals[c][j] {
                    return Err("BEACON_SHORTNESS_LINEAR_EVAL_MISMATCH".into());
                }
                let q_c = full.div_euclid(q_i64);
                if !(-QUOT_BIAS..=(QUOT_BIAS - 1)).contains(&q_c) {
                    return Err("BEACON_SHORTNESS_QUOTIENT_OUT_OF_RANGE".into());
                }
                let q_shifted = (q_c + QUOT_BIAS) as u32;
                for k in 0..QUOT_BITS {
                    row[BITS_START + q_base + QUOT_BITS * c + k] = Val::new((q_shifted >> k) & 1);
                }
                for k in 0..23 {
                    row[BITS_START + w_base + 23 * c + k] = Val::new((w >> k) & 1);
                }
                let w_hi10 = w >> 13;
                let gap = 1023u32 - w_hi10;
                if gap == 0 {
                    row[BITS_START + top_full_base + c] = Val::ONE;
                    row[INV_HI_GAP_START + c] = Val::ZERO;
                } else {
                    row[BITS_START + top_full_base + c] = Val::ZERO;
                    row[INV_HI_GAP_START + c] = Val::new(gap).inverse();
                }
            }
            Ok(())
        })?;

    let mut salt_words = salt_bytes_to_u16_limbs(hiding_salt);
    for s_idx in 0..2 {
        let row_idx = BEACON_AIR_COORDS + s_idx;
        let row =
            &mut slice[row_idx * BEACON_AIR_TRACE_WIDTH..(row_idx + 1) * BEACON_AIR_TRACE_WIDTH];
        row[if s_idx == 0 { S_SALT0 } else { S_SALT1 }] = Val::ONE;
        for l in 0..P2_RATE {
            let word = salt_words[s_idx * P2_RATE + l].as_canonical_u32();
            for k in 0..16 {
                row[BITS_START + 16 * l + k] = Val::new((word >> k) & 1);
            }
        }
    }
    for row_idx in (BEACON_AIR_COORDS + 2)..BEACON_AIR_ROWS {
        slice[row_idx * BEACON_AIR_TRACE_WIDTH + S_PAD] = Val::ONE;
    }

    let perm = default_koalabear_poseidon2_16();
    let mut state = [Val::ZERO; P2_WIDTH];
    state[8..16].copy_from_slice(&capacity_iv(
        stmt.batch_id,
        stmt.chunk_idx,
        stmt.chunk_rounds as u32,
    ));

    let mut beta_pows = [[Val::ZERO; BEACON_AIR_NUM_MASKS]; BEACON_AIR_NUM_RLC];
    for g in 0..BEACON_AIR_NUM_RLC {
        let beta = Val::new(stmt.rlc_betas[g]);
        let mut cur = Val::ONE;
        for p in 0..BEACON_AIR_NUM_MASKS {
            cur *= beta;
            beta_pows[g][p] = cur;
        }
    }
    let mut rlc_acc = [Val::ZERO; BEACON_AIR_NUM_RLC];

    for j in 0..BEACON_AIR_COORDS {
        let mut u = [4u32; BEACON_AIR_CHUNK_ROUNDS];
        for (r, round_arr) in short_coeffs.iter().enumerate() {
            u[r] = (round_arr[j] + 4) as u32;
        }
        let m: [u32; BEACON_AIR_NUM_MASKS] = core::array::from_fn(|c| mask_consts[c][j]);
        let rate = pack_coord_rate_lanes(&u, &m);
        for k in 0..P2_RATE {
            state[k] += rate[k];
        }
        p2_inputs[j] = state;
        perm.permute_mut(&mut state);
        slice[j * BEACON_AIR_TRACE_WIDTH + RLC_ACC_START
            ..j * BEACON_AIR_TRACE_WIDTH + RLC_ACC_START + BEACON_AIR_NUM_RLC]
            .copy_from_slice(&rlc_acc);

        for g in 0..BEACON_AIR_NUM_RLC {
            let mut next_acc = beta_pows[g][BEACON_AIR_NUM_MASKS - 1] * rlc_acc[g];
            for c in 0..BEACON_AIR_NUM_MASKS {
                let pow = beta_pows[g][BEACON_AIR_NUM_MASKS - 1 - c];
                next_acc += pow * Val::new(stmt.masked_const_evals[c][j]);
            }
            rlc_acc[g] = next_acc;
        }
    }

    for s_idx in 0..2 {
        let row_idx = BEACON_AIR_COORDS + s_idx;
        for l in 0..P2_RATE {
            state[l] += salt_words[s_idx * P2_RATE + l];
        }
        p2_inputs[row_idx] = state;
        perm.permute_mut(&mut state);
        slice[row_idx * BEACON_AIR_TRACE_WIDTH + RLC_ACC_START
            ..row_idx * BEACON_AIR_TRACE_WIDTH + RLC_ACC_START + BEACON_AIR_NUM_RLC]
            .copy_from_slice(&rlc_acc);
    }
    wipe(&mut salt_words);
    wipe(&mut state);

    for row_idx in (BEACON_AIR_COORDS + 2)..BEACON_AIR_ROWS {
        slice[row_idx * BEACON_AIR_TRACE_WIDTH + RLC_ACC_START
            ..row_idx * BEACON_AIR_TRACE_WIDTH + RLC_ACC_START + BEACON_AIR_NUM_RLC]
            .copy_from_slice(&rlc_acc);
    }

    // Round up to a multiple of 8 (`>= max(NEON=4, AVX2=8)`) for SIMD `permutation_rows_koala16`,
    // then copy the zero-input Poseidon2 trace row across the remaining padding rows.
    let simd_p2 = (BEACON_AIR_COORDS + 2 + 7) & !7; // 3,080 (divisible by 8)
    permutation_rows_koala16(
        &mut slice[..simd_p2 * BEACON_AIR_TRACE_WIDTH],
        BEACON_AIR_TRACE_WIDTH,
        &p2_inputs[..simd_p2],
    );
    let zero_p2_start = (simd_p2 - 1) * BEACON_AIR_TRACE_WIDTH;
    let zero_p2: [Val; P2_KOALA16_NUM_COLS] = slice
        [zero_p2_start..zero_p2_start + P2_KOALA16_NUM_COLS]
        .try_into()
        .unwrap();
    for row_idx in simd_p2..BEACON_AIR_ROWS {
        slice[row_idx * BEACON_AIR_TRACE_WIDTH
            ..row_idx * BEACON_AIR_TRACE_WIDTH + P2_KOALA16_NUM_COLS]
            .copy_from_slice(&zero_p2);
    }
    drop(p2_inputs);

    let config = prover_fast_lde_stark_config();
    let proof = prove(
        &config,
        &BeaconShortnessAir,
        trace_mat.into_row_major(),
        &public,
    )
    .map_err(|e| format!("BEACON_SHORTNESS_PROVE_FAILED: {e:?}"))?;
    let fri_bytes = postcard::to_allocvec(&proof).map_err(|e| e.to_string())?;
    ZkStarkProofV3::seal(AIR_ID_BEACON_SHORTNESS, &public, fri_bytes)
}

/// Verifies a serialized [`BeaconShortnessAir`] STARK proof (`>= 131.8`-bit Proven Johnson Bound).
pub fn verify_beacon_shortness_chunk(
    stmt: &BeaconShortnessStatement<'_>,
    proof_bytes: &[u8],
) -> Result<(), String> {
    if proof_bytes.is_empty() || proof_bytes.len() > MAX_PROOF {
        return Err("INVALID_BEACON_SHORTNESS_PROOF_LEN".into());
    }
    let public = stmt.public_values()?;
    let env = ZkStarkProofV3::open_and_check(AIR_ID_BEACON_SHORTNESS, &public, proof_bytes)?;
    let proof: ZkStarkProof =
        strict_postcard(&env.fri_proof_bytes).map_err(|e| e.to_string())?;
    if proof.degree_bits != BEACON_AIR_ROWS.ilog2() as usize + 1 {
        return Err("UNEXPECTED_BEACON_SHORTNESS_DEGREE_BITS".into());
    }
    verify(
        verifier_fast_lde_stark_config(),
        &BeaconShortnessAir,
        &proof,
        &public,
    )
    .map_err(|e| format!("INVALID_BEACON_SHORTNESS_PROOF: {e:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beacon_shortness_air_proves_and_rejects_out_of_bound_norm_or_tampered_eval() {
        let chunk_rounds = 8usize;
        let mut short_coeffs = vec![[0i8; BEACON_AIR_COORDS]; chunk_rounds];
        for (r, arr) in short_coeffs.iter_mut().enumerate() {
            for (j, slot) in arr.iter_mut().enumerate() {
                *slot = (((r * 131 + j * 17) % 9) as i8) - 4;
            }
        }
        let mut mask_consts = [[0u32; BEACON_AIR_COORDS]; BEACON_AIR_NUM_MASKS];
        for c in 0..BEACON_AIR_NUM_MASKS {
            for j in 0..BEACON_AIR_COORDS {
                mask_consts[c][j] = ((c * 999_983 + j * 31_337 + 19) as u64 % Q_MLDSA) as u32;
            }
        }
        let salt = [0x5Au8; 32];
        let _com =
            compute_beacon_shortness_commitment(7, 0, &short_coeffs, &mask_consts, &salt).unwrap();

        let mut alphas = [[0u32; BEACON_AIR_CHUNK_ROUNDS]; BEACON_AIR_NUM_MASKS];
        for c in 0..BEACON_AIR_NUM_MASKS {
            for r in 0..chunk_rounds {
                alphas[c][r] =
                    ((c * 77_773 + r * 12_345 + 7) as u32) & (BEACON_AIR_ALPHA_BOUND - 1);
            }
        }
        let mut masked_evals = [[0u32; BEACON_AIR_COORDS]; BEACON_AIR_NUM_MASKS];
        let q = Q_MLDSA as i64;
        for c in 0..BEACON_AIR_NUM_MASKS {
            for j in 0..BEACON_AIR_COORDS {
                let mut acc = mask_consts[c][j] as i64;
                for r in 0..chunk_rounds {
                    acc += (alphas[c][r] as i64) * (short_coeffs[r][j] as i64);
                }
                masked_evals[c][j] = acc.rem_euclid(q) as u32;
            }
        }
        let rlc_betas: [u32; BEACON_AIR_NUM_RLC] =
            core::array::from_fn(|g| 1_234_567 + (g as u32) * 98_765);

        // Force exact boundary value `w = Q_MLDSA - 1 = 8,380,416` (`w_hi10 = 1023, w_lo13 = 0`)
        // on coordinate 0 so the `gap == 0 => top_full == 1 => w_lo13 == 0` branch is exercised!
        {
            let mut sum0 = 0i64;
            for r in 0..chunk_rounds {
                sum0 += (alphas[0][r] as i64) * (short_coeffs[r][0] as i64);
            }
            mask_consts[0][0] = ((Q_MLDSA as i64 - 1 - sum0).rem_euclid(q)) as u32;
            masked_evals[0][0] = (Q_MLDSA - 1) as u32;
        }
        let com =
            compute_beacon_shortness_commitment(7, 0, &short_coeffs, &mask_consts, &salt).unwrap();

        let stmt = BeaconShortnessStatement {
            batch_id: 7,
            chunk_idx: 0,
            chunk_rounds,
            const_commitment: com,
            alphas,
            rlc_betas,
            masked_const_evals: &masked_evals,
        };
        let mut invalid = BeaconShortnessStatement { ..stmt };
        invalid.rlc_betas[0] = 0;
        assert_eq!(
            invalid.public_values().unwrap_err(),
            "NON_CANONICAL_BEACON_RLC_BETA"
        );
        let t0 = std::time::Instant::now();
        let proof =
            prove_beacon_shortness_chunk(&stmt, &short_coeffs, &mask_consts, &salt).unwrap();
        let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let t1 = std::time::Instant::now();
        verify_beacon_shortness_chunk(&stmt, &proof).unwrap();
        let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
        // `P2-6`: Pin the exact decoded Plonky3 `quotient_chunks` count (`8` for degree-3 AIR
        // under `HidingFriPcs` `is_zk = 1`: `1 << (log2_ceil(3 + 1 - 1) + 1) = 8`) to keep
        // `scripts/verify_lattice_security.py` locked to the actual proof layout.
        let decoded_env = ZkStarkProofV3::open_and_check(
            AIR_ID_BEACON_SHORTNESS,
            &stmt.public_values().unwrap(),
            &proof,
        )
        .unwrap();
        let decoded_stark: ZkStarkProof = strict_postcard(&decoded_env.fri_proof_bytes).unwrap();
        assert_eq!(decoded_stark.opened_values.quotient_chunks.len(), 8);
        eprintln!(
            "BeaconShortnessAir (4096x{BEACON_AIR_TRACE_WIDTH}): prove={prove_ms:.1} ms, verify={verify_ms:.2} ms, bytes={}",
            proof.len()
        );

        let mut bad_evals = masked_evals;
        bad_evals[3][1999] = (bad_evals[3][1999] + 1) % (Q_MLDSA as u32);
        let bad_stmt = BeaconShortnessStatement {
            masked_const_evals: &bad_evals,
            ..stmt
        };
        assert!(verify_beacon_shortness_chunk(&bad_stmt, &proof).is_err());

        // Norm 5 (`> 4`) MUST be rejected!
        let mut norm5 = short_coeffs.clone();
        norm5[0][0] = 5;
        assert!(compute_beacon_shortness_commitment(7, 0, &norm5, &mask_consts, &salt).is_err());

        // `P1-8`: Non-canonical quotient / remainder (`w = Q_MLDSA = 8,380,417 < 2^23` with
        // `q_c` shifted by `-1` from `w_true = 0`) MUST violate the in-AIR `[0, Q_MLDSA)` range
        // constraint (`w_hi10 = 1023 => top_full = 1 => w_lo13 == 0`) and fail STARK verification!
        {
            let mut sc = short_coeffs;
            let mut mc = mask_consts;
            let mut me = masked_evals;
            let mut sum0 = 0i64;
            for r in 0..chunk_rounds {
                sum0 += (alphas[0][r] as i64) * (sc[r][0] as i64);
            }
            // Set `m_0[0]` so `m_0[0] + sum0 === 0 (mod Q_MLDSA)` (`w_true = 0`, forged `w' = Q_MLDSA`).
            mc[0][0] = ((-sum0).rem_euclid(q)) as u32;
            me[0][0] = 0;
            sc.truncate(chunk_rounds);
            let com2 =
                compute_beacon_shortness_commitment(7, 0, &sc, &mc, &salt).unwrap();
            let stmt2 = BeaconShortnessStatement {
                batch_id: 7,
                chunk_idx: 0,
                chunk_rounds,
                const_commitment: com2,
                alphas,
                rlc_betas,
                masked_const_evals: &me,
            };
            let mut public = stmt2.public_values().unwrap();
            let mut trace_mat =
                ZeroizingFlatMatrix::<Val>::new_zeroed(BEACON_AIR_ROWS, BEACON_AIR_TRACE_WIDTH);
            let mut p2_inputs = SecretVec(vec![[Val::ZERO; P2_WIDTH]; BEACON_AIR_ROWS]);
            let slice = trace_mat.as_mut_slice();
            let m_base = BEACON_AIR_CHUNK_ROUNDS * 4;
            let q_base = m_base + BEACON_AIR_NUM_MASKS * 23;
            let w_base = q_base + BEACON_AIR_NUM_MASKS * QUOT_BITS;
            let top_full_base = w_base + BEACON_AIR_NUM_MASKS * 23;

            let mut beta_pows = [[Val::ZERO; BEACON_AIR_NUM_MASKS]; BEACON_AIR_NUM_RLC];
            for g in 0..BEACON_AIR_NUM_RLC {
                let beta = Val::new(stmt2.rlc_betas[g]);
                let mut cur = Val::ONE;
                for p in 0..BEACON_AIR_NUM_MASKS {
                    cur *= beta;
                    beta_pows[g][p] = cur;
                }
            }
            let perm = default_koalabear_poseidon2_16();
            let mut state = [Val::ZERO; P2_WIDTH];
            state[8..16].copy_from_slice(&capacity_iv(7, 0, chunk_rounds as u32));
            let mut rlc_acc = [Val::ZERO; BEACON_AIR_NUM_RLC];

            for j in 0..BEACON_AIR_COORDS {
                let row = &mut slice[j * BEACON_AIR_TRACE_WIDTH..(j + 1) * BEACON_AIR_TRACE_WIDTH];
                row[S_COORD] = Val::ONE;
                row[COL_COORD_REM] = Val::new((BEACON_AIR_COORDS - j) as u32);
                let mut u = [4u32; BEACON_AIR_CHUNK_ROUNDS];
                for r in 0..chunk_rounds {
                    u[r] = (sc[r][j] + 4) as u32;
                }
                for n in 0..BEACON_AIR_CHUNK_ROUNDS {
                    let bits = encode_nibble_0_to_8(u[n] as u8);
                    for k in 0..4 {
                        row[BITS_START + 4 * n + k] = Val::from_u8(bits[k]);
                    }
                }
                let mut row_w = [0u32; BEACON_AIR_NUM_MASKS];
                for c in 0..BEACON_AIR_NUM_MASKS {
                    let m = mc[c][j];
                    for k in 0..23 {
                        row[BITS_START + m_base + 23 * c + k] = Val::new((m >> k) & 1);
                    }
                    let mut full = m as i64;
                    for r in 0..chunk_rounds {
                        full += (alphas[c][r] as i64) * (sc[r][j] as i64);
                    }
                    // On `(j=0, c=0)`, shift `q_c` by `-1` so forged `w = Q_MLDSA = 8,380,417 < 2^23`!
                    let (q_c, w) = if j == 0 && c == 0 {
                        (full.div_euclid(q) - 1, Q_MLDSA as u32)
                    } else {
                        (full.div_euclid(q), full.rem_euclid(q) as u32)
                    };
                    row_w[c] = w;
                    let q_shifted = (q_c + QUOT_BIAS) as u32;
                    for k in 0..QUOT_BITS {
                        row[BITS_START + q_base + QUOT_BITS * c + k] =
                            Val::new((q_shifted >> k) & 1);
                    }
                    for k in 0..23 {
                        row[BITS_START + w_base + 23 * c + k] = Val::new((w >> k) & 1);
                    }
                    let gap = 1023u32 - (w >> 13);
                    if gap == 0 {
                        // Try setting `top_full = 0` or `1` — either violates degree-3 constraints!
                        row[BITS_START + top_full_base + c] = Val::ONE;
                        row[INV_HI_GAP_START + c] = Val::ZERO;
                    } else {
                        row[BITS_START + top_full_base + c] = Val::ZERO;
                        row[INV_HI_GAP_START + c] = Val::new(gap).inverse();
                    }
                }
                let m_arr: [u32; BEACON_AIR_NUM_MASKS] = core::array::from_fn(|c| mc[c][j]);
                let rate = pack_coord_rate_lanes(&u, &m_arr);
                for k in 0..P2_RATE {
                    state[k] += rate[k];
                }
                p2_inputs[j] = state;
                perm.permute_mut(&mut state);
                row[RLC_ACC_START..RLC_ACC_START + BEACON_AIR_NUM_RLC].copy_from_slice(&rlc_acc);
                for g in 0..BEACON_AIR_NUM_RLC {
                    let mut next_acc = beta_pows[g][BEACON_AIR_NUM_MASKS - 1] * rlc_acc[g];
                    for c in 0..BEACON_AIR_NUM_MASKS {
                        let pow = beta_pows[g][BEACON_AIR_NUM_MASKS - 1 - c];
                        next_acc += pow * Val::new(row_w[c]);
                    }
                    rlc_acc[g] = next_acc;
                }
            }
            let salt_words = salt_bytes_to_u16_limbs(&salt);
            for s_idx in 0..2 {
                let row_idx = BEACON_AIR_COORDS + s_idx;
                let row = &mut slice
                    [row_idx * BEACON_AIR_TRACE_WIDTH..(row_idx + 1) * BEACON_AIR_TRACE_WIDTH];
                row[if s_idx == 0 { S_SALT0 } else { S_SALT1 }] = Val::ONE;
                for l in 0..P2_RATE {
                    let word = salt_words[s_idx * P2_RATE + l].as_canonical_u32();
                    state[l] += salt_words[s_idx * P2_RATE + l];
                    for k in 0..16 {
                        row[BITS_START + 16 * l + k] = Val::new((word >> k) & 1);
                    }
                }
                p2_inputs[row_idx] = state;
                perm.permute_mut(&mut state);
                row[RLC_ACC_START..RLC_ACC_START + BEACON_AIR_NUM_RLC].copy_from_slice(&rlc_acc);
            }
            for row_idx in (BEACON_AIR_COORDS + 2)..BEACON_AIR_ROWS {
                let row = &mut slice
                    [row_idx * BEACON_AIR_TRACE_WIDTH..(row_idx + 1) * BEACON_AIR_TRACE_WIDTH];
                row[S_PAD] = Val::ONE;
                row[RLC_ACC_START..RLC_ACC_START + BEACON_AIR_NUM_RLC].copy_from_slice(&rlc_acc);
            }
            let simd_p2 = (BEACON_AIR_COORDS + 2 + 7) & !7;
            permutation_rows_koala16(
                &mut slice[..simd_p2 * BEACON_AIR_TRACE_WIDTH],
                BEACON_AIR_TRACE_WIDTH,
                &p2_inputs[..simd_p2],
            );
            let zero_p2_start = (simd_p2 - 1) * BEACON_AIR_TRACE_WIDTH;
            let zero_p2: [Val; P2_KOALA16_NUM_COLS] = slice
                [zero_p2_start..zero_p2_start + P2_KOALA16_NUM_COLS]
                .try_into()
                .unwrap();
            for row_idx in simd_p2..BEACON_AIR_ROWS {
                slice[row_idx * BEACON_AIR_TRACE_WIDTH
                    ..row_idx * BEACON_AIR_TRACE_WIDTH + P2_KOALA16_NUM_COLS]
                    .copy_from_slice(&zero_p2);
            }
            public[PI_RLC_TARGETS..PI_RLC_TARGETS + BEACON_AIR_NUM_RLC].copy_from_slice(&rlc_acc);
            let row_major = trace_mat.into_row_major();
            for forged_top_full in [Val::ZERO, Val::ONE] {
                let mut mat = row_major.clone();
                mat.values[BITS_START + top_full_base] = forged_top_full;
                mat.values[INV_HI_GAP_START] = Val::new(12345);
                let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    prove(
                        &prover_fast_lde_stark_config(),
                        &BeaconShortnessAir,
                        mat,
                        &public,
                    )
                }));
                match attempt {
                    // Under `debug_assertions`, Plonky3 `check_constraints` rejects the invalid trace on row 0.
                    Err(_) => {}
                    Ok(Err(_)) => {}
                    Ok(Ok(forged_proof)) => {
                        assert!(
                            verify(
                                verifier_fast_lde_stark_config(),
                                &BeaconShortnessAir,
                                &forged_proof,
                                &public,
                            )
                            .is_err(),
                            "non-canonical remainder w = Q_MLDSA (forged quotient q_c - 1) must fail STARK verification"
                        );
                    }
                }
            }
        }
    }
}
