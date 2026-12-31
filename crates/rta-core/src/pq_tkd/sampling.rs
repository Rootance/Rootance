use super::*;

// ============================================================================
// Exact Deterministic Integer `SampleG` (`MP12` §4.2, `b = 64, ell = 5`, ZERO `f64`)
// ============================================================================

/// Exact integer `Q_MP12 * B_q^{-1}` for the short sparse basis `B_q` of `\Lambda^\perp([1, 64, 64^2, 64^3, 64^4])`.
pub(super) const BQ_MATRIX: [[i64; 5]; 5] = [
    [64, 0, 0, 0, 1],
    [-1, 64, 0, 0, 0],
    [0, -1, 64, 0, 0],
    [0, 0, -1, 64, -1],
    [0, 0, 0, -1, 64],
];

const Q_TIMES_BQ_INV: [[i64; 5]; 5] = [
    [16_773_120, -1, -64, -4_096, -262_144],
    [262_080, 16_773_120, -1, -64, -4_096],
    [4_095, 262_080, 16_773_120, -1, -64],
    [64, 4_096, 262_144, 16_777_216, 262_143],
    [1, 64, 4_096, 262_144, 16_777_216],
];

/// Q20 (`2^20 = 1,048,576`) fixed-point Cholesky factor `L_G` of `sigma_G^2 I_5 - sigma_0^2 B_q B_q^T`
/// (`sigma_G = 150, sigma_0 = 2.20`).
const LG_Q20: [[i64; 5]; 5] = [
    [54_187_342, 0, 0, 0, 0],
    [6_285_319, 53_821_583, 0, 0, 0],
    [0, 6_328_033, 53_816_578, 0, 0],
    [98_209, -11_469, 6_329_975, 53_766_794, 0],
    [-6_285_319, 734_003, -86_308, 12_690_759, 52_298_768],
];

/// Precomputed integer CDT table (`64` fractional bins x `37` offsets `-18..=18`, zero `f64`!)
/// for 1D discrete Gaussian `D_{Z, sigma_0 = 2.20, mu}`.
struct DGaussCdtTable {
    cdf: [[u64; 37]; 64],
}

fn dgauss_cdt_table() -> &'static DGaussCdtTable {
    static CDT: OnceLock<DGaussCdtTable> = OnceLock::new();
    CDT.get_or_init(|| {
        // Pure-integer Taylor series for `exp(-t)` on `t = (k - f)^2 / (2 * 2.2^2) = (64*k - bin)^2 / (2 * 64^2 * 4.84)`.
        // Exact integer denominator `D = 2 * 4096 * 484 = 3_964_928`, `num = (64*k - bin)^2 * 100`.
        let d_scaled: u128 = 3_964_928;
        let scale: u128 = 1u128 << 60;
        let exp_neg_rat = |num: u128| -> u64 {
            // Write `num / d_scaled = q + r / d_scaled` (`0 <= r < d_scaled`), compute `e^{-q} * e^{-r/d}`.
            // `e^{-1}` in Q60 exact integer: `424_129_010_520_973_421` (`0.36787944117144233 * 2^60`).
            let inv_e_q60: u128 = 424_129_010_520_973_421;
            let q = (num / d_scaled) as u32;
            if q >= 44 {
                return 0;
            }
            let r = num % d_scaled;
            // Alternating Taylor series `sum_{m=0..24} (-r/d)^m / m!` in Q60:
            let mut term = scale;
            let mut acc_pos = scale;
            let mut acc_neg = 0u128;
            for m in 1..=24u128 {
                term = (term * r) / (d_scaled * m);
                if m % 2 == 1 {
                    acc_neg += term;
                } else {
                    acc_pos += term;
                }
            }
            let mut val = acc_pos.saturating_sub(acc_neg);
            for _ in 0..q {
                val = (val * inv_e_q60) >> 60;
            }
            val as u64
        };

        let mut cdf = [[0u64; 37]; 64];
        for bin in 0..64usize {
            let mut weights = [0u128; 37];
            let mut total = 0u128;
            for (idx, k) in (-18..=18i64).enumerate() {
                let diff = (64 * k - bin as i64).unsigned_abs() as u128;
                let num = diff * diff * 100;
                let w = exp_neg_rat(num) as u128;
                weights[idx] = w;
                total += w;
            }
            let mut running = 0u128;
            for idx in 0..37 {
                running += weights[idx];
                cdf[bin][idx] = if idx == 36 {
                    u64::MAX
                } else {
                    (((running << 63) / total) << 1) as u64
                };
            }
        }
        DGaussCdtTable { cdf }
    })
}

/// Precomputed 512-interval (`h = 1/64` over `[0, 8.0]`, tail `< 6e-16`) pure-integer Q63 half-normal
/// CDF table (`VK-11`: replaces `Irwin-Hall-12` and eliminates its `-0.1` excess kurtosis, achieving
/// `< 1.2e-4` excess kurtosis with zero `f64`!).
struct UnitGaussCdtTable {
    half_cdf: [u64; 512],
}

fn unit_gauss_cdt_table() -> &'static UnitGaussCdtTable {
    static UNIT_CDT: OnceLock<UnitGaussCdtTable> = OnceLock::new();
    UNIT_CDT.get_or_init(|| {
        // Midpoint composite Simpson rule (`4` sub-steps per `1/64` bin => `dx = 1/256`) using pure-integer
        // Q52 Taylor series `exp(-x^2 / 2)` (`x = s / 256`, `x^2 / 2 = s^2 / 131_072`, `total_area < 2^62`
        // so `(running << 64) / total_area` fits in `u128` with 126-bit headroom and full 64-bit precision):
        let d_scaled: u128 = 131_072;
        let scale: u128 = 1u128 << 52;
        let inv_e_q52: u128 = 1_656_753_947_347_552;
        let exp_half_sq = |s: u128| -> u128 {
            let num = s * s;
            let q = (num / d_scaled) as u32;
            if q >= 44 {
                return 0;
            }
            let r = num % d_scaled;
            let mut term = scale;
            let mut pos = scale;
            let mut neg = 0u128;
            for m in 1..=26u128 {
                term = (term * r) / (d_scaled * m);
                if m % 2 == 1 {
                    neg += term;
                } else {
                    pos += term;
                }
            }
            let mut val = pos.saturating_sub(neg);
            for _ in 0..q {
                val = (val * inv_e_q52) >> 52;
            }
            val
        };

        let mut bin_area = [0u128; 512];
        let mut total_area = 0u128;
        for bin in 0..512usize {
            let s0 = (4 * bin) as u128;
            // Simpson's rule across 4 sub-intervals `[s0..s0+4]`:
            // `f(s0) + 4 f(s0+1) + 2 f(s0+2) + 4 f(s0+3) + f(s0+4)`
            let a = exp_half_sq(s0)
                + 4 * exp_half_sq(s0 + 1)
                + 2 * exp_half_sq(s0 + 2)
                + 4 * exp_half_sq(s0 + 3)
                + exp_half_sq(s0 + 4);
            bin_area[bin] = a;
            total_area += a;
        }
        assert!(total_area < (1u128 << 63));
        let mut half_cdf = [0u64; 512];
        let mut running = 0u128;
        for bin in 0..512usize {
            running += bin_area[bin];
            half_cdf[bin] = if bin == 511 {
                u64::MAX
            } else {
                ((running << 64) / total_area) as u64
            };
            if bin > 0 {
                assert!(half_cdf[bin] >= half_cdf[bin - 1]);
            }
        }
        UnitGaussCdtTable { half_cdf }
    })
}

/// Samples a Q20 fixed-point zero-mean unit-variance standard normal scalar (`N(0, 1)`, `0` `f64`!)
/// from 12 random bytes via 512-interval pure-integer CDT + sub-bin Q20 linear interpolation (`VK-11`).
#[inline]
pub fn sample_unit_gauss_cdt_q20_bytes(r_bytes: &[u8; 12]) -> i64 {
    rta_ct::secret_slice(r_bytes);
    let u = u64::from_le_bytes(r_bytes[0..8].try_into().unwrap());
    let aux = u32::from_le_bytes(r_bytes[8..12].try_into().unwrap());
    let table = &unit_gauss_cdt_table().half_cdf;

    // Constant-time branchless linear scan equivalent to `table.partition_point(|&c| c < u).min(511)`:
    let mut lt_sum = 0usize;
    for &c in table.iter() {
        lt_sum += (((c as u128).wrapping_sub(u as u128)) >> 127) as usize;
    }
    let bin = lt_sum - (lt_sum >> 9);
    let mut lo = 0u64;
    let mut hi = 0u64;
    for (idx, &c) in table.iter().enumerate() {
        let eq_hi = (((idx ^ bin).wrapping_sub(1)) >> (usize::BITS - 1)) as u64;
        hi |= c & 0u64.wrapping_sub(eq_hi);
        let eq_lo = ((((idx + 1) ^ bin).wrapping_sub(1)) >> (usize::BITS - 1)) as u64;
        lo |= c & 0u64.wrapping_sub(eq_lo);
    }

    let width = hi.saturating_sub(lo);
    let diff = u.saturating_sub(lo);
    // Constant-time 14-step binary division `((diff * 16_384) / width).min(16_383)` with zero
    // variable-latency hardware `udiv` or secret-dependent branch:
    let width_is_zero = ((width.wrapping_sub(1)) >> 63) as u128;
    let safe_den = (width as u128) | width_is_zero;
    let diff_lt_width = (((diff as u128).wrapping_sub(safe_den)) >> 127) as i64;
    let mut rem = (diff as u128) & 0u128.wrapping_sub(diff_lt_width as u128);
    let mut quot = 0i64;
    let mut bit = 13i32;
    while bit >= 0 {
        rem <<= 1;
        let lt_den = ((rem.wrapping_sub(safe_den)) >> 127) as u128;
        let ge_den = 1u128 - lt_den;
        rem = rem.wrapping_sub(safe_den & 0u128.wrapping_sub(ge_den));
        quot |= (ge_den as i64) << (bit as u32);
        bit -= 1;
    }
    let div_clamped = (quot & 0i64.wrapping_sub(diff_lt_width))
        | (16_383i64 & 0i64.wrapping_sub(1 - diff_lt_width));
    let fallback_frac = ((aux >> 1) & 0x3FFF) as i64;
    let zero_mask = rta_ct::black_box_mask(0i64.wrapping_sub(width_is_zero as i64));
    let frac_q14 = (div_clamped & !zero_mask) | (fallback_frac & zero_mask);
    let mag_q20 = (bin as i64) * 16_384 + frac_q14;
    let neg_mask = rta_ct::black_box_mask(0i64.wrapping_sub((aux & 1) as i64));
    (mag_q20 ^ neg_mask).wrapping_sub(neg_mask)
}

/// Samples a Q20 fixed-point standard normal scalar from an [`XofReader`] (`VK-11`).
#[inline]
pub fn sample_unit_gauss_cdt_q20(xof: &mut impl XofReader) -> i64 {
    let mut r_bytes = [0u8; 12];
    xof.read(&mut r_bytes);
    let out = sample_unit_gauss_cdt_q20_bytes(&r_bytes);
    r_bytes.zeroize();
    out
}

/// Samples a Q20 fixed-point standard normal scalar from a CSPRNG [`Rng`] (`VK-11`).
#[inline]
pub fn sample_unit_gauss_cdt_q20_rng<R: Rng>(rng: &mut R) -> i64 {
    let mut r_bytes = [0u8; 12];
    rng.fill(&mut r_bytes);
    let out = sample_unit_gauss_cdt_q20_bytes(&r_bytes);
    r_bytes.zeroize();
    out
}

#[inline]
fn sample_dgauss_1d_q20(mu_q20: i64, xof: &mut impl XofReader) -> i64 {
    // Two's-complement arithmetic shift `>> 20` and `& 0xF_FFFF` equal exact Euclidean division
    // and remainder by `2^20` with zero branches:
    let base_int = mu_q20 >> 20;
    let frac_q20 = (mu_q20 as u64) & 0xF_FFFF;
    let bin = (((frac_q20 * 64) >> 20) as usize).min(63);
    let mut r_bytes = [0u8; 8];
    xof.read(&mut r_bytes);
    let u = u64::from_le_bytes(r_bytes);
    r_bytes.zeroize();

    // Constant-time branchless row + column scan over the 64x37 CDT table:
    let cdf = &dgauss_cdt_table().cdf;
    let mut selected = [0u64; 37];
    for (r_idx, row) in cdf.iter().enumerate() {
        let eq = (((r_idx ^ bin).wrapping_sub(1)) >> (usize::BITS - 1)) as u64;
        let mask = 0u64.wrapping_sub(eq);
        for c_idx in 0..37 {
            selected[c_idx] |= row[c_idx] & mask;
        }
    }
    let mut lt_sum = 0usize;
    for &c in selected.iter() {
        lt_sum += (((c as u128).wrapping_sub(u as u128)) >> 127) as usize;
    }
    let is_37 = ((lt_sum ^ 37).wrapping_sub(1)) >> (usize::BITS - 1);
    let idx = lt_sum - is_37;
    base_int + (idx as i64 - 18)
}

/// Deterministic pure-integer `MP12` `SampleG` for a single scalar `u ∈ [0, Q_MP12)` (`g^T z ≡ u mod Q_MP12`).
#[inline]
pub fn sample_g_5_integer(u: u32, xof: &mut impl XofReader) -> [i32; TKD_GADGET_DIGITS] {
    let v: [i64; 5] = core::array::from_fn(|i| ((u >> (6 * i)) & 63) as i64);
    let xi: [i64; 5] = core::array::from_fn(|_| sample_unit_gauss_cdt_q20(xof));

    // `p_q20[i] = sum_{k <= i} LG_Q20[i][k] * xi[k] >> 20`.
    let mut pmv_q20 = [0i64; 5];
    for i in 0..5 {
        let mut s: i128 = 0;
        for k in 0..=i {
            s += (LG_Q20[i][k] as i128) * (xi[k] as i128);
        }
        let p_q20 = (s >> 20) as i64;
        pmv_q20[i] = p_q20 - (v[i] << 20);
    }

    // `mu_q20[i] = sum_k Q_TIMES_BQ_INV[i][k] * pmv_q20[k] / Q_MP12`.
    let q128 = Q_MP12 as i128;
    let mut y = [0i64; 5];
    for i in 0..5 {
        let mut num: i128 = 0;
        for k in 0..5 {
            num += (Q_TIMES_BQ_INV[i][k] as i128) * (pmv_q20[k] as i128);
        }
        let mu_q20 = (num / q128) as i64;
        y[i] = sample_dgauss_1d_q20(mu_q20, xof);
    }

    // `z = v + B_q * y`, guaranteed `g^T z == g^T v + Q * y[4] ≡ u (mod Q_MP12)`!
    let mut z = [0i32; 5];
    for i in 0..5 {
        let mut acc = v[i];
        for k in 0..5 {
            acc += BQ_MATRIX[i][k] * y[k];
        }
        z[i] = acc as i32;
    }
    z
}

/// Deterministic pure-integer `SampleG` over `R_Q^6`: finds `z ∈ R^{30}` (`Cov(z) = sigma_G^2 I_{30}`)
/// satisfying `G z ≡ w_syndrome (mod Q_MP12)`.
pub fn sample_g_syndrome(
    w_syndrome: &[PolyMp12; TKD_K_MP12],
    seed_g: &[u8; 32],
) -> (Box<[[i32; MP12_N]; TKD_M1_MP12]>, Box<[[u32; MP12_N]; TKD_M1_MP12]>) {
    let _hw = rta_ct::hw::HardwareCtGuard::enter();
    rta_ct::run_and_wipe_stack::<65536, _>(|| {
        rta_ct::secret_slice(seed_g);
        let mut h = Shake256::default();
        h.update(b"RTA-TKD-MP12-SAMPLEG-V3|");
        h.update(seed_g);
        for p in w_syndrome {
            for &c in &p.0 {
                h.update(&c.to_le_bytes());
            }
        }
        let mut xof = h.finalize_xof();

        let mut z_signed = box_array([0i32; MP12_N]);
        let mut z_modq = box_array([0u32; MP12_N]);
        for row in 0..TKD_K_MP12 {
            for coeff_idx in 0..MP12_N {
                let digits = sample_g_5_integer(w_syndrome[row].0[coeff_idx], &mut xof);
                for d in 0..TKD_GADGET_DIGITS {
                    let col = row * TKD_GADGET_DIGITS + d;
                    z_signed[col][coeff_idx] = digits[d];
                    z_modq[col][coeff_idx] = signed_to_mp12(digits[d] as i64);
                }
            }
        }
        for col in 0..TKD_M1_MP12 {
            if z_modq[col].iter().all(|&c| c == 0) {
                z_signed[col][0] += 64;
                z_modq[col][0] = 64;
                if col + 1 < TKD_M1_MP12 {
                    z_signed[col + 1][0] -= 1;
                    z_modq[col + 1][0] = Q_MP12 - 1;
                }
            }
        }
        (z_signed, z_modq)
    })
}

/// Pre-warms both pure-integer CDT `OnceLock` tables (`D_{Z, 2.20}` and `N(0, 1)`) so multi-core
/// Rayon worker threads never contend on cold initialization (`RFC-005` §9.1).
#[inline]
pub fn warm_sample_g_cdt_tables() {
    let _ = dgauss_cdt_table();
    let _ = unit_gauss_cdt_table();
}

/// Data-parallel multi-core `SampleG` batch evaluator over `rayon::prelude::*` (`RFC-005` §9.1).
///
/// Produces bit-for-bit identical `(z_signed, z_modq)` outputs to sequential [`sample_g_syndrome`]
/// for every `(w_syndrome, seed_g)` pair regardless of the active Rayon thread count.
pub fn sample_g_syndrome_batch_parallel(
    batch: &[([PolyMp12; TKD_K_MP12], [u8; 32])],
) -> Vec<(Box<[[i32; MP12_N]; TKD_M1_MP12]>, Box<[[u32; MP12_N]; TKD_M1_MP12]>)> {
    use rayon::prelude::*;
    let _hw = rta_ct::hw::HardwareCtGuard::enter();
    warm_sample_g_cdt_tables();
    batch
        .par_iter()
        .map(|(w_syndrome, seed_g)| sample_g_syndrome(w_syndrome, seed_g))
        .collect()
}

/// Data-parallel multi-core Schur-complement perturbation batch sampler (`RFC-005` §9.1).
///
/// Expands `r_ntt` once, fans out across `seeds` in parallel on Rayon threads, zeroizes `r_ntt`
/// before returning, and matches [`sample_schur_perturbation_signed_for_draws`] bit-for-bit.
pub fn sample_schur_perturbation_batch_parallel(
    r_signed: &[[[i32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12],
    lr_q20: &[[[i64; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12],
    seeds: &[[u8; 32]],
    sample_g_draws: usize,
) -> Vec<(
    Box<[[i32; MP12_N]; TKD_M0_MP12]>,
    Box<[[i32; MP12_N]; TKD_M1_MP12]>,
)> {
    use rayon::prelude::*;
    let _hw = rta_ct::hw::HardwareCtGuard::enter();
    warm_sample_g_cdt_tables();
    let mut r_ntt: Box<[[NttPolyMp12; TKD_M1_MP12]; TKD_M0_MP12]> = box_array_from_fn(|l| {
        core::array::from_fn(|n| {
            PolyMp12(core::array::from_fn(|m| signed_to_mp12(r_signed[l][n][m] as i64))).ntt()
        })
    });
    let out = seeds
        .par_iter()
        .map(|seed_p| {
            sample_schur_perturbation_signed_with_r_ntt_for_draws(
                &r_ntt,
                lr_q20,
                seed_p,
                sample_g_draws,
            )
        })
        .collect();
    r_ntt.zeroize();
    out
}

// ============================================================================
// Deterministic Fixed-Point `12 x 12` Schur-Complement Factor `L_R` (ZERO `f64`)
// ============================================================================

/// Exact integer negacyclic polynomial product `a(X) * b(X) mod (X^256 + 1)` over `i128`, shifted right by `shift`.
pub fn ring_mul_fixed_shift(a: &[i64; MP12_N], b: &[i64; MP12_N], shift: u32) -> [i64; MP12_N] {
    let mut acc = [0i128; MP12_N];
    for i in 0..MP12_N {
        let ai = a[i] as i128;
        if ai == 0 {
            continue;
        }
        for j in 0..(MP12_N - i) {
            acc[i + j] += ai * (b[j] as i128);
        }
        for j in (MP12_N - i)..MP12_N {
            acc[i + j - MP12_N] -= ai * (b[j] as i128);
        }
    }
    let half = if shift > 0 { 1i128 << (shift - 1) } else { 0 };
    core::array::from_fn(|i| ((acc[i] + half) >> shift) as i64)
}

#[inline]
pub fn ring_conjugate_i64(a: &[i64; MP12_N]) -> [i64; MP12_N] {
    let mut out = [0i64; MP12_N];
    out[0] = a[0];
    for k in 1..MP12_N {
        out[k] = -a[MP12_N - k];
    }
    out
}

/// Integer square root `floor(sqrt(n))` (`0` `f64`!).
#[inline]
pub const fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let mut x = 1u128 << ((128 - n.leading_zeros()).div_ceil(2));
    loop {
        let nx = (x + n / x) >> 1;
        if nx >= x {
            return x;
        }
        x = nx;
    }
}

/// Effective `SampleG` variance `sigma_{G,eff}^2 = sample_g_draws * sigma_G^2` (`1` draw for single-party
/// mathematical self-test, one draw for distributed oblivious `SampleG`; `VK-01`).
#[inline]
pub const fn effective_sample_g_var_for_draws(sample_g_draws: usize) -> u128 {
    let d = if sample_g_draws == 0 { 1 } else { sample_g_draws as u128 };
    d * (TKD_SIGMA_G as u128) * (TKD_SIGMA_G as u128)
}

/// Computes the `12 x 12` Q20 fixed-point Hermitian square-root factor `L_R` for `sample_g_draws`
/// independent `SampleG_{150}` draws (`1` for standalone and distributed oblivious `SampleG`)
/// via the 8-term power-of-2 binomial series for `(I - E)^{1/2}` (`VK-01`, `VK-11`).
pub fn compute_schur_factor_lr_q20_for_draws(
    r_signed: &[[[i32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12],
    sample_g_draws: usize,
) -> Box<[[[i64; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12]> {
    let sg_sq: u128 = effective_sample_g_var_for_draws(sample_g_draws);
    let spre_sq: u128 = (TKD_SIGMA_PRE as u128) * (TKD_SIGMA_PRE as u128);
    let num: u128 = sg_sq << 30;
    let den: u128 = spre_sq - sg_sq;
    let gamma_q30 = ((num + den / 2) / den) as i64;

    // 1. Compute `G_mat = R * R^* ∈ R^{12 x 12}` (exact small integers) and scale to `E_q24 = gamma * R R^*` in Q24!
    let mut r_i64: Box<[[[i64; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]> =
        box_array([[0i64; MP12_N]; TKD_M1_MP12]);
    let mut r_conj: Box<[[[i64; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]> =
        box_array([[0i64; MP12_N]; TKD_M1_MP12]);
    for i in 0..TKD_M0_MP12 {
        for col in 0..TKD_M1_MP12 {
            for m in 0..MP12_N {
                r_i64[i][col][m] = r_signed[i][col][m] as i64;
            }
            r_conj[i][col] = ring_conjugate_i64(&r_i64[i][col]);
        }
    }

    let mut e_q24: Box<[[[i64; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12]> =
        box_array([[0i64; MP12_N]; TKD_M0_MP12]);
    for i in 0..TKD_M0_MP12 {
        for j in 0..TKD_M0_MP12 {
            let mut sum = [0i64; MP12_N];
            for col in 0..TKD_M1_MP12 {
                let prod = ring_mul_fixed_shift(&r_i64[i][col], &r_conj[j][col], 0);
                for m in 0..MP12_N {
                    sum[m] += prod[m];
                }
            }
            for m in 0..MP12_N {
                e_q24[i][j][m] = ((sum[m] as i128 * gamma_q30 as i128 + 32) >> 6) as i64;
            }
        }
    }
    for row in r_i64.iter_mut() {
        for p in row.iter_mut() {
            p.zeroize();
        }
    }
    for row in r_conj.iter_mut() {
        for p in row.iter_mut() {
            p.zeroize();
        }
    }

    // Exact dyadic binomial coefficients `(num, shift)` for `sqrt(1 - E) = I - sum_{d=1..16} (num_d / 2^{shift_d}) E^d`:
    const BINOM_COEFFS: [(i64, u32); 16] = [
        (1, 1),
        (1, 3),
        (1, 4),
        (5, 7),
        (7, 8),
        (21, 10),
        (33, 11),
        (429, 15),
        (715, 16),
        (2431, 18),
        (4199, 19),
        (29393, 22),
        (52003, 23),
        (185725, 25),
        (334305, 26),
        (9694845, 31),
    ];

    // Accumulate `S_q24 = I - sum_{d=1..8} c_d E^d` in Q24:
    let mut s_q24: Box<[[[i64; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12]> =
        box_array([[0i64; MP12_N]; TKD_M0_MP12]);
    for i in 0..TKD_M0_MP12 {
        s_q24[i][i][0] = 1i64 << 24;
    }

    let mut cur_pow = e_q24.clone();
    for (deg_idx, &(c_num, c_sh)) in BINOM_COEFFS.iter().enumerate() {
        let half = 1i128 << (c_sh - 1);
        for i in 0..TKD_M0_MP12 {
            for j in 0..TKD_M0_MP12 {
                for m in 0..MP12_N {
                    let term = ((cur_pow[i][j][m] as i128 * c_num as i128 + half) >> c_sh) as i64;
                    s_q24[i][j][m] -= term;
                }
            }
        }
        if deg_idx + 1 < BINOM_COEFFS.len() {
            let mut next_pow: Box<[[[i64; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12]> =
                box_array([[0i64; MP12_N]; TKD_M0_MP12]);
            for i in 0..TKD_M0_MP12 {
                for j in 0..TKD_M0_MP12 {
                    let mut sum = [0i64; MP12_N];
                    for k in 0..TKD_M0_MP12 {
                        let p = ring_mul_fixed_shift(&cur_pow[i][k], &e_q24[k][j], 24);
                        for m in 0..MP12_N {
                            sum[m] += p[m];
                        }
                    }
                    next_pow[i][j] = sum;
                }
            }
            cur_pow = next_pow;
        }
    }

    // Scale by `sigma_pre` (`50,000`) and shift Q24 -> Q20 (`>> 4`):
    let mut lr_q20 = box_array([[0i64; MP12_N]; TKD_M0_MP12]);
    for i in 0..TKD_M0_MP12 {
        for j in 0..TKD_M0_MP12 {
            for m in 0..MP12_N {
                lr_q20[i][j][m] =
                    ((s_q24[i][j][m] as i128 * TKD_SIGMA_PRE as i128 + 8) >> 4) as i64;
            }
        }
    }
    lr_q20
}

#[inline]
pub fn compute_schur_factor_lr_q20(
    r_signed: &[[[i32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12],
) -> Box<[[[i64; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12]> {
    compute_schur_factor_lr_q20_for_draws(r_signed, 1)
}

/// Fast inner implementation reusing precomputed `r_ntt` (`R mod Q_MP12` in NTT domain) for
/// `R * p_1`: since `|R * p_1|_\infty` has RMS `~6.2e6 << Q_MP12 / 2 = 5.37e8` (`> 86 sigma`
/// headroom), centered `Q_MP12` NTT multiplication is bit-for-bit identical to exact `i128`
/// schoolbook convolution while eliminating `360` `O(N^2)` convolutions per perturbation slot.
pub(super) fn sample_schur_perturbation_signed_with_r_ntt_for_draws(
    r_ntt: &[[NttPolyMp12; TKD_M1_MP12]; TKD_M0_MP12],
    lr_q20: &[[[i64; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12],
    seed_p: &[u8; 32],
    sample_g_draws: usize,
) -> (
    Box<[[i32; MP12_N]; TKD_M0_MP12]>,
    Box<[[i32; MP12_N]; TKD_M1_MP12]>,
) {
    let _hw = rta_ct::hw::HardwareCtGuard::enter();
    let mut h = Shake256::default();
    h.update(b"RTA-TKD-MP12-PERTURB-V4|");
    h.update(seed_p);
    h.update(&(sample_g_draws as u64).to_le_bytes());
    let mut xof = h.finalize_xof();

    let sg_sq: u128 = effective_sample_g_var_for_draws(sample_g_draws);
    let spre_sq: u128 = (TKD_SIGMA_PRE as u128) * (TKD_SIGMA_PRE as u128);
    let diff_sq: u128 = spre_sq - sg_sq;
    let sigma_p1_q20: i128 = isqrt_u128(diff_sq << 40) as i128;
    let alpha_q30: i128 = (((sg_sq << 30) + diff_sq / 2) / diff_sq) as i128;

    let mut p1_signed = box_array([0i32; MP12_N]);
    let mut p1_ntt: Box<[NttPolyMp12; TKD_M1_MP12]> = box_array(NttPolyMp12::ZERO);
    for col in 0..TKD_M1_MP12 {
        let mut modq = [0u32; MP12_N];
        for m in 0..MP12_N {
            let xi_q20 = sample_unit_gauss_cdt_q20(&mut xof) as i128;
            let val = ((xi_q20 * sigma_p1_q20 + (1i128 << 39)) >> 40) as i32;
            p1_signed[col][m] = val;
            modq[m] = signed_to_mp12(val as i64);
        }
        p1_ntt[col] = PolyMp12(modq).ntt();
        modq.zeroize();
    }

    let mut xi0_q20: Box<[[i64; MP12_N]; TKD_M0_MP12]> = box_array([0i64; MP12_N]);
    for row in 0..TKD_M0_MP12 {
        for m in 0..MP12_N {
            xi0_q20[row][m] = sample_unit_gauss_cdt_q20(&mut xof);
        }
    }

    let mut p0_signed = box_array([0i32; MP12_N]);
    for row in 0..TKD_M0_MP12 {
        let mut rp1_ntt = NttPolyMp12::ZERO;
        for col in 0..TKD_M1_MP12 {
            rp1_ntt.add_assign(&r_ntt[row][col].pointwise_mul(&p1_ntt[col]));
        }
        let rp1_poly = rp1_ntt.inv_ntt();
        let mut lr_xi_q20 = [0i64; MP12_N];
        for k in 0..TKD_M0_MP12 {
            let prod_q20 = ring_mul_fixed_shift(&lr_q20[row][k], &xi0_q20[k], 20);
            for m in 0..MP12_N {
                lr_xi_q20[m] += prod_q20[m];
            }
        }
        for m in 0..MP12_N {
            let rp1_m = center_mp12(rp1_poly.0[m]) as i128;
            let neg_alpha_rp1_q20 = -((rp1_m * alpha_q30) >> 10);
            let total_q20 = neg_alpha_rp1_q20 + (lr_xi_q20[m] as i128);
            p0_signed[row][m] = ((total_q20 + (1i128 << 19)) >> 20) as i32;
        }
    }

    for p in p1_ntt.iter_mut() {
        p.zeroize();
    }
    for p in xi0_q20.iter_mut() {
        p.zeroize();
    }
    (p0_signed, p1_signed)
}

/// Samples a signed Q20 fixed-point CDT-Gaussian Schur perturbation `(p_0 ∈ R^{12}, p_1 ∈ R^{30})`
/// calibrated for `sample_g_draws` independent `SampleG_{150}` draws so `Cov(p + [R; I] z) = sigma_pre^2 I_{42}`
/// with zero `f64` and `< 1.2e-4` excess kurtosis (`VK-01`, `VK-11`).
pub fn sample_schur_perturbation_signed_for_draws(
    r_signed: &[[[i32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12],
    lr_q20: &[[[i64; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12],
    seed_p: &[u8; 32],
    sample_g_draws: usize,
) -> (
    Box<[[i32; MP12_N]; TKD_M0_MP12]>,
    Box<[[i32; MP12_N]; TKD_M1_MP12]>,
) {
    let mut r_ntt: Box<[[NttPolyMp12; TKD_M1_MP12]; TKD_M0_MP12]> = box_array_from_fn(|l| {
        core::array::from_fn(|n| {
            PolyMp12(core::array::from_fn(|m| signed_to_mp12(r_signed[l][n][m] as i64))).ntt()
        })
    });
    let out = sample_schur_perturbation_signed_with_r_ntt_for_draws(
        &r_ntt,
        lr_q20,
        seed_p,
        sample_g_draws,
    );
    r_ntt.zeroize();
    out
}

#[inline]
pub fn sample_schur_perturbation_signed(
    r_signed: &[[[i32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12],
    lr_q20: &[[[i64; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12],
    seed_p: &[u8; 32],
) -> (
    Box<[[i32; MP12_N]; TKD_M0_MP12]>,
    Box<[[i32; MP12_N]; TKD_M1_MP12]>,
) {
    sample_schur_perturbation_signed_for_draws(r_signed, lr_q20, seed_p, 1)
}

// ============================================================================
// Wire Data Structures (`TkdIbeMasterPublicKeyV3`, `TkdIdentityScope`, `TkdIbeCiphertextV3`)
// ============================================================================
