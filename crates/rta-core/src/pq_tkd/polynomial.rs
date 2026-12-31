use super::*;

#[inline(always)]
const fn shrink_q(x: u32) -> u32 {
    let d = x.wrapping_sub(Q_MP12);
    if d < x { d } else { x }
}

/// Branchless reduction `[0, 4 * Q_MP12) -> [0, 2 * Q_MP12)` (`2^32 - 2Q > 2Q`, compiles to `umin`).
#[inline(always)]
const fn shrink_2q(x: u32) -> u32 {
    let d = x.wrapping_sub(TWO_Q_MP12);
    if d < x { d } else { x }
}

#[inline(always)]
const fn shoup_quot(w: u32) -> u32 {
    (((w as u64) << 32) / (Q_MP12 as u64)) as u32
}

/// Harvey-Shoup multiplication returning `v * w mod Q_MP12` in `[0, 2 * Q_MP12)` for any
/// `v < 4 * Q_MP12` and `w < Q_MP12` (2 SIMD instructions: `umull` + `mls`, zero branches!).
#[inline(always)]
const fn shoup_mul_2q(v: u32, w: u32, w_shoup: u32) -> u32 {
    let q = (((v as u64) * (w_shoup as u64)) >> 32) as u32;
    v.wrapping_mul(w).wrapping_sub(q.wrapping_mul(Q_MP12))
}

#[inline(always)]
pub const fn add_mp12_fast(a: u32, b: u32) -> u32 {
    let s = a + b;
    let d = s.wrapping_sub(Q_MP12);
    if d < s { d } else { s }
}

#[inline(always)]
pub const fn sub_mp12_fast(a: u32, b: u32) -> u32 {
    let d = a.wrapping_sub(b);
    let w = d.wrapping_add(Q_MP12);
    if w < d { w } else { d }
}

/// Branchless 32-bit unsigned Montgomery reduction `p * 2^{-32} mod Q_MP12` for `p < 2^32 * Q_MP12`.
#[inline(always)]
pub const fn mont_reduce_mp12(p: u64) -> u32 {
    let m = (p as u32).wrapping_mul(Q_NEG_INV_MP12);
    let t = ((p + (m as u64) * (Q_MP12 as u64)) >> 32) as u32;
    let d = t.wrapping_sub(Q_MP12);
    if d < t { d } else { t }
}

#[inline(always)]
pub const fn mont_mul_mp12(a: u32, b_mont: u32) -> u32 {
    mont_reduce_mp12((a as u64) * (b_mont as u64))
}

#[inline(always)]
pub const fn to_mont_mp12(a: u32) -> u32 {
    mont_mul_mp12(a, MONT_R2_MP12)
}

/// Exact branchless NEON/AVX2-vectorizable 64-bit Solinas reduction `sum mod Q_MP12` for any `sum <= u64::MAX`.
///
/// Uses only `u64` / `u32` shifts, masks, additions, subtractions, and branchless `shrink_q`
/// (zero `u128` multiplies), enabling full SIMD auto-vectorization on both `aarch64` NEON and `x86_64` AVX2.
#[inline(always)]
pub const fn reduce_mp12_u64(sum: u64) -> u32 {
    let hi1 = sum >> 30;
    let s1 = (sum & 0x3FFF_FFFF) + (hi1 << 18) - hi1;
    let hi2 = s1 >> 30;
    let s2 = (s1 & 0x3FFF_FFFF) + (hi2 << 18) - hi2;
    let hi3 = (s2 >> 30) as u32;
    let s3 = ((s2 as u32) & 0x3FFF_FFFF) + (hi3 << 18) - hi3;
    shrink_q(s3)
}

#[inline(always)]
pub const fn mul_fast_mp12(a: u32, b: u32) -> u32 {
    mont_mul_mp12(mont_mul_mp12(a, b), MONT_R2_MP12)
}

#[inline(always)]
pub const fn center_mp12(c: u32) -> i32 {
    // Branchless centering into `[-(Q_MP12 / 2), Q_MP12 / 2]`:
    // `(Q_MP12 / 2).wrapping_sub(c) >> 31` is `1` iff `c > Q_MP12 / 2`, else `0`.
    let gt_half = ((Q_MP12 / 2).wrapping_sub(c) >> 31) as i64;
    (c as i64 - gt_half * (Q_MP12 as i64)) as i32
}

#[inline(always)]
pub const fn signed_to_mp12(v: i64) -> u32 {
    let m = v.rem_euclid(Q_MP12 as i64);
    m as u32
}

pub(super) const Q_I32_MP12: i32 = Q_MP12 as i32;
/// `Q_MP12 * Q_INV_I32_MP12 ≡ +1 (mod 2^32)` for signed 32-bit Montgomery reduction.
pub(super) const Q_INV_I32_MP12: i32 = 2i32.wrapping_sub(Q_I32_MP12);
const _: () = assert!(Q_I32_MP12.wrapping_mul(Q_INV_I32_MP12) == 1);

/// Signed 32-bit Montgomery reduction `p * 2^{-32} mod Q_MP12` in `(-Q_MP12, Q_MP12)`
/// for any `|p| < (Q_MP12 as i64) << 31` (covers up to 8 centered `[-Q/2, Q/2]^2` products!).
#[inline(always)]
pub(super) const fn mont_reduce_signed_mp12(p: i64) -> i32 {
    let m = (p as i32).wrapping_mul(Q_INV_I32_MP12);
    ((p - (m as i64) * (Q_I32_MP12 as i64)) >> 32) as i32
}

#[inline(always)]
pub(super) const fn canon_signed_2q_mp12(x: i32) -> u32 {
    let pos = (x + ((x >> 31) & Q_I32_MP12)) as u32;
    shrink_q(pos)
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
const fn sqrdmulh_prime_mp12(w_centered: i32) -> i32 {
    let num = (w_centered as i64) << 31;
    let half = if num >= 0 {
        (Q_MP12 as i64) / 2
    } else {
        -((Q_MP12 as i64) / 2)
    };
    ((num + half) / (Q_MP12 as i64)) as i32
}

struct Ntt256Tables {
    zetas: [u32; 256],
    zetas_shoup: [u32; 256],
    inv_zetas: [u32; 256],
    inv_zetas_shoup: [u32; 256],
    inv_256: u32,
    inv_256_shoup: u32,
    #[cfg(target_arch = "aarch64")]
    w_signed: [i32; 256],
    #[cfg(target_arch = "aarch64")]
    wp_signed: [i32; 256],
}

#[inline]
const fn bitrev8(mut x: u8) -> u8 {
    x = ((x & 0xF0) >> 4) | ((x & 0x0F) << 4);
    x = ((x & 0xCC) >> 2) | ((x & 0x33) << 2);
    ((x & 0xAA) >> 1) | ((x & 0x55) << 1)
}

const fn build_ntt256_tables() -> Ntt256Tables {
    let mut zetas = [0u32; 256];
    let mut zetas_shoup = [0u32; 256];
    let mut inv_zetas = [0u32; 256];
    let mut inv_zetas_shoup = [0u32; 256];
    #[cfg(target_arch = "aarch64")]
    let mut w_signed = [0i32; 256];
    #[cfg(target_arch = "aarch64")]
    let mut wp_signed = [0i32; 256];
    let mut i = 0usize;
    while i < 256 {
        let br = bitrev8(i as u8) as u64;
        let z = pow_mp12(MP12_OMEGA_512, br);
        let iz = inv_mp12(z);
        zetas[i] = z;
        zetas_shoup[i] = shoup_quot(z);
        inv_zetas[i] = iz;
        inv_zetas_shoup[i] = shoup_quot(iz);
        #[cfg(target_arch = "aarch64")]
        {
            let zc = center_mp12(z);
            w_signed[i] = zc;
            wp_signed[i] = sqrdmulh_prime_mp12(zc);
        }
        i += 1;
    }
    let inv_256 = inv_mp12(256);
    Ntt256Tables {
        zetas,
        zetas_shoup,
        inv_zetas,
        inv_zetas_shoup,
        inv_256,
        inv_256_shoup: shoup_quot(inv_256),
        #[cfg(target_arch = "aarch64")]
        w_signed,
        #[cfg(target_arch = "aarch64")]
        wp_signed,
    }
}

const NTT256_TABLES: Ntt256Tables = build_ntt256_tables();

/// 2-pass register-fused NEON forward NTT specialized for small signed inputs (`|a[i]| <= Q/2`, e.g. `CBD_4`),
/// writing canonical `[0, Q_MP12)` outputs in place (`~215 ns` on Apple M1).
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub(super) fn ntt256_small_signed_to_canon(a: &mut [i32; MP12_N]) -> [u32; MP12_N] {
    unsafe {
        use core::arch::aarch64::*;
        #[inline(always)]
        unsafe fn fqmul_n(v: int32x4_t, w: i32, wp: i32, vq: int32x4_t) -> int32x4_t {
            let q = vqrdmulhq_n_s32(v, wp);
            let p = vmulq_n_s32(v, w);
            vmlsq_s32(p, q, vq)
        }
        #[inline(always)]
        unsafe fn fqmul_v(v: int32x4_t, w: int32x4_t, wp: int32x4_t, vq: int32x4_t) -> int32x4_t {
            let q = vqrdmulhq_s32(v, wp);
            let p = vmulq_s32(v, w);
            vmlsq_s32(p, q, vq)
        }
        #[inline(always)]
        unsafe fn red_half_q(x: int32x4_t, vq: int32x4_t) -> int32x4_t {
            let q = vrshrq_n_s32(x, 30);
            vmlsq_s32(x, q, vq)
        }
        #[inline(always)]
        unsafe fn canon_q(x: int32x4_t, vq: int32x4_t) -> uint32x4_t {
            let pos = vreinterpretq_u32_s32(vaddq_s32(x, vandq_s32(vshrq_n_s32(x, 31), vq)));
            let uq = vreinterpretq_u32_s32(vq);
            vminq_u32(pos, vsubq_u32(pos, uq))
        }

        let vq = vdupq_n_s32(Q_I32_MP12);
        let ptr = a.as_mut_ptr();
        let w = &NTT256_TABLES.w_signed;
        let wp = &NTT256_TABLES.wp_signed;

        // Pass 1: fused stages 128, 64, 32 (entry `|x| <= Q/2`, zero entry reduction!)
        for base in (0..32).step_by(4) {
            let mut x0 = vld1q_s32(ptr.add(base));
            let mut x1 = vld1q_s32(ptr.add(32 + base));
            let mut x2 = vld1q_s32(ptr.add(64 + base));
            let mut x3 = vld1q_s32(ptr.add(96 + base));
            let mut x4 = vld1q_s32(ptr.add(128 + base));
            let mut x5 = vld1q_s32(ptr.add(160 + base));
            let mut x6 = vld1q_s32(ptr.add(192 + base));
            let mut x7 = vld1q_s32(ptr.add(224 + base));

            let t0 = fqmul_n(x4, w[1], wp[1], vq);
            let t1 = fqmul_n(x5, w[1], wp[1], vq);
            let t2 = fqmul_n(x6, w[1], wp[1], vq);
            let t3 = fqmul_n(x7, w[1], wp[1], vq);
            x4 = vsubq_s32(x0, t0);
            x0 = vaddq_s32(x0, t0);
            x5 = vsubq_s32(x1, t1);
            x1 = vaddq_s32(x1, t1);
            x6 = vsubq_s32(x2, t2);
            x2 = vaddq_s32(x2, t2);
            x7 = vsubq_s32(x3, t3);
            x3 = vaddq_s32(x3, t3);

            let t0 = fqmul_n(x2, w[2], wp[2], vq);
            let t1 = fqmul_n(x3, w[2], wp[2], vq);
            let t2 = fqmul_n(x6, w[3], wp[3], vq);
            let t3 = fqmul_n(x7, w[3], wp[3], vq);
            x0 = red_half_q(x0, vq);
            x1 = red_half_q(x1, vq);
            x4 = red_half_q(x4, vq);
            x5 = red_half_q(x5, vq);
            x2 = vsubq_s32(x0, t0);
            x0 = vaddq_s32(x0, t0);
            x3 = vsubq_s32(x1, t1);
            x1 = vaddq_s32(x1, t1);
            x6 = vsubq_s32(x4, t2);
            x4 = vaddq_s32(x4, t2);
            x7 = vsubq_s32(x5, t3);
            x5 = vaddq_s32(x5, t3);

            let t0 = fqmul_n(x1, w[4], wp[4], vq);
            let t1 = fqmul_n(x3, w[5], wp[5], vq);
            let t2 = fqmul_n(x5, w[6], wp[6], vq);
            let t3 = fqmul_n(x7, w[7], wp[7], vq);
            x0 = red_half_q(x0, vq);
            x2 = red_half_q(x2, vq);
            x4 = red_half_q(x4, vq);
            x6 = red_half_q(x6, vq);
            vst1q_s32(ptr.add(base), vaddq_s32(x0, t0));
            vst1q_s32(ptr.add(32 + base), vsubq_s32(x0, t0));
            vst1q_s32(ptr.add(64 + base), vaddq_s32(x2, t1));
            vst1q_s32(ptr.add(96 + base), vsubq_s32(x2, t1));
            vst1q_s32(ptr.add(128 + base), vaddq_s32(x4, t2));
            vst1q_s32(ptr.add(160 + base), vsubq_s32(x4, t2));
            vst1q_s32(ptr.add(192 + base), vaddq_s32(x6, t3));
            vst1q_s32(ptr.add(224 + base), vsubq_s32(x6, t3));
        }

        // Pass 2: fused stages 16, 8, 4, 2, 1 per 32-element block:
        let mut out = [0u32; MP12_N];
        let out_ptr = out.as_mut_ptr();
        for blk in 0..8usize {
            let bp = ptr.add(32 * blk);
            let op = out_ptr.add(32 * blk);
            let mut x0 = red_half_q(vld1q_s32(bp), vq);
            let mut x1 = red_half_q(vld1q_s32(bp.add(4)), vq);
            let mut x2 = red_half_q(vld1q_s32(bp.add(8)), vq);
            let mut x3 = red_half_q(vld1q_s32(bp.add(12)), vq);
            let mut x4 = vld1q_s32(bp.add(16));
            let mut x5 = vld1q_s32(bp.add(20));
            let mut x6 = vld1q_s32(bp.add(24));
            let mut x7 = vld1q_s32(bp.add(28));

            let k16 = 8 + blk;
            let t0 = fqmul_n(x4, w[k16], wp[k16], vq);
            let t1 = fqmul_n(x5, w[k16], wp[k16], vq);
            let t2 = fqmul_n(x6, w[k16], wp[k16], vq);
            let t3 = fqmul_n(x7, w[k16], wp[k16], vq);
            x4 = vsubq_s32(x0, t0);
            x0 = vaddq_s32(x0, t0);
            x5 = vsubq_s32(x1, t1);
            x1 = vaddq_s32(x1, t1);
            x6 = vsubq_s32(x2, t2);
            x2 = vaddq_s32(x2, t2);
            x7 = vsubq_s32(x3, t3);
            x3 = vaddq_s32(x3, t3);

            let k8_0 = 16 + 2 * blk;
            let k8_1 = k8_0 + 1;
            let t0 = fqmul_n(x2, w[k8_0], wp[k8_0], vq);
            let t1 = fqmul_n(x3, w[k8_0], wp[k8_0], vq);
            let t2 = fqmul_n(x6, w[k8_1], wp[k8_1], vq);
            let t3 = fqmul_n(x7, w[k8_1], wp[k8_1], vq);
            x0 = red_half_q(x0, vq);
            x1 = red_half_q(x1, vq);
            x4 = red_half_q(x4, vq);
            x5 = red_half_q(x5, vq);
            x2 = vsubq_s32(x0, t0);
            x0 = vaddq_s32(x0, t0);
            x3 = vsubq_s32(x1, t1);
            x1 = vaddq_s32(x1, t1);
            x6 = vsubq_s32(x4, t2);
            x4 = vaddq_s32(x4, t2);
            x7 = vsubq_s32(x5, t3);
            x5 = vaddq_s32(x5, t3);

            let k4 = 32 + 4 * blk;
            let t0 = fqmul_n(x1, w[k4], wp[k4], vq);
            let t1 = fqmul_n(x3, w[k4 + 1], wp[k4 + 1], vq);
            let t2 = fqmul_n(x5, w[k4 + 2], wp[k4 + 2], vq);
            let t3 = fqmul_n(x7, w[k4 + 3], wp[k4 + 3], vq);
            x0 = red_half_q(x0, vq);
            x2 = red_half_q(x2, vq);
            x4 = red_half_q(x4, vq);
            x6 = red_half_q(x6, vq);

            let pairs = [
                (vaddq_s32(x0, t0), vsubq_s32(x0, t0), 0usize),
                (vaddq_s32(x2, t1), vsubq_s32(x2, t1), 1usize),
                (vaddq_s32(x4, t2), vsubq_s32(x4, t2), 2usize),
                (vaddq_s32(x6, t3), vsubq_s32(x6, t3), 3usize),
            ];
            for &(lo4, hi4, sub_b) in &pairs {
                let b = 4 * blk + sub_b;
                let u2 = red_half_q(
                    vreinterpretq_s32_s64(vuzp1q_s64(
                        vreinterpretq_s64_s32(lo4),
                        vreinterpretq_s64_s32(hi4),
                    )),
                    vq,
                );
                let v2 = vreinterpretq_s32_s64(vuzp2q_s64(
                    vreinterpretq_s64_s32(lo4),
                    vreinterpretq_s64_s32(hi4),
                ));
                let k2 = 64 + 2 * b;
                let w2 = vld1q_s32([w[k2], w[k2], w[k2 + 1], w[k2 + 1]].as_ptr());
                let wp2 = vld1q_s32([wp[k2], wp[k2], wp[k2 + 1], wp[k2 + 1]].as_ptr());
                let t2v = fqmul_v(v2, w2, wp2, vq);
                let s_lo = vaddq_s32(u2, t2v);
                let s_hi = vsubq_s32(u2, t2v);
                let g0 = vreinterpretq_s32_s64(vzip1q_s64(
                    vreinterpretq_s64_s32(s_lo),
                    vreinterpretq_s64_s32(s_hi),
                ));
                let g1 = vreinterpretq_s32_s64(vzip2q_s64(
                    vreinterpretq_s64_s32(s_lo),
                    vreinterpretq_s64_s32(s_hi),
                ));
                let u1 = red_half_q(vuzp1q_s32(g0, g1), vq);
                let v1 = vuzp2q_s32(g0, g1);
                let k1 = 128 + 4 * b;
                let w1v = vld1q_s32(w.as_ptr().add(k1));
                let wp1v = vld1q_s32(wp.as_ptr().add(k1));
                let t1v = fqmul_v(v1, w1v, wp1v, vq);
                let r_even = canon_q(red_half_q(vaddq_s32(u1, t1v), vq), vq);
                let r_odd = canon_q(red_half_q(vsubq_s32(u1, t1v), vq), vq);
                let out0 = vzip1q_u32(r_even, r_odd);
                let out1 = vzip2q_u32(r_even, r_odd);
                vst1q_u32(op.add(8 * sub_b), out0);
                vst1q_u32(op.add(8 * sub_b + 4), out1);
            }
        }
        out
    }
}

#[cfg(not(target_arch = "aarch64"))]
#[inline(always)]
pub(super) fn ntt256_small_signed_to_canon(a: &mut [i32; MP12_N]) -> [u32; MP12_N] {
    let mut out: [u32; MP12_N] =
        core::array::from_fn(|i| (a[i] + ((a[i] >> 31) & Q_I32_MP12)) as u32);
    ntt256_in_place(&mut out);
    out
}

/// AVX2 8-wide Harvey + Shoup butterfly helper on `x86_64` (`VK-07`).
#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
#[inline(always)]
unsafe fn avx2_shoup_mul_2q_8(
    v: core::arch::x86_64::__m256i,
    w: core::arch::x86_64::__m256i,
    ws: core::arch::x86_64::__m256i,
    vq: core::arch::x86_64::__m256i,
) -> core::arch::x86_64::__m256i {
    use core::arch::x86_64::*;
    let v_odd = _mm256_srli_epi64(v, 32);
    let ws_odd = _mm256_srli_epi64(ws, 32);
    let q_even = _mm256_srli_epi64(_mm256_mul_epu32(v, ws), 32);
    let q_odd = _mm256_and_si256(
        _mm256_mul_epu32(v_odd, ws_odd),
        _mm256_set1_epi64x(-0x1_0000_0000i64),
    );
    let q = _mm256_or_si256(q_even, q_odd);
    let vw = _mm256_mullo_epi32(v, w);
    let q_mul_q = _mm256_mullo_epi32(q, vq);
    _mm256_sub_epi32(vw, q_mul_q)
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
#[inline(always)]
unsafe fn avx2_shrink_2q_8(
    x: core::arch::x86_64::__m256i,
    v2q: core::arch::x86_64::__m256i,
) -> core::arch::x86_64::__m256i {
    use core::arch::x86_64::*;
    _mm256_min_epu32(x, _mm256_sub_epi32(x, v2q))
}

/// Harvey + Shoup `[0, 4Q)` lazy 256-point forward NTT (AVX2 8-wide on `x86_64`, auto-vectorized 4-wide elsewhere; `VK-07`).
#[inline]
pub fn ntt256_in_place(a: &mut [u32; MP12_N]) {
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    unsafe {
        use core::arch::x86_64::*;
        let vq = _mm256_set1_epi32(Q_MP12 as i32);
        let v2q = _mm256_set1_epi32(TWO_Q_MP12 as i32);
        let mut k = 1usize;
        let mut len = 128usize;
        while len >= 8 {
            for block in a.chunks_exact_mut(2 * len) {
                let vw = _mm256_set1_epi32(NTT256_TABLES.zetas[k] as i32);
                let vws = _mm256_set1_epi32(NTT256_TABLES.zetas_shoup[k] as i32);
                k += 1;
                let (lo, hi) = block.split_at_mut(len);
                for off in (0..len).step_by(8) {
                    let u = avx2_shrink_2q_8(_mm256_loadu_si256(lo.as_ptr().add(off) as *const __m256i), v2q);
                    let v = _mm256_loadu_si256(hi.as_ptr().add(off) as *const __m256i);
                    let t = avx2_shoup_mul_2q_8(v, vw, vws, vq);
                    _mm256_storeu_si256(lo.as_mut_ptr().add(off) as *mut __m256i, _mm256_add_epi32(u, t));
                    _mm256_storeu_si256(
                        hi.as_mut_ptr().add(off) as *mut __m256i,
                        _mm256_sub_epi32(_mm256_add_epi32(u, v2q), t),
                    );
                }
            }
            len >>= 1;
        }
        // Remaining short-stride stages `len = 4, 2, 1`:
        for block in a.chunks_exact_mut(8) {
            let w = NTT256_TABLES.zetas[k];
            let ws = NTT256_TABLES.zetas_shoup[k];
            k += 1;
            let (lo, hi) = block.split_at_mut(4);
            for (u_ref, v_ref) in lo.iter_mut().zip(hi.iter_mut()) {
                let u = shrink_2q(*u_ref);
                let t = shoup_mul_2q(*v_ref, w, ws);
                *u_ref = u + t;
                *v_ref = u + TWO_Q_MP12 - t;
            }
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
    {
        let mut k = 1usize;
        let mut len = 128usize;
        while len >= 4 {
            for block in a.chunks_exact_mut(2 * len) {
                let w = NTT256_TABLES.zetas[k];
                let ws = NTT256_TABLES.zetas_shoup[k];
                k += 1;
                let (lo, hi) = block.split_at_mut(len);
                for (u_ref, v_ref) in lo.iter_mut().zip(hi.iter_mut()) {
                    let u = shrink_2q(*u_ref);
                    let t = shoup_mul_2q(*v_ref, w, ws);
                    *u_ref = u + t;
                    *v_ref = u + TWO_Q_MP12 - t;
                }
            }
            len >>= 1;
        }
    }
    // Stage `len = 2` (grouped 4 butterflies per 8 elements for 4-wide NEON/AVX2):
    for (b, c) in a.chunks_exact_mut(8).enumerate() {
        let w0 = NTT256_TABLES.zetas[64 + 2 * b];
        let ws0 = NTT256_TABLES.zetas_shoup[64 + 2 * b];
        let w1 = NTT256_TABLES.zetas[64 + 2 * b + 1];
        let ws1 = NTT256_TABLES.zetas_shoup[64 + 2 * b + 1];
        let u = [shrink_2q(c[0]), shrink_2q(c[1]), shrink_2q(c[4]), shrink_2q(c[5])];
        let v = [c[2], c[3], c[6], c[7]];
        let w = [w0, w0, w1, w1];
        let ws = [ws0, ws0, ws1, ws1];
        let t: [u32; 4] = core::array::from_fn(|l| shoup_mul_2q(v[l], w[l], ws[l]));
        c[0] = u[0] + t[0];
        c[1] = u[1] + t[1];
        c[2] = u[0] + TWO_Q_MP12 - t[0];
        c[3] = u[1] + TWO_Q_MP12 - t[1];
        c[4] = u[2] + t[2];
        c[5] = u[3] + t[3];
        c[6] = u[2] + TWO_Q_MP12 - t[2];
        c[7] = u[3] + TWO_Q_MP12 - t[3];
    }
    // Stage `len = 1` (grouped 4 butterflies per 8 elements + canonical `[0, Q)` shrink):
    for (b, c) in a.chunks_exact_mut(8).enumerate() {
        let kb = 128 + 4 * b;
        let u: [u32; 4] = core::array::from_fn(|l| shrink_2q(c[2 * l]));
        let v: [u32; 4] = core::array::from_fn(|l| c[2 * l + 1]);
        let t: [u32; 4] = core::array::from_fn(|l| {
            shoup_mul_2q(v[l], NTT256_TABLES.zetas[kb + l], NTT256_TABLES.zetas_shoup[kb + l])
        });
        for l in 0..4 {
            c[2 * l] = shrink_q(shrink_2q(u[l] + t[l]));
            c[2 * l + 1] = shrink_q(shrink_2q(u[l] + TWO_Q_MP12 - t[l]));
        }
    }
}

/// Harvey + Shoup `[0, 2Q)` lazy 256-point inverse NTT (all 8 stages 4-wide SIMD vectorized).
#[inline]
pub fn inv_ntt256_in_place(a: &mut [u32; MP12_N]) {
    inv_ntt256_unscaled_2q(a);
    #[cfg(target_arch = "aarch64")]
    unsafe {
        use core::arch::aarch64::*;
        #[inline(always)]
        unsafe fn neon_shoup_mul_2q_4(
            v: uint32x4_t,
            w: uint32x4_t,
            ws: uint32x4_t,
            vq: uint32x4_t,
        ) -> uint32x4_t {
            let lo = vmull_u32(vget_low_u32(v), vget_low_u32(ws));
            let hi = vmull_high_u32(v, ws);
            let q = vuzp2q_u32(vreinterpretq_u32_u64(lo), vreinterpretq_u32_u64(hi));
            vmlsq_u32(vmulq_u32(v, w), q, vq)
        }
        let vq = vdupq_n_u32(Q_MP12);
        let vf = vdupq_n_u32(NTT256_TABLES.inv_256);
        let vfs = vdupq_n_u32(NTT256_TABLES.inv_256_shoup);
        for off in (0..MP12_N).step_by(4) {
            let x = vld1q_u32(a.as_ptr().add(off));
            let p = neon_shoup_mul_2q_4(x, vf, vfs, vq);
            let canon = vminq_u32(p, vsubq_u32(p, vq));
            vst1q_u32(a.as_mut_ptr().add(off), canon);
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let f = NTT256_TABLES.inv_256;
        let fs = NTT256_TABLES.inv_256_shoup;
        for x in a.iter_mut() {
            *x = shrink_q(shoup_mul_2q(*x, f, fs));
        }
    }
}

/// Polynomial in `R_Q = Z_Q[X]/(X^256 + 1)` with canonical coefficients in `[0, Q_MP12)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Zeroize)]
pub struct PolyMp12(pub [u32; MP12_N]);

/// 256-point negacyclic NTT representation of a [`PolyMp12`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Zeroize)]
pub struct NttPolyMp12(pub [u32; MP12_N]);

impl Default for PolyMp12 {
    fn default() -> Self {
        Self::ZERO
    }
}

impl Default for NttPolyMp12 {
    fn default() -> Self {
        Self::ZERO
    }
}

impl PolyMp12 {
    pub const ZERO: Self = Self([0u32; MP12_N]);

    #[inline]
    pub fn add(&self, rhs: &Self) -> Self {
        Self(core::array::from_fn(|i| add_mp12(self.0[i], rhs.0[i])))
    }

    #[inline]
    pub fn sub(&self, rhs: &Self) -> Self {
        Self(core::array::from_fn(|i| sub_mp12(self.0[i], rhs.0[i])))
    }

    #[inline]
    pub fn scale(&self, scalar: u32) -> Self {
        Self(core::array::from_fn(|i| mul_fast_mp12(self.0[i], scalar)))
    }

    /// Multiply by `X mod (X^256 + 1)`: `[ -c[255], c[0], c[1], ..., c[254] ]`.
    #[inline]
    pub fn mul_by_x(&self) -> Self {
        let mut out = [0u32; MP12_N];
        out[0] = sub_mp12(0, self.0[MP12_N - 1]);
        out[1..MP12_N].copy_from_slice(&self.0[..MP12_N - 1]);
        Self(out)
    }

    /// Negacyclic ring conjugate `a^*(X) = a(X^{-1}) = a_0 - sum_{k=1..255} a_{256-k} X^k`.
    #[inline]
    pub fn conjugate(&self) -> Self {
        let mut out = [0u32; MP12_N];
        out[0] = self.0[0];
        for k in 1..MP12_N {
            out[k] = sub_mp12(0, self.0[MP12_N - k]);
        }
        Self(out)
    }

    /// Cooley-Tukey radix-2 256-point negacyclic forward NTT (branchless SIMD Montgomery butterflies).
    #[inline]
    pub fn ntt(&self) -> NttPolyMp12 {
        let mut a = self.0;
        ntt256_in_place(&mut a);
        NttPolyMp12(a)
    }

    #[inline]
    pub fn mul_negacyclic(&self, rhs: &Self) -> Self {
        self.ntt().pointwise_mul(&rhs.ntt()).inv_ntt()
    }

    pub fn inf_norm(&self) -> i32 {
        self.0
            .iter()
            .map(|&c| center_mp12(c).abs())
            .max()
            .unwrap_or(0)
    }
}

impl NttPolyMp12 {
    pub const ZERO: Self = Self([0u32; MP12_N]);

    #[inline]
    pub fn pointwise_mul(&self, rhs: &Self) -> Self {
        Self(core::array::from_fn(|i| mul_fast_mp12(self.0[i], rhs.0[i])))
    }

    #[inline]
    pub fn add_assign(&mut self, rhs: &Self) {
        for i in 0..MP12_N {
            self.0[i] = add_mp12_fast(self.0[i], rhs.0[i]);
        }
    }

    /// Gentleman-Sande radix-2 256-point negacyclic inverse NTT (branchless SIMD Montgomery butterflies).
    #[inline]
    pub fn inv_ntt(&self) -> PolyMp12 {
        let mut a = self.0;
        inv_ntt256_in_place(&mut a);
        PolyMp12(a)
    }
}

// ============================================================================
// `960 B` 30-Bit Polynomial Codec & `27`-Bit / `6`-Bit Ciphertext Compression
// ============================================================================

/// Packs one canonical `PolyMp12` (`256` 30-bit coefficients `< Q_MP12`) into `960` bytes (`4` coeffs -> `15` bytes).
pub fn pack_poly_mp12_30(poly: &PolyMp12, out: &mut Vec<u8>) {
    out.reserve(POLY_MP12_PACKED_BYTES);
    for chunk in poly.0.chunks_exact(4) {
        let w: u128 = (chunk[0] as u128)
            | ((chunk[1] as u128) << 30)
            | ((chunk[2] as u128) << 60)
            | ((chunk[3] as u128) << 90);
        let bytes = w.to_le_bytes();
        out.extend_from_slice(&bytes[..15]);
    }
}

/// Unpacks `960` bytes into a canonical `PolyMp12`, rejecting non-canonical coefficients `>= Q_MP12`.
pub fn unpack_poly_mp12_30(bytes: &[u8]) -> Result<PolyMp12, String> {
    if bytes.len() != POLY_MP12_PACKED_BYTES {
        return Err(format!(
            "INVALID_MP12_PACKED_POLY_LEN: expected {POLY_MP12_PACKED_BYTES}, got {}",
            bytes.len()
        ));
    }
    let mut coeffs = [0u32; MP12_N];
    for (blk, chunk) in bytes.chunks_exact(15).enumerate() {
        let mut buf = [0u8; 16];
        buf[..15].copy_from_slice(chunk);
        let w = u128::from_le_bytes(buf);
        for j in 0..4 {
            let c = ((w >> (30 * j)) & 0x3FFF_FFFF) as u32;
            if c >= Q_MP12 {
                return Err(format!("NON_CANONICAL_MP12_COEFF: {c} >= {Q_MP12}"));
            }
            coeffs[4 * blk + j] = c;
        }
    }
    Ok(PolyMp12(coeffs))
}

pub fn pack_poly_slice_mp12_30(polys: &[PolyMp12]) -> Vec<u8> {
    let mut out = Vec::with_capacity(polys.len() * POLY_MP12_PACKED_BYTES);
    for p in polys {
        pack_poly_mp12_30(p, &mut out);
    }
    out
}

pub fn unpack_poly_vec_mp12_30(
    bytes: &[u8],
    expected_polys: usize,
) -> Result<Vec<PolyMp12>, String> {
    let expected_bytes = expected_polys
        .checked_mul(POLY_MP12_PACKED_BYTES)
        .ok_or("INVALID_MP12_PACKED_VEC_LEN")?;
    if bytes.len() != expected_bytes {
        return Err(format!(
            "INVALID_MP12_PACKED_VEC_LEN: expected {} B ({} polys), got {} B",
            expected_bytes,
            expected_polys,
            bytes.len()
        ));
    }
    let mut out = Vec::with_capacity(expected_polys);
    for chunk in bytes.chunks_exact(POLY_MP12_PACKED_BYTES) {
        out.push(unpack_poly_mp12_30(chunk)?);
    }
    Ok(out)
}

/// Zero-allocation streaming validation that `bytes` packs `expected_polys` canonical
/// `< Q_MP12` polynomials (15 bytes per 4 coefficients).
pub(crate) fn validate_packed_poly_vec_mp12_30(
    bytes: &[u8],
    expected_polys: usize,
) -> Result<(), String> {
    let expected_bytes = expected_polys
        .checked_mul(POLY_MP12_PACKED_BYTES)
        .ok_or("INVALID_MP12_PACKED_VEC_LEN")?;
    if bytes.len() != expected_bytes {
        return Err(format!(
            "INVALID_MP12_PACKED_VEC_LEN: expected {} B ({} polys), got {} B",
            expected_bytes,
            expected_polys,
            bytes.len()
        ));
    }
    for chunk in bytes.chunks_exact(15) {
        let mut buf = [0u8; 16];
        buf[..15].copy_from_slice(chunk);
        let w = u128::from_le_bytes(buf);
        for j in 0..4 {
            let c = ((w >> (30 * j)) & 0x3FFF_FFFF) as u32;
            if c >= Q_MP12 {
                return Err(format!("NON_CANONICAL_MP12_COEFF: {c} >= {Q_MP12}"));
            }
        }
    }
    Ok(())
}

#[inline(always)]
pub(super) fn compress_8(x: u32) -> u8 {
    ((((x as u64) * (RECIP_Q8_U32 as u64) + (1u64 << 31)) >> 32) & 0xFF) as u8
}

#[inline(always)]
pub(super) fn decompress_8(y: u8) -> u32 {
    let v = (((y as u64) * (Q_MP12 as u64) + 128) >> 8) as u32;
    let d = v.wrapping_sub(Q_MP12);
    if d < v { d } else { v }
}

/// Exact 32-bit `u32` modular `Compress_d` identity (`000003` `arithmetic.md` §Bounds + Solinas
/// `Q_MP12 = 2^30 - 2^18 + 1`, `RTA-CN-UPGRADE` §4.2.3):
///
/// For any `x in [0, Q_MP12)` and `d in {23, 27, 28}` (`2^36 ≡ 0 mod 2^d`), write Euclidean division
/// `2^d * x + (Q_MP12 - 1)/2 = c * Q_MP12 + z` with `z = (2^d * x + (Q_MP12 - 1)/2) mod Q_MP12`.
/// Reducing modulo `2^d` gives `c * (1 - 2^18) ≡ (Q_MP12 - 1)/2 - z (mod 2^d)`, and since
/// `(1 - 2^18) * (1 + 2^18) = 1 - 2^36 ≡ 1 (mod 2^d)`, `Q_MP12^{-1} mod 2^d == 1 + (1 << 18)`!
/// Eliminates all 128-bit software multiplications and fuses `2^27 * 256^{-1} mod Q_MP12` directly
/// into the inverse NTT final pass.
const Q_MP12_INV_MOD_2_28: u32 = 1 + (1 << 18);
const F_INV256_SCALE_27_MOD_Q: u32 =
    (((1u128 << 27) * (inv_mp12(256) as u128)) % (Q_MP12 as u128)) as u32;
const F_INV256_SCALE_27_SHOUP: u32 = shoup_quot(F_INV256_SCALE_27_MOD_Q);
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
const SCALE_27_MOD_Q: u32 = ((1u64 << 27) % (Q_MP12 as u64)) as u32;
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
const SCALE_27_SHOUP: u32 = shoup_quot(SCALE_27_MOD_Q);
const SCALE_28_MOD_Q: u32 = ((1u64 << 28) % (Q_MP12 as u64)) as u32;
const SCALE_28_SHOUP: u32 = shoup_quot(SCALE_28_MOD_Q);
const SCALE_23_MOD_Q: u32 = (1u32 << 23) % Q_MP12;
const SCALE_23_SHOUP: u32 = shoup_quot(SCALE_23_MOD_Q);

#[inline(always)]
const fn compress_from_z_mod_q<const MASK: u32>(y_scaled_2q: u32) -> u32 {
    let y = shrink_q(y_scaled_2q);
    let z = add_mp12_fast(y, Q_MP12 / 2);
    let diff = (Q_MP12 / 2).wrapping_sub(z);
    diff.wrapping_mul(Q_MP12_INV_MOD_2_28) & MASK
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[inline(always)]
pub(super) const fn compress_27(x: u32) -> u32 {
    compress_from_z_mod_q::<0x07FF_FFFF>(shoup_mul_2q(x, SCALE_27_MOD_Q, SCALE_27_SHOUP))
}

#[inline(always)]
pub(super) const fn decompress_27(y: u32) -> u32 {
    ((((y & 0x07FF_FFFF) as u64) * (Q_MP12 as u64) + (1u64 << 26)) >> 27) as u32
}

#[inline(always)]
pub(super) const fn compress_28(x: u32) -> u32 {
    compress_from_z_mod_q::<0x0FFF_FFFF>(shoup_mul_2q(x, SCALE_28_MOD_Q, SCALE_28_SHOUP))
}

#[inline(always)]
pub(super) const fn decompress_28(y: u32) -> u32 {
    ((((y & 0x0FFF_FFFF) as u64) * (Q_MP12 as u64) + (1u64 << 27)) >> 28) as u32
}

#[inline(always)]
pub(super) const fn compress_23(x: u32) -> u32 {
    compress_from_z_mod_q::<0x007F_FFFF>(shoup_mul_2q(x, SCALE_23_MOD_Q, SCALE_23_SHOUP))
}

#[inline(always)]
pub(super) const fn decompress_23(y: u32) -> u32 {
    ((((y & 0x007F_FFFF) as u64) * (Q_MP12 as u64) + (1u64 << 22)) >> 23) as u32
}

/// Runs the 8 SIMD inverse-NTT butterfly layers **without** the `256^{-1}` pass, returning
/// unscaled values in `[0, 2 * Q_MP12)` ready for fused `2^27 * 256^{-1} mod Q_MP12` compression!
#[inline]
fn inv_ntt256_unscaled_2q(a: &mut [u32; MP12_N]) {
    for (b, c) in a.chunks_exact_mut(8).enumerate() {
        let kb = 128 + 4 * b;
        let u: [u32; 4] = core::array::from_fn(|l| c[2 * l]);
        let v: [u32; 4] = core::array::from_fn(|l| c[2 * l + 1]);
        for l in 0..4 {
            c[2 * l] = u[l] + v[l];
            let diff = u[l] + Q_MP12 - v[l];
            c[2 * l + 1] = shoup_mul_2q(
                diff,
                NTT256_TABLES.inv_zetas[kb + l],
                NTT256_TABLES.inv_zetas_shoup[kb + l],
            );
        }
    }
    for (b, c) in a.chunks_exact_mut(8).enumerate() {
        let iw0 = NTT256_TABLES.inv_zetas[64 + 2 * b];
        let iws0 = NTT256_TABLES.inv_zetas_shoup[64 + 2 * b];
        let iw1 = NTT256_TABLES.inv_zetas[64 + 2 * b + 1];
        let iws1 = NTT256_TABLES.inv_zetas_shoup[64 + 2 * b + 1];
        let u = [c[0], c[1], c[4], c[5]];
        let v = [c[2], c[3], c[6], c[7]];
        let iw = [iw0, iw0, iw1, iw1];
        let iws = [iws0, iws0, iws1, iws1];
        let s: [u32; 4] = core::array::from_fn(|l| shrink_2q(u[l] + v[l]));
        let d: [u32; 4] =
            core::array::from_fn(|l| shoup_mul_2q(u[l] + TWO_Q_MP12 - v[l], iw[l], iws[l]));
        c[0] = s[0];
        c[1] = s[1];
        c[2] = d[0];
        c[3] = d[1];
        c[4] = s[2];
        c[5] = s[3];
        c[6] = d[2];
        c[7] = d[3];
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    unsafe {
        use core::arch::x86_64::*;
        let mut k = 32usize;
        for block in a.chunks_exact_mut(8) {
            let iw = NTT256_TABLES.inv_zetas[k];
            let iws = NTT256_TABLES.inv_zetas_shoup[k];
            k += 1;
            let (lo, hi) = block.split_at_mut(4);
            for (u_ref, v_ref) in lo.iter_mut().zip(hi.iter_mut()) {
                let u = *u_ref;
                let v = *v_ref;
                *u_ref = shrink_2q(u + v);
                *v_ref = shoup_mul_2q(u + TWO_Q_MP12 - v, iw, iws);
            }
        }
        let vq = _mm256_set1_epi32(Q_MP12 as i32);
        let v2q = _mm256_set1_epi32(TWO_Q_MP12 as i32);
        let mut len = 8usize;
        while len <= 128 {
            let mut k_stage = 128 / len;
            for block in a.chunks_exact_mut(2 * len) {
                let viw = _mm256_set1_epi32(NTT256_TABLES.inv_zetas[k_stage] as i32);
                let viws = _mm256_set1_epi32(NTT256_TABLES.inv_zetas_shoup[k_stage] as i32);
                k_stage += 1;
                let (lo, hi) = block.split_at_mut(len);
                for off in (0..len).step_by(8) {
                    let u = _mm256_loadu_si256(lo.as_ptr().add(off) as *const __m256i);
                    let v = _mm256_loadu_si256(hi.as_ptr().add(off) as *const __m256i);
                    let sum = avx2_shrink_2q_8(_mm256_add_epi32(u, v), v2q);
                    let diff = _mm256_sub_epi32(_mm256_add_epi32(u, v2q), v);
                    let prod = avx2_shoup_mul_2q_8(diff, viw, viws, vq);
                    _mm256_storeu_si256(lo.as_mut_ptr().add(off) as *mut __m256i, sum);
                    _mm256_storeu_si256(hi.as_mut_ptr().add(off) as *mut __m256i, prod);
                }
            }
            len <<= 1;
        }
        return;
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        use core::arch::aarch64::*;
        #[inline(always)]
        unsafe fn neon_shoup_mul_2q_4(
            v: uint32x4_t,
            w: uint32x4_t,
            ws: uint32x4_t,
            vq: uint32x4_t,
        ) -> uint32x4_t {
            let lo = vmull_u32(vget_low_u32(v), vget_low_u32(ws));
            let hi = vmull_high_u32(v, ws);
            let q = vuzp2q_u32(vreinterpretq_u32_u64(lo), vreinterpretq_u32_u64(hi));
            vmlsq_u32(vmulq_u32(v, w), q, vq)
        }
        let vq = vdupq_n_u32(Q_MP12);
        let v2q = vdupq_n_u32(TWO_Q_MP12);
        let mut len = 4usize;
        while len <= 128 {
            let mut k = 128 / len;
            for block in a.chunks_exact_mut(2 * len) {
                let viw = vdupq_n_u32(NTT256_TABLES.inv_zetas[k]);
                let viws = vdupq_n_u32(NTT256_TABLES.inv_zetas_shoup[k]);
                k += 1;
                let (lo, hi) = block.split_at_mut(len);
                for off in (0..len).step_by(4) {
                    let u = vld1q_u32(lo.as_ptr().add(off));
                    let v = vld1q_u32(hi.as_ptr().add(off));
                    let s = vaddq_u32(u, v);
                    let sum = vminq_u32(s, vsubq_u32(s, v2q));
                    let diff = vsubq_u32(vaddq_u32(u, v2q), v);
                    let prod = neon_shoup_mul_2q_4(diff, viw, viws, vq);
                    vst1q_u32(lo.as_mut_ptr().add(off), sum);
                    vst1q_u32(hi.as_mut_ptr().add(off), prod);
                }
            }
            len <<= 1;
        }
        return;
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        all(target_arch = "x86_64", target_feature = "avx2")
    )))]
    {
        let mut len = 4usize;
        while len <= 128 {
            let mut k = 128 / len;
            for block in a.chunks_exact_mut(2 * len) {
                let iw = NTT256_TABLES.inv_zetas[k];
                let iws = NTT256_TABLES.inv_zetas_shoup[k];
                k += 1;
                let (lo, hi) = block.split_at_mut(len);
                for (u_ref, v_ref) in lo.iter_mut().zip(hi.iter_mut()) {
                    let u = *u_ref;
                    let v = *v_ref;
                    *u_ref = shrink_2q(u + v);
                    *v_ref = shoup_mul_2q(u + TWO_Q_MP12 - v, iw, iws);
                }
            }
            len <<= 1;
        }
    }
}

/// Fuses `inv_ntt256` + `Compress_27` into a single pass (`F_INV256_SCALE_27_MOD_Q = 2^27 * 256^{-1} mod Q_MP12`
/// + `u32` Solinas reciprocal `1 + 2^18`) and packs directly into `864` bytes.
#[inline]
pub(super) fn inv_ntt256_fused_pack_27(a: &mut [u32; MP12_N], dst_864: &mut [u8]) {
    inv_ntt256_unscaled_2q(a);
    for (oct, dst27) in a.chunks_exact(8).zip(dst_864.chunks_exact_mut(27)) {
        let y0 = compress_from_z_mod_q::<0x07FF_FFFF>(shoup_mul_2q(
            oct[0],
            F_INV256_SCALE_27_MOD_Q,
            F_INV256_SCALE_27_SHOUP,
        )) as u64;
        let y1 = compress_from_z_mod_q::<0x07FF_FFFF>(shoup_mul_2q(
            oct[1],
            F_INV256_SCALE_27_MOD_Q,
            F_INV256_SCALE_27_SHOUP,
        )) as u64;
        let y2 = compress_from_z_mod_q::<0x07FF_FFFF>(shoup_mul_2q(
            oct[2],
            F_INV256_SCALE_27_MOD_Q,
            F_INV256_SCALE_27_SHOUP,
        )) as u64;
        let y3 = compress_from_z_mod_q::<0x07FF_FFFF>(shoup_mul_2q(
            oct[3],
            F_INV256_SCALE_27_MOD_Q,
            F_INV256_SCALE_27_SHOUP,
        )) as u64;
        let y4 = compress_from_z_mod_q::<0x07FF_FFFF>(shoup_mul_2q(
            oct[4],
            F_INV256_SCALE_27_MOD_Q,
            F_INV256_SCALE_27_SHOUP,
        )) as u64;
        let y5 = compress_from_z_mod_q::<0x07FF_FFFF>(shoup_mul_2q(
            oct[5],
            F_INV256_SCALE_27_MOD_Q,
            F_INV256_SCALE_27_SHOUP,
        )) as u64;
        let y6 = compress_from_z_mod_q::<0x07FF_FFFF>(shoup_mul_2q(
            oct[6],
            F_INV256_SCALE_27_MOD_Q,
            F_INV256_SCALE_27_SHOUP,
        )) as u64;
        let y7 = compress_from_z_mod_q::<0x07FF_FFFF>(shoup_mul_2q(
            oct[7],
            F_INV256_SCALE_27_MOD_Q,
            F_INV256_SCALE_27_SHOUP,
        )) as u64;

        let w0 = y0 | (y1 << 27) | (y2 << 54);
        let w1 = (y2 >> 10) | (y3 << 17) | (y4 << 44);
        let w2 = (y4 >> 20) | (y5 << 7) | (y6 << 34) | (y7 << 61);
        let t3 = (y7 >> 3) as u32;

        dst27[0..8].copy_from_slice(&w0.to_le_bytes());
        dst27[8..16].copy_from_slice(&w1.to_le_bytes());
        dst27[16..24].copy_from_slice(&w2.to_le_bytes());
        dst27[24..27].copy_from_slice(&t3.to_le_bytes()[..3]);
    }
}

/// Fuses `inv_ntt256` + `Compress_27` + constant-time `864 B` FO re-encryption bit comparison.
#[inline]
pub(super) fn inv_ntt256_fused_diff_27(a: &mut [u32; MP12_N], src_864: &[u8]) -> u64 {
    inv_ntt256_unscaled_2q(a);
    let mut diff = 0u64;
    for (oct, src27) in a.chunks_exact(8).zip(src_864.chunks_exact(27)) {
        let raw_w0 = u64::from_le_bytes(src27[0..8].try_into().unwrap());
        let raw_w1 = u64::from_le_bytes(src27[8..16].try_into().unwrap());
        let raw_w2 = u64::from_le_bytes(src27[16..24].try_into().unwrap());
        let raw_t3 = (src27[24] as u64) | ((src27[25] as u64) << 8) | ((src27[26] as u64) << 16);

        let y0 = compress_from_z_mod_q::<0x07FF_FFFF>(shoup_mul_2q(
            oct[0],
            F_INV256_SCALE_27_MOD_Q,
            F_INV256_SCALE_27_SHOUP,
        )) as u64;
        let y1 = compress_from_z_mod_q::<0x07FF_FFFF>(shoup_mul_2q(
            oct[1],
            F_INV256_SCALE_27_MOD_Q,
            F_INV256_SCALE_27_SHOUP,
        )) as u64;
        let y2 = compress_from_z_mod_q::<0x07FF_FFFF>(shoup_mul_2q(
            oct[2],
            F_INV256_SCALE_27_MOD_Q,
            F_INV256_SCALE_27_SHOUP,
        )) as u64;
        let y3 = compress_from_z_mod_q::<0x07FF_FFFF>(shoup_mul_2q(
            oct[3],
            F_INV256_SCALE_27_MOD_Q,
            F_INV256_SCALE_27_SHOUP,
        )) as u64;
        let y4 = compress_from_z_mod_q::<0x07FF_FFFF>(shoup_mul_2q(
            oct[4],
            F_INV256_SCALE_27_MOD_Q,
            F_INV256_SCALE_27_SHOUP,
        )) as u64;
        let y5 = compress_from_z_mod_q::<0x07FF_FFFF>(shoup_mul_2q(
            oct[5],
            F_INV256_SCALE_27_MOD_Q,
            F_INV256_SCALE_27_SHOUP,
        )) as u64;
        let y6 = compress_from_z_mod_q::<0x07FF_FFFF>(shoup_mul_2q(
            oct[6],
            F_INV256_SCALE_27_MOD_Q,
            F_INV256_SCALE_27_SHOUP,
        )) as u64;
        let y7 = compress_from_z_mod_q::<0x07FF_FFFF>(shoup_mul_2q(
            oct[7],
            F_INV256_SCALE_27_MOD_Q,
            F_INV256_SCALE_27_SHOUP,
        )) as u64;

        let exp_w0 = y0 | (y1 << 27) | (y2 << 54);
        let exp_w1 = (y2 >> 10) | (y3 << 17) | (y4 << 44);
        let exp_w2 = (y4 >> 20) | (y5 << 7) | (y6 << 34) | (y7 << 61);
        let exp_t3 = y7 >> 3;

        diff |= (raw_w0 ^ exp_w0) | (raw_w1 ^ exp_w1) | (raw_w2 ^ exp_w2) | (raw_t3 ^ exp_t3);
    }
    diff
}

/// Packs one canonical `256`-coefficient `R_Q` polynomial via 27-bit modulus-switching into `864` bytes
/// (`8 x 27` bits = `216` bits = `27` bytes per 8-coefficient block).
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[inline(always)]
pub(super) fn pack_one_poly_compressed_27(coeffs: &[u32; MP12_N], dst_864: &mut [u8]) {
    for (oct, dst27) in coeffs.chunks_exact(8).zip(dst_864.chunks_exact_mut(27)) {
        let y0 = compress_27(oct[0]) as u64;
        let y1 = compress_27(oct[1]) as u64;
        let y2 = compress_27(oct[2]) as u64;
        let y3 = compress_27(oct[3]) as u64;
        let y4 = compress_27(oct[4]) as u64;
        let y5 = compress_27(oct[5]) as u64;
        let y6 = compress_27(oct[6]) as u64;
        let y7 = compress_27(oct[7]) as u64;

        let w0 = y0 | (y1 << 27) | (y2 << 54);
        let w1 = (y2 >> 10) | (y3 << 17) | (y4 << 44);
        let w2 = (y4 >> 20) | (y5 << 7) | (y6 << 34) | (y7 << 61);
        let t3 = (y7 >> 3) as u32;

        dst27[0..8].copy_from_slice(&w0.to_le_bytes());
        dst27[8..16].copy_from_slice(&w1.to_le_bytes());
        dst27[16..24].copy_from_slice(&w2.to_le_bytes());
        dst27[24..27].copy_from_slice(&t3.to_le_bytes()[..3]);
    }
}

/// Unpacks `864` bytes of 27-bit modulus-switched coefficients and decompresses them to `[0, Q_MP12)`.
#[inline(always)]
pub(super) fn unpack_one_poly_decompressed_27(src_864: &[u8], dst: &mut [u32; MP12_N]) {
    for (src27, oct) in src_864.chunks_exact(27).zip(dst.chunks_exact_mut(8)) {
        let w0 = u64::from_le_bytes(src27[0..8].try_into().unwrap());
        let w1 = u64::from_le_bytes(src27[8..16].try_into().unwrap());
        let w2 = u64::from_le_bytes(src27[16..24].try_into().unwrap());
        let t3 = (src27[24] as u64) | ((src27[25] as u64) << 8) | ((src27[26] as u64) << 16);

        oct[0] = decompress_27((w0 & 0x07FF_FFFF) as u32);
        oct[1] = decompress_27(((w0 >> 27) & 0x07FF_FFFF) as u32);
        oct[2] = decompress_27((((w0 >> 54) | (w1 << 10)) & 0x07FF_FFFF) as u32);
        oct[3] = decompress_27(((w1 >> 17) & 0x07FF_FFFF) as u32);
        oct[4] = decompress_27((((w1 >> 44) | (w2 << 20)) & 0x07FF_FFFF) as u32);
        oct[5] = decompress_27(((w2 >> 7) & 0x07FF_FFFF) as u32);
        oct[6] = decompress_27(((w2 >> 34) & 0x07FF_FFFF) as u32);
        oct[7] = decompress_27((((w2 >> 61) | (t3 << 3)) & 0x07FF_FFFF) as u32);
    }
}

/// Constant-time bit-exact comparison of compressed `coeffs` against `src_864` (checks all 216 bits per block).
#[cfg(test)]
pub(super) fn diff_one_poly_compressed_27_against_packed(
    coeffs: &[u32; MP12_N],
    src_864: &[u8],
) -> u64 {
    let mut diff = 0u64;
    for (oct, src27) in coeffs.chunks_exact(8).zip(src_864.chunks_exact(27)) {
        let raw_w0 = u64::from_le_bytes(src27[0..8].try_into().unwrap());
        let raw_w1 = u64::from_le_bytes(src27[8..16].try_into().unwrap());
        let raw_w2 = u64::from_le_bytes(src27[16..24].try_into().unwrap());
        let raw_t3 = (src27[24] as u64) | ((src27[25] as u64) << 8) | ((src27[26] as u64) << 16);

        let y0 = compress_27(oct[0]) as u64;
        let y1 = compress_27(oct[1]) as u64;
        let y2 = compress_27(oct[2]) as u64;
        let y3 = compress_27(oct[3]) as u64;
        let y4 = compress_27(oct[4]) as u64;
        let y5 = compress_27(oct[5]) as u64;
        let y6 = compress_27(oct[6]) as u64;
        let y7 = compress_27(oct[7]) as u64;

        let exp_w0 = y0 | (y1 << 27) | (y2 << 54);
        let exp_w1 = (y2 >> 10) | (y3 << 17) | (y4 << 44);
        let exp_w2 = (y4 >> 20) | (y5 << 7) | (y6 << 34) | (y7 << 61);
        let exp_t3 = y7 >> 3;

        diff |= (raw_w0 ^ exp_w0) | (raw_w1 ^ exp_w1) | (raw_w2 ^ exp_w2) | (raw_t3 ^ exp_t3);
    }
    diff
}

/// Packs a slice of `PolyMp12` via 28-bit modulus-switching (`896 B`/poly, `2` coeffs -> `7` bytes).
pub fn pack_poly_slice_compressed_28(polys: &[PolyMp12]) -> Vec<u8> {
    let mut out = Vec::with_capacity(polys.len() * TKD_SHARE_U_28_POLY_BYTES);
    for p in polys {
        for pair in p.0.chunks_exact(2) {
            let y0 = compress_28(pair[0]) as u64;
            let y1 = compress_28(pair[1]) as u64;
            let w = y0 | (y1 << 28);
            out.extend_from_slice(&w.to_le_bytes()[..7]);
        }
    }
    out
}

/// Unpacks 28-bit modulus-switched polynomials (`896 B`/poly) into `PolyMp12`.
pub fn unpack_poly_vec_decompressed_28(
    bytes: &[u8],
    expected_polys: usize,
) -> Result<Vec<PolyMp12>, String> {
    let expected_bytes = expected_polys
        .checked_mul(TKD_SHARE_U_28_POLY_BYTES)
        .ok_or("INVALID_MP12_PACKED_U28_LEN")?;
    if bytes.len() != expected_bytes {
        return Err(format!(
            "INVALID_MP12_PACKED_U28_LEN: expected {expected_bytes} B ({expected_polys} polys), got {} B",
            bytes.len()
        ));
    }
    let mut out = Vec::with_capacity(expected_polys);
    for poly_bytes in bytes.chunks_exact(TKD_SHARE_U_28_POLY_BYTES) {
        let mut coeffs = [0u32; MP12_N];
        for (src7, dst2) in poly_bytes.chunks_exact(7).zip(coeffs.chunks_exact_mut(2)) {
            let mut buf = [0u8; 8];
            buf[..7].copy_from_slice(src7);
            let w = u64::from_le_bytes(buf);
            dst2[0] = decompress_28((w & 0x0FFF_FFFF) as u32);
            dst2[1] = decompress_28(((w >> 28) & 0x0FFF_FFFF) as u32);
        }
        out.push(PolyMp12(coeffs));
    }
    Ok(out)
}

/// Packs a slice of `PolyMp12` via 23-bit modulus-switching (`736 B`/poly, `8` coeffs -> `23` bytes).
pub fn pack_poly_slice_compressed_23(polys: &[PolyMp12]) -> Vec<u8> {
    let mut out = Vec::with_capacity(polys.len() * TKD_SHARE_V_23_POLY_BYTES);
    for p in polys {
        for oct in p.0.chunks_exact(8) {
            let y0 = compress_23(oct[0]) as u64;
            let y1 = compress_23(oct[1]) as u64;
            let y2 = compress_23(oct[2]) as u64;
            let y3 = compress_23(oct[3]) as u64;
            let y4 = compress_23(oct[4]) as u64;
            let y5 = compress_23(oct[5]) as u64;
            let y6 = compress_23(oct[6]) as u64;
            let y7 = compress_23(oct[7]) as u64;

            let w0 = y0 | (y1 << 23) | (y2 << 46);
            let w1 = (y2 >> 18) | (y3 << 5) | (y4 << 28) | (y5 << 51);
            let w2 = (y5 >> 13) | (y6 << 10) | (y7 << 33);

            out.extend_from_slice(&w0.to_le_bytes());
            out.extend_from_slice(&w1.to_le_bytes());
            out.extend_from_slice(&w2.to_le_bytes()[..7]);
        }
    }
    out
}

/// Unpacks 23-bit modulus-switched polynomials (`736 B`/poly) into `PolyMp12`.
pub fn unpack_poly_vec_decompressed_23(
    bytes: &[u8],
    expected_polys: usize,
) -> Result<Vec<PolyMp12>, String> {
    let expected_bytes = expected_polys
        .checked_mul(TKD_SHARE_V_23_POLY_BYTES)
        .ok_or("INVALID_MP12_PACKED_V23_LEN")?;
    if bytes.len() != expected_bytes {
        return Err(format!(
            "INVALID_MP12_PACKED_V23_LEN: expected {expected_bytes} B ({expected_polys} polys), got {} B",
            bytes.len()
        ));
    }
    let mut out = Vec::with_capacity(expected_polys);
    for poly_bytes in bytes.chunks_exact(TKD_SHARE_V_23_POLY_BYTES) {
        let mut coeffs = [0u32; MP12_N];
        for (src23, oct) in poly_bytes.chunks_exact(23).zip(coeffs.chunks_exact_mut(8)) {
            let w0 = u64::from_le_bytes(src23[0..8].try_into().unwrap());
            let w1 = u64::from_le_bytes(src23[8..16].try_into().unwrap());
            let mut b2 = [0u8; 8];
            b2[..7].copy_from_slice(&src23[16..23]);
            let w2 = u64::from_le_bytes(b2);

            oct[0] = decompress_23((w0 & 0x007F_FFFF) as u32);
            oct[1] = decompress_23(((w0 >> 23) & 0x007F_FFFF) as u32);
            oct[2] = decompress_23((((w0 >> 46) | (w1 << 18)) & 0x007F_FFFF) as u32);
            oct[3] = decompress_23(((w1 >> 5) & 0x007F_FFFF) as u32);
            oct[4] = decompress_23(((w1 >> 28) & 0x007F_FFFF) as u32);
            oct[5] = decompress_23((((w1 >> 51) | (w2 << 13)) & 0x007F_FFFF) as u32);
            oct[6] = decompress_23(((w2 >> 10) & 0x007F_FFFF) as u32);
            oct[7] = decompress_23(((w2 >> 33) & 0x007F_FFFF) as u32);
        }
        out.push(PolyMp12(coeffs));
    }
    Ok(out)
}

// ============================================================================
// Thread-Safe Cached Public Matrix Expansion (`A_0`, `A_bind`, `A_pad`, `B_ntt`)
// ============================================================================
