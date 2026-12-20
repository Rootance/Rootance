use super::*;

// ============================================================================
// Constant-Time Hardware `GF(2^128)`, Bit-Sliced `GF(2^8) ⊂ GF(2^128)` & `F_Q`
// ============================================================================

const GF2_128_POLY_LOW: u128 = 0x87;

#[inline]
const fn gf2_128_reduce256(lo: u128, hi: u128) -> u128 {
    let r_lo = hi ^ (hi << 1) ^ (hi << 2) ^ (hi << 7);
    let r_hi = (hi >> 127) ^ (hi >> 126) ^ (hi >> 121);
    let r_hi_red = r_hi ^ (r_hi << 1) ^ (r_hi << 2) ^ (r_hi << 7);
    lo ^ r_lo ^ r_hi_red
}

#[inline]
pub const fn gf2_128_mul_ct_soft(mut x: u128, mut y: u128) -> u128 {
    let mut z = 0u128;
    let mut i = 0;
    while i < 128 {
        let mask_y = 0u128.wrapping_sub(y & 1);
        z ^= x & mask_y;
        let msb_x = 0u128.wrapping_sub(x >> 127);
        x = (x << 1) ^ (GF2_128_POLY_LOW & msb_x);
        y >>= 1;
        i += 1;
    }
    z
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,aes")]
#[inline]
unsafe fn gf2_128_mul_pmull(a: u128, b: u128) -> u128 {
    use core::arch::aarch64::vmull_p64;
    let a0 = a as u64;
    let a1 = (a >> 64) as u64;
    let b0 = b as u64;
    let b1 = (b >> 64) as u64;
    let p0: u128 = core::mem::transmute(vmull_p64(a0, b0));
    let p2: u128 = core::mem::transmute(vmull_p64(a1, b1));
    let pm: u128 = core::mem::transmute(vmull_p64(a0 ^ a1, b0 ^ b1));
    let p1 = pm ^ p0 ^ p2;
    gf2_128_reduce256(p0 ^ (p1 << 64), p2 ^ (p1 >> 64))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "pclmulqdq")]
#[inline]
unsafe fn gf2_128_mul_pclmul(a: u128, b: u128) -> u128 {
    use core::arch::x86_64::{__m128i, _mm_clmulepi64_si128, _mm_set_epi64x, _mm_xor_si128};
    let a0 = a as i64;
    let a1 = (a >> 64) as i64;
    let b0 = b as i64;
    let b1 = (b >> 64) as i64;
    let va = _mm_set_epi64x(a1, a0);
    let vb = _mm_set_epi64x(b1, b0);
    let p0: u128 = core::mem::transmute(_mm_clmulepi64_si128::<0x00>(va, vb));
    let p2: u128 = core::mem::transmute(_mm_clmulepi64_si128::<0x11>(va, vb));
    let pm = _mm_clmulepi64_si128::<0x00>(_mm_set_epi64x(0, a0 ^ a1), _mm_set_epi64x(0, b0 ^ b1));
    let p1: u128 = core::mem::transmute(_mm_xor_si128(
        pm,
        _mm_xor_si128(
            core::mem::transmute::<u128, __m128i>(p0),
            core::mem::transmute::<u128, __m128i>(p2),
        ),
    ));
    gf2_128_reduce256(p0 ^ (p1 << 64), p2 ^ (p1 >> 64))
}

#[inline]
pub fn gf2_128_mul(a: u128, b: u128) -> u128 {
    #[cfg(all(target_arch = "aarch64", target_feature = "aes"))]
    {
        unsafe { gf2_128_mul_pmull(a, b) }
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "aes")))]
    {
        if std::arch::is_aarch64_feature_detected!("aes") {
            unsafe { gf2_128_mul_pmull(a, b) }
        } else {
            gf2_128_mul_ct_soft(a, b)
        }
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "pclmulqdq"))]
    {
        unsafe { gf2_128_mul_pclmul(a, b) }
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "pclmulqdq")))]
    {
        if std::arch::is_x86_feature_detected!("pclmulqdq") {
            unsafe { gf2_128_mul_pclmul(a, b) }
        } else {
            gf2_128_mul_ct_soft(a, b)
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        gf2_128_mul_ct_soft(a, b)
    }
}

#[inline]
pub fn gf2_128_pow(mut base: u128, mut exp: u128) -> u128 {
    let mut acc = 1u128;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = gf2_128_mul(acc, base);
        }
        base = gf2_128_mul(base, base);
        exp >>= 1;
    }
    acc
}

#[inline]
pub fn gf2_128_inv(x: u128) -> u128 {
    assert_ne!(x, 0, "gf2_128_inv(0)");
    #[inline]
    fn sq_n(mut v: u128, n: usize) -> u128 {
        for _ in 0..n {
            v = gf2_128_mul(v, v);
        }
        v
    }
    let x1 = x;
    let x2 = gf2_128_mul(sq_n(x1, 1), x1);
    let x4 = gf2_128_mul(sq_n(x2, 2), x2);
    let x8 = gf2_128_mul(sq_n(x4, 4), x4);
    let x16 = gf2_128_mul(sq_n(x8, 8), x8);
    let x32 = gf2_128_mul(sq_n(x16, 16), x16);
    let x64 = gf2_128_mul(sq_n(x32, 32), x32);
    let x126 = gf2_128_mul(
        sq_n(x64, 62),
        gf2_128_mul(
            sq_n(x32, 30),
            gf2_128_mul(
                sq_n(x16, 14),
                gf2_128_mul(sq_n(x8, 6), gf2_128_mul(sq_n(x4, 2), x2)),
            ),
        ),
    );
    let x127 = gf2_128_mul(sq_n(x126, 1), x1);
    sq_n(x127, 1)
}

/// Constant-time scalar multiplication in `GF(2^8) = F_2[Y]/(Y^8 + Y^4 + Y^3 + Y + 1)` (`0x11B`).
#[inline]
pub const fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        let mask_b = 0u8.wrapping_sub(b & 1);
        p ^= a & mask_b;
        let hi = 0u8.wrapping_sub((a >> 7) & 1);
        a = (a << 1) ^ (0x1Bu8 & hi);
        b >>= 1;
        i += 1;
    }
    p
}

#[inline]
pub const fn gf256_inv(a: u8) -> u8 {
    assert!(a != 0, "gf256_inv(0)");
    let a2 = gf256_mul(a, a);
    let a3 = gf256_mul(a2, a);
    let a6 = gf256_mul(a3, a3);
    let a12 = gf256_mul(a6, a6);
    let a15 = gf256_mul(a12, a3);
    let a30 = gf256_mul(a15, a15);
    let a60 = gf256_mul(a30, a30);
    let a120 = gf256_mul(a60, a60);
    let a127 = gf256_mul(a120, gf256_mul(a6, a));
    gf256_mul(a127, a127)
}

/// 128-way bit-sliced multiplication in `GF(2^8) = F_2[Y]/(Y^8 + Y^4 + Y^3 + Y + 1)` (`100%` constant-time).
#[inline]
pub fn gf256_mul_bitsliced(a: &[u128; 8], b: &[u128; 8]) -> [u128; 8] {
    let mut c = [0u128; 15];
    for i in 0..8 {
        let ai = a[i];
        for j in 0..8 {
            c[i + j] ^= ai & b[j];
        }
    }
    for k in (8..15).rev() {
        let top = c[k];
        c[k - 8] ^= top;
        c[k - 7] ^= top;
        c[k - 5] ^= top;
        c[k - 4] ^= top;
    }
    [c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]
}

const fn build_gf256_scale_masks() -> [[(u8, u8); 8]; 256] {
    let mut table = [[(0u8, 0u8); 8]; 256];
    let mut s = 0usize;
    while s < 256 {
        let mut prods = [0u8; 8];
        let mut k = 0usize;
        while k < 8 {
            prods[k] = gf256_mul(s as u8, 1u8 << k);
            k += 1;
        }
        let mut j = 0usize;
        while j < 8 {
            let mut row = 0u8;
            let mut c = 0usize;
            while c < 8 {
                if ((prods[c] >> j) & 1) != 0 {
                    row |= 1u8 << c;
                }
                c += 1;
            }
            table[s][j] = (row & 0x0F, row >> 4);
            j += 1;
        }
        s += 1;
    }
    table
}

/// Compile-time bit-matrix masks for constant-time public-scalar multiplication in `GF(2^8)`.
static GF256_SCALE_MASKS: [[(u8, u8); 8]; 256] = build_gf256_scale_masks();

#[inline(always)]
pub(super) fn gf256_nibble_sums(p0: u128, p1: u128, p2: u128, p3: u128) -> [u128; 16] {
    let p01 = p0 ^ p1;
    let p23 = p2 ^ p3;
    [
        0,
        p0,
        p1,
        p01,
        p2,
        p0 ^ p2,
        p1 ^ p2,
        p01 ^ p2,
        p3,
        p0 ^ p3,
        p1 ^ p3,
        p01 ^ p3,
        p23,
        p0 ^ p23,
        p1 ^ p23,
        p01 ^ p23,
    ]
}

/// 128-way bit-sliced multiplication by a public scalar `s in GF(2^8)` via 2-nibble CSE (`30` XORs, `0` ANDs).
#[inline]
pub fn gf256_scale_bitsliced(a: &[u128; 8], s: u8) -> [u128; 8] {
    if s == 0 {
        return [0u128; 8];
    }
    if s == 1 {
        return *a;
    }
    let masks = &GF256_SCALE_MASKS[s as usize];
    let lo = gf256_nibble_sums(a[0], a[1], a[2], a[3]);
    let hi = gf256_nibble_sums(a[4], a[5], a[6], a[7]);
    core::array::from_fn(|j| lo[masks[j].0 as usize] ^ hi[masks[j].1 as usize])
}

#[inline]
pub fn gf256_xor_in_place(dst: &mut [u128; 8], src: &[u128; 8]) {
    for j in 0..8 {
        dst[j] ^= src[j];
    }
}

/// Constant-time scalar multiplication in `GF(2^4) = F_2[Y]/(Y^4 + Y + 1)` (`0x13`).
#[inline]
pub const fn gf16_mul(mut a: u8, mut b: u8) -> u8 {
    a &= 0x0F;
    b &= 0x0F;
    let mut p = 0u8;
    let mut i = 0;
    while i < 4 {
        let mask_b = 0u8.wrapping_sub(b & 1) & 0x0F;
        p ^= a & mask_b;
        let hi = 0u8.wrapping_sub((a >> 3) & 1);
        a = ((a << 1) & 0x0F) ^ (0x03u8 & hi);
        b >>= 1;
        i += 1;
    }
    p
}

#[inline]
pub const fn gf16_inv(a: u8) -> u8 {
    assert!((a & 0x0F) != 0, "gf16_inv(0)");
    let a2 = gf16_mul(a, a);
    let a4 = gf16_mul(a2, a2);
    let a8 = gf16_mul(a4, a4);
    gf16_mul(gf16_mul(a8, a4), a2)
}

#[inline]
pub(super) fn gf16_pow(mut base: u8, mut exp: usize) -> u8 {
    let mut acc = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = gf16_mul(acc, base);
        }
        base = gf16_mul(base, base);
        exp >>= 1;
    }
    acc
}

pub(super) fn gf16_lagrange_weights_at(xs: &[u8], eval_x: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(xs.len());
    for (i, &xi) in xs.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, &xj) in xs.iter().enumerate() {
            if i == j {
                continue;
            }
            num = gf16_mul(num, eval_x ^ xj);
            den = gf16_mul(den, xi ^ xj);
        }
        out.push(gf16_mul(num, gf16_inv(den)));
    }
    out
}

/// 128-way bit-sliced multiplication in `GF(2^4) = F_2[Y]/(Y^4 + Y + 1)` (`16` ANDs + `18` XORs).
#[inline]
pub fn gf16_mul_bitsliced(a: &[u128; 4], b: &[u128; 4]) -> [u128; 4] {
    let c0 = a[0] & b[0];
    let c1 = (a[0] & b[1]) ^ (a[1] & b[0]);
    let c2 = (a[0] & b[2]) ^ (a[1] & b[1]) ^ (a[2] & b[0]);
    let c3 = (a[0] & b[3]) ^ (a[1] & b[2]) ^ (a[2] & b[1]) ^ (a[3] & b[0]);
    let c4 = (a[1] & b[3]) ^ (a[2] & b[2]) ^ (a[3] & b[1]);
    let c5 = (a[2] & b[3]) ^ (a[3] & b[2]);
    let c6 = a[3] & b[3];
    [c0 ^ c4, c1 ^ c4 ^ c5, c2 ^ c5 ^ c6, c3 ^ c6]
}

#[inline(always)]
pub fn gf16_sq_bitsliced(a: &[u128; 4]) -> [u128; 4] {
    [a[0] ^ a[2], a[2], a[1] ^ a[3], a[3]]
}

const fn build_gf16_scale_masks() -> [[u8; 4]; 16] {
    let mut table = [[0u8; 4]; 16];
    let mut s = 0usize;
    while s < 16 {
        let mut prods = [0u8; 4];
        let mut k = 0usize;
        while k < 4 {
            prods[k] = gf16_mul(s as u8, 1u8 << k);
            k += 1;
        }
        let mut j = 0usize;
        while j < 4 {
            let mut row = 0u8;
            let mut c = 0usize;
            while c < 4 {
                if ((prods[c] >> j) & 1) != 0 {
                    row |= 1u8 << c;
                }
                c += 1;
            }
            table[s][j] = row;
            j += 1;
        }
        s += 1;
    }
    table
}

pub(super) static GF16_SCALE_MASKS: [[u8; 4]; 16] = build_gf16_scale_masks();

/// 128-way bit-sliced multiplication by a public scalar `s in GF(2^4)` (`11` XORs, `0` ANDs).
#[inline]
pub fn gf16_scale_bitsliced(a: &[u128; 4], s: u8) -> [u128; 4] {
    let s = s & 0x0F;
    if s == 0 {
        return [0u128; 4];
    }
    if s == 1 {
        return *a;
    }
    let m = &GF16_SCALE_MASKS[s as usize];
    let sums = gf256_nibble_sums(a[0], a[1], a[2], a[3]);
    [
        sums[m[0] as usize],
        sums[m[1] as usize],
        sums[m[2] as usize],
        sums[m[3] as usize],
    ]
}

#[inline]
pub fn gf16_xor_in_place(dst: &mut [u128; 4], src: &[u128; 4]) {
    for j in 0..4 {
        dst[j] ^= src[j];
    }
}

#[inline]
pub(super) fn gf16_scale_acc_slice(dst: &mut [[u128; 4]], src: &[[u128; 4]], s: u8) {
    debug_assert_eq!(dst.len(), src.len());
    let s = s & 0x0F;
    if s == 0 {
        return;
    }
    if s == 1 {
        for (d, a) in dst.iter_mut().zip(src.iter()) {
            gf16_xor_in_place(d, a);
        }
        return;
    }
    let m = &GF16_SCALE_MASKS[s as usize];
    let (m0, m1, m2, m3) = (m[0] as usize, m[1] as usize, m[2] as usize, m[3] as usize);
    for (d, a) in dst.iter_mut().zip(src.iter()) {
        let sums = gf256_nibble_sums(a[0], a[1], a[2], a[3]);
        d[0] ^= sums[m0];
        d[1] ^= sums[m1];
        d[2] ^= sums[m2];
        d[3] ^= sums[m3];
    }
}

pub(super) struct SubfieldAndBginTables {
    /// Basis `[1, gamma, gamma^2, ..., gamma^7] in GF(2^128)` for `GF(2^8)` (`0x11B`).
    pub(super) gamma_pows: [u128; 8],
    /// Basis `[1, omega, omega^2, omega^3] in GF(2^128)` for `GF(2^4)` (`omega^4 + omega + 1 = 0`).
    pub(super) gamma16_pows: [u128; 4],
    /// 16-entry homomorphism table `phi_u4[x] = \phi_{16}(x) in GF(2^128)` (`256 B`).
    pub(super) phi_u4: [u128; 16],
}

static SUBFIELD_AND_BGIN: OnceLock<SubfieldAndBginTables> = OnceLock::new();

pub(super) fn subfield_and_bgin() -> &'static SubfieldAndBginTables {
    SUBFIELD_AND_BGIN.get_or_init(|| {
        // 1. `GF(2^8)` embedding:
        let exp255 = u128::MAX / 255;
        let mut h255 = 1u128;
        for cand in 2u128..1024 {
            let p = gf2_128_pow(cand, exp255);
            if p != 1
                && gf2_128_pow(p, 15) != 1
                && gf2_128_pow(p, 51) != 1
                && gf2_128_pow(p, 85) != 1
            {
                h255 = p;
                break;
            }
        }
        assert_ne!(h255, 1, "failed to locate order-255 generator in GF(2^128)");
        let mut gamma = 0u128;
        for k in 1u128..255 {
            let g = gf2_128_pow(h255, k);
            let g2 = gf2_128_mul(g, g);
            let g3 = gf2_128_mul(g2, g);
            let g4 = gf2_128_mul(g2, g2);
            let g8 = gf2_128_mul(g4, g4);
            if (g8 ^ g4 ^ g3 ^ g ^ 1) == 0 {
                gamma = g;
                break;
            }
        }
        assert_ne!(gamma, 0, "failed to locate 0x11B root in GF(2^128)");
        let mut gamma_pows = [0u128; 8];
        let mut cur = 1u128;
        for slot in &mut gamma_pows {
            *slot = cur;
            cur = gf2_128_mul(cur, gamma);
        }

        // 2. `GF(2^4)` embedding (`omega^4 + omega + 1 = 0`):
        let exp15 = u128::MAX / 15;
        let mut h15 = 1u128;
        for cand in 2u128..1024 {
            let p = gf2_128_pow(cand, exp15);
            if p != 1 && gf2_128_pow(p, 3) != 1 && gf2_128_pow(p, 5) != 1 {
                h15 = p;
                break;
            }
        }
        assert_ne!(h15, 1, "failed to locate order-15 generator in GF(2^128)");
        let mut omega = 0u128;
        for k in 1u128..15 {
            let g = gf2_128_pow(h15, k);
            let g2 = gf2_128_mul(g, g);
            let g4 = gf2_128_mul(g2, g2);
            if (g4 ^ g ^ 1) == 0 {
                omega = g;
                break;
            }
        }
        assert_ne!(omega, 0, "failed to locate Y^4 + Y + 1 root in GF(2^128)");
        let mut gamma16_pows = [0u128; 4];
        let mut cur16 = 1u128;
        for slot in &mut gamma16_pows {
            *slot = cur16;
            cur16 = gf2_128_mul(cur16, omega);
        }

        let mut phi_u4 = [0u128; 16];
        for (b, slot) in phi_u4.iter_mut().enumerate() {
            let mut acc = 0u128;
            for j in 0..4 {
                if ((b >> j) & 1) != 0 {
                    acc ^= gamma16_pows[j];
                }
            }
            *slot = acc;
        }

        SubfieldAndBginTables {
            gamma_pows,
            gamma16_pows,
            phi_u4,
        }
    })
}

/// Constant-time field homomorphism `\phi: GF(2^8) -> GF(2^128)` (`0` table lookups).
#[inline]
pub fn phi_gf256_to_gf128(val: u8) -> u128 {
    let gp = &subfield_and_bgin().gamma_pows;
    let mut acc = 0u128;
    for j in 0..8 {
        let mask = 0u128.wrapping_sub(((val >> j) & 1) as u128);
        acc ^= mask & gp[j];
    }
    acc
}

/// Constant-time field homomorphism `\phi_{16}: GF(2^4) -> GF(2^128)` (`0` table lookups).
#[inline]
pub fn phi_gf16_to_gf128(val: u8) -> u128 {
    let gp = &subfield_and_bgin().gamma16_pows;
    let mut acc = 0u128;
    for j in 0..4 {
        let mask = 0u128.wrapping_sub(((val >> j) & 1) as u128);
        acc ^= mask & gp[j];
    }
    acc
}

/// L1D-resident `16 KiB` 32-bit quarter power table for evaluating `\sum_{l=0}^{127} b_l * base^l in GF(2^128)`.
pub(super) struct Gf128QuarterTable {
    pub(super) tbl: Box<[[u128; 256]; 4]>,
    pub(super) p32: u128,
    pub(super) p64: u128,
    pub(super) p96: u128,
}

pub(super) fn build_gf128_quarter_table(base: u128) -> Gf128QuarterTable {
    let mut pows = [0u128; 32];
    let mut cur = 1u128;
    for slot in &mut pows {
        *slot = cur;
        cur = gf2_128_mul(cur, base);
    }
    let p32 = cur;
    let p64 = gf2_128_mul(p32, p32);
    let p96 = gf2_128_mul(p64, p32);
    let mut tbl = Box::new([[0u128; 256]; 4]);
    for k in 0..4 {
        let p8 = &pows[8 * k..8 * k + 8];
        for byte in 1usize..256 {
            let lsb = byte.trailing_zeros() as usize;
            tbl[k][byte] = tbl[k][byte & (byte - 1)] ^ p8[lsb];
        }
    }
    Gf128QuarterTable {
        tbl,
        p32,
        p64,
        p96,
    }
}

#[inline(always)]
fn eval_u32_with_quarter_tbl(q: u32, tbl: &[[u128; 256]; 4]) -> u128 {
    let b = q.to_le_bytes();
    tbl[0][b[0] as usize]
        ^ tbl[1][b[1] as usize]
        ^ tbl[2][b[2] as usize]
        ^ tbl[3][b[3] as usize]
}

#[inline]
pub(super) fn eval_u128_with_quarter_table(bits: u128, qt: &Gf128QuarterTable) -> u128 {
    let q0 = bits as u32;
    let q1 = (bits >> 32) as u32;
    let q2 = (bits >> 64) as u32;
    let q3 = (bits >> 96) as u32;
    let mut acc = if q0 != 0 {
        eval_u32_with_quarter_tbl(q0, &qt.tbl)
    } else {
        0
    };
    if q1 != 0 {
        acc ^= gf2_128_mul(qt.p32, eval_u32_with_quarter_tbl(q1, &qt.tbl));
    }
    if q2 != 0 {
        acc ^= gf2_128_mul(qt.p64, eval_u32_with_quarter_tbl(q2, &qt.tbl));
    }
    if q3 != 0 {
        acc ^= gf2_128_mul(qt.p96, eval_u32_with_quarter_tbl(q3, &qt.tbl));
    }
    acc
}

/// Unpacks all 128 `GF(2^8)` lanes of `planes` (masked by `valid_mask`) into `[u8; 128]` using
/// 3-butterfly SWAR `8x8` bit-matrix transpose (`9` bitwise ops + `1` `u64` store per 8 lanes).
#[inline]
pub(super) fn unpack_bitsliced_word_to_bytes(
    planes: &[u128; 8],
    valid_mask: u128,
    dst: &mut [u8; 128],
) {
    let lo_p: [u64; 8] = core::array::from_fn(|j| (planes[j] & valid_mask) as u64);
    let hi_p: [u64; 8] = core::array::from_fn(|j| ((planes[j] & valid_mask) >> 64) as u64);

    for half in 0..2usize {
        let src = if half == 0 { &lo_p } else { &hi_p };
        let base_lane = half * 64;
        for g in 0..8usize {
            let sh = 8 * g;
            let mut x = ((src[0] >> sh) & 0xFF)
                | (((src[1] >> sh) & 0xFF) << 8)
                | (((src[2] >> sh) & 0xFF) << 16)
                | (((src[3] >> sh) & 0xFF) << 24)
                | (((src[4] >> sh) & 0xFF) << 32)
                | (((src[5] >> sh) & 0xFF) << 40)
                | (((src[6] >> sh) & 0xFF) << 48)
                | (((src[7] >> sh) & 0xFF) << 56);
            if x == 0 {
                dst[base_lane + sh..base_lane + sh + 8].fill(0);
            } else {
                let t0 = (x ^ (x >> 7)) & 0x00AA_00AA_00AA_00AA;
                x ^= t0 ^ (t0 << 7);
                let t1 = (x ^ (x >> 14)) & 0x0000_CCCC_0000_CCCC;
                x ^= t1 ^ (t1 << 14);
                let t2 = (x ^ (x >> 28)) & 0x0000_0000_F0F0_F0F0;
                x ^= t2 ^ (t2 << 28);
                dst[base_lane + sh..base_lane + sh + 8].copy_from_slice(&x.to_le_bytes());
            }
        }
    }
}

const fn gf16_pow_const(mut base: u8, mut exp: usize) -> u8 {
    let mut acc = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = gf16_mul(acc, base);
        }
        base = gf16_mul(base, base);
        exp >>= 1;
    }
    acc
}

const fn build_gf16_interp_coeffs() -> [[u8; 16]; 15] {
    let mut tbl = [[0u8; 16]; 15];
    let mut d = 1usize;
    while d < 15 {
        let mut u = 1usize;
        while u < 16 {
            tbl[d][u] = gf16_pow_const(u as u8, 15 - d);
            u += 1;
        }
        d += 1;
    }
    tbl
}

static GF16_INTERP_COEFFS: [[u8; 16]; 15] = build_gf16_interp_coeffs();

/// Interpolates `16` 128-lane bit-sliced `GF(2^4)` values at `\zeta_u = u` (`u = 0..16`) into the
/// exact degree-`<= 15` polynomial `P(T) = \sum_{d=0}^{15} A_d T^d in (GF(2^4)^128)[T]` (`0` ANDs).
#[inline]
pub(super) fn interp_gf16_16(
    vals: &[[u128; SHAMIR_SUBFIELD_PLANES]; 16],
) -> [[u128; SHAMIR_SUBFIELD_PLANES]; 16] {
    interp_gf16_16_from(vals, 1)
}

#[inline]
pub(super) fn interp_gf16_16_upper8(
    vals: &[[u128; SHAMIR_SUBFIELD_PLANES]; 16],
) -> [[u128; SHAMIR_SUBFIELD_PLANES]; 16] {
    interp_gf16_16_from(vals, 8)
}

#[inline]
fn interp_gf16_16_from(
    vals: &[[u128; SHAMIR_SUBFIELD_PLANES]; 16],
    d_start: usize,
) -> [[u128; SHAMIR_SUBFIELD_PLANES]; 16] {
    let mut out = [[0u128; SHAMIR_SUBFIELD_PLANES]; 16];
    out[0] = vals[0];
    out[15] = vals[0];
    for u in 1..16usize {
        let vu = &vals[u];
        if (vu[0] | vu[1] | vu[2] | vu[3]) == 0 {
            continue;
        }
        gf16_xor_in_place(&mut out[15], vu);
        let ns = gf256_nibble_sums(vu[0], vu[1], vu[2], vu[3]);
        for d in d_start..15usize {
            let s = GF16_INTERP_COEFFS[d][u] as usize;
            let m = &GF16_SCALE_MASKS[s];
            out[d][0] ^= ns[m[0] as usize];
            out[d][1] ^= ns[m[1] as usize];
            out[d][2] ^= ns[m[2] as usize];
            out[d][3] ^= ns[m[3] as usize];
        }
    }
    out
}

#[inline]
fn karatsuba_gf16_2(
    a: &[[u128; SHAMIR_SUBFIELD_PLANES]; 2],
    b: &[[u128; SHAMIR_SUBFIELD_PLANES]; 2],
) -> [[u128; SHAMIR_SUBFIELD_PLANES]; 3] {
    let z0 = gf16_mul_bitsliced(&a[0], &b[0]);
    let z2 = gf16_mul_bitsliced(&a[1], &b[1]);
    let asum: [u128; SHAMIR_SUBFIELD_PLANES] = core::array::from_fn(|j| a[0][j] ^ a[1][j]);
    let bsum: [u128; SHAMIR_SUBFIELD_PLANES] = core::array::from_fn(|j| b[0][j] ^ b[1][j]);
    let m = gf16_mul_bitsliced(&asum, &bsum);
    let z1: [u128; SHAMIR_SUBFIELD_PLANES] = core::array::from_fn(|j| m[j] ^ z0[j] ^ z2[j]);
    [z0, z1, z2]
}

#[inline]
fn karatsuba_gf16_4(
    a: &[[u128; SHAMIR_SUBFIELD_PLANES]; 4],
    b: &[[u128; SHAMIR_SUBFIELD_PLANES]; 4],
) -> [[u128; SHAMIR_SUBFIELD_PLANES]; 7] {
    let z0 = karatsuba_gf16_2(&[a[0], a[1]], &[b[0], b[1]]);
    let z2 = karatsuba_gf16_2(&[a[2], a[3]], &[b[2], b[3]]);
    let asum = [
        core::array::from_fn(|j| a[0][j] ^ a[2][j]),
        core::array::from_fn(|j| a[1][j] ^ a[3][j]),
    ];
    let bsum = [
        core::array::from_fn(|j| b[0][j] ^ b[2][j]),
        core::array::from_fn(|j| b[1][j] ^ b[3][j]),
    ];
    let z1 = karatsuba_gf16_2(&asum, &bsum);
    let mut out = [[0u128; SHAMIR_SUBFIELD_PLANES]; 7];
    for i in 0..3 {
        gf16_xor_in_place(&mut out[i], &z0[i]);
        gf16_xor_in_place(&mut out[4 + i], &z2[i]);
        for j in 0..SHAMIR_SUBFIELD_PLANES {
            out[2 + i][j] ^= z1[i][j] ^ z0[i][j] ^ z2[i][j];
        }
    }
    out
}

#[inline]
fn karatsuba_gf16_8(
    a: &[[u128; SHAMIR_SUBFIELD_PLANES]; 8],
    b: &[[u128; SHAMIR_SUBFIELD_PLANES]; 8],
) -> [[u128; SHAMIR_SUBFIELD_PLANES]; 15] {
    let a0: &[[u128; SHAMIR_SUBFIELD_PLANES]; 4] = a[0..4].try_into().unwrap();
    let a1: &[[u128; SHAMIR_SUBFIELD_PLANES]; 4] = a[4..8].try_into().unwrap();
    let b0: &[[u128; SHAMIR_SUBFIELD_PLANES]; 4] = b[0..4].try_into().unwrap();
    let b1: &[[u128; SHAMIR_SUBFIELD_PLANES]; 4] = b[4..8].try_into().unwrap();
    let asum: [[u128; SHAMIR_SUBFIELD_PLANES]; 4] =
        core::array::from_fn(|i| core::array::from_fn(|j| a0[i][j] ^ a1[i][j]));
    let bsum: [[u128; SHAMIR_SUBFIELD_PLANES]; 4] =
        core::array::from_fn(|i| core::array::from_fn(|j| b0[i][j] ^ b1[i][j]));
    let z0 = karatsuba_gf16_4(a0, b0);
    let z2 = karatsuba_gf16_4(a1, b1);
    let z1 = karatsuba_gf16_4(&asum, &bsum);
    let mut out = [[0u128; SHAMIR_SUBFIELD_PLANES]; 15];
    for i in 0..7 {
        gf16_xor_in_place(&mut out[i], &z0[i]);
        gf16_xor_in_place(&mut out[8 + i], &z2[i]);
        for j in 0..SHAMIR_SUBFIELD_PLANES {
            out[4 + i][j] ^= z1[i][j] ^ z0[i][j] ^ z2[i][j];
        }
    }
    out
}

/// 4-level binary Karatsuba over 128-way bit-sliced `GF(2^4)` (`81` `gf16_mul_bitsliced` calls for 16 words).
#[inline]
pub(super) fn karatsuba_gf16_16(
    a: &[[u128; SHAMIR_SUBFIELD_PLANES]; 16],
    b: &[[u128; SHAMIR_SUBFIELD_PLANES]; 16],
) -> [[u128; SHAMIR_SUBFIELD_PLANES]; 31] {
    let a0: &[[u128; SHAMIR_SUBFIELD_PLANES]; 8] = a[0..8].try_into().unwrap();
    let a1: &[[u128; SHAMIR_SUBFIELD_PLANES]; 8] = a[8..16].try_into().unwrap();
    let b0: &[[u128; SHAMIR_SUBFIELD_PLANES]; 8] = b[0..8].try_into().unwrap();
    let b1: &[[u128; SHAMIR_SUBFIELD_PLANES]; 8] = b[8..16].try_into().unwrap();
    let asum: [[u128; SHAMIR_SUBFIELD_PLANES]; 8] =
        core::array::from_fn(|i| core::array::from_fn(|j| a0[i][j] ^ a1[i][j]));
    let bsum: [[u128; SHAMIR_SUBFIELD_PLANES]; 8] =
        core::array::from_fn(|i| core::array::from_fn(|j| b0[i][j] ^ b1[i][j]));
    let z0 = karatsuba_gf16_8(a0, b0);
    let z2 = karatsuba_gf16_8(a1, b1);
    let z1 = karatsuba_gf16_8(&asum, &bsum);
    let mut out = [[0u128; SHAMIR_SUBFIELD_PLANES]; 31];
    for i in 0..15 {
        gf16_xor_in_place(&mut out[i], &z0[i]);
        gf16_xor_in_place(&mut out[16 + i], &z2[i]);
        for j in 0..SHAMIR_SUBFIELD_PLANES {
            out[8 + i][j] ^= z1[i][j] ^ z0[i][j] ^ z2[i][j];
        }
    }
    out
}

#[inline]
fn karatsuba_gf128_2(a: &[u128; 2], b: &[u128; 2]) -> [u128; 3] {
    let z0 = gf2_128_mul(a[0], b[0]);
    let z2 = gf2_128_mul(a[1], b[1]);
    let z1 = gf2_128_mul(a[0] ^ a[1], b[0] ^ b[1]) ^ z0 ^ z2;
    [z0, z1, z2]
}

#[inline]
fn karatsuba_gf128_4(a: &[u128; 4], b: &[u128; 4]) -> [u128; 7] {
    let z0 = karatsuba_gf128_2(&[a[0], a[1]], &[b[0], b[1]]);
    let z2 = karatsuba_gf128_2(&[a[2], a[3]], &[b[2], b[3]]);
    let z1 = karatsuba_gf128_2(&[a[0] ^ a[2], a[1] ^ a[3]], &[b[0] ^ b[2], b[1] ^ b[3]]);
    let mut out = [0u128; 7];
    for i in 0..3 {
        out[i] ^= z0[i];
        out[4 + i] ^= z2[i];
        out[2 + i] ^= z1[i] ^ z0[i] ^ z2[i];
    }
    out
}

#[inline]
pub(super) fn karatsuba_gf128_8(a: &[u128; 8], b: &[u128; 8]) -> [u128; 15] {
    let a0: [u128; 4] = a[0..4].try_into().unwrap();
    let a1: [u128; 4] = a[4..8].try_into().unwrap();
    let b0: [u128; 4] = b[0..4].try_into().unwrap();
    let b1: [u128; 4] = b[4..8].try_into().unwrap();
    let asum: [u128; 4] = core::array::from_fn(|i| a0[i] ^ a1[i]);
    let bsum: [u128; 4] = core::array::from_fn(|i| b0[i] ^ b1[i]);
    let z0 = karatsuba_gf128_4(&a0, &b0);
    let z2 = karatsuba_gf128_4(&a1, &b1);
    let z1 = karatsuba_gf128_4(&asum, &bsum);
    let mut out = [0u128; 15];
    for i in 0..7 {
        out[i] ^= z0[i];
        out[8 + i] ^= z2[i];
        out[4 + i] ^= z1[i] ^ z0[i] ^ z2[i];
    }
    out
}

/// 4-level binary Karatsuba polynomial multiplication (`deg <= 15 * deg <= 15 -> deg <= 30`,
/// `81` `gf2_128_mul`s vs `256` schoolbook / `511` Lagrange extrapolation).
#[inline]
fn karatsuba_gf128_16(a: &[u128; 16], b: &[u128; 16]) -> [u128; 31] {
    let a0: [u128; 8] = a[0..8].try_into().unwrap();
    let a1: [u128; 8] = a[8..16].try_into().unwrap();
    let b0: [u128; 8] = b[0..8].try_into().unwrap();
    let b1: [u128; 8] = b[8..16].try_into().unwrap();
    let asum: [u128; 8] = core::array::from_fn(|i| a0[i] ^ a1[i]);
    let bsum: [u128; 8] = core::array::from_fn(|i| b0[i] ^ b1[i]);
    let z0 = karatsuba_gf128_8(&a0, &b0);
    let z2 = karatsuba_gf128_8(&a1, &b1);
    let z1 = karatsuba_gf128_8(&asum, &bsum);
    let mut out = [0u128; 31];
    for i in 0..15 {
        out[i] ^= z0[i];
        out[16 + i] ^= z2[i];
        out[8 + i] ^= z1[i] ^ z0[i] ^ z2[i];
    }
    out
}

#[inline]
fn karatsuba_gf128_32(a: &[u128; 32], b: &[u128; 32]) -> [u128; 63] {
    let a0: [u128; 16] = a[0..16].try_into().unwrap();
    let a1: [u128; 16] = a[16..32].try_into().unwrap();
    let b0: [u128; 16] = b[0..16].try_into().unwrap();
    let b1: [u128; 16] = b[16..32].try_into().unwrap();
    let asum: [u128; 16] = core::array::from_fn(|i| a0[i] ^ a1[i]);
    let bsum: [u128; 16] = core::array::from_fn(|i| b0[i] ^ b1[i]);
    let z0 = karatsuba_gf128_16(&a0, &b0);
    let z2 = karatsuba_gf128_16(&a1, &b1);
    let z1 = karatsuba_gf128_16(&asum, &bsum);
    let mut out = [0u128; 63];
    for i in 0..31 {
        out[i] ^= z0[i];
        out[32 + i] ^= z2[i];
        out[16 + i] ^= z1[i] ^ z0[i] ^ z2[i];
    }
    out
}

#[inline]
pub(super) fn karatsuba_gf128_64(a: &[u128; 64], b: &[u128; 64]) -> [u128; 127] {
    let a0: [u128; 32] = a[0..32].try_into().unwrap();
    let a1: [u128; 32] = a[32..64].try_into().unwrap();
    let b0: [u128; 32] = b[0..32].try_into().unwrap();
    let b1: [u128; 32] = b[32..64].try_into().unwrap();
    let asum: [u128; 32] = core::array::from_fn(|i| a0[i] ^ a1[i]);
    let bsum: [u128; 32] = core::array::from_fn(|i| b0[i] ^ b1[i]);
    let z0 = karatsuba_gf128_32(&a0, &b0);
    let z2 = karatsuba_gf128_32(&a1, &b1);
    let z1 = karatsuba_gf128_32(&asum, &bsum);
    let mut out = [0u128; 127];
    for i in 0..63 {
        out[i] ^= z0[i];
        out[64 + i] ^= z2[i];
        out[32 + i] ^= z1[i] ^ z0[i] ^ z2[i];
    }
    out
}

#[inline(always)]
pub const fn barrett_mod_q_u64(x: u64) -> i32 {
    const Q_U64: u64 = Q as u64;
    const M56: u128 = (1u128 << 56) / (Q_U64 as u128);
    let q_est = ((x as u128 * M56) >> 56) as u64;
    let r = x - q_est * Q_U64;
    if r >= Q_U64 {
        (r - Q_U64) as i32
    } else {
        r as i32
    }
}

#[inline]
pub(super) fn pow_mod_q(mut base: u64, mut exp: usize) -> u64 {
    let mut acc = 1u64;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = barrett_mod_q_u64(acc * base) as u64;
        }
        base = barrett_mod_q_u64(base * base) as u64;
        exp >>= 1;
    }
    acc
}

fn fq_lagrange_weights_at(xs: &[NodeId], eval_x: u32) -> Result<Vec<i32>, String> {
    if xs.is_empty() {
        return Err("FQ_EMPTY_POINTS".into());
    }
    let ex = eval_x as i64;
    let mut out = Vec::with_capacity(xs.len());
    for (i, &xi_u32) in xs.iter().enumerate() {
        let xi = xi_u32 as i64;
        let mut num = 1i64;
        let mut den = 1i64;
        for (j, &xj_u32) in xs.iter().enumerate() {
            if i == j {
                continue;
            }
            if xi_u32 == xj_u32 {
                return Err(format!("FQ_DUPLICATE_POINT: {xi_u32}"));
            }
            let xj = xj_u32 as i64;
            num = mod_q(num * mod_q(ex - xj) as i64) as i64;
            den = mod_q(den * mod_q(xi - xj) as i64) as i64;
        }
        out.push(mod_q(num * (inv_mod_q(den as i32) as i64)));
    }
    Ok(out)
}

/// Shamir secret-sharing & Reed-Solomon verified opening context over `F_Q` (`Q = 8,380,417`).
#[derive(Clone, Debug)]
pub struct FqShamirContext {
    pub party_ids: Vec<NodeId>,
    pub degree: usize,
    rec_d_weights: Vec<i32>,
    rec_2d_weights: Option<Vec<i32>>,
    check_d_rows: Vec<(usize, Vec<i32>)>,
    check_2d_rows: Vec<(usize, Vec<i32>)>,
}

impl FqShamirContext {
    pub fn new(party_ids: &[NodeId], degree: usize) -> Result<Self, String> {
        if party_ids.len() <= degree {
            return Err("FQ_SHAMIR_TOO_FEW_PARTIES".into());
        }
        let rec_d_weights = fq_lagrange_weights_at(&party_ids[..=degree], 0)?;
        let mut check_d_rows = Vec::new();
        for k in (degree + 1)..party_ids.len() {
            check_d_rows.push((k, fq_lagrange_weights_at(&party_ids[..=degree], party_ids[k])?));
        }
        let deg2_need = 2 * degree + 1;
        let (rec_2d_weights, check_2d_rows) = if party_ids.len() >= deg2_need {
            let w = fq_lagrange_weights_at(&party_ids[..deg2_need], 0)?;
            let mut rows = Vec::new();
            for k in deg2_need..party_ids.len() {
                rows.push((k, fq_lagrange_weights_at(&party_ids[..deg2_need], party_ids[k])?));
            }
            (Some(w), rows)
        } else {
            (None, Vec::new())
        };
        Ok(Self {
            party_ids: party_ids.to_vec(),
            degree,
            rec_d_weights,
            rec_2d_weights,
            check_d_rows,
            check_2d_rows,
        })
    }

    pub fn share_vec<R: Rng>(&self, secrets: &[i32], deg: usize, rng: &mut R) -> Vec<Vec<i32>> {
        let m = self.party_ids.len();
        let len = secrets.len();
        let mut out = vec![vec![0i32; len]; m];
        if deg == 0 {
            for row in out.iter_mut() {
                row.copy_from_slice(secrets);
            }
            return out;
        }
        let mut coeffs = vec![vec![0i32; len]; deg];
        let mut fast_rng = PrssStream::from_seed(rng.random());
        for c in &mut coeffs {
            fast_rng.fill_mod_q(c);
        }
        for (p, &id) in self.party_ids.iter().enumerate() {
            let x = id as u64;
            let dst = &mut out[p];
            dst.copy_from_slice(&coeffs[deg - 1]);
            for k in (0..(deg - 1)).rev() {
                let ck = &coeffs[k];
                for i in 0..len {
                    dst[i] = barrett_mod_q_u64((dst[i] as u64) * x + (ck[i] as u64));
                }
            }
            for i in 0..len {
                dst[i] = barrett_mod_q_u64((dst[i] as u64) * x + (secrets[i] as u64));
            }
        }
        for c in &mut coeffs {
            c.zeroize();
        }
        out
    }

    fn split_prss_basis_and_rest(&self, dealer_idx: usize, deg: usize) -> (Vec<usize>, Vec<usize>) {
        let m = self.party_ids.len();
        assert!(deg < m);
        let mut basis = Vec::with_capacity(deg);
        let mut rest = Vec::with_capacity(m - 1 - deg);
        for p in 0..m {
            if p == dealer_idx {
                continue;
            }
            if basis.len() < deg {
                basis.push(p);
            } else {
                rest.push(p);
            }
        }
        (basis, rest)
    }

    /// PRSS-compressed `F_Q` Shamir dealing: sends a 32-byte seed to `deg` basis peers (`0` data
    /// bytes when `deg == m - 1`), single-Barrett Lagrange-evaluates `dealer_idx` + non-basis
    /// peers, and appends outbound slices directly to `out_pkts`.
    pub fn deal_prss_encode<R: Rng>(
        &self,
        dealer_idx: usize,
        secrets: &[i32],
        deg: usize,
        rng: &mut R,
        out_pkts: &mut [Vec<u8>],
    ) -> Result<Vec<i32>, String> {
        let m = self.party_ids.len();
        let len = secrets.len();
        if len == 0 {
            return Ok(Vec::new());
        }
        if deg == 0 {
            for (p, pkt) in out_pkts.iter_mut().enumerate() {
                if p != dealer_idx {
                    pkt.reserve(3 * len);
                    for &v in secrets {
                        pkt.extend_from_slice(&(mod_q(v as i64) as u32).to_le_bytes()[..3]);
                    }
                }
            }
            return Ok(secrets.to_vec());
        }
        if deg >= m {
            return Err("FQ_PRSS_DEGREE_EXCEEDS_ROSTER".into());
        }
        let (basis, rest) = self.split_prss_basis_and_rest(dealer_idx, deg);
        let mut xs = Vec::with_capacity(deg + 1);
        xs.push(0);
        let mut basis_evals: Vec<Vec<i32>> = Vec::with_capacity(deg);
        for &bp in &basis {
            xs.push(self.party_ids[bp]);
            let seed: [u8; 32] = rng.random();
            out_pkts[bp].extend_from_slice(&seed);
            let mut ev = vec![0i32; len];
            PrssStream::from_seed(seed).fill_mod_q(&mut ev);
            basis_evals.push(ev);
        }

        let w_self = fq_lagrange_weights_at(&xs, self.party_ids[dealer_idx])?;
        let w0_s = w_self[0] as u64;
        let mut my_share = vec![0i32; len];
        for i in 0..len {
            let mut acc = w0_s * (secrets[i] as u64);
            for b_idx in 0..deg {
                acc += (w_self[1 + b_idx] as u64) * (basis_evals[b_idx][i] as u64);
            }
            my_share[i] = barrett_mod_q_u64(acc);
        }

        for &tp in &rest {
            let w_tp = fq_lagrange_weights_at(&xs, self.party_ids[tp])?;
            let w0_t = w_tp[0] as u64;
            let pkt = &mut out_pkts[tp];
            pkt.reserve(3 * len);
            for i in 0..len {
                let mut acc = w0_t * (secrets[i] as u64);
                for b_idx in 0..deg {
                    acc += (w_tp[1 + b_idx] as u64) * (basis_evals[b_idx][i] as u64);
                }
                let v = barrett_mod_q_u64(acc) as u32;
                pkt.extend_from_slice(&v.to_le_bytes()[..3]);
            }
        }
        basis_evals.iter_mut().for_each(|v| v.zeroize());
        Ok(my_share)
    }

    pub fn deal_prss_decode(
        &self,
        dealer_idx: usize,
        my_idx: usize,
        len: usize,
        deg: usize,
        my_self_share: Option<Vec<i32>>,
        pkt: &[u8],
        off: &mut usize,
    ) -> Result<Vec<i32>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        if dealer_idx == my_idx {
            return my_self_share.ok_or_else(|| "MISSING_SELF_FQ_PRSS_SHARE".into());
        }
        if deg > 0 {
            let (basis, _) = self.split_prss_basis_and_rest(dealer_idx, deg);
            if basis.contains(&my_idx) {
                let end = *off + 32;
                if end > pkt.len() {
                    return Err("TRUNCATED_FQ_PRSS_SEED".into());
                }
                let seed: [u8; 32] = pkt[*off..end].try_into().unwrap();
                *off = end;
                let mut out = vec![0i32; len];
                PrssStream::from_seed(seed).fill_mod_q(&mut out);
                return Ok(out);
            }
        }
        let end = *off + 3 * len;
        if end > pkt.len() {
            return Err("TRUNCATED_U24_FQ_DEAL_SLICE".into());
        }
        let mut out = Vec::with_capacity(len);
        for chunk in pkt[*off..end].chunks_exact(3) {
            let v = (chunk[0] as i32) | ((chunk[1] as i32) << 8) | ((chunk[2] as i32) << 16);
            if v >= Q {
                return Err("NON_CANONICAL_U24_FQ_SHARE".into());
            }
            out.push(v);
        }
        *off = end;
        Ok(out)
    }

    pub fn open_degree_d(&self, shares: &[Vec<i32>]) -> Result<Vec<i32>, String> {
        let len = shares[0].len();
        let need = self.degree + 1;
        for (k, row) in &self.check_d_rows {
            let actual = &shares[*k];
            for i in 0..len {
                let mut acc = 0u64;
                for p in 0..need {
                    acc += (row[p] as u64) * (shares[p][i] as u64);
                }
                if barrett_mod_q_u64(acc) != actual[i] {
                    return Err(format!("FQ_RS_DEGREE_D_FAULT: party idx {k} wire {i}"));
                }
            }
        }
        let mut out = vec![0i32; len];
        for i in 0..len {
            let mut acc = 0u64;
            for p in 0..need {
                acc += (self.rec_d_weights[p] as u64) * (shares[p][i] as u64);
            }
            out[i] = barrett_mod_q_u64(acc);
        }
        Ok(out)
    }

    pub fn open_degree_2d(&self, shares: &[Vec<i32>]) -> Result<Vec<i32>, String> {
        let Some(rec_w) = &self.rec_2d_weights else {
            return Err("FQ_DEGREE_2D_REQUIRES_HONEST_MAJORITY".into());
        };
        let len = shares[0].len();
        let need = 2 * self.degree + 1;
        for (k, row) in &self.check_2d_rows {
            let actual = &shares[*k];
            for i in 0..len {
                let mut acc = 0u64;
                for p in 0..need {
                    acc += (row[p] as u64) * (shares[p][i] as u64);
                }
                if barrett_mod_q_u64(acc) != actual[i] {
                    return Err(format!("FQ_RS_DEGREE_2D_FAULT: party idx {k} wire {i}"));
                }
            }
        }
        let mut out = vec![0i32; len];
        for i in 0..len {
            let mut acc = 0u64;
            for p in 0..need {
                acc += (rec_w[p] as u64) * (shares[p][i] as u64);
            }
            out[i] = barrett_mod_q_u64(acc);
        }
        Ok(out)
    }
}

pub(super) fn gf128_lagrange_weights_at(xs: &[u128], eval_x: u128) -> Vec<u128> {
    let mut out = Vec::with_capacity(xs.len());
    for (i, &xi) in xs.iter().enumerate() {
        let mut num = 1u128;
        let mut den = 1u128;
        for (j, &xj) in xs.iter().enumerate() {
            if i == j {
                continue;
            }
            num = gf2_128_mul(num, eval_x ^ xj);
            den = gf2_128_mul(den, xi ^ xj);
        }
        out.push(gf2_128_mul(num, gf2_128_inv(den)));
    }
    out
}
