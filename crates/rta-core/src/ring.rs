//! Exact FIPS 204 `ML-DSA-65` (and shared `Q = 8,380,417` `R_q = Z_q[X]/(X^256 + 1)`) polynomial
//! ring, SIMD NTT, 64-bit lazy-reduction matrix-vector products, multi-state `SHAKE128` matrix
//! expansion, nibble-packed `[-s, +s, -s]` sliding-window challenge multipliers, bit-packing,
//! high/low bit decomposition, and constant-time / zeroize utility helpers (`RTA-CN-UPGRADE` §4.2).

use crate::keccak_simd::{Shake128x4, SHAKE128_RATE};
use rand::rngs::SysRng;
use rand::{SeedableRng, TryRng};
use rand_chacha::ChaCha20Rng;
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use zeroize::Zeroize;

pub const Q: i32 = 8_380_417;
pub const QINV_MONT: i32 = 58_728_449;
/// `2^64 mod Q = 2,365,951` for division-free conversion to 32-bit Montgomery domain.
pub const MONT_R2_MOD_Q: i32 = ((1u128 << 64) % (Q as u128)) as i32;
pub const ZETA: i32 = 1753;
pub const D: usize = 13;
pub const K: usize = 6;
pub const L: usize = 5;
pub const ETA: i32 = 4;
pub const TAU: usize = 49;
pub const BETA: i32 = 196; // TAU * ETA = 49 * 4
pub const GAMMA1: i32 = 1 << 19; // 524,288
pub const GAMMA2: i32 = (Q - 1) / 32; // 261,888
pub const OMEGA: usize = 55;

pub const PK_BYTES: usize = 1952;
pub const SIG_BYTES: usize = 3309;
pub const W1_BYTES: usize = 768; // 6 * 128 bytes (4 bits per coeff)
pub const CTILDE_BYTES: usize = 48;
/// Deterministic `SampleInBall` `SHAKE256` output byte ceiling (`BOUNDS.md#s4`):
/// both host verifiers and STARK/refinement models reject any challenge requiring more than 256 B.
pub const MAX_SAMPLE_IN_BALL_XOF_BYTES: usize = 256;

/// Reads 32 bytes directly from the OS kernel CSPRNG (`SysRng` / `getrandom`), bypassing
/// user-space `ThreadRng` buffers so fork / VM snapshot clones cannot reuse buffered entropy.
fn fill_os_entropy(dst: &mut [u8; 32]) {
    SysRng
        .try_fill_bytes(dst)
        .expect("OS CSPRNG (SysRng) failure");
}

/// Seeds a fresh `ChaCha20Rng` from the operating system CSPRNG (`getrandom`).
pub fn os_seeded_rng() -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    fill_os_entropy(&mut seed);
    let rng = ChaCha20Rng::from_seed(seed);
    seed.zeroize();
    rng
}

fn absorb_len_prefixed(h: &mut Shake256, bytes: &[u8]) {
    h.update(&(bytes.len() as u64).to_be_bytes());
    h.update(bytes);
}

/// Derives an independent, domain-separated 32-byte sub-seed from a long-term master seed:
/// `SHAKE256("RTA-GENESIS-SUBSEED-V1|" || len(label) || label || master)`.
pub fn derive_subseed(master: &[u8; 32], label: &str) -> [u8; 32] {
    let mut h = Shake256::default();
    h.update(b"RTA-GENESIS-SUBSEED-V1|");
    absorb_len_prefixed(&mut h, label.as_bytes());
    h.update(master);
    let mut out = [0u8; 32];
    h.finalize_xof().read(&mut out);
    out
}

/// Deterministic `ChaCha20Rng` seeded from [`derive_subseed`] (for key generation ONLY — never
/// use a deterministic stream for signing nonces; see [`hedged_rng`]).
pub fn subseed_rng(master: &[u8; 32], label: &str) -> ChaCha20Rng {
    let mut seed = derive_subseed(master, label);
    let rng = ChaCha20Rng::from_seed(seed);
    seed.zeroize();
    rng
}

static HEDGED_RNG_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Hedged nonce RNG for every signing / pre-signature ceremony:
/// `SHAKE256("RTA-HEDGED-NONCE-RNG-V1|" || label || secret || 32 B fresh OS entropy ||
/// process-wide counter || wall-clock nanos || pid)`.
pub fn hedged_rng(label: &str, secret: &[u8]) -> ChaCha20Rng {
    use std::sync::atomic::Ordering;
    use std::time::{SystemTime, UNIX_EPOCH};
    let mut os_entropy = [0u8; 32];
    fill_os_entropy(&mut os_entropy);
    let counter = HEDGED_RNG_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h = Shake256::default();
    h.update(b"RTA-HEDGED-NONCE-RNG-V1|");
    absorb_len_prefixed(&mut h, label.as_bytes());
    absorb_len_prefixed(&mut h, secret);
    h.update(&os_entropy);
    h.update(&counter.to_be_bytes());
    h.update(&nanos.to_be_bytes());
    h.update(&std::process::id().to_be_bytes());
    let mut seed = [0u8; 32];
    h.finalize_xof().read(&mut seed);
    os_entropy.zeroize();
    let rng = ChaCha20Rng::from_seed(seed);
    seed.zeroize();
    rng
}

/// Constant-time byte-slice equality comparison (delegating to `rta_ct::ct_eq_slice`).
#[inline]
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    rta_ct::ct_eq_slice(a, b)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Poly(pub [i32; 256]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NttPoly(pub [i32; 256]);

impl Zeroize for Poly {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Zeroize for NttPoly {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Default for Poly {
    fn default() -> Self {
        Self([0i32; 256])
    }
}

impl Default for NttPoly {
    fn default() -> Self {
        Self([0i32; 256])
    }
}

/// Exact division-free Barrett step reducing any `a` in `[-32 * Q, 32 * Q]` into `(-Q, Q)`
/// (`|r| <= 4,456,416 < Q = 8,380,417`).
#[inline(always)]
pub const fn barrett_reduce32(a: i32) -> i32 {
    let t = (a.wrapping_add(1 << 22)) >> 23;
    a.wrapping_sub(t.wrapping_mul(Q))
}

/// Exact division-free canonical reduction into `[0, Q - 1]` for any `a` in `[-32 * Q, 32 * Q]`.
#[inline(always)]
pub const fn canon_32q(a: i32) -> i32 {
    let r = barrett_reduce32(a);
    r.wrapping_add((r >> 31) & Q)
}

/// Exact branchless reduction into `[0, Q - 1]` for arbitrary `i64` inputs (uses constant-time
/// 2-stage Barrett reduction when `|a| <= (32 * Q)` and exact Solinas/Barrett reduction otherwise,
/// with zero hardware `%` division on the `i32`-bounded hot path).
#[inline]
pub const fn mod_q(a: i64) -> i32 {
    const BOUND_32Q: i64 = 32 * (Q as i64);
    if a >= -BOUND_32Q && a <= BOUND_32Q {
        canon_32q(a as i32)
    } else {
        let r = a % (Q as i64);
        let mask = r >> 63;
        (r + (mask & (Q as i64))) as i32
    }
}

/// Branchless centered reduction into `[-(Q - 1)/2, (Q - 1)/2]`.
#[inline]
pub const fn center_mod(a: i32) -> i32 {
    let r = if a >= 0 && a < Q {
        a
    } else {
        mod_q(a as i64)
    };
    let diff = (Q / 2) - r; // < 0 iff r > Q / 2
    let mask = diff >> 31; // -1 iff r > Q / 2 else 0
    r - (mask & Q)
}

#[inline(always)]
pub const fn mont_reduce(a: i64) -> i32 {
    let t = (a as i32).wrapping_mul(QINV_MONT);
    ((a - (t as i64).wrapping_mul(Q as i64)) >> 32) as i32
}

/// Division-free conversion `a -> a * 2^32 mod Q` in `[0, Q - 1]`.
#[inline(always)]
pub const fn to_mont_scalar(a: i32) -> i32 {
    let r = if a >= 0 && a < Q { a } else { mod_q(a as i64) };
    let m = mont_reduce((r as i64) * (MONT_R2_MOD_Q as i64));
    m.wrapping_add((m >> 31) & Q)
}

/// Signed Montgomery form `a * 2^32 mod Q` in `(-Q, Q)` (no extra canonicalize step needed before
/// another `mont_reduce`).
#[inline(always)]
pub const fn to_mont_signed(a: i32) -> i32 {
    mont_reduce((a as i64) * (MONT_R2_MOD_Q as i64))
}

const fn gen_zeta_table_mont() -> [i32; 256] {
    let mut result = [0i32; 256];
    let mut x = 1i64;
    let mut i = 0u32;
    while i < 256 {
        result[(i as u8).reverse_bits() as usize] = ((x << 32) % (Q as i64)) as i32;
        x = (x * ZETA as i64) % (Q as i64);
        i += 1;
    }
    result
}

pub static ZETA_TABLE_MONT: [i32; 256] = gen_zeta_table_mont();

// ============================================================================
// SIMD Forward & Inverse NTT Kernels (`aarch64` NEON & `x86_64` AVX2)
// ============================================================================

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn neon_mont_mul_scalar(
    v: core::arch::aarch64::int32x4_t,
    zeta: i32,
    vq: core::arch::aarch64::int32x4_t,
    vqinv: core::arch::aarch64::int32x4_t,
) -> core::arch::aarch64::int32x4_t {
    use core::arch::aarch64::*;
    let vz = vdupq_n_s32(zeta);
    let lo = vmull_s32(vget_low_s32(v), vget_low_s32(vz));
    let hi = vmull_high_s32(v, vz);
    let p_lo32 = vuzp1q_s32(vreinterpretq_s32_s64(lo), vreinterpretq_s32_s64(hi));
    let t = vmulq_s32(p_lo32, vqinv);
    let r_lo = vmlsl_s32(lo, vget_low_s32(t), vget_low_s32(vq));
    let r_hi = vmlsl_high_s32(hi, t, vq);
    vuzp2q_s32(vreinterpretq_s32_s64(r_lo), vreinterpretq_s32_s64(r_hi))
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn neon_canon_32q(
    a: core::arch::aarch64::int32x4_t,
    vq: core::arch::aarch64::int32x4_t,
    vhalf23: core::arch::aarch64::int32x4_t,
) -> core::arch::aarch64::int32x4_t {
    use core::arch::aarch64::*;
    let t = vshrq_n_s32::<23>(vaddq_s32(a, vhalf23));
    let r = vmlsq_s32(a, t, vq);
    vaddq_s32(r, vandq_s32(vshrq_n_s32::<31>(r), vq))
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
#[inline(always)]
unsafe fn avx2_mont_mul_vec(
    v: core::arch::x86_64::__m256i,
    vz: core::arch::x86_64::__m256i,
    vq: core::arch::x86_64::__m256i,
    vqinv: core::arch::x86_64::__m256i,
) -> core::arch::x86_64::__m256i {
    use core::arch::x86_64::*;
    let p_ev = _mm256_mul_epi32(v, vz);
    let p_od = _mm256_mul_epi32(_mm256_srli_epi64::<32>(v), _mm256_srli_epi64::<32>(vz));
    let t_ev = _mm256_mul_epi32(p_ev, vqinv);
    let t_od = _mm256_mul_epi32(p_od, vqinv);
    let d_ev = _mm256_sub_epi64(p_ev, _mm256_mul_epi32(t_ev, vq));
    let d_od = _mm256_sub_epi64(p_od, _mm256_mul_epi32(t_od, vq));
    _mm256_blend_epi32::<0xAA>(_mm256_srli_epi64::<32>(d_ev), d_od)
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
#[inline(always)]
unsafe fn avx2_canon_32q(
    a: core::arch::x86_64::__m256i,
    vq: core::arch::x86_64::__m256i,
    vhalf23: core::arch::x86_64::__m256i,
) -> core::arch::x86_64::__m256i {
    use core::arch::x86_64::*;
    let t = _mm256_srai_epi32::<23>(_mm256_add_epi32(a, vhalf23));
    let r = _mm256_sub_epi32(a, _mm256_mullo_epi32(t, vq));
    _mm256_add_epi32(r, _mm256_and_si256(_mm256_srai_epi32::<31>(r), vq))
}

#[inline]
pub fn ntt_scalar_ref(poly: &Poly) -> NttPoly {
    let mut a = poly.0;
    let mut m = 0usize;
    let mut len = 128usize;
    while len >= 1 {
        let mut start = 0usize;
        while start < 256 {
            m += 1;
            let zeta = ZETA_TABLE_MONT[m] as i64;
            for j in start..(start + len) {
                let t = mont_reduce(zeta * a[j + len] as i64);
                a[j + len] = a[j].wrapping_sub(t);
                a[j] = a[j].wrapping_add(t);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
    for c in &mut a {
        *c = mod_q(*c as i64);
    }
    NttPoly(a)
}

#[inline]
pub fn inv_ntt_scalar_ref(ntt: &NttPoly) -> Poly {
    const F_MONT: i64 = ((8_347_681_i128 << 32) % (Q as i128)) as i64;
    let mut a = ntt.0;
    let mut m = 256usize;
    let mut len = 1usize;
    while len < 256 {
        let mut start = 0usize;
        while start < 256 {
            m -= 1;
            let zeta = -(ZETA_TABLE_MONT[m] as i64);
            for j in start..(start + len) {
                let t = a[j];
                a[j] = mod_q(t as i64 + a[j + len] as i64);
                let diff = t as i64 - a[j + len] as i64;
                a[j + len] = mont_reduce(zeta * diff);
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for c in &mut a {
        *c = mod_q(mont_reduce(F_MONT * (*c as i64)) as i64);
    }
    Poly(a)
}

impl Poly {
    pub const ZERO: Self = Self([0i32; 256]);

    #[inline]
    pub fn add(&self, other: &Self) -> Self {
        let mut out = [0i32; 256];
        for i in 0..256 {
            out[i] = mod_q(self.0[i] as i64 + other.0[i] as i64);
        }
        Self(out)
    }

    #[inline]
    pub fn sub(&self, other: &Self) -> Self {
        let mut out = [0i32; 256];
        for i in 0..256 {
            out[i] = mod_q(self.0[i] as i64 - other.0[i] as i64);
        }
        Self(out)
    }

    #[inline]
    pub fn scale(&self, scalar: i32) -> Self {
        let s = mod_q(scalar as i64) as i64;
        let mut out = [0i32; 256];
        for i in 0..256 {
            out[i] = mod_q(self.0[i] as i64 * s);
        }
        Self(out)
    }

    #[inline]
    pub fn inf_norm(&self) -> i32 {
        let mut max_v = 0i32;
        for &c in &self.0 {
            let cc = center_mod(c);
            let sign = rta_ct::black_box_mask(cc >> 31);
            let abs_c = (cc ^ sign) - sign;
            let gt = rta_ct::black_box_mask((max_v - abs_c) >> 31); // -1 if abs_c > max_v
            max_v = rta_ct::ct_select_i32(gt, abs_c, max_v);
        }
        max_v
    }

    pub fn to_centered(&self) -> Self {
        let mut out = [0i32; 256];
        for i in 0..256 {
            out[i] = center_mod(self.0[i]);
        }
        Self(out)
    }

    /// FIPS 204 Algorithm 41: Forward NTT (SIMD NEON / AVX2 accelerated, 0 `%` divisions).
    pub fn ntt(&self) -> NttPoly {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            use core::arch::aarch64::*;
            let mut a = self.0;
            let vq = vdupq_n_s32(Q);
            let vqinv = vdupq_n_s32(QINV_MONT);
            let vhalf23 = vdupq_n_s32(1 << 22);
            // Normalize arbitrary caller inputs once into `(-Q, Q)` so 8 lazy layers stay `<= 9*Q < 32*Q`:
            for j in (0..256).step_by(4) {
                let x = vld1q_s32(a.as_ptr().add(j));
                let t = vshrq_n_s32::<23>(vaddq_s32(x, vhalf23));
                vst1q_s32(a.as_mut_ptr().add(j), vmlsq_s32(x, t, vq));
            }
            let mut m = 0usize;
            let mut len = 128usize;
            while len >= 4 {
                let mut start = 0usize;
                while start < 256 {
                    m += 1;
                    let zeta = ZETA_TABLE_MONT[m];
                    for j in (start..start + len).step_by(4) {
                        let u = vld1q_s32(a.as_ptr().add(j));
                        let v = vld1q_s32(a.as_ptr().add(j + len));
                        let t = neon_mont_mul_scalar(v, zeta, vq, vqinv);
                        vst1q_s32(a.as_mut_ptr().add(j), vaddq_s32(u, t));
                        vst1q_s32(a.as_mut_ptr().add(j + len), vsubq_s32(u, t));
                    }
                    start += 2 * len;
                }
                len >>= 1;
            }
            // Stages `len = 2` and `len = 1` + canonical `[0, Q)` output:
            for blk in 0..64 {
                m += 1;
                let zeta = ZETA_TABLE_MONT[m] as i64;
                let base = 4 * blk;
                let t0 = mont_reduce(zeta * a[base + 2] as i64);
                let t1 = mont_reduce(zeta * a[base + 3] as i64);
                a[base + 2] = a[base].wrapping_sub(t0);
                a[base + 3] = a[base + 1].wrapping_sub(t1);
                a[base] = a[base].wrapping_add(t0);
                a[base + 1] = a[base + 1].wrapping_add(t1);
            }
            for blk in 0..128 {
                m += 1;
                let zeta = ZETA_TABLE_MONT[m] as i64;
                let base = 2 * blk;
                let t = mont_reduce(zeta * a[base + 1] as i64);
                a[base + 1] = a[base].wrapping_sub(t);
                a[base] = a[base].wrapping_add(t);
            }
            for j in (0..256).step_by(4) {
                let x = vld1q_s32(a.as_ptr().add(j));
                vst1q_s32(a.as_mut_ptr().add(j), neon_canon_32q(x, vq, vhalf23));
            }
            return NttPoly(a);
        }

        #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
        unsafe {
            use core::arch::x86_64::*;
            let mut a = self.0;
            let vq = _mm256_set1_epi32(Q);
            let vqinv = _mm256_set1_epi32(QINV_MONT);
            let vhalf23 = _mm256_set1_epi32(1 << 22);
            for j in (0..256).step_by(8) {
                let x = _mm256_loadu_si256(a.as_ptr().add(j) as *const __m256i);
                let t = _mm256_srai_epi32::<23>(_mm256_add_epi32(x, vhalf23));
                let r = _mm256_sub_epi32(x, _mm256_mullo_epi32(t, vq));
                _mm256_storeu_si256(a.as_mut_ptr().add(j) as *mut __m256i, r);
            }
            let mut m = 0usize;
            let mut len = 128usize;
            while len >= 8 {
                let mut start = 0usize;
                while start < 256 {
                    m += 1;
                    let vz = _mm256_set1_epi32(ZETA_TABLE_MONT[m]);
                    for j in (start..start + len).step_by(8) {
                        let u = _mm256_loadu_si256(a.as_ptr().add(j) as *const __m256i);
                        let v = _mm256_loadu_si256(a.as_ptr().add(j + len) as *const __m256i);
                        let t = avx2_mont_mul_vec(v, vz, vq, vqinv);
                        _mm256_storeu_si256(a.as_mut_ptr().add(j) as *mut __m256i, _mm256_add_epi32(u, t));
                        _mm256_storeu_si256(
                            a.as_mut_ptr().add(j + len) as *mut __m256i,
                            _mm256_sub_epi32(u, t),
                        );
                    }
                    start += 2 * len;
                }
                len >>= 1;
            }
            while len >= 1 {
                let mut start = 0usize;
                while start < 256 {
                    m += 1;
                    let zeta = ZETA_TABLE_MONT[m] as i64;
                    for j in start..(start + len) {
                        let t = mont_reduce(zeta * a[j + len] as i64);
                        a[j + len] = a[j].wrapping_sub(t);
                        a[j] = a[j].wrapping_add(t);
                    }
                    start += 2 * len;
                }
                len >>= 1;
            }
            for j in (0..256).step_by(8) {
                let x = _mm256_loadu_si256(a.as_ptr().add(j) as *const __m256i);
                _mm256_storeu_si256(
                    a.as_mut_ptr().add(j) as *mut __m256i,
                    avx2_canon_32q(x, vq, vhalf23),
                );
            }
            return NttPoly(a);
        }

        #[cfg(not(any(
            target_arch = "aarch64",
            all(target_arch = "x86_64", target_feature = "avx2")
        )))]
        {
            ntt_scalar_ref(self)
        }
    }
}

impl NttPoly {
    pub const ZERO: Self = Self([0i32; 256]);

    /// FIPS 204 Algorithm 42: Inverse NTT (SIMD NEON / AVX2 accelerated, 0 `%` divisions).
    pub fn inv_ntt(&self) -> Poly {
        const F_MONT: i32 = ((8_347_681_i128 << 32) % (Q as i128)) as i32;

        #[cfg(target_arch = "aarch64")]
        unsafe {
            use core::arch::aarch64::*;
            let mut a = self.0;
            let vq = vdupq_n_s32(Q);
            let vqinv = vdupq_n_s32(QINV_MONT);
            let vhalf23 = vdupq_n_s32(1 << 22);

            for j in (0..256).step_by(4) {
                let x = vld1q_s32(a.as_ptr().add(j));
                let t = vshrq_n_s32::<23>(vaddq_s32(x, vhalf23));
                vst1q_s32(a.as_mut_ptr().add(j), vmlsq_s32(x, t, vq));
            }

            let mut m = 256usize;
            // Stage `len = 1`:
            for blk in 0..128 {
                m -= 1;
                let zeta = -(ZETA_TABLE_MONT[m] as i64);
                let base = 2 * blk;
                let t = a[base];
                let v = a[base + 1];
                a[base] = t.wrapping_add(v);
                a[base + 1] = mont_reduce(zeta * (t as i64 - v as i64));
            }
            // Stage `len = 2`:
            for blk in 0..64 {
                m -= 1;
                let zeta = -(ZETA_TABLE_MONT[m] as i64);
                let base = 4 * blk;
                let t0 = a[base];
                let t1 = a[base + 1];
                let v0 = a[base + 2];
                let v1 = a[base + 3];
                a[base] = t0.wrapping_add(v0);
                a[base + 1] = t1.wrapping_add(v1);
                a[base + 2] = mont_reduce(zeta * (t0 as i64 - v0 as i64));
                a[base + 3] = mont_reduce(zeta * (t1 as i64 - v1 as i64));
            }
            // Stages `len = 4..=128`:
            let mut len = 4usize;
            while len < 256 {
                let mut start = 0usize;
                while start < 256 {
                    m -= 1;
                    let zeta = -ZETA_TABLE_MONT[m];
                    for j in (start..start + len).step_by(4) {
                        let u = vld1q_s32(a.as_ptr().add(j));
                        let v = vld1q_s32(a.as_ptr().add(j + len));
                        let sum = vaddq_s32(u, v);
                        let diff = vsubq_s32(u, v);
                        let prod = neon_mont_mul_scalar(diff, zeta, vq, vqinv);
                        vst1q_s32(a.as_mut_ptr().add(j), sum);
                        vst1q_s32(a.as_mut_ptr().add(j + len), prod);
                    }
                    start += 2 * len;
                }
                // Single mid-transform Barrett shrink at `len == 16` keeps sums `<= 16 * Q` without overflow!
                if len == 16 {
                    for j in (0..256).step_by(4) {
                        let x = vld1q_s32(a.as_ptr().add(j));
                        let t = vshrq_n_s32::<23>(vaddq_s32(x, vhalf23));
                        vst1q_s32(a.as_mut_ptr().add(j), vmlsq_s32(x, t, vq));
                    }
                }
                len <<= 1;
            }
            for j in (0..256).step_by(4) {
                let x = vld1q_s32(a.as_ptr().add(j));
                let scaled = neon_mont_mul_scalar(x, F_MONT, vq, vqinv);
                let pos = vaddq_s32(scaled, vandq_s32(vshrq_n_s32::<31>(scaled), vq));
                vst1q_s32(a.as_mut_ptr().add(j), pos);
            }
            return Poly(a);
        }

        #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
        unsafe {
            use core::arch::x86_64::*;
            let mut a = self.0;
            let vq = _mm256_set1_epi32(Q);
            let vqinv = _mm256_set1_epi32(QINV_MONT);
            let vhalf23 = _mm256_set1_epi32(1 << 22);
            for j in (0..256).step_by(8) {
                let x = _mm256_loadu_si256(a.as_ptr().add(j) as *const __m256i);
                let t = _mm256_srai_epi32::<23>(_mm256_add_epi32(x, vhalf23));
                let r = _mm256_sub_epi32(x, _mm256_mullo_epi32(t, vq));
                _mm256_storeu_si256(a.as_mut_ptr().add(j) as *mut __m256i, r);
            }
            let mut m = 256usize;
            let mut len = 1usize;
            while len < 8 {
                let mut start = 0usize;
                while start < 256 {
                    m -= 1;
                    let zeta = -(ZETA_TABLE_MONT[m] as i64);
                    for j in start..(start + len) {
                        let t = a[j];
                        let v = a[j + len];
                        a[j] = t.wrapping_add(v);
                        a[j + len] = mont_reduce(zeta * (t as i64 - v as i64));
                    }
                    start += 2 * len;
                }
                len <<= 1;
            }
            while len < 256 {
                let mut start = 0usize;
                while start < 256 {
                    m -= 1;
                    let vz = _mm256_set1_epi32(-ZETA_TABLE_MONT[m]);
                    for j in (start..start + len).step_by(8) {
                        let u = _mm256_loadu_si256(a.as_ptr().add(j) as *const __m256i);
                        let v = _mm256_loadu_si256(a.as_ptr().add(j + len) as *const __m256i);
                        let sum = _mm256_add_epi32(u, v);
                        let diff = _mm256_sub_epi32(u, v);
                        let prod = avx2_mont_mul_vec(diff, vz, vq, vqinv);
                        _mm256_storeu_si256(a.as_mut_ptr().add(j) as *mut __m256i, sum);
                        _mm256_storeu_si256(a.as_mut_ptr().add(j + len) as *mut __m256i, prod);
                    }
                    start += 2 * len;
                }
                if len == 16 {
                    for j in (0..256).step_by(8) {
                        let x = _mm256_loadu_si256(a.as_ptr().add(j) as *const __m256i);
                        let t = _mm256_srai_epi32::<23>(_mm256_add_epi32(x, vhalf23));
                        let r = _mm256_sub_epi32(x, _mm256_mullo_epi32(t, vq));
                        _mm256_storeu_si256(a.as_mut_ptr().add(j) as *mut __m256i, r);
                    }
                }
                len <<= 1;
            }
            let vf = _mm256_set1_epi32(F_MONT);
            for j in (0..256).step_by(8) {
                let x = _mm256_loadu_si256(a.as_ptr().add(j) as *const __m256i);
                let scaled = avx2_mont_mul_vec(x, vf, vq, vqinv);
                let pos = _mm256_add_epi32(scaled, _mm256_and_si256(_mm256_srai_epi32::<31>(scaled), vq));
                _mm256_storeu_si256(a.as_mut_ptr().add(j) as *mut __m256i, pos);
            }
            return Poly(a);
        }

        #[cfg(not(any(
            target_arch = "aarch64",
            all(target_arch = "x86_64", target_feature = "avx2")
        )))]
        {
            inv_ntt_scalar_ref(self)
        }
    }

    #[inline]
    pub fn pointwise_mul(&self, rhs: &Self) -> Self {
        let mut out = [0i32; 256];
        for i in 0..256 {
            let rhs_mont = to_mont_signed(rhs.0[i]) as i64;
            let r = mont_reduce(self.0[i] as i64 * rhs_mont);
            out[i] = r.wrapping_add((r >> 31) & Q);
        }
        Self(out)
    }

    #[inline]
    pub fn add(&self, rhs: &Self) -> Self {
        let mut out = [0i32; 256];
        for i in 0..256 {
            out[i] = canon_32q(self.0[i].wrapping_add(rhs.0[i]));
        }
        Self(out)
    }

    #[inline]
    pub fn to_mont(&self) -> Self {
        Self(core::array::from_fn(|i| to_mont_signed(self.0[i])))
    }
}

// ============================================================================
// 64-Bit Lazy-Reduction SIMD Row Dot-Product (`<= 8` terms, 1 Reduction / Row!)
// ============================================================================

/// Computes `(sum_{j=0..COLS-1} row[j] * vec_mont[j]) * 2^{-32} mod Q` in `[0, Q - 1]` using a
/// single 64-bit SIMD accumulator per coefficient (`|sum| <= 8 * Q^2 < (Q as i64) << 31`).
#[inline]
pub fn dot_ntt_row_mont<const COLS: usize>(
    row: &[NttPoly; COLS],
    vec_mont: &[NttPoly; COLS],
) -> NttPoly {
    const { assert!(COLS >= 1 && COLS <= 8) };

    #[cfg(target_arch = "aarch64")]
    unsafe {
        use core::arch::aarch64::*;
        let mut out = [0i32; 256];
        let vq = vdupq_n_s32(Q);
        let vqinv = vdupq_n_s32(QINV_MONT);
        for slot in (0..256).step_by(4) {
            let a0 = vld1q_s32(row[0].0.as_ptr().add(slot));
            let b0 = vld1q_s32(vec_mont[0].0.as_ptr().add(slot));
            let mut lo = vmull_s32(vget_low_s32(a0), vget_low_s32(b0));
            let mut hi = vmull_high_s32(a0, b0);
            for j in 1..COLS {
                let aj = vld1q_s32(row[j].0.as_ptr().add(slot));
                let bj = vld1q_s32(vec_mont[j].0.as_ptr().add(slot));
                lo = vmlal_s32(lo, vget_low_s32(aj), vget_low_s32(bj));
                hi = vmlal_high_s32(hi, aj, bj);
            }
            let p_lo32 = vuzp1q_s32(vreinterpretq_s32_s64(lo), vreinterpretq_s32_s64(hi));
            let t = vmulq_s32(p_lo32, vqinv);
            let r_lo = vmlsl_s32(lo, vget_low_s32(t), vget_low_s32(vq));
            let r_hi = vmlsl_high_s32(hi, t, vq);
            let red = vuzp2q_s32(vreinterpretq_s32_s64(r_lo), vreinterpretq_s32_s64(r_hi));
            let canon = vaddq_s32(red, vandq_s32(vshrq_n_s32::<31>(red), vq));
            vst1q_s32(out.as_mut_ptr().add(slot), canon);
        }
        return NttPoly(out);
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    unsafe {
        use core::arch::x86_64::*;
        let mut out = [0i32; 256];
        let vq = _mm256_set1_epi32(Q);
        let vqinv = _mm256_set1_epi32(QINV_MONT);
        for slot in (0..256).step_by(8) {
            let a0 = _mm256_loadu_si256(row[0].0.as_ptr().add(slot) as *const __m256i);
            let b0 = _mm256_loadu_si256(vec_mont[0].0.as_ptr().add(slot) as *const __m256i);
            let mut sum_ev = _mm256_mul_epi32(a0, b0);
            let mut sum_od = _mm256_mul_epi32(_mm256_srli_epi64::<32>(a0), _mm256_srli_epi64::<32>(b0));
            for j in 1..COLS {
                let aj = _mm256_loadu_si256(row[j].0.as_ptr().add(slot) as *const __m256i);
                let bj = _mm256_loadu_si256(vec_mont[j].0.as_ptr().add(slot) as *const __m256i);
                sum_ev = _mm256_add_epi64(sum_ev, _mm256_mul_epi32(aj, bj));
                sum_od = _mm256_add_epi64(
                    sum_od,
                    _mm256_mul_epi32(_mm256_srli_epi64::<32>(aj), _mm256_srli_epi64::<32>(bj)),
                );
            }
            let t_ev = _mm256_mul_epi32(sum_ev, vqinv);
            let t_od = _mm256_mul_epi32(sum_od, vqinv);
            let d_ev = _mm256_sub_epi64(sum_ev, _mm256_mul_epi32(t_ev, vq));
            let d_od = _mm256_sub_epi64(sum_od, _mm256_mul_epi32(t_od, vq));
            let red = _mm256_blend_epi32::<0xAA>(_mm256_srli_epi64::<32>(d_ev), d_od);
            let canon = _mm256_add_epi32(red, _mm256_and_si256(_mm256_srai_epi32::<31>(red), vq));
            _mm256_storeu_si256(out.as_mut_ptr().add(slot) as *mut __m256i, canon);
        }
        return NttPoly(out);
    }

    #[cfg(not(any(
        target_arch = "aarch64",
        all(target_arch = "x86_64", target_feature = "avx2")
    )))]
    {
        let mut out = [0i32; 256];
        for slot in 0..256 {
            let mut sum = 0i64;
            for j in 0..COLS {
                sum += (row[j].0[slot] as i64) * (vec_mont[j].0[slot] as i64);
            }
            let red = mont_reduce(sum);
            out[slot] = red.wrapping_add((red >> 31) & Q);
        }
        NttPoly(out)
    }
}

/// Fused verification row kernel (`000003` `arithmetic.md` §Verification):
/// Computes `(A_row * z_mont - c_hat * t1_2d_mont) * 2^{-32} mod Q` in a single 64-bit accumulator
/// pass before one `inv_ntt()`, eliminating `K` separate `inv_ntt()` calls per verification!
#[inline]
pub fn dot_ntt_row_sub_ct1_mont<const COLS: usize>(
    a_row: &[NttPoly; COLS],
    z_mont: &[NttPoly; COLS],
    neg_c_hat: &NttPoly,
    t1_2d_mont: &NttPoly,
) -> NttPoly {
    const { assert!(COLS >= 1 && COLS <= 7) };

    #[cfg(target_arch = "aarch64")]
    unsafe {
        use core::arch::aarch64::*;
        let mut out = [0i32; 256];
        let vq = vdupq_n_s32(Q);
        let vqinv = vdupq_n_s32(QINV_MONT);
        for slot in (0..256).step_by(4) {
            let ac = vld1q_s32(neg_c_hat.0.as_ptr().add(slot));
            let bc = vld1q_s32(t1_2d_mont.0.as_ptr().add(slot));
            let mut lo = vmull_s32(vget_low_s32(ac), vget_low_s32(bc));
            let mut hi = vmull_high_s32(ac, bc);
            for j in 0..COLS {
                let aj = vld1q_s32(a_row[j].0.as_ptr().add(slot));
                let bj = vld1q_s32(z_mont[j].0.as_ptr().add(slot));
                lo = vmlal_s32(lo, vget_low_s32(aj), vget_low_s32(bj));
                hi = vmlal_high_s32(hi, aj, bj);
            }
            let p_lo32 = vuzp1q_s32(vreinterpretq_s32_s64(lo), vreinterpretq_s32_s64(hi));
            let t = vmulq_s32(p_lo32, vqinv);
            let r_lo = vmlsl_s32(lo, vget_low_s32(t), vget_low_s32(vq));
            let r_hi = vmlsl_high_s32(hi, t, vq);
            let red = vuzp2q_s32(vreinterpretq_s32_s64(r_lo), vreinterpretq_s32_s64(r_hi));
            let canon = vaddq_s32(red, vandq_s32(vshrq_n_s32::<31>(red), vq));
            vst1q_s32(out.as_mut_ptr().add(slot), canon);
        }
        return NttPoly(out);
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    unsafe {
        use core::arch::x86_64::*;
        let mut out = [0i32; 256];
        let vq = _mm256_set1_epi32(Q);
        let vqinv = _mm256_set1_epi32(QINV_MONT);
        for slot in (0..256).step_by(8) {
            let ac = _mm256_loadu_si256(neg_c_hat.0.as_ptr().add(slot) as *const __m256i);
            let bc = _mm256_loadu_si256(t1_2d_mont.0.as_ptr().add(slot) as *const __m256i);
            let mut sum_ev = _mm256_mul_epi32(ac, bc);
            let mut sum_od = _mm256_mul_epi32(_mm256_srli_epi64::<32>(ac), _mm256_srli_epi64::<32>(bc));
            for j in 0..COLS {
                let aj = _mm256_loadu_si256(a_row[j].0.as_ptr().add(slot) as *const __m256i);
                let bj = _mm256_loadu_si256(z_mont[j].0.as_ptr().add(slot) as *const __m256i);
                sum_ev = _mm256_add_epi64(sum_ev, _mm256_mul_epi32(aj, bj));
                sum_od = _mm256_add_epi64(
                    sum_od,
                    _mm256_mul_epi32(_mm256_srli_epi64::<32>(aj), _mm256_srli_epi64::<32>(bj)),
                );
            }
            let t_ev = _mm256_mul_epi32(sum_ev, vqinv);
            let t_od = _mm256_mul_epi32(sum_od, vqinv);
            let d_ev = _mm256_sub_epi64(sum_ev, _mm256_mul_epi32(t_ev, vq));
            let d_od = _mm256_sub_epi64(sum_od, _mm256_mul_epi32(t_od, vq));
            let red = _mm256_blend_epi32::<0xAA>(_mm256_srli_epi64::<32>(d_ev), d_od);
            let canon = _mm256_add_epi32(red, _mm256_and_si256(_mm256_srai_epi32::<31>(red), vq));
            _mm256_storeu_si256(out.as_mut_ptr().add(slot) as *mut __m256i, canon);
        }
        return NttPoly(out);
    }

    #[cfg(not(any(
        target_arch = "aarch64",
        all(target_arch = "x86_64", target_feature = "avx2")
    )))]
    {
        let mut out = [0i32; 256];
        for slot in 0..256 {
            let mut sum = (neg_c_hat.0[slot] as i64) * (t1_2d_mont.0[slot] as i64);
            for j in 0..COLS {
                sum += (a_row[j].0[slot] as i64) * (z_mont[j].0[slot] as i64);
            }
            let red = mont_reduce(sum);
            out[slot] = red.wrapping_add((red >> 31) & Q);
        }
        NttPoly(out)
    }
}

pub fn mat_vec_mul_ntt(a_hat: &[[NttPoly; L]; K], u_hat: &[NttPoly; L]) -> [NttPoly; K] {
    let u_mont: [NttPoly; L] = core::array::from_fn(|j| u_hat[j].to_mont());
    core::array::from_fn(|i| dot_ntt_row_mont(&a_hat[i], &u_mont))
}

pub fn mat_vec_mul(a_hat: &[[NttPoly; L]; K], v: &[Poly; L]) -> [Poly; K] {
    let v_mont: [NttPoly; L] = core::array::from_fn(|j| v[j].ntt().to_mont());
    core::array::from_fn(|i| dot_ntt_row_mont(&a_hat[i], &v_mont).inv_ntt())
}

/// Fused `A * z - c * (t1 * 2^13)` over `R_q` using a single NTT pass and `K` inverse NTTs.
pub fn mat_vec_mul_sub_ct1_mont(
    a_hat: &[[NttPoly; L]; K],
    z: &[Poly; L],
    c_hat: &NttPoly,
    t1_2d_hat_mont: &[NttPoly; K],
) -> [Poly; K] {
    let z_mont: [NttPoly; L] = core::array::from_fn(|j| z[j].ntt().to_mont());
    let neg_c_hat = NttPoly(core::array::from_fn(|i| {
        let v = c_hat.0[i];
        if v == 0 { 0 } else { Q - v }
    }));
    core::array::from_fn(|i| {
        dot_ntt_row_sub_ct1_mont(&a_hat[i], &z_mont, &neg_c_hat, &t1_2d_hat_mont[i]).inv_ntt()
    })
}

/// Square `K x K` (`6 x 6`) matrix-vector multiplication over `R_q` via 64-bit lazy-reduction NTT.
pub fn mat_vec_mul_k(b_hat: &[[NttPoly; K]; K], v: &[Poly; K]) -> [Poly; K] {
    let v_mont: [NttPoly; K] = core::array::from_fn(|j| v[j].ntt().to_mont());
    core::array::from_fn(|i| dot_ntt_row_mont(&b_hat[i], &v_mont).inv_ntt())
}

pub fn poly_mul(c: &Poly, v: &Poly) -> Poly {
    c.ntt().pointwise_mul(&v.ntt()).inv_ntt()
}

pub fn vec_inf_norm<const N: usize>(v: &[Poly; N]) -> i32 {
    v.iter().map(Poly::inf_norm).max().unwrap_or(0)
}

// ============================================================================
// Nibble-Packed Contiguous `[-s, +s, -s]` Sliding-Window Challenge Multipliers
// ============================================================================

/// Sparse `SampleInBall` challenge represented as `TAU` window offsets `start_t in [0, 512]` into
/// any `[-poly, +poly, -poly]` 768-entry negacyclic sliding window (`000003` `arithmetic.md` §Windows):
/// - `+1 * X^{pos}` -> `start = 256 - pos`
/// - `-1 * X^{pos}` -> `start = 0` (if `pos == 0`) else `512 - pos`
#[derive(Clone, Copy, Debug)]
pub struct SparseChallengeOffsets<const WEIGHT: usize> {
    pub starts: [u16; WEIGHT],
}

impl<const WEIGHT: usize> SparseChallengeOffsets<WEIGHT> {
    /// Extracts the exact `WEIGHT` non-zero `±X^{pos}` window offsets from a `SampleInBall` polynomial `c`.
    pub fn from_challenge_poly(c: &Poly) -> Self {
        let mut starts = [0u16; WEIGHT];
        let mut count = 0usize;
        for (pos, &raw) in c.0.iter().enumerate() {
            let v = center_mod(raw);
            if v == 1 {
                starts[count] = (256 - pos) as u16;
                count += 1;
            } else if v == -1 {
                starts[count] = (if pos == 0 { 0 } else { 512 - pos }) as u16;
                count += 1;
            }
        }
        debug_assert_eq!(count, WEIGHT, "SampleInBall challenge must have weight {WEIGHT}");
        Self { starts }
    }
}

/// 640-byte nibble-packed `[-s, +s, -s]` sliding-window table for short secrets `||s||_inf <= ETA`
/// (`ETA = 4` for `ML-DSA-65`, `ETA = 2` for `ML-DSA-44`; `Zeroize` on drop).
///
/// Byte `idx in 0..640` packs `low_nibble = ETA + W[idx]` and `high_nibble = ETA + W[idx + 128]`,
/// where `W[0..256] = -s`, `W[256..512] = +s`, `W[512..768] = -s`. Multiplying by `c` sums `WEIGHT`
/// 128-byte windows in SIMD byte registers with **0 forward NTTs and 0 inverse NTTs**!
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct PackedShortSecretWindow<const SHORT_ETA: i32> {
    packed: [u8; 640],
}

impl<const SHORT_ETA: i32> PackedShortSecretWindow<SHORT_ETA> {
    pub fn from_poly(s: &Poly) -> Self {
        const { assert!(SHORT_ETA == 2 || SHORT_ETA == 4) };
        let mut w = [0i8; 768];
        for i in 0..256 {
            let c = center_mod(s.0[i]);
            debug_assert!(c >= -SHORT_ETA && c <= SHORT_ETA);
            let neg = (-c) as i8;
            w[i] = neg;
            w[256 + i] = c as i8;
            w[512 + i] = neg;
        }
        let mut packed = [0u8; 640];
        for idx in 0..640 {
            let lo = (SHORT_ETA as i8 + w[idx]) as u8;
            let hi = (SHORT_ETA as i8 + w[idx + 128]) as u8;
            packed[idx] = lo | (hi << 4);
        }
        w.zeroize();
        Self { packed }
    }

    /// Computes centered `(c * s)(X) mod (X^256 + 1)` directly in `[-WEIGHT * SHORT_ETA, WEIGHT * SHORT_ETA]`.
    #[inline]
    pub fn mul_sparse_centered<const WEIGHT: usize>(
        &self,
        ch: &SparseChallengeOffsets<WEIGHT>,
    ) -> [i32; 256] {
        // Split at 25 terms (`25 * 2 * 4 = 200 <= 255` fits in `u8` for `ETA = 4`, and `39 * 4 = 156 <= 255`
        // fits in one pass for `ETA = 2`):
        let split = WEIGHT.min(25);
        let bias = (WEIGHT as i32) * SHORT_ETA;

        #[cfg(target_arch = "aarch64")]
        unsafe {
            use core::arch::aarch64::*;
            let mask0f = vdupq_n_u8(0x0F);
            let mut acc_lo_a = [vdupq_n_u8(0); 8];
            let mut acc_hi_a = [vdupq_n_u8(0); 8];
            for &st in &ch.starts[..split] {
                let base = self.packed.as_ptr().add(st as usize);
                for reg in 0..8 {
                    let b = vld1q_u8(base.add(16 * reg));
                    acc_lo_a[reg] = vaddq_u8(acc_lo_a[reg], vandq_u8(b, mask0f));
                    acc_hi_a[reg] = vaddq_u8(acc_hi_a[reg], vshrq_n_u8::<4>(b));
                }
            }
            let mut acc_lo_b = [vdupq_n_u8(0); 8];
            let mut acc_hi_b = [vdupq_n_u8(0); 8];
            for &st in &ch.starts[split..] {
                let base = self.packed.as_ptr().add(st as usize);
                for reg in 0..8 {
                    let b = vld1q_u8(base.add(16 * reg));
                    acc_lo_b[reg] = vaddq_u8(acc_lo_b[reg], vandq_u8(b, mask0f));
                    acc_hi_b[reg] = vaddq_u8(acc_hi_b[reg], vshrq_n_u8::<4>(b));
                }
            }
            let mut out = [0i32; 256];
            let mut tmp_lo = [0u16; 8];
            let mut tmp_hi = [0u16; 8];
            for reg in 0..8 {
                let lo0 = vaddl_u8(vget_low_u8(acc_lo_a[reg]), vget_low_u8(acc_lo_b[reg]));
                let lo1 = vaddl_high_u8(acc_lo_a[reg], acc_lo_b[reg]);
                let hi0 = vaddl_u8(vget_low_u8(acc_hi_a[reg]), vget_low_u8(acc_hi_b[reg]));
                let hi1 = vaddl_high_u8(acc_hi_a[reg], acc_hi_b[reg]);

                vst1q_u16(tmp_lo.as_mut_ptr(), lo0);
                vst1q_u16(tmp_hi.as_mut_ptr(), hi0);
                for k in 0..8 {
                    out[16 * reg + k] = (tmp_lo[k] as i32) - bias;
                    out[128 + 16 * reg + k] = (tmp_hi[k] as i32) - bias;
                }
                vst1q_u16(tmp_lo.as_mut_ptr(), lo1);
                vst1q_u16(tmp_hi.as_mut_ptr(), hi1);
                for k in 0..8 {
                    out[16 * reg + 8 + k] = (tmp_lo[k] as i32) - bias;
                    out[128 + 16 * reg + 8 + k] = (tmp_hi[k] as i32) - bias;
                }
            }
            tmp_lo.zeroize();
            tmp_hi.zeroize();
            return out;
        }

        #[cfg(not(target_arch = "aarch64"))]
        {
            let mut sum_lo_a = [0u8; 128];
            let mut sum_hi_a = [0u8; 128];
            for &st in &ch.starts[..split] {
                let slice = &self.packed[st as usize..st as usize + 128];
                for k in 0..128 {
                    let b = slice[k];
                    sum_lo_a[k] = sum_lo_a[k].wrapping_add(b & 0x0F);
                    sum_hi_a[k] = sum_hi_a[k].wrapping_add(b >> 4);
                }
            }
            let mut sum_lo_b = [0u8; 128];
            let mut sum_hi_b = [0u8; 128];
            for &st in &ch.starts[split..] {
                let slice = &self.packed[st as usize..st as usize + 128];
                for k in 0..128 {
                    let b = slice[k];
                    sum_lo_b[k] = sum_lo_b[k].wrapping_add(b & 0x0F);
                    sum_hi_b[k] = sum_hi_b[k].wrapping_add(b >> 4);
                }
            }
            let mut out = [0i32; 256];
            for k in 0..128 {
                out[k] = (sum_lo_a[k] as i32 + sum_lo_b[k] as i32) - bias;
                out[128 + k] = (sum_hi_a[k] as i32 + sum_hi_b[k] as i32) - bias;
            }
            sum_lo_a.zeroize();
            sum_hi_a.zeroize();
            sum_lo_b.zeroize();
            sum_hi_b.zeroize();
            out
        }
    }
}

/// 1,536-byte `i16` `[-t_0, +t_0, -t_0]` sliding-window table for centered 13-bit `t_0 in (-4096, 4096]`
/// (`7 * 4096 = 28,672 <= i16::MAX`, accumulated in groups of 7 in `i16` SIMD before widening to `i32`).
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct PackedT0Window {
    table: [i16; 768],
}

impl PackedT0Window {
    pub fn from_poly(t0: &Poly) -> Self {
        let mut table = [0i16; 768];
        for i in 0..256 {
            let c = center_mod(t0.0[i]) as i16;
            let neg = -c;
            table[i] = neg;
            table[256 + i] = c;
            table[512 + i] = neg;
        }
        Self { table }
    }

    #[inline]
    pub fn mul_sparse_centered<const WEIGHT: usize>(
        &self,
        ch: &SparseChallengeOffsets<WEIGHT>,
    ) -> [i32; 256] {
        let mut out = [0i32; 256];
        for group in ch.starts.chunks(7) {
            let mut acc16 = [0i16; 256];
            for &st in group {
                let win = &self.table[st as usize..st as usize + 256];
                for i in 0..256 {
                    acc16[i] = acc16[i].wrapping_add(win[i]);
                }
            }
            for i in 0..256 {
                out[i] = out[i].wrapping_add(acc16[i] as i32);
            }
            acc16.zeroize();
        }
        out
    }
}

// ============================================================================
// Multi-State SIMD `ExpandA` & `expand_invertible_k_ntt`
// ============================================================================

#[inline]
fn fill_rej_ntt_batch4(seeds: [&[u8]; 4]) -> ([NttPoly; 4], usize) {
    let mut xof = Shake128x4::absorb_short(seeds);
    let mut bufs = [[0u8; 5 * SHAKE128_RATE]; 4];
    let (b0, rest) = bufs.split_at_mut(1);
    let (b1, rest) = rest.split_at_mut(1);
    let (b2, b3) = rest.split_at_mut(1);
    xof.squeeze_lockstep([&mut b0[0], &mut b1[0], &mut b2[0], &mut b3[0]]);

    let mut polys = [NttPoly::ZERO; 4];
    let mut counts = [0usize; 4];
    for lane in 0..4 {
        let mut pos = 0usize;
        while pos + 3 <= bufs[lane].len() && counts[lane] < 256 {
            let z = ((bufs[lane][pos + 2] as i32 & 0x7F) << 16)
                | ((bufs[lane][pos + 1] as i32) << 8)
                | (bufs[lane][pos] as i32);
            if z < Q {
                polys[lane].0[counts[lane]] = z;
                counts[lane] += 1;
            }
            pos += 3;
        }
    }

    // Rare tail fallback (`< 10^{-30}` probability after 280 candidates):
    let mut extra = [[0u8; SHAKE128_RATE]; 4];
    while counts.iter().any(|&c| c < 256) {
        xof.squeeze_next_blocks(&mut extra);
        for lane in 0..4 {
            let mut pos = 0usize;
            while pos + 3 <= SHAKE128_RATE && counts[lane] < 256 {
                let z = ((extra[lane][pos + 2] as i32 & 0x7F) << 16)
                    | ((extra[lane][pos + 1] as i32) << 8)
                    | (extra[lane][pos] as i32);
                if z < Q {
                    polys[lane].0[counts[lane]] = z;
                    counts[lane] += 1;
                }
                pos += 3;
            }
        }
    }
    (polys, 4)
}

/// Generic `R x C` FIPS 204 Algorithm 30 & 32 `ExpandA(rho)` via 4-way SIMD `Shake128x4`.
pub fn expand_a_dims<const ROWS: usize, const COLS: usize>(
    rho: &[u8; 32],
) -> [[NttPoly; COLS]; ROWS] {
    let mut mat = [[NttPoly::ZERO; COLS]; ROWS];
    let total = ROWS * COLS;
    let mut idx = 0usize;
    while idx < total {
        let batch = (total - idx).min(4);
        let mut seeds = [[0u8; 34]; 4];
        for b in 0..4 {
            let cur = idx + b.min(batch - 1);
            let r = cur / COLS;
            let s = cur % COLS;
            seeds[b][..32].copy_from_slice(rho);
            seeds[b][32] = s as u8;
            seeds[b][33] = r as u8;
        }
        let (polys, _) = fill_rej_ntt_batch4([&seeds[0], &seeds[1], &seeds[2], &seeds[3]]);
        for b in 0..batch {
            let cur = idx + b;
            mat[cur / COLS][cur % COLS] = polys[b];
        }
        idx += batch;
    }
    mat
}

/// FIPS 204 Algorithm 30 & 32: `ExpandA(rho)` -> `6 x 5` matrix in NTT domain (`7×4 + 1×2` SIMD batches).
pub fn expand_a(rho: &[u8; 32]) -> [[NttPoly; L]; K] {
    expand_a_dims::<K, L>(rho)
}

fn pow_mod_q_internal(mut base: i64, mut exp: u32) -> i64 {
    base = mod_q(base) as i64;
    let mut acc = 1i64;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = (acc * base) % (Q as i64);
        }
        base = (base * base) % (Q as i64);
        exp >>= 1;
    }
    acc
}

/// Checks whether a `K x K` matrix in NTT domain has full rank `K` (invertible, `ker(B^T) = {0}`)
/// across ALL 256 NTT evaluation slots.
pub fn is_full_rank_k_ntt(mat: &[[NttPoly; K]; K]) -> bool {
    for slot in 0..256 {
        let mut m = [[0i64; K]; K];
        for r in 0..K {
            for c in 0..K {
                m[r][c] = mod_q(mat[r][c].0[slot] as i64) as i64;
            }
        }
        for col in 0..K {
            let Some(pivot) = (col..K).find(|&r| m[r][col] != 0) else {
                return false;
            };
            if pivot != col {
                m.swap(pivot, col);
            }
            let inv_p = pow_mod_q_internal(m[col][col], (Q - 2) as u32);
            for r in (col + 1)..K {
                if m[r][col] == 0 {
                    continue;
                }
                let factor = (m[r][col] * inv_p) % (Q as i64);
                for c in col..K {
                    m[r][c] = mod_q(m[r][c] - factor * m[col][c]) as i64;
                }
            }
        }
    }
    true
}

/// Expands a provably invertible `K x K` (`6 x 6`) blinding matrix `B` over `R_q` in NTT domain
/// using `9 × 4` full `Shake128x4` SIMD batches per candidate counter.
pub fn expand_invertible_k_ntt(rho: &[u8; 32], domain: &[u8]) -> [[NttPoly; K]; K] {
    let mut counter = 0u32;
    loop {
        let mut mat = [[NttPoly::ZERO; K]; K];
        let total = K * K; // 36 == 9 * 4!
        let mut idx = 0usize;
        while idx < total {
            let mut seeds: [Vec<u8>; 4] = core::array::from_fn(|b| {
                let cur = idx + b;
                let r = cur / K;
                let s = cur % K;
                let mut v = Vec::with_capacity(domain.len() + 38);
                v.extend_from_slice(domain);
                v.extend_from_slice(rho);
                v.extend_from_slice(&counter.to_le_bytes());
                v.push(s as u8);
                v.push(r as u8);
                v
            });
            let (polys, _) = fill_rej_ntt_batch4([
                seeds[0].as_slice(),
                seeds[1].as_slice(),
                seeds[2].as_slice(),
                seeds[3].as_slice(),
            ]);
            for b in 0..4 {
                let cur = idx + b;
                mat[cur / K][cur % K] = polys[b];
                seeds[b].zeroize();
            }
            idx += 4;
        }
        if is_full_rank_k_ntt(&mat) {
            return mat;
        }
        counter = counter.wrapping_add(1);
    }
}

/// FIPS 204 Algorithm 29 (`SampleInBall(c_tilde)` with weight `TAU = 49`), explicitly bounded to
/// at most `max_xof_bytes` of `SHAKE256` stream output so verification and refinement models share
/// a strict deterministic halting bound (`MAX_SAMPLE_IN_BALL_XOF_BYTES = 256`).
pub fn try_sample_in_ball_bounded(
    c_tilde: &[u8; CTILDE_BYTES],
    max_xof_bytes: usize,
) -> Option<Poly> {
    if max_xof_bytes < 8 {
        return None;
    }
    let mut c = [0i32; 256];
    let mut hasher = Shake256::default();
    hasher.update(c_tilde);
    let mut xof = hasher.finalize_xof();
    let mut signs = [0u8; 8];
    xof.read(&mut signs);
    let mut bytes_read = 8usize;

    for i in (256 - TAU)..256 {
        let mut j = [0u8; 1];
        loop {
            if bytes_read >= max_xof_bytes {
                return None;
            }
            xof.read(&mut j);
            bytes_read += 1;
            if (j[0] as usize) <= i {
                break;
            }
        }
        let j_idx = j[0] as usize;
        c[i] = c[j_idx];
        let bit_idx = i + TAU - 256;
        let sign_bit = (signs[bit_idx / 8] >> (bit_idx & 7)) & 1;
        c[j_idx] = mod_q(1 - 2 * (sign_bit as i64));
    }
    Some(Poly(c))
}

/// Generic bounded `SampleInBall` supporting both `ML-DSA-65` (`TAU = 49`, `48 B`) and
/// `ML-DSA-44` (`TAU = 39`, `32 B`).
pub fn try_sample_in_ball_generic(
    c_tilde: &[u8],
    tau: usize,
    max_xof_bytes: usize,
) -> Option<Poly> {
    if max_xof_bytes < 8 || tau > 64 {
        return None;
    }
    let mut c = [0i32; 256];
    let mut hasher = Shake256::default();
    hasher.update(c_tilde);
    let mut xof = hasher.finalize_xof();
    let mut signs = [0u8; 8];
    xof.read(&mut signs);
    let mut bytes_read = 8usize;

    for i in (256 - tau)..256 {
        let mut j = [0u8; 1];
        loop {
            if bytes_read >= max_xof_bytes {
                return None;
            }
            xof.read(&mut j);
            bytes_read += 1;
            if (j[0] as usize) <= i {
                break;
            }
        }
        let j_idx = j[0] as usize;
        c[i] = c[j_idx];
        let bit_idx = i + tau - 256;
        let sign_bit = (signs[bit_idx / 8] >> (bit_idx & 7)) & 1;
        c[j_idx] = if sign_bit == 0 { 1 } else { Q - 1 };
    }
    Some(Poly(c))
}

/// Unbounded FIPS 204 Algorithm 29 `SampleInBall` supporting arbitrary `(c_tilde, tau)`.
pub fn sample_in_ball_generic(c_tilde: &[u8], tau: usize) -> Poly {
    if let Some(poly) = try_sample_in_ball_generic(c_tilde, tau, MAX_SAMPLE_IN_BALL_XOF_BYTES) {
        return poly;
    }
    let mut c = [0i32; 256];
    let mut hasher = Shake256::default();
    hasher.update(c_tilde);
    let mut xof = hasher.finalize_xof();
    let mut signs = [0u8; 8];
    xof.read(&mut signs);
    for i in (256 - tau)..256 {
        let mut j = [0u8; 1];
        loop {
            xof.read(&mut j);
            if (j[0] as usize) <= i {
                break;
            }
        }
        let j_idx = j[0] as usize;
        c[i] = c[j_idx];
        let bit_idx = i + tau - 256;
        let sign_bit = (signs[bit_idx / 8] >> (bit_idx & 7)) & 1;
        c[j_idx] = if sign_bit == 0 { 1 } else { Q - 1 };
    }
    Poly(c)
}

/// Returns `true` iff `SampleInBall(c_tilde)` halts within [`MAX_SAMPLE_IN_BALL_XOF_BYTES`] (`256 B`).
#[inline]
pub fn sample_in_ball_within_xof_limit(c_tilde: &[u8; CTILDE_BYTES]) -> bool {
    try_sample_in_ball_bounded(c_tilde, MAX_SAMPLE_IN_BALL_XOF_BYTES).is_some()
}

/// Returns `true` iff the `c_tilde` prefix (`sig[..48]`) of an `ML-DSA-65` signature satisfies the
/// 256-byte `SampleInBall` `SHAKE256` stream limit.
#[inline]
pub fn sig_within_sample_in_ball_limit(sig: &[u8; SIG_BYTES]) -> bool {
    let mut c_tilde = [0u8; CTILDE_BYTES];
    c_tilde.copy_from_slice(&sig[..CTILDE_BYTES]);
    sample_in_ball_within_xof_limit(&c_tilde)
}

/// FIPS 204 Algorithm 29: SampleInBall(c_tilde) with weight TAU = 49.
pub fn sample_in_ball(c_tilde: &[u8; CTILDE_BYTES]) -> Poly {
    sample_in_ball_generic(c_tilde, TAU)
}

/// FIPS 204 Algorithm 35: Power2Round(t) -> (t1, t0) where t = t1 * 2^13 + t0 (mod q).
pub fn power2round_vec(t: &[Poly; K]) -> ([Poly; K], [Poly; K]) {
    power2round_vec_generic::<K>(t)
}

pub fn power2round_vec_generic<const ROWS: usize>(
    t: &[Poly; ROWS],
) -> ([Poly; ROWS], [Poly; ROWS]) {
    let mut t1 = [Poly::ZERO; ROWS];
    let mut t0 = [Poly::ZERO; ROWS];
    let half = 1i32 << (D - 1);
    for i in 0..ROWS {
        for n in 0..256 {
            let r = mod_q(t[i].0[n] as i64);
            let r1 = (r + half - 1) >> D;
            let r0 = r - (r1 << D); // centered in (-2^{d-1}, 2^{d-1}]
            t1[i].0[n] = r1;
            t0[i].0[n] = mod_q(r0 as i64);
        }
    }
    (t1, t0)
}

/// FIPS 204 Algorithm 36: Decompose(r) for GAMMA2 = (Q - 1) / 32 = 261,888.
/// Returns (r1 in 0..16, centered r0 in [-GAMMA2, GAMMA2]).
#[inline]
pub fn decompose(r: i32) -> (i32, i32) {
    let rp = if (0..Q).contains(&r) { r } else { mod_q(r as i64) };
    let mut r1 = rp.wrapping_add(127) >> 7;
    r1 = r1.wrapping_mul(1025).wrapping_add(1 << 21) >> 22;
    r1 &= 15;
    let r0 = rp.wrapping_sub(r1.wrapping_mul(2 * GAMMA2));
    let gt = (((Q - 1) / 2).wrapping_sub(r0)) >> 31;
    let r0_adj = r0.wrapping_sub(gt & Q);
    (r1, r0_adj)
}

pub fn high_bits_vec(w: &[Poly; K]) -> [Poly; K] {
    core::array::from_fn(|i| Poly(core::array::from_fn(|n| decompose(w[i].0[n]).0)))
}

pub fn low_bits_centered_vec(w: &[Poly; K]) -> [Poly; K] {
    core::array::from_fn(|i| Poly(core::array::from_fn(|n| decompose(w[i].0[n]).1)))
}

/// FIPS 204 Algorithm 39: MakeHint(z, r) -> (hint_vec, weight).
pub fn make_hint_vec(z: &[Poly; K], r: &[Poly; K]) -> ([Poly; K], usize) {
    let mut h = [Poly::ZERO; K];
    let mut count = 0usize;
    for i in 0..K {
        for n in 0..256 {
            let r1 = decompose(r[i].0[n]).0;
            let v1 = decompose(mod_q(r[i].0[n] as i64 + z[i].0[n] as i64)).0;
            if r1 != v1 {
                h[i].0[n] = 1;
                count += 1;
            }
        }
    }
    (h, count)
}

pub(crate) fn bit_length(x: i32) -> usize {
    x.ilog2() as usize + 1
}

/// FIPS 204 Algorithm 17: BitPack(w, a, b) where w has centered coefficients in [-a, b].
pub fn bit_pack(w: &Poly, a: i32, b: i32, out: &mut [u8]) {
    let bitlen = bit_length(a + b);
    let mut acc: u64 = 0;
    let mut bits = 0usize;
    let mut byte_idx = 0usize;
    for &raw_c in &w.0 {
        let val = if a > 0 {
            let c = center_mod(raw_c);
            debug_assert!(c >= -a && c <= b, "coeff {} outside [-{}, {}]", c, a, b);
            (b - c) as u64
        } else {
            debug_assert!(raw_c >= 0 && raw_c <= b);
            raw_c as u64
        };
        acc |= val << bits;
        bits += bitlen;
        while bits >= 8 {
            out[byte_idx] = (acc & 0xFF) as u8;
            acc >>= 8;
            bits -= 8;
            byte_idx += 1;
        }
    }
}

/// FIPS 204 Algorithm 22: pkEncode(rho, t1) -> 1,952 bytes.
pub fn pk_encode(rho: &[u8; 32], t1: &[Poly; K]) -> [u8; PK_BYTES] {
    let mut pk = [0u8; PK_BYTES];
    pk[0..32].copy_from_slice(rho);
    for i in 0..K {
        bit_pack(&t1[i], 0, (1 << 10) - 1, &mut pk[32 + i * 320..32 + (i + 1) * 320]);
    }
    pk
}

/// FIPS 204 Algorithm 23: pkDecode(pk) -> (rho, t1) unpacking `K = 6` 10-bit polynomials.
pub fn pk_decode(pk: &[u8; PK_BYTES]) -> ([u8; 32], [Poly; K]) {
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&pk[0..32]);
    let mut t1 = [Poly::ZERO; K];
    for i in 0..K {
        let bytes = &pk[32 + i * 320..32 + (i + 1) * 320];
        let mut acc: u64 = 0;
        let mut bits = 0usize;
        let mut byte_idx = 0usize;
        for coeff in &mut t1[i].0 {
            while bits < 10 {
                acc |= (bytes[byte_idx] as u64) << bits;
                bits += 8;
                byte_idx += 1;
            }
            *coeff = (acc & 0x3FF) as i32;
            acc >>= 10;
            bits -= 10;
        }
    }
    (rho, t1)
}

/// FIPS 204 Algorithm 28: w1Encode(w1) -> 768 bytes.
pub fn w1_encode(w1: &[Poly; K]) -> [u8; W1_BYTES] {
    let mut out = [0u8; W1_BYTES];
    for i in 0..K {
        bit_pack(&w1[i], 0, 15, &mut out[i * 128..(i + 1) * 128]);
    }
    out
}

/// Inverse of [`w1_encode`]: unpacks `768` bytes into `K = 6` 4-bit polynomials (`0..=15`).
pub fn w1_decode(w1_bytes: &[u8; W1_BYTES]) -> [Poly; K] {
    let mut out = [Poly::ZERO; K];
    for i in 0..K {
        let bytes = &w1_bytes[i * 128..(i + 1) * 128];
        for j in 0..128 {
            out[i].0[2 * j] = (bytes[j] & 0x0F) as i32;
            out[i].0[2 * j + 1] = ((bytes[j] >> 4) & 0x0F) as i32;
        }
    }
    out
}

pub fn high_bits_adjacent_count(r1: &[Poly; K], expected_w1: &[Poly; K]) -> usize {
    let mut matches = 0usize;
    for k_idx in 0..K {
        for n in 0..256 {
            let diff = (r1[k_idx].0[n] - expected_w1[k_idx].0[n]).rem_euclid(16);
            if diff == 0 || diff == 1 || diff == 15 {
                matches += 1;
            }
        }
    }
    matches
}

/// FIPS 204 Algorithm 26: sigEncode(c_tilde, z, h) -> 3,309 bytes.
pub fn sig_encode(c_tilde: &[u8; CTILDE_BYTES], z: &[Poly; L], h: &[Poly; K]) -> [u8; SIG_BYTES] {
    let mut sig = [0u8; SIG_BYTES];
    sig[0..CTILDE_BYTES].copy_from_slice(c_tilde);
    let step = 32 * 20; // 640 bytes per z[i]
    for i in 0..L {
        let start = CTILDE_BYTES + i * step;
        bit_pack(&z[i], GAMMA1 - 1, GAMMA1, &mut sig[start..start + step]);
    }
    let hint_slice = &mut sig[CTILDE_BYTES + L * step..];
    hint_slice.fill(0);
    let mut idx = 0usize;
    for i in 0..K {
        for j in 0..256 {
            if h[i].0[j] != 0 {
                hint_slice[idx] = j as u8;
                idx += 1;
            }
        }
        hint_slice[OMEGA + i] = idx as u8;
    }
    sig
}

/// Computes `tr = SHAKE256(pk_bytes, 64)` and `mu = SHAKE256(tr || 0x00 || |ctx| || ctx || msg, 64)`.
pub fn compute_tr(pk_bytes: &[u8; PK_BYTES]) -> [u8; 64] {
    let mut h = Shake256::default();
    h.update(pk_bytes);
    let mut xof = h.finalize_xof();
    let mut tr = [0u8; 64];
    xof.read(&mut tr);
    tr
}

pub fn compute_mu(tr: &[u8; 64], msg: &[u8], ctx: &[u8]) -> [u8; 64] {
    assert!(ctx.len() <= 255, "FIPS 204 context must be <= 255 bytes");
    let mut h = Shake256::default();
    h.update(tr);
    h.update(&[0u8, ctx.len() as u8]);
    h.update(ctx);
    h.update(msg);
    let mut xof = h.finalize_xof();
    let mut mu = [0u8; 64];
    xof.read(&mut mu);
    mu
}

pub fn compute_c_tilde(mu: &[u8; 64], w1_bytes: &[u8; W1_BYTES]) -> [u8; CTILDE_BYTES] {
    let mut h = Shake256::default();
    h.update(mu);
    h.update(w1_bytes);
    let mut xof = h.finalize_xof();
    let mut c_tilde = [0u8; CTILDE_BYTES];
    xof.read(&mut c_tilde);
    c_tilde
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngExt;
    use shake::Shake128;

    fn random_poly(rng: &mut ChaCha20Rng) -> Poly {
        Poly(core::array::from_fn(|_| rng.random_range(0..Q)))
    }

    fn schoolbook_mul(a: &Poly, b: &Poly) -> Poly {
        let q = Q as i64;
        let mut acc = [0i64; 256];
        for i in 0..256 {
            for j in 0..256 {
                let prod = a.0[i] as i64 * b.0[j] as i64 % q;
                if i + j < 256 {
                    acc[i + j] = (acc[i + j] + prod) % q;
                } else {
                    acc[i + j - 256] = (acc[i + j - 256] - prod) % q;
                }
            }
        }
        Poly(core::array::from_fn(|k| mod_q(acc[k])))
    }

    fn expand_a_scalar_ref(rho: &[u8; 32]) -> [[NttPoly; L]; K] {
        let mut mat = [[NttPoly::ZERO; L]; K];
        for r in 0..K {
            for s in 0..L {
                let mut hasher = Shake128::default();
                hasher.update(rho);
                hasher.update(&[s as u8, r as u8]);
                let mut xof = hasher.finalize_xof();
                let mut idx = 0usize;
                let mut coeffs = [0i32; 256];
                while idx < 256 {
                    let mut b = [0u8; 3];
                    xof.read(&mut b);
                    let z = ((b[2] as i32 & 0x7F) << 16) | ((b[1] as i32) << 8) | (b[0] as i32);
                    if z < Q {
                        coeffs[idx] = z;
                        idx += 1;
                    }
                }
                mat[r][s] = NttPoly(coeffs);
            }
        }
        mat
    }

    fn unpack(bytes: &[u8], width: u32, count: usize) -> Vec<u32> {
        let (mut acc, mut bits, mut idx) = (0u64, 0u32, 0usize);
        (0..count)
            .map(|_| {
                while bits < width {
                    acc |= (bytes[idx] as u64) << bits;
                    idx += 1;
                    bits += 8;
                }
                let v = (acc & ((1u64 << width) - 1)) as u32;
                acc >>= width;
                bits -= width;
                v
            })
            .collect()
    }

    fn use_hint(h: i32, r: i32) -> i32 {
        let (r1, r0) = decompose(r);
        match (h, r0 > 0) {
            (1, true) => (r1 + 1) & 15,
            (1, false) => (r1 - 1) & 15,
            _ => r1,
        }
    }

    #[test]
    fn simd_ntt_expand_a_and_nibble_sliding_windows_match_scalar_bit_for_bit() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xC0DE_3001);
        for seed_b in [0u8, 1, 42, 255] {
            let rho = [seed_b; 32];
            assert_eq!(expand_a(&rho), expand_a_scalar_ref(&rho));
        }

        for _ in 0..16 {
            let p = Poly(core::array::from_fn(|_| rng.random_range(-4 * Q..4 * Q)));
            let ntt_simd = p.ntt();
            let ntt_ref = ntt_scalar_ref(&p);
            assert_eq!(ntt_simd, ntt_ref);
            assert_eq!(ntt_simd.inv_ntt(), inv_ntt_scalar_ref(&ntt_ref));
        }

        // Nibble-packed `[-s, +s, -s]` sliding window (`ETA = 4, TAU = 49` and `ETA = 2, TAU = 39`)
        // plus `i16` `[-t0, +t0, -t0]` window must match NTT `poly_mul` bit-for-bit:
        let s4 = Poly(core::array::from_fn(|_| mod_q(rng.random_range(-4i64..=4))));
        let s2 = Poly(core::array::from_fn(|_| mod_q(rng.random_range(-2i64..=2))));
        let t0 = Poly(core::array::from_fn(|_| mod_q(rng.random_range(-4095i64..=4096))));
        let win4 = PackedShortSecretWindow::<4>::from_poly(&s4);
        let win2 = PackedShortSecretWindow::<2>::from_poly(&s2);
        let win_t0 = PackedT0Window::from_poly(&t0);

        for ctr in 0..8u8 {
            let c49 = sample_in_ball(&[ctr; CTILDE_BYTES]);
            let ch49 = SparseChallengeOffsets::<49>::from_challenge_poly(&c49);
            let got_cs4 = win4.mul_sparse_centered(&ch49);
            let exp_cs4 = poly_mul(&c49, &s4).to_centered().0;
            assert_eq!(got_cs4, exp_cs4);

            let got_ct0 = win_t0.mul_sparse_centered(&ch49);
            let exp_ct0 = poly_mul(&c49, &t0).to_centered().0;
            assert_eq!(got_ct0, exp_ct0);

            let c39 = sample_in_ball_generic(&[ctr; 32], 39);
            let ch39 = SparseChallengeOffsets::<39>::from_challenge_poly(&c39);
            let got_cs2 = win2.mul_sparse_centered(&ch39);
            let exp_cs2 = poly_mul(&c39, &s2).to_centered().0;
            assert_eq!(got_cs2, exp_cs2);
        }
    }

    #[test]
    fn modular_reductions_are_canonical_and_congruent() {
        let q = Q as i64;
        for a in [
            i64::from(i32::MIN),
            -32 * q,
            -3 * q - 5,
            -q,
            -1,
            0,
            1,
            q - 1,
            q,
            7 * q + 3,
            32 * q,
            i64::from(i32::MAX),
        ] {
            let r = mod_q(a);
            assert!((0..Q).contains(&r), "mod_q({a}) = {r}");
            assert_eq!((a - r as i64).rem_euclid(q), 0);
            let c = center_mod(r);
            assert!(c.abs() <= (Q - 1) / 2);
            assert_eq!((c as i64 - a).rem_euclid(q), 0);
        }
        for a in [0, 1, 2, 12_345, Q - 1] {
            assert_eq!(mod_q(mont_reduce(to_mont_scalar(a) as i64) as i64), a);
        }
    }

    #[test]
    fn ntt_roundtrips_and_matches_schoolbook_negacyclic_product() {
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        for _ in 0..3 {
            let (a, b) = (random_poly(&mut rng), random_poly(&mut rng));
            assert_eq!(a.ntt().inv_ntt(), a);
            assert_eq!(poly_mul(&a, &b), schoolbook_mul(&a, &b));
        }
        let (mut x, mut x255, mut minus_one) = (Poly::ZERO, Poly::ZERO, Poly::ZERO);
        x.0[1] = 1;
        x255.0[255] = 1;
        minus_one.0[0] = Q - 1;
        assert_eq!(poly_mul(&x, &x255), minus_one);
    }

    #[test]
    fn matrix_products_agree_with_their_ntt_domain_entries() {
        let a_hat = expand_a(&[3u8; 32]);
        let b_hat = expand_invertible_k_ntt(&[4u8; 32], b"unit/");
        for col in 0..L {
            let mut unit = [Poly::ZERO; L];
            unit[col].0[0] = 1;
            let out = mat_vec_mul(&a_hat, &unit);
            for row in 0..K {
                assert_eq!(out[row], a_hat[row][col].inv_ntt());
            }
        }
        for col in 0..K {
            let mut unit = [Poly::ZERO; K];
            unit[col].0[0] = 1;
            let out = mat_vec_mul_k(&b_hat, &unit);
            for row in 0..K {
                assert_eq!(out[row], b_hat[row][col].inv_ntt());
            }
        }
    }

    #[test]
    fn expand_a_is_deterministic_canonical_and_seed_bound() {
        let a = expand_a(&[1u8; 32]);
        assert_eq!(a, expand_a(&[1u8; 32]));
        assert_ne!(a, expand_a(&[2u8; 32]));
        assert!(a.iter().flatten().all(|p| p.0.iter().all(|&c| (0..Q).contains(&c))));
        assert_ne!(a[0][1], a[1][0], "row and column indices must both be absorbed");
    }

    #[test]
    fn blinding_matrix_is_invertible_and_rank_check_catches_singular_slots() {
        let b = expand_invertible_k_ntt(&[7u8; 32], b"unit-domain/");
        assert!(is_full_rank_k_ntt(&b));
        assert_eq!(b, expand_invertible_k_ntt(&[7u8; 32], b"unit-domain/"));
        assert_ne!(b, expand_invertible_k_ntt(&[7u8; 32], b"other-domain/"));
        let mut duplicate_row = b;
        duplicate_row[5] = duplicate_row[0];
        assert!(!is_full_rank_k_ntt(&duplicate_row));
        let mut one_bad_slot = b;
        for col in 0..K {
            one_bad_slot[2][col].0[100] = 0;
        }
        assert!(!is_full_rank_k_ntt(&one_bad_slot));
    }

    #[test]
    fn decompose_matches_fips204_definition_for_every_residue() {
        let alpha = 2 * GAMMA2;
        for r in 0..Q {
            let mut r0 = r % alpha;
            if r0 > alpha / 2 {
                r0 -= alpha;
            }
            let expected = if r - r0 == Q - 1 { (0, r0 - 1) } else { ((r - r0) / alpha, r0) };
            assert_eq!(decompose(r), expected, "r = {r}");
        }
        assert_eq!(decompose(-1), decompose(Q - 1));
    }

    #[test]
    fn power2round_matches_fips204_definition_for_every_residue() {
        let mut t = [Poly::ZERO; K];
        let mut next = 0i32;
        while next < Q {
            for p in &mut t {
                for c in &mut p.0 {
                    *c = next.min(Q - 1);
                    next += 1;
                }
            }
            let (t1, t0) = power2round_vec(&t);
            for i in 0..K {
                for n in 0..256 {
                    let r = t[i].0[n];
                    let mut r0 = r % (1 << D);
                    if r0 > 1 << (D - 1) {
                        r0 -= 1 << D;
                    }
                    assert_eq!(t1[i].0[n], (r - r0) >> D, "r = {r}");
                    assert_eq!(t0[i].0[n], mod_q(r0 as i64), "r = {r}");
                    assert!(t1[i].0[n] < 1 << 10);
                }
            }
        }
    }

    #[test]
    fn sample_in_ball_has_exact_weight_unit_coefficients_and_small_products() {
        let short = Poly(core::array::from_fn(|i| mod_q((i % 9) as i64 - 4)));
        for seed in 0..8u8 {
            let c_tilde = [seed; CTILDE_BYTES];
            let c = sample_in_ball(&c_tilde);
            let nonzero: Vec<i32> = c.0.iter().copied().filter(|&v| v != 0).collect();
            assert_eq!(nonzero.len(), TAU);
            assert!(nonzero.iter().all(|&v| v == 1 || v == Q - 1));
            assert_eq!(c, sample_in_ball(&c_tilde));
            assert!(poly_mul(&c, &short).inf_norm() <= BETA);
        }
        assert_ne!(sample_in_ball(&[1; CTILDE_BYTES]), sample_in_ball(&[2; CTILDE_BYTES]));
    }

    #[test]
    fn make_hint_lets_use_hint_recover_the_shifted_high_bits() {
        let mut rng = ChaCha20Rng::seed_from_u64(9);
        let r: [Poly; K] = core::array::from_fn(|_| random_poly(&mut rng));
        let z: [Poly; K] = core::array::from_fn(|_| {
            Poly(core::array::from_fn(|_| mod_q(rng.random_range(-GAMMA2..=GAMMA2) as i64)))
        });
        let (h, weight) = make_hint_vec(&z, &r);
        let mut ones = 0usize;
        for i in 0..K {
            for n in 0..256 {
                let target = decompose(mod_q(r[i].0[n] as i64 + z[i].0[n] as i64)).0;
                assert_eq!(use_hint(h[i].0[n], r[i].0[n]), target);
                ones += h[i].0[n] as usize;
            }
        }
        assert_eq!(weight, ones);
        assert_eq!(make_hint_vec(&[Poly::ZERO; K], &r).1, 0);
    }

    #[test]
    fn encodings_follow_fips204_byte_layouts() {
        let mut rng = ChaCha20Rng::seed_from_u64(10);
        let rho = [0xA7u8; 32];
        let t1: [Poly; K] = core::array::from_fn(|_| Poly(core::array::from_fn(|_| rng.random_range(0..1024))));
        let pk = pk_encode(&rho, &t1);
        assert_eq!(&pk[..32], &rho);
        for i in 0..K {
            let v = unpack(&pk[32 + i * 320..32 + (i + 1) * 320], 10, 256);
            assert!(v.iter().zip(t1[i].0.iter()).all(|(&a, &b)| a as i32 == b));
        }
        let w1: [Poly; K] = core::array::from_fn(|_| Poly(core::array::from_fn(|_| rng.random_range(0..16))));
        let enc = w1_encode(&w1);
        for i in 0..K {
            for n in 0..256 {
                let byte = enc[i * 128 + n / 2];
                let nibble = if n % 2 == 0 { byte & 0x0F } else { byte >> 4 };
                assert_eq!(nibble as i32, w1[i].0[n]);
            }
        }
        let c_tilde = [0x3Cu8; CTILDE_BYTES];
        let z: [Poly; L] = core::array::from_fn(|_| {
            Poly(core::array::from_fn(|_| mod_q(rng.random_range(-(GAMMA1 - 1)..=GAMMA1) as i64)))
        });
        let mut h = [Poly::ZERO; K];
        for (i, n) in [(0usize, 3usize), (0, 200), (2, 0), (5, 255)] {
            h[i].0[n] = 1;
        }
        let sig = sig_encode(&c_tilde, &z, &h);
        assert_eq!(&sig[..CTILDE_BYTES], &c_tilde);
        for j in 0..L {
            let start = CTILDE_BYTES + j * 640;
            let v = unpack(&sig[start..start + 640], 20, 256);
            assert!(v.iter().zip(z[j].0.iter()).all(|(&p, &c)| GAMMA1 - p as i32 == center_mod(c)));
        }
        let hints = &sig[CTILDE_BYTES + L * 640..];
        assert_eq!(hints.len(), OMEGA + K);
        assert_eq!(&hints[..4], &[3, 200, 0, 255]);
        assert!(hints[4..OMEGA].iter().all(|&b| b == 0));
        assert_eq!(&hints[OMEGA..], &[2, 2, 3, 3, 3, 4]);
    }

    #[test]
    fn mu_and_challenge_are_bound_to_key_context_and_commitment() {
        let tr = compute_tr(&[5u8; PK_BYTES]);
        assert_eq!(tr, compute_tr(&[5u8; PK_BYTES]));
        assert_ne!(tr, compute_tr(&[6u8; PK_BYTES]));
        let mu = compute_mu(&tr, b"bc", b"a");
        assert_ne!(mu, compute_mu(&tr, b"c", b"ab"), "context must be length-prefixed");
        assert_ne!(mu, compute_mu(&tr, b"bc", b""));
        assert_ne!(mu, compute_mu(&compute_tr(&[6u8; PK_BYTES]), b"bc", b"a"));
        assert_ne!(compute_c_tilde(&mu, &[0u8; W1_BYTES]), compute_c_tilde(&mu, &[1u8; W1_BYTES]));
        let _max_ctx = compute_mu(&tr, b"m", &[0u8; 255]);
    }

    #[test]
    #[should_panic(expected = "FIPS 204 context must be <= 255 bytes")]
    fn mu_rejects_oversized_context() {
        let _ = compute_mu(&[0u8; 64], b"m", &[0u8; 256]);
    }

    #[test]
    fn seed_derivation_is_domain_separated_and_hedged_rng_is_fresh() {
        let master = [9u8; 32];
        assert_eq!(derive_subseed(&master, "a"), derive_subseed(&master, "a"));
        assert_ne!(derive_subseed(&master, "a"), derive_subseed(&master, "b"));
        assert_ne!(derive_subseed(&master, "a"), derive_subseed(&[8u8; 32], "a"));
        let draw = |mut r: ChaCha20Rng| {
            let mut b = [0u8; 32];
            r.fill(&mut b);
            b
        };
        assert_eq!(draw(subseed_rng(&master, "k")), draw(subseed_rng(&master, "k")));
        assert_ne!(draw(hedged_rng("nonce", b"secret")), draw(hedged_rng("nonce", b"secret")));
        assert!(ct_eq_bytes(b"abc", b"abc"));
        assert!(!ct_eq_bytes(b"abc", b"abd"));
        assert!(!ct_eq_bytes(b"abc", b"ab"));
    }
}
