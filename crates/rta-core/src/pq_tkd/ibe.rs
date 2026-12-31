use super::*;

// ============================================================================
// Fast Offline Fujisaki-Okamoto IBE (`tkd_ibe_encrypt` / `decrypt`)
// ============================================================================

/// Constant-time SIMD `CBD_4` (`[-4, 4]`, `\sigma = \sqrt{2}`) converter from 256 random bytes.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub(super) fn cbd4_from_bytes(src: &[u8; MP12_N], out: &mut [i32; MP12_N]) {
    unsafe {
        use core::arch::aarch64::*;
        let mask = vdupq_n_u8(0x0F);
        for i in (0..MP12_N).step_by(16) {
            let v = vld1q_u8(src.as_ptr().add(i));
            let lo = vcntq_u8(vandq_u8(v, mask));
            let hi = vcntq_u8(vshrq_n_u8::<4>(v));
            let diff = vreinterpretq_s8_u8(vsubq_u8(lo, hi));
            let d0 = vmovl_s8(vget_low_s8(diff));
            let d1 = vmovl_high_s8(diff);
            let dst = out.as_mut_ptr().add(i);
            vst1q_s32(dst, vmovl_s16(vget_low_s16(d0)));
            vst1q_s32(dst.add(4), vmovl_high_s16(d0));
            vst1q_s32(dst.add(8), vmovl_s16(vget_low_s16(d1)));
            vst1q_s32(dst.add(12), vmovl_high_s16(d1));
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
#[inline(always)]
pub(super) fn cbd4_from_bytes(src: &[u8; MP12_N], out: &mut [i32; MP12_N]) {
    unsafe {
        use core::arch::x86_64::*;
        let lut = _mm256_setr_epi8(
            0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4, 0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2,
            3, 3, 4,
        );
        let mask = _mm256_set1_epi8(0x0F);
        for i in (0..MP12_N).step_by(32) {
            let v = _mm256_loadu_si256(src.as_ptr().add(i) as *const __m256i);
            let lo = _mm256_shuffle_epi8(lut, _mm256_and_si256(v, mask));
            let hi = _mm256_shuffle_epi8(
                lut,
                _mm256_and_si256(_mm256_srli_epi16::<4>(v), mask),
            );
            let diff = _mm256_sub_epi8(lo, hi);
            let lo128 = _mm256_castsi256_si128(diff);
            let hi128 = _mm256_extracti128_si256::<1>(diff);
            let dst = out.as_mut_ptr().add(i) as *mut __m256i;
            _mm256_storeu_si256(dst, _mm256_cvtepi8_epi32(lo128));
            _mm256_storeu_si256(
                dst.add(1),
                _mm256_cvtepi8_epi32(_mm_srli_si128::<8>(lo128)),
            );
            _mm256_storeu_si256(dst.add(2), _mm256_cvtepi8_epi32(hi128));
            _mm256_storeu_si256(
                dst.add(3),
                _mm256_cvtepi8_epi32(_mm_srli_si128::<8>(hi128)),
            );
        }
    }
}

#[cfg(not(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "avx2")
)))]
#[inline(always)]
pub(super) fn cbd4_from_bytes(src: &[u8; MP12_N], out: &mut [i32; MP12_N]) {
    for (dst, &b) in out.iter_mut().zip(src.iter()) {
        let b2 = (b & 0x55) + ((b >> 1) & 0x55);
        let b4 = (b2 & 0x33) + ((b2 >> 2) & 0x33);
        *dst = ((b4 & 0x0F) as i32) - ((b4 >> 4) as i32);
    }
}

/// Branchless centered conversion `[0, Q_MP12) -> [-Q_MP12/2, Q_MP12/2]`.
#[inline(always)]
pub(super) fn center_u32_to_i32_mp12(src: &[u32; MP12_N], dst: &mut [i32; MP12_N]) {
    let half_q = Q_MP12 / 2;
    for slot in 0..MP12_N {
        let raw = src[slot];
        let mask = 0i32.wrapping_sub((raw > half_q) as i32);
        dst[slot] = (raw as i32) - (mask & Q_I32_MP12);
    }
}

/// SIMD 7-way signed Montgomery dot-product accumulate (`7 * (Q/2)^2 < (Q << 31)` — provably
/// overflow-free for `mont_reduce_signed_mp12`, fitting 42-poly inner products in 6 chunks).
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub(super) fn dot7_mont_add_canon(
    lhs_mont: [&[i32; MP12_N]; 7],
    rhs_centered: [&[i32; MP12_N]; 7],
    c_canon: &mut [u32; MP12_N],
) {
    unsafe {
        use core::arch::aarch64::*;
        let vq = vdupq_n_s32(Q_I32_MP12);
        let uq = vdupq_n_u32(Q_MP12);
        let vq_inv = vdupq_n_s32(Q_INV_I32_MP12);
        for slot in (0..MP12_N).step_by(4) {
            let a0 = vld1q_s32(lhs_mont[0].as_ptr().add(slot));
            let b0 = vld1q_s32(rhs_centered[0].as_ptr().add(slot));
            let mut lo = vmull_s32(vget_low_s32(a0), vget_low_s32(b0));
            let mut hi = vmull_high_s32(a0, b0);
            for r in 1..7 {
                let ar = vld1q_s32(lhs_mont[r].as_ptr().add(slot));
                let br = vld1q_s32(rhs_centered[r].as_ptr().add(slot));
                lo = vmlal_s32(lo, vget_low_s32(ar), vget_low_s32(br));
                hi = vmlal_high_s32(hi, ar, br);
            }
            let p_low32 = vuzp1q_s32(vreinterpretq_s32_s64(lo), vreinterpretq_s32_s64(hi));
            let m = vmulq_s32(p_low32, vq_inv);
            lo = vmlsl_s32(lo, vget_low_s32(m), vget_low_s32(vq));
            hi = vmlsl_high_s32(hi, m, vq);
            let red = vuzp2q_s32(vreinterpretq_s32_s64(lo), vreinterpretq_s32_s64(hi));
            let x = vreinterpretq_s32_u32(vld1q_u32(c_canon.as_ptr().add(slot)));
            let sum = vaddq_s32(x, red);
            let pos = vreinterpretq_u32_s32(vaddq_s32(sum, vandq_s32(vshrq_n_s32(sum, 31), vq)));
            let canon = vminq_u32(pos, vsubq_u32(pos, uq));
            vst1q_u32(c_canon.as_mut_ptr().add(slot), canon);
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
#[inline(always)]
pub(super) fn dot7_mont_add_canon(
    lhs_mont: [&[i32; MP12_N]; 7],
    rhs_centered: [&[i32; MP12_N]; 7],
    c_canon: &mut [u32; MP12_N],
) {
    unsafe {
        use core::arch::x86_64::*;
        let vq = _mm256_set1_epi32(Q_I32_MP12);
        let vq_inv = _mm256_set1_epi32(Q_INV_I32_MP12);
        for slot in (0..MP12_N).step_by(8) {
            let a0 = _mm256_loadu_si256(lhs_mont[0].as_ptr().add(slot) as *const __m256i);
            let b0 = _mm256_loadu_si256(rhs_centered[0].as_ptr().add(slot) as *const __m256i);
            let mut sum_ev = _mm256_mul_epi32(a0, b0);
            let mut sum_od = _mm256_mul_epi32(
                _mm256_srli_epi64::<32>(a0),
                _mm256_srli_epi64::<32>(b0),
            );
            for r in 1..7 {
                let ar = _mm256_loadu_si256(lhs_mont[r].as_ptr().add(slot) as *const __m256i);
                let br = _mm256_loadu_si256(rhs_centered[r].as_ptr().add(slot) as *const __m256i);
                sum_ev = _mm256_add_epi64(sum_ev, _mm256_mul_epi32(ar, br));
                sum_od = _mm256_add_epi64(
                    sum_od,
                    _mm256_mul_epi32(_mm256_srli_epi64::<32>(ar), _mm256_srli_epi64::<32>(br)),
                );
            }
            let m_ev = _mm256_mul_epi32(sum_ev, vq_inv);
            let diff_ev = _mm256_sub_epi64(sum_ev, _mm256_mul_epi32(m_ev, vq));
            let m_od = _mm256_mul_epi32(sum_od, vq_inv);
            let diff_od = _mm256_sub_epi64(sum_od, _mm256_mul_epi32(m_od, vq));
            let red = _mm256_blend_epi32::<0xAA>(_mm256_srli_epi64::<32>(diff_ev), diff_od);

            let x = _mm256_loadu_si256(c_canon.as_ptr().add(slot) as *const __m256i);
            let sum = _mm256_add_epi32(x, red);
            let pos = _mm256_add_epi32(sum, _mm256_and_si256(_mm256_srai_epi32::<31>(sum), vq));
            let canon = _mm256_min_epu32(pos, _mm256_sub_epi32(pos, vq));
            _mm256_storeu_si256(c_canon.as_mut_ptr().add(slot) as *mut __m256i, canon);
        }
    }
}

#[cfg(not(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "avx2")
)))]
#[inline]
pub(super) fn dot7_mont_add_canon(
    lhs_mont: [&[i32; MP12_N]; 7],
    rhs_centered: [&[i32; MP12_N]; 7],
    c_canon: &mut [u32; MP12_N],
) {
    for slot in 0..MP12_N {
        let sum = (lhs_mont[0][slot] as i64) * (rhs_centered[0][slot] as i64)
            + (lhs_mont[1][slot] as i64) * (rhs_centered[1][slot] as i64)
            + (lhs_mont[2][slot] as i64) * (rhs_centered[2][slot] as i64)
            + (lhs_mont[3][slot] as i64) * (rhs_centered[3][slot] as i64)
            + (lhs_mont[4][slot] as i64) * (rhs_centered[4][slot] as i64)
            + (lhs_mont[5][slot] as i64) * (rhs_centered[5][slot] as i64)
            + (lhs_mont[6][slot] as i64) * (rhs_centered[6][slot] as i64);
        let red = mont_reduce_signed_mp12(sum);
        c_canon[slot] = canon_signed_2q_mp12((c_canon[slot] as i32) + red);
    }
}

/// Computes `([A_0 | B] * vec)_row` in NTT domain directly from `CachedMpkNtt`'s Montgomery-cached
/// `a0_t_mont_centered` and `b_t_mont_centered` via 6 × 7 SIMD dot products.
pub(super) fn mul_ab_ntt_row(
    cached: &CachedMpkNtt,
    row: usize,
    vec_centered: &[[i32; MP12_N]; TKD_SK_POLYS_MP12],
) -> [u32; MP12_N] {
    let mut acc = [0u32; MP12_N];
    let col_ref = |col: usize| -> &[i32; MP12_N] {
        if col < TKD_M0_MP12 {
            &cached.a0.a0_t_mont_centered[col][row]
        } else {
            &cached.b_t_mont_centered[col - TKD_M0_MP12][row]
        }
    };
    for chunk in 0..6 {
        let base = chunk * 7;
        let lhs = core::array::from_fn(|j| col_ref(base + j));
        let rhs = core::array::from_fn(|j| &vec_centered[base + j]);
        dot7_mont_add_canon(lhs, rhs, &mut acc);
    }
    acc
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn dot6_mont_add_canon(
    rows_mont: &[[i32; MP12_N]; TKD_K_MP12],
    s_centered: &[[i32; MP12_N]; TKD_K_MP12],
    c_canon: &mut [u32; MP12_N],
) {
    unsafe {
        use core::arch::aarch64::*;
        let vq = vdupq_n_s32(Q_I32_MP12);
        let uq = vdupq_n_u32(Q_MP12);
        let vq_inv = vdupq_n_s32(Q_INV_I32_MP12);
        for slot in (0..MP12_N).step_by(4) {
            let a0 = vld1q_s32(rows_mont[0].as_ptr().add(slot));
            let b0 = vld1q_s32(s_centered[0].as_ptr().add(slot));
            let mut lo = vmull_s32(vget_low_s32(a0), vget_low_s32(b0));
            let mut hi = vmull_high_s32(a0, b0);
            for r in 1..TKD_K_MP12 {
                let ar = vld1q_s32(rows_mont[r].as_ptr().add(slot));
                let br = vld1q_s32(s_centered[r].as_ptr().add(slot));
                lo = vmlal_s32(lo, vget_low_s32(ar), vget_low_s32(br));
                hi = vmlal_high_s32(hi, ar, br);
            }
            let p_low32 = vuzp1q_s32(vreinterpretq_s32_s64(lo), vreinterpretq_s32_s64(hi));
            let m = vmulq_s32(p_low32, vq_inv);
            lo = vmlsl_s32(lo, vget_low_s32(m), vget_low_s32(vq));
            hi = vmlsl_high_s32(hi, m, vq);
            let red = vuzp2q_s32(vreinterpretq_s32_s64(lo), vreinterpretq_s32_s64(hi));
            let x = vreinterpretq_s32_u32(vld1q_u32(c_canon.as_ptr().add(slot)));
            let sum = vaddq_s32(x, red);
            let pos = vreinterpretq_u32_s32(vaddq_s32(sum, vandq_s32(vshrq_n_s32(sum, 31), vq)));
            let canon = vminq_u32(pos, vsubq_u32(pos, uq));
            vst1q_u32(c_canon.as_mut_ptr().add(slot), canon);
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
#[inline(always)]
fn dot6_mont_add_canon(
    rows_mont: &[[i32; MP12_N]; TKD_K_MP12],
    s_centered: &[[i32; MP12_N]; TKD_K_MP12],
    c_canon: &mut [u32; MP12_N],
) {
    unsafe {
        use core::arch::x86_64::*;
        let vq = _mm256_set1_epi32(Q_I32_MP12);
        let vq_inv = _mm256_set1_epi32(Q_INV_I32_MP12);
        for slot in (0..MP12_N).step_by(8) {
            let a0 = _mm256_loadu_si256(rows_mont[0].as_ptr().add(slot) as *const __m256i);
            let b0 = _mm256_loadu_si256(s_centered[0].as_ptr().add(slot) as *const __m256i);
            let mut sum_ev = _mm256_mul_epi32(a0, b0);
            let mut sum_od = _mm256_mul_epi32(_mm256_srli_epi64::<32>(a0), _mm256_srli_epi64::<32>(b0));
            for r in 1..TKD_K_MP12 {
                let ar = _mm256_loadu_si256(rows_mont[r].as_ptr().add(slot) as *const __m256i);
                let br = _mm256_loadu_si256(s_centered[r].as_ptr().add(slot) as *const __m256i);
                sum_ev = _mm256_add_epi64(sum_ev, _mm256_mul_epi32(ar, br));
                sum_od = _mm256_add_epi64(
                    sum_od,
                    _mm256_mul_epi32(_mm256_srli_epi64::<32>(ar), _mm256_srli_epi64::<32>(br)),
                );
            }
            let m_ev = _mm256_mul_epi32(sum_ev, vq_inv);
            let diff_ev = _mm256_sub_epi64(sum_ev, _mm256_mul_epi32(m_ev, vq));
            let m_od = _mm256_mul_epi32(sum_od, vq_inv);
            let diff_od = _mm256_sub_epi64(sum_od, _mm256_mul_epi32(m_od, vq));
            let red = _mm256_blend_epi32::<0xAA>(_mm256_srli_epi64::<32>(diff_ev), diff_od);

            let x = _mm256_loadu_si256(c_canon.as_ptr().add(slot) as *const __m256i);
            let sum = _mm256_add_epi32(x, red);
            let pos = _mm256_add_epi32(sum, _mm256_and_si256(_mm256_srai_epi32::<31>(sum), vq));
            let canon = _mm256_min_epu32(pos, _mm256_sub_epi32(pos, vq));
            _mm256_storeu_si256(c_canon.as_mut_ptr().add(slot) as *mut __m256i, canon);
        }
    }
}

#[cfg(not(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "avx2")
)))]
#[inline]
fn dot6_mont_add_canon(
    rows_mont: &[[i32; MP12_N]; TKD_K_MP12],
    s_centered: &[[i32; MP12_N]; TKD_K_MP12],
    c_canon: &mut [u32; MP12_N],
) {
    for slot in 0..MP12_N {
        let sum = (rows_mont[0][slot] as i64) * (s_centered[0][slot] as i64)
            + (rows_mont[1][slot] as i64) * (s_centered[1][slot] as i64)
            + (rows_mont[2][slot] as i64) * (s_centered[2][slot] as i64)
            + (rows_mont[3][slot] as i64) * (s_centered[3][slot] as i64)
            + (rows_mont[4][slot] as i64) * (s_centered[4][slot] as i64)
            + (rows_mont[5][slot] as i64) * (s_centered[5][slot] as i64);
        let red = mont_reduce_signed_mp12(sum);
        c_canon[slot] = canon_signed_2q_mp12((c_canon[slot] as i32) + red);
    }
}

struct CachedIdentitySyndrome {
    u_mont_centered: [[i32; MP12_N]; TKD_K_MP12],
}

fn get_cached_identity_syndrome_ntt(
    mpk_digest: &[u8; 32],
    canister_scope: &str,
    identity: &str,
) -> Arc<CachedIdentitySyndrome> {
    use sha2::Digest;
    use std::sync::atomic::{AtomicU64, Ordering};
    static ID_CACHE: OnceLock<RwLock<BTreeMap<[u8; 32], (Arc<CachedIdentitySyndrome>, AtomicU64)>>> =
        OnceLock::new();
    let mut h = sha2::Sha256::new();
    sha2::Digest::update(&mut h, b"RTA-TKD-ID-CACHE-KEY-V3|");
    sha2::Digest::update(&mut h, mpk_digest);
    sha2::Digest::update(&mut h, (canister_scope.len() as u32).to_be_bytes());
    sha2::Digest::update(&mut h, canister_scope.as_bytes());
    sha2::Digest::update(&mut h, (identity.len() as u32).to_be_bytes());
    sha2::Digest::update(&mut h, identity.as_bytes());
    let key: [u8; 32] = h.finalize().into();

    let cache = ID_CACHE.get_or_init(|| RwLock::new(BTreeMap::new()));
    if let Some((found, last_used)) = cache.read().unwrap().get(&key) {
        last_used.store(next_tkd_lru_tick(), Ordering::Relaxed);
        return Arc::clone(found);
    }
    let u_id = hash_identity_to_syndrome_mp12(mpk_digest, canister_scope, identity);
    let u_mont_centered: [[i32; MP12_N]; TKD_K_MP12] = core::array::from_fn(|r| {
        let u_ntt = u_id[r].ntt().0;
        core::array::from_fn(|s| center_mp12(to_mont_mp12(u_ntt[s])))
    });
    let built = Arc::new(CachedIdentitySyndrome { u_mont_centered });
    let mut w = cache.write().unwrap();
    if w.len() >= 64 && !w.contains_key(&key) {
        if let Some(evict) = w
            .iter()
            .min_by_key(|(_, (_, tick))| tick.load(Ordering::Relaxed))
            .map(|(k, _)| *k)
        {
            w.remove(&evict);
        }
    }
    w.insert(key, (Arc::clone(&built), AtomicU64::new(next_tkd_lru_tick())));
    built
}

#[inline]
pub(super) fn derive_fo_g_coins(
    mpk_digest: &[u8; 32],
    canister_scope: &str,
    identity: &str,
    seed_m: &[u8; 32],
) -> ([u8; 32], [u8; 32], [u8; 12]) {
    use sha2::Digest;
    let mut h0 = sha2::Sha512::new();
    sha2::Digest::update(&mut h0, b"RTA-TKD-FO-G-RK-V3|");
    sha2::Digest::update(&mut h0, mpk_digest);
    sha2::Digest::update(&mut h0, (canister_scope.len() as u32).to_be_bytes());
    sha2::Digest::update(&mut h0, canister_scope.as_bytes());
    sha2::Digest::update(&mut h0, (identity.len() as u32).to_be_bytes());
    sha2::Digest::update(&mut h0, identity.as_bytes());
    sha2::Digest::update(&mut h0, seed_m);
    let mut rk_full: [u8; 64] = h0.finalize().into();

    let mut r_coins = [0u8; 32];
    let mut k_aead = [0u8; 32];
    r_coins.copy_from_slice(&rk_full[..32]);
    k_aead.copy_from_slice(&rk_full[32..64]);
    rk_full.zeroize();

    let mut h1 = sha2::Sha256::new();
    sha2::Digest::update(&mut h1, b"RTA-TKD-FO-G-IV-V3|");
    sha2::Digest::update(&mut h1, r_coins);
    let mut iv_full: [u8; 32] = h1.finalize().into();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv_full[..12]);
    iv_full.zeroize();
    (r_coins, k_aead, nonce)
}

#[inline]
fn derive_fo_reject_key_nonce(fo_reject_seed: &[u8; 32], seed_m: &[u8; 32]) -> ([u8; 32], [u8; 12]) {
    use sha2::Digest;
    let mut h = sha2::Sha512::new();
    sha2::Digest::update(&mut h, b"RTA-TKD-FO-REJ-KN-V3|");
    sha2::Digest::update(&mut h, fo_reject_seed);
    sha2::Digest::update(&mut h, seed_m);
    let mut out: [u8; 64] = h.finalize().into();
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    key.copy_from_slice(&out[..32]);
    nonce.copy_from_slice(&out[32..44]);
    out.zeroize();
    (key, nonce)
}

#[inline]
fn build_ibe_aad(mpk_digest: &[u8; 32], canister_scope: &str, identity: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(28 + 32 + canister_scope.len() + identity.len());
    aad.extend_from_slice(b"RTA-TKD-IBE-AAD-V3|");
    aad.push(TKD_IBE_CT_VERSION);
    aad.extend_from_slice(mpk_digest);
    aad.extend_from_slice(&(canister_scope.len() as u32).to_be_bytes());
    aad.extend_from_slice(canister_scope.as_bytes());
    aad.extend_from_slice(&(identity.len() as u32).to_be_bytes());
    aad.extend_from_slice(identity.as_bytes());
    aad
}

const TOTAL_FO_CBD_POLYS: usize = TKD_K_MP12 + TKD_SK_POLYS_MP12 + 1;

/// Expands `49 * 256 = 12,544` deterministic `CBD_4` coin bytes across 4 parallel SIMD `SHAKE256`
/// streams (`4 × 3,328 B` = `25` permutations instead of `93` serial blocks; `RTA-CN-UPGRADE` §4.1).
#[inline]
fn sample_fo_cbd4_bytes_simd(
    r_coins: &[u8; 32],
) -> Zeroizing<[u8; 52 * MP12_N]> {
    use crate::keccak_simd::Shake256x4;
    const TAG: &[u8; 25] = b"RTA-TKD-FO-CBD4-SIMD-V1|\0";
    let mut seeds = [[0u8; 58]; 4];
    for lane in 0..4 {
        seeds[lane][..25].copy_from_slice(TAG);
        seeds[lane][25..57].copy_from_slice(r_coins);
        seeds[lane][57] = lane as u8;
    }
    let mut xof = Shake256x4::absorb_short([&seeds[0], &seeds[1], &seeds[2], &seeds[3]]);
    seeds.zeroize();
    let mut raw = Zeroizing::new([0u8; 52 * MP12_N]);
    let chunk = 13 * MP12_N;
    let (s0, rest) = raw.split_at_mut(chunk);
    let (s1, rest) = rest.split_at_mut(chunk);
    let (s2, s3) = rest.split_at_mut(chunk);
    xof.squeeze_lockstep([s0, s1, s2, s3]);
    raw
}

/// Streaming L1-hot KEM packer (4-way SIMD `SHAKE256` + SIMD `CBD_4` + 2-pass SIMD NTT + fused `Compress_27`).
pub(super) fn pack_deterministic_kem_streaming(
    cached: &CachedMpkNtt,
    u_mont_centered: &[[i32; MP12_N]; TKD_K_MP12],
    seed_m: &[u8; 32],
    r_coins: &[u8; 32],
) -> Vec<u8> {
    let raw_cbd = sample_fo_cbd4_bytes_simd(r_coins);
    let cbd_slice = |idx: usize| -> &[u8; MP12_N] {
        debug_assert!(idx < TOTAL_FO_CBD_POLYS);
        raw_cbd[idx * MP12_N..(idx + 1) * MP12_N]
            .try_into()
            .unwrap()
    };
    let mut cbd_buf = [0i32; MP12_N];

    let mut s_centered = [[0i32; MP12_N]; TKD_K_MP12];
    for (row_idx, s_row) in s_centered.iter_mut().enumerate() {
        cbd4_from_bytes(cbd_slice(row_idx), &mut cbd_buf);
        let sp = ntt256_small_signed_to_canon(&mut cbd_buf);
        center_u32_to_i32_mp12(&sp, s_row);
    }

    let mut kem_packed = vec![0u8; TKD_CT_KEM_PACKED_BYTES];
    for col in 0..TKD_M0_MP12 {
        cbd4_from_bytes(cbd_slice(TKD_K_MP12 + col), &mut cbd_buf);
        let mut c_poly = ntt256_small_signed_to_canon(&mut cbd_buf);
        dot6_mont_add_canon(&cached.a0.a0_t_mont_centered[col], &s_centered, &mut c_poly);
        let off = col * TKD_CT_C_POLY_BYTES;
        inv_ntt256_fused_pack_27(&mut c_poly, &mut kem_packed[off..off + TKD_CT_C_POLY_BYTES]);
    }
    for col in 0..TKD_M1_MP12 {
        let abs_col = TKD_M0_MP12 + col;
        cbd4_from_bytes(cbd_slice(TKD_K_MP12 + abs_col), &mut cbd_buf);
        let mut c_poly = ntt256_small_signed_to_canon(&mut cbd_buf);
        dot6_mont_add_canon(&cached.b_t_mont_centered[col], &s_centered, &mut c_poly);
        let off = abs_col * TKD_CT_C_POLY_BYTES;
        inv_ntt256_fused_pack_27(&mut c_poly, &mut kem_packed[off..off + TKD_CT_C_POLY_BYTES]);
    }

    let mut acc = [0u32; MP12_N];
    dot6_mont_add_canon(u_mont_centered, &s_centered, &mut acc);
    inv_ntt256_in_place(&mut acc);
    cbd4_from_bytes(cbd_slice(TKD_K_MP12 + TKD_SK_POLYS_MP12), &mut cbd_buf);
    let half_q = (Q_MP12 + 1) / 2;
    let cv_off = TKD_SK_POLYS_MP12 * TKD_CT_C_POLY_BYTES;
    for bit_idx in 0..MP12_N {
        let mut v = canon_signed_2q_mp12((acc[bit_idx] as i32) + cbd_buf[bit_idx]);
        let bit = ((seed_m[bit_idx >> 3] >> (bit_idx & 7)) & 1) as u32;
        v = add_mp12_fast(v, half_q * bit);
        kem_packed[cv_off + bit_idx] = compress_8(v);
    }
    cbd_buf.zeroize();
    s_centered.zeroize();
    acc.zeroize();
    kem_packed
}

/// Streaming constant-time FO re-encryption verifier (4-way SIMD `SHAKE256` + SIMD `CBD_4` + fused `Compress_27`).
fn verify_deterministic_kem_streaming(
    cached: &CachedMpkNtt,
    u_mont_centered: &[[i32; MP12_N]; TKD_K_MP12],
    seed_m: &[u8; 32],
    r_coins: &[u8; 32],
    kem_packed: &[u8],
) -> u64 {
    let raw_cbd = sample_fo_cbd4_bytes_simd(r_coins);
    let cbd_slice = |idx: usize| -> &[u8; MP12_N] {
        debug_assert!(idx < TOTAL_FO_CBD_POLYS);
        raw_cbd[idx * MP12_N..(idx + 1) * MP12_N]
            .try_into()
            .unwrap()
    };
    let mut cbd_buf = [0i32; MP12_N];

    let mut s_centered = [[0i32; MP12_N]; TKD_K_MP12];
    for (row_idx, s_row) in s_centered.iter_mut().enumerate() {
        cbd4_from_bytes(cbd_slice(row_idx), &mut cbd_buf);
        let sp = ntt256_small_signed_to_canon(&mut cbd_buf);
        center_u32_to_i32_mp12(&sp, s_row);
    }

    let mut diff_acc = 0u64;
    for col in 0..TKD_M0_MP12 {
        cbd4_from_bytes(cbd_slice(TKD_K_MP12 + col), &mut cbd_buf);
        let mut c_poly = ntt256_small_signed_to_canon(&mut cbd_buf);
        dot6_mont_add_canon(&cached.a0.a0_t_mont_centered[col], &s_centered, &mut c_poly);
        let off = col * TKD_CT_C_POLY_BYTES;
        diff_acc |= inv_ntt256_fused_diff_27(
            &mut c_poly,
            &kem_packed[off..off + TKD_CT_C_POLY_BYTES],
        );
    }
    for col in 0..TKD_M1_MP12 {
        let abs_col = TKD_M0_MP12 + col;
        cbd4_from_bytes(cbd_slice(TKD_K_MP12 + abs_col), &mut cbd_buf);
        let mut c_poly = ntt256_small_signed_to_canon(&mut cbd_buf);
        dot6_mont_add_canon(&cached.b_t_mont_centered[col], &s_centered, &mut c_poly);
        let off = abs_col * TKD_CT_C_POLY_BYTES;
        diff_acc |= inv_ntt256_fused_diff_27(
            &mut c_poly,
            &kem_packed[off..off + TKD_CT_C_POLY_BYTES],
        );
    }

    let mut acc = [0u32; MP12_N];
    dot6_mont_add_canon(u_mont_centered, &s_centered, &mut acc);
    inv_ntt256_in_place(&mut acc);
    cbd4_from_bytes(cbd_slice(TKD_K_MP12 + TKD_SK_POLYS_MP12), &mut cbd_buf);
    let half_q = (Q_MP12 + 1) / 2;
    let cv_raw = &kem_packed[TKD_SK_POLYS_MP12 * TKD_CT_C_POLY_BYTES..];
    for bit_idx in 0..MP12_N {
        let mut v = canon_signed_2q_mp12((acc[bit_idx] as i32) + cbd_buf[bit_idx]);
        let bit = ((seed_m[bit_idx >> 3] >> (bit_idx & 7)) & 1) as u32;
        v = add_mp12_fast(v, half_q * bit);
        diff_acc |= (compress_8(v) ^ cv_raw[bit_idx]) as u64;
    }
    cbd_buf.zeroize();
    s_centered.zeroize();
    acc.zeroize();
    diff_acc
}

/// Fallible pure offline Fujisaki-Okamoto identity-based encryption (0 STARK, 0 Gas, 0 RPC).
///
/// Validates `mpk` integrity (both on cold and warm cache hits) and returns `Err` instead of
/// panicking on untrusted file/HTTP MPK inputs (`V11`).
pub fn try_tkd_ibe_encrypt<R: Rng>(
    mpk: &TkdIbeMasterPublicKeyV3,
    canister_scope: &str,
    identity: &str,
    plaintext: &[u8],
    rng: &mut R,
) -> Result<TkdIbeCiphertextV3, String> {
    let cached = get_cached_mpk_ntt(mpk)?;
    encrypt_cached(
        &cached,
        &mpk.mpk_digest,
        &mpk.mpk_digest,
        canister_scope,
        identity,
        plaintext,
        rng,
    )
}

pub(super) fn encrypt_cached<R: Rng>(
    cached: &CachedMpkNtt,
    mpk_digest: &[u8; 32],
    binding: &[u8; 32],
    canister_scope: &str,
    identity: &str,
    plaintext: &[u8],
    rng: &mut R,
) -> Result<TkdIbeCiphertextV3, String> {
    let _hw = rta_ct::hw::HardwareCtGuard::enter();
    rta_ct::wiped!(65536, {
        // Sampled inside the block: `wiped!` moves its captures, so a `Copy` seed declared outside
        // would leave an unwiped original in this frame.
        let mut seed_m = [0u8; 32];
        rng.fill(&mut seed_m);
        rta_ct::secret_slice(&seed_m);
        let u_cached = get_cached_identity_syndrome_ntt(mpk_digest, canister_scope, identity);
        let (mut r_coins, mut k_aead, nonce_bytes) =
            derive_fo_g_coins(binding, canister_scope, identity, &seed_m);
        rta_ct::secret_slice(&r_coins);
        rta_ct::secret_slice(&k_aead);
        let kem_packed =
            pack_deterministic_kem_streaming(cached, &u_cached.u_mont_centered, &seed_m, &r_coins);
        let aad = build_ibe_aad(binding, canister_scope, identity);

        let mut buf = plaintext.to_vec();
        let cipher = ChaCha20Poly1305::new((&k_aead).into());
        let tag = cipher
            .encrypt_inout_detached((&nonce_bytes).into(), &aad, buf.as_mut_slice().into())
            .map_err(|_| "TKD_AEAD_ENCRYPT_FAILED".to_string());

        seed_m.zeroize();
        r_coins.zeroize();
        k_aead.zeroize();
        let tag = tag?;
        let tag_arr: [u8; 16] = tag.into();
        rta_ct::open_slice(&kem_packed);
        rta_ct::open_slice(&buf);
        rta_ct::open_slice(&tag_arr);

        Ok(TkdIbeCiphertextV3 {
            version: TKD_IBE_CT_VERSION,
            canister_scope: canister_scope.to_string(),
            identity: identity.to_string(),
            kem_packed: ByteBuf::from(kem_packed),
            encrypted_payload: ByteBuf::from(buf),
            aead_tag: ByteArray::new(tag_arr),
            beacon_master_key_id: None,
        })
    });
}

/// Pure offline Fujisaki-Okamoto identity-based encryption for pre-validated MPKs.
/// Prefer [`try_tkd_ibe_encrypt`] whenever `mpk` originates from external files or network I/O.
pub fn tkd_ibe_encrypt<R: Rng>(
    mpk: &TkdIbeMasterPublicKeyV3,
    canister_scope: &str,
    identity: &str,
    plaintext: &[u8],
    rng: &mut R,
) -> TkdIbeCiphertextV3 {
    try_tkd_ibe_encrypt(mpk, canister_scope, identity, plaintext, rng)
        .expect("valid TkdIbeMasterPublicKeyV3")
}

pub use try_tkd_ibe_encrypt as try_pq_tkd_encrypt;
pub use tkd_ibe_encrypt as pq_tkd_encrypt;

/// Deterministically verifies `[A_0 | B] * sk_signed ≡ H_id(MPK, scope, identity) (mod Q_MP12)`,
/// `||sk_signed||_∞ <= TKD_BETA_SK`, and `||sk_signed||_2^2 <= TKD_MAX_SK_L2_SQ` (`VK-09`).
pub fn verify_derived_identity_key(
    mpk: &TkdIbeMasterPublicKeyV3,
    canister_scope: &str,
    identity: &str,
    sk_signed: &[[i32; MP12_N]; TKD_SK_POLYS_MP12],
) -> Result<Box<[[u32; MP12_N]; TKD_SK_POLYS_MP12]>, String> {
    let mut l2_sq_sum = 0u128;
    for poly in sk_signed.iter() {
        for &coeff in poly.iter() {
            let abs_c = coeff.unsigned_abs();
            if abs_c > TKD_BETA_SK as u32 {
                return Err("TKD_SK_NORM_EXCEEDED".into());
            }
            l2_sq_sum = l2_sq_sum.saturating_add((abs_c as u128) * (abs_c as u128));
        }
    }
    if l2_sq_sum > TKD_MAX_SK_L2_SQ {
        return Err("TKD_SK_L2_NORM_EXCEEDED".into());
    }
    let cached = get_cached_mpk_ntt(mpk)?;
    let mut sk_ntt = box_array([0u32; MP12_N]);
    let mut sk_centered = box_array([0i32; MP12_N]);
    for k in 0..TKD_SK_POLYS_MP12 {
        let p = PolyMp12(core::array::from_fn(|m| signed_to_mp12(sk_signed[k][m] as i64)));
        sk_ntt[k] = p.ntt().0;
        center_u32_to_i32_mp12(&sk_ntt[k], &mut sk_centered[k]);
    }

    let u_expected = hash_identity_to_syndrome_mp12(&mpk.mpk_digest, canister_scope, identity);
    for row in 0..TKD_K_MP12 {
        let mut row_ntt = mul_ab_ntt_row(&cached, row, &sk_centered);
        inv_ntt256_in_place(&mut row_ntt);
        if row_ntt != u_expected[row].0 {
            for p in sk_centered.iter_mut() {
                p.zeroize();
            }
            return Err(format!(
                "TKD_SK_SYNDROME_MISMATCH: [A_0 | B] * sk_id != H_id on row {row}"
            ));
        }
    }
    for p in sk_centered.iter_mut() {
        p.zeroize();
    }
    Ok(sk_ntt)
}

/// Constructs a verified, slim NTT-cached [`TkdDerivedIdentityKeyV3`] (`ZeroizeOnDrop`, `VK-10`).
pub fn build_derived_identity_key(
    mpk: &TkdIbeMasterPublicKeyV3,
    canister_scope: &str,
    identity: &str,
    sk_signed: Box<[[i32; MP12_N]; TKD_SK_POLYS_MP12]>,
) -> Result<TkdDerivedIdentityKeyV3, String> {
    let mut sk_signed = SecretMatrix(sk_signed);
    let cached_mpk = get_cached_mpk_ntt(mpk)?;
    let mut sk_polys_ntt = verify_derived_identity_key(mpk, canister_scope, identity, &sk_signed)?;
    let sk_ntt_mont_centered = box_array_from_fn(|k| {
        core::array::from_fn(|s| center_mp12(to_mont_mp12(sk_polys_ntt[k][s])))
    });
    for p in sk_polys_ntt.iter_mut() {
        p.zeroize();
    }
    let u_id = hash_identity_to_syndrome_mp12(&mpk.mpk_digest, canister_scope, identity);
    let mut u_id_ntt: [[u32; MP12_N]; TKD_K_MP12] = core::array::from_fn(|r| u_id[r].ntt().0);
    let u_id_mont_centered: [[i32; MP12_N]; TKD_K_MP12] = core::array::from_fn(|r| {
        core::array::from_fn(|s| center_mp12(to_mont_mp12(u_id_ntt[r][s])))
    });
    u_id_ntt.zeroize();

    let mut scope_h = Sha3_256::new();
    scope_h.update(b"RTA-TKD-SCOPE-V3|");
    scope_h.update((canister_scope.len() as u32).to_be_bytes());
    scope_h.update(canister_scope.as_bytes());
    let scope_digest: [u8; 32] = scope_h.finalize();

    let packed = Zeroizing::new(pack_sk_signed_20bit(&sk_signed)?);
    let mut digest = Sha3_256::new();
    digest.update(b"RTA-TKD-SK-DIGEST-V1|");
    digest.update(&*mpk.mpk_digest);
    digest.update(scope_digest);
    digest.update((identity.len() as u32).to_be_bytes());
    digest.update(identity.as_bytes());
    digest.update(&*packed);
    let sk_digest = digest.finalize();

    let mut rej_h = Sha3_256::new();
    rej_h.update(b"RTA-TKD-FO-REJ-SEED-V3|");
    rej_h.update(&*mpk.mpk_digest);
    rej_h.update(&scope_digest);
    rej_h.update((identity.len() as u32).to_be_bytes());
    rej_h.update(identity.as_bytes());
    for p in sk_signed.0.iter_mut() {
        for c in p.iter() {
            rej_h.update(c.to_le_bytes());
        }
        p.zeroize();
    }
    let fo_reject_seed: [u8; 32] = rej_h.finalize();

    Ok(TkdDerivedIdentityKeyV3 {
        mpk_digest: *mpk.mpk_digest,
        scope_digest,
        canister_scope: canister_scope.to_string(),
        sub_identity: identity.as_bytes().to_vec(),
        sk_ntt_mont_centered,
        u_id_mont_centered,
        fo_reject_seed,
        sk_digest,
        cached_mpk,
    })
}

/// Pure offline Fujisaki-Okamoto decryption using a cached [`TkdDerivedIdentityKeyV3`]
/// (offline reuse, constant-time FO re-encryption + implicit rejection).
pub fn tkd_ibe_decrypt(
    mpk: &TkdIbeMasterPublicKeyV3,
    sk_id: &TkdDerivedIdentityKeyV3,
    ciphertext: &TkdIbeCiphertextV3,
) -> Result<Vec<u8>, String> {
    if mpk.version != 3
        || mpk.b_packed.len() != TKD_MPK_B_PACKED_BYTES
        || !ct_eq_bytes(&*mpk.mpk_digest, &sk_id.mpk_digest)
        || !ct_eq_bytes(&*mpk.rho_a, &sk_id.cached_mpk.rho_a)
        || (!Arc::ptr_eq(&mpk.b_packed, &sk_id.cached_mpk.b_packed)
            && mpk.b_packed.as_slice() != sk_id.cached_mpk.b_packed.as_slice())
    {
        return Err("TKD_MPK_DIGEST_MISMATCH".into());
    }
    decrypt_cached(&mpk.mpk_digest, sk_id, ciphertext)
}

/// Adversarial rule-drop audit entry point (`RULE_TKD_FO_REENCRYPT_CHECK` disabled via
/// compile-time `ENFORCE_FO = false`), proving that omitting the Fujisaki-Okamoto deterministic
/// KEM re-encryption check exposes a boundary-perturbation reaction key-recovery oracle.
///
/// **NEVER** call outside `crates/rta-testkit/tests/dropped_rules_audit.rs`.
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[doc(hidden)]
pub fn __audit_tkd_ibe_decrypt_rule_dropped_no_fo(
    mpk: &TkdIbeMasterPublicKeyV3,
    sk_id: &TkdDerivedIdentityKeyV3,
    ciphertext: &TkdIbeCiphertextV3,
) -> Result<Vec<u8>, String> {
    if mpk.version != 3
        || mpk.b_packed.len() != TKD_MPK_B_PACKED_BYTES
        || !ct_eq_bytes(&*mpk.mpk_digest, &sk_id.mpk_digest)
    {
        return Err("TKD_MPK_DIGEST_MISMATCH".into());
    }
    let id_str = core::str::from_utf8(&sk_id.sub_identity)
        .map_err(|_| "INVALID_UTF8_IDENTITY".to_string())?;
    ciphertext.validate_structure(&sk_id.canister_scope, id_str)?;
    decrypt_cached_owned_const::<false>(
        &mpk.mpk_digest,
        sk_id,
        &ciphertext.canister_scope,
        &ciphertext.identity,
        &ciphertext.kem_packed,
        ciphertext.encrypted_payload.to_vec(),
        &ciphertext.aead_tag,
    )
}

/// Low-level helper returning `(27-bit compressed poly bytes, 8-bit cv)` helpers for tests/audits.
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[doc(hidden)]
pub fn __audit_repack_tweaked_first_coeff(
    kem_packed: &[u8],
    poly_idx: usize,
    coeff0_delta: i32,
) -> Result<Vec<u8>, String> {
    if kem_packed.len() != TKD_CT_KEM_PACKED_BYTES || poly_idx >= TKD_SK_POLYS_MP12 {
        return Err("INVALID_TKD_IBE_KEM_LEN".into());
    }
    let mut out = kem_packed.to_vec();
    let off = poly_idx * TKD_CT_C_POLY_BYTES;
    let mut poly = [0u32; MP12_N];
    unpack_one_poly_decompressed_27(&out[off..off + TKD_CT_C_POLY_BYTES], &mut poly);
    poly[0] = signed_to_mp12(poly[0] as i64 + coeff0_delta as i64);
    pack_one_poly_compressed_27(&poly, &mut out[off..off + TKD_CT_C_POLY_BYTES]);
    Ok(out)
}

/// Low-level helper deriving `(r_coins, k_aead, nonce)` and IBE AAD for FO IND-CCA2 audit tests.
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[doc(hidden)]
pub fn __audit_derive_fo_aead_and_aad(
    mpk_digest: &[u8; 32],
    canister_scope: &str,
    identity: &str,
    seed_m: &[u8; 32],
) -> ([u8; 32], [u8; 32], [u8; 12], Vec<u8>) {
    let (r_coins, k_aead, nonce) = derive_fo_g_coins(mpk_digest, canister_scope, identity, seed_m);
    let aad = build_ibe_aad(mpk_digest, canister_scope, identity);
    (r_coins, k_aead, nonce, aad)
}

/// Low-level helper building a deterministic FO-IBE ciphertext from an explicit `seed_m` (for KAT
/// and `RULE_TKD_FO_REENCRYPT_CHECK` boundary-perturbation tests).
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
#[doc(hidden)]
pub fn __audit_encrypt_with_explicit_seed(
    mpk: &TkdIbeMasterPublicKeyV3,
    canister_scope: &str,
    identity: &str,
    plaintext: &[u8],
    seed_m: &[u8; 32],
) -> Result<TkdIbeCiphertextV3, String> {
    let cached = get_cached_mpk_ntt(mpk)?;
    let u_cached = get_cached_identity_syndrome_ntt(&mpk.mpk_digest, canister_scope, identity);
    let (r_coins, k_aead, nonce_bytes) =
        derive_fo_g_coins(&mpk.mpk_digest, canister_scope, identity, seed_m);
    let kem_packed =
        pack_deterministic_kem_streaming(&cached, &u_cached.u_mont_centered, seed_m, &r_coins);
    let aad = build_ibe_aad(&mpk.mpk_digest, canister_scope, identity);
    let mut buf = plaintext.to_vec();
    let cipher = ChaCha20Poly1305::new((&k_aead).into());
    let tag = cipher
        .encrypt_inout_detached((&nonce_bytes).into(), &aad, buf.as_mut_slice().into())
        .map_err(|_| "TKD_AEAD_ENCRYPT_FAILED".to_string())?;
    Ok(TkdIbeCiphertextV3 {
        version: TKD_IBE_CT_VERSION,
        canister_scope: canister_scope.to_string(),
        identity: identity.to_string(),
        kem_packed: ByteBuf::from(kem_packed),
        encrypted_payload: ByteBuf::from(buf),
        aead_tag: ByteArray::new(tag.into()),
        beacon_master_key_id: None,
    })
}

fn decrypt_cached(
    binding: &[u8; 32],
    sk_id: &TkdDerivedIdentityKeyV3,
    ciphertext: &TkdIbeCiphertextV3,
) -> Result<Vec<u8>, String> {
    let id_str = core::str::from_utf8(&sk_id.sub_identity)
        .map_err(|_| "INVALID_UTF8_IDENTITY".to_string())?;
    ciphertext.validate_structure(&sk_id.canister_scope, id_str)?;
    if ciphertext
        .beacon_master_key_id
        .is_some_and(|key| *key != sk_id.cached_mpk.key_id)
    {
        return Err("BEACON_SEED_MASTER_MISMATCH".into());
    }
    decrypt_cached_owned(
        binding,
        sk_id,
        &ciphertext.canister_scope,
        &ciphertext.identity,
        &ciphertext.kem_packed,
        ciphertext.encrypted_payload.to_vec(),
        &ciphertext.aead_tag,
    )
}

pub(super) fn decrypt_cached_owned(
    binding: &[u8; 32],
    sk_id: &TkdDerivedIdentityKeyV3,
    canister_scope: &str,
    identity: &str,
    kem_packed: &[u8],
    buf: Vec<u8>,
    aead_tag: &[u8; 16],
) -> Result<Vec<u8>, String> {
    decrypt_cached_owned_const::<true>(
        binding,
        sk_id,
        canister_scope,
        identity,
        kem_packed,
        buf,
        aead_tag,
    )
}

fn decrypt_cached_owned_const<const ENFORCE_FO: bool>(
    binding: &[u8; 32],
    sk_id: &TkdDerivedIdentityKeyV3,
    canister_scope: &str,
    identity: &str,
    kem_packed: &[u8],
    mut buf: Vec<u8>,
    aead_tag: &[u8; 16],
) -> Result<Vec<u8>, String> {
    let binding_arr = *binding;
    let tag_arr = *aead_tag;
    let _hw = rta_ct::hw::HardwareCtGuard::enter();
    rta_ct::run_and_wipe_stack::<65536, _>(move || {
    let id_str = core::str::from_utf8(&sk_id.sub_identity)
        .map_err(|_| "INVALID_UTF8_IDENTITY".to_string())?;
    if canister_scope != sk_id.canister_scope || identity != id_str {
        buf.zeroize();
        return Err("TKD_IBE_CT_IDENTITY_MISMATCH".into());
    }
    if kem_packed.len() != TKD_CT_KEM_PACKED_BYTES {
        buf.zeroize();
        return Err(format!(
            "INVALID_TKD_IBE_KEM_LEN: expected {TKD_CT_KEM_PACKED_BYTES}, got {}",
            kem_packed.len()
        ));
    }

    let cached = &sk_id.cached_mpk;

    // Decompress 27-bit coefficient-domain `c`, transform to NTT, and accumulate `<c_ntt, sk_ntt>`:
    let mut inner = [0u32; MP12_N];
    let mut c_ntt_buf = [0u32; MP12_N];
    let mut c_chunk = [[0i32; MP12_N]; 7];
    for chunk in 0..6 {
        let base = chunk * 7;
        for j in 0..7 {
            let off = (base + j) * TKD_CT_C_POLY_BYTES;
            unpack_one_poly_decompressed_27(
                &kem_packed[off..off + TKD_CT_C_POLY_BYTES],
                &mut c_ntt_buf,
            );
            ntt256_in_place(&mut c_ntt_buf);
            center_u32_to_i32_mp12(&c_ntt_buf, &mut c_chunk[j]);
        }
        let sk_refs = core::array::from_fn(|j| &sk_id.sk_ntt_mont_centered[base + j]);
        let c_refs = core::array::from_fn(|j| &c_chunk[j]);
        dot7_mont_add_canon(sk_refs, c_refs, &mut inner);
    }
    c_ntt_buf.zeroize();
    c_chunk.zeroize();
    inv_ntt256_in_place(&mut inner);

    // Decode 256-bit `seed_m` from `cv - inner` around `0` vs `Q/2`:
    let cv_raw = &kem_packed[TKD_SK_POLYS_MP12 * TKD_CT_C_POLY_BYTES..];
    let mut seed_m = [0u8; 32];
    let q_quarter = (Q_MP12 / 4) as i32;
    for bit_idx in 0..MP12_N {
        let cv_c = decompress_8(cv_raw[bit_idx]);
        let diff = sub_mp12_fast(cv_c, inner[bit_idx]);
        let centered_abs = center_mp12(diff).abs();
        let bit = (centered_abs > q_quarter) as u8;
        seed_m[bit_idx >> 3] |= bit << (bit_idx & 7);
    }

    inner.zeroize();
    // Constant-time streaming FO re-encryption check (`2 KB` L1 working set!):
    let (mut r_coins, mut k_honest, n_honest) =
        derive_fo_g_coins(&binding_arr, &sk_id.canister_scope, id_str, &seed_m);
    let diff_acc = if ENFORCE_FO {
        verify_deterministic_kem_streaming(
            cached,
            &sk_id.u_id_mont_centered,
            &seed_m,
            &r_coins,
            kem_packed,
        )
    } else {
        0
    };
    let (mut k_rej, n_rej) = derive_fo_reject_key_nonce(&sk_id.fo_reject_seed, &seed_m);
    rta_ct::secret_slice(&seed_m);
    rta_ct::secret_slice(&r_coins);
    rta_ct::secret_slice(&k_honest);
    rta_ct::secret_slice(&k_rej);

    let ok_mask = rta_ct::black_box_mask(0u8.wrapping_sub((diff_acc == 0) as u8));
    let mut k_use = [0u8; 32];
    let mut n_use = [0u8; 12];
    for i in 0..32 {
        k_use[i] = (k_honest[i] & ok_mask) | (k_rej[i] & !ok_mask);
    }
    for i in 0..12 {
        n_use[i] = (n_honest[i] & ok_mask) | (n_rej[i] & !ok_mask);
    }

    let aad = build_ibe_aad(&binding_arr, canister_scope, identity);
    let cipher = ChaCha20Poly1305::new((&k_use).into());
    let res = cipher.decrypt_inout_detached(
        (&n_use).into(),
        &aad,
        buf.as_mut_slice().into(),
        (&tag_arr).into(),
    );

    seed_m.zeroize();
    r_coins.zeroize();
    k_honest.zeroize();
    k_rej.zeroize();
    k_use.zeroize();
    n_use.zeroize();

    let auth_ok = rta_ct::open(res.is_ok() && diff_acc == 0);
    if !auth_ok {
        buf.zeroize();
        return Err("TKD_IBE_DECRYPT_AUTH_FAILED".into());
    }
    rta_ct::open_slice(&buf);
    Ok(buf)
    })
}

impl ValidatedTkdMpk {
    /// Zero-re-unpacking `O(1)` offline FO-IBE encryption using the pre-expanded `MPK` handle (`VK-08`).
    pub fn encrypt<R: Rng>(
        &self,
        canister_scope: &str,
        identity: &str,
        plaintext: &[u8],
        rng: &mut R,
    ) -> Result<TkdIbeCiphertextV3, String> {
        encrypt_cached(
            &self.cached,
            self.mpk_digest(),
            self.mpk_digest(),
            canister_scope,
            identity,
            plaintext,
            rng,
        )
    }

    /// Publish a seed under a registered Beacon master. The ledger checks K
    /// against its round directory before accepting the ciphertext.
    pub fn encrypt_registered_beacon_seed<R: Rng>(
        &self,
        chain: &str,
        round: u64,
        seed: &[u8; 32],
        rng: &mut R,
    ) -> Result<TkdIbeCiphertextV3, String> {
        let scope = TkdIdentityScope::BeaconRound { round }.canonical_scope_for_chain(chain);
        let mut ciphertext = self.encrypt(&scope, DEFAULT_STRONG_BEACON_IDENTITY, seed, rng)?;
        ciphertext.beacon_master_key_id = Some(self.master_key_id().into());
        Ok(ciphertext)
    }

    fn check_identity_master(&self, sk_id: &TkdDerivedIdentityKeyV3) -> Result<(), String> {
        // Handles from distinct cache generations may still identify the same MPK.
        if self.cached.key_id != sk_id.cached_mpk.key_id || self.mpk_digest() != &sk_id.mpk_digest {
            return Err("TKD_MPK_DIGEST_MISMATCH".into());
        }
        Ok(())
    }

    pub fn decrypt(
        &self,
        sk_id: &TkdDerivedIdentityKeyV3,
        ciphertext: &TkdIbeCiphertextV3,
    ) -> Result<Vec<u8>, String> {
        self.check_identity_master(sk_id)?;
        decrypt_cached(self.mpk_digest(), sk_id, ciphertext)
    }

    /// Client/recipient offline multi-identity blind-delivery trial decryption with the same
    /// routing rules as [`tkd_ibe_batch_trial_decrypt`].
    pub fn batch_trial_decrypt(
        &self,
        candidates: &[TkdDerivedIdentityKeyV3],
        ciphertext: &TkdIbeCiphertextV3,
    ) -> Result<Option<(usize, Vec<u8>)>, String> {
        for sk in candidates {
            self.check_identity_master(sk)?;
        }
        batch_trial_decrypt_cached(self.mpk_digest(), candidates, ciphertext)
    }
}

/// Client/recipient offline multi-identity blind-delivery SDK routine: scans all candidate
/// derived identity keys under one master public key and returns the unique matching index and
/// plaintext.
///
/// Scope must match. An ordinary ciphertext can omit the identity string for anonymous/blind
/// delivery; registered beacon seeds must retain their public routing fields. (Validator and
/// threshold signer daemons never invoke client IBE decryption.)
///
/// 1. Unpacks and forward-NTT-transforms the 42 ciphertext polynomials `c` **ONCE** (`42` NTTs
///    shared across all `M` candidate identities instead of `42 * M`).
/// 2. Scans all `M` candidate `NTT(sk_id)` keys without early exit, evaluating
///    the `6 × dot7` inner product + `1` `inv_ntt` + lightweight `ChaCha20-Poly1305` session-tag
///    authentication check per candidate and selecting the matching slot via `rta_ct::black_box_mask`.
/// 3. Executes **exactly 1** full Fujisaki-Okamoto deterministic KEM re-encryption check
///    (`verify_deterministic_kem_streaming`) on the selected candidate (or dummy candidate `0` on
///    a full miss). The selected index is used for this lookup before the final check.
pub fn tkd_ibe_batch_trial_decrypt(
    mpk: &TkdIbeMasterPublicKeyV3,
    candidates: &[TkdDerivedIdentityKeyV3],
    ciphertext: &TkdIbeCiphertextV3,
) -> Result<Option<(usize, Vec<u8>)>, String> {
    if mpk.version != 3 || mpk.b_packed.len() != TKD_MPK_B_PACKED_BYTES {
        return Err("TKD_MPK_DIGEST_MISMATCH".into());
    }
    for sk_id in candidates {
        if !ct_eq_bytes(&*mpk.mpk_digest, &sk_id.mpk_digest)
            || !ct_eq_bytes(&*mpk.rho_a, &sk_id.cached_mpk.rho_a)
            || (!Arc::ptr_eq(&mpk.b_packed, &sk_id.cached_mpk.b_packed)
                && mpk.b_packed.as_slice() != sk_id.cached_mpk.b_packed.as_slice())
        {
            return Err("TKD_MPK_DIGEST_MISMATCH".into());
        }
    }
    batch_trial_decrypt_cached(&mpk.mpk_digest, candidates, ciphertext)
}

fn batch_trial_decrypt_cached(
    binding: &[u8; 32],
    candidates: &[TkdDerivedIdentityKeyV3],
    ciphertext: &TkdIbeCiphertextV3,
) -> Result<Option<(usize, Vec<u8>)>, String> {
    let _hw = rta_ct::hw::HardwareCtGuard::enter();
    if ciphertext.version != TKD_IBE_CT_VERSION {
        return Err(format!(
            "UNSUPPORTED_TKD_IBE_CT_VERSION: expected {TKD_IBE_CT_VERSION}, got {}",
            ciphertext.version
        ));
    }
    if ciphertext.kem_packed.len() != TKD_CT_KEM_PACKED_BYTES {
        return Err(format!(
            "INVALID_TKD_IBE_KEM_LEN: expected {TKD_CT_KEM_PACKED_BYTES}, got {}",
            ciphertext.kem_packed.len()
        ));
    }
    if candidates.is_empty() {
        return Ok(None);
    }
    let id_strs: Vec<&str> = candidates
        .iter()
        .map(|sk| {
            core::str::from_utf8(&sk.sub_identity)
                .map_err(|_| "INVALID_UTF8_IDENTITY".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    if let Some(mk_id) = ciphertext.beacon_master_key_id {
        ciphertext.validate_structure(&ciphertext.canister_scope, &ciphertext.identity)?;
        if candidates.iter().any(|sk| *mk_id != sk.cached_mpk.key_id) {
            return Err("BEACON_SEED_MASTER_MISMATCH".into());
        }
    }

    let binding_arr = *binding;
    let kem_slice = ciphertext.kem_packed.as_slice();
    let payload_slice = ciphertext.encrypted_payload.as_slice();
    let tag_arr: [u8; 16] = *ciphertext.aead_tag;

    rta_ct::run_and_wipe_stack::<65536, _>(|| {
        // Step 1: Stream `6` L1-hot chunks of `7` ciphertext `c` polynomials (`7 KB` stack working
        // set, zero 43 KB heap `box_array` allocation!), unpacking and forward-NTT-ing each `c`
        // polynomial ONCE and accumulating `dot7_mont_add_canon` across all `M` candidates while
        // `c_chunk` stays warm in L1 cache:
        let mut inners = vec![[0u32; MP12_N]; candidates.len()];
        let mut c_ntt_buf = [0u32; MP12_N];
        let mut c_chunk = [[0i32; MP12_N]; 7];
        for chunk in 0..6 {
            let base = chunk * 7;
            for j in 0..7 {
                let off = (base + j) * TKD_CT_C_POLY_BYTES;
                unpack_one_poly_decompressed_27(
                    &kem_slice[off..off + TKD_CT_C_POLY_BYTES],
                    &mut c_ntt_buf,
                );
                ntt256_in_place(&mut c_ntt_buf);
                center_u32_to_i32_mp12(&c_ntt_buf, &mut c_chunk[j]);
            }
            let c_refs = core::array::from_fn(|j| &c_chunk[j]);
            for (sk_id, inner) in candidates.iter().zip(inners.iter_mut()) {
                let sk_refs = core::array::from_fn(|j| &sk_id.sk_ntt_mont_centered[base + j]);
                dot7_mont_add_canon(sk_refs, c_refs, inner);
            }
        }

        let cv_raw = &kem_slice[TKD_SK_POLYS_MP12 * TKD_CT_C_POLY_BYTES..];
        let cv_decomp: [u32; MP12_N] = core::array::from_fn(|i| decompress_8(cv_raw[i]));
        let q_quarter = (Q_MP12 / 4) as i32;

        // Step 2: Uniform scan across all `M` candidate `NTT(sk_id)` keys (no early exit!):
        let mut matched_count = 0u32;
        let mut win_idx = 0usize;
        let mut win_seed = [0u8; 32];
        let mut win_rcoins = [0u8; 32];
        let mut win_plain = vec![0u8; payload_slice.len()];
        let mut trial_buf = vec![0u8; payload_slice.len()];
        let mut aad_stack = [0u8; 256];
        aad_stack[..19].copy_from_slice(b"RTA-TKD-IBE-AAD-V3|");
        aad_stack[19] = TKD_IBE_CT_VERSION;
        aad_stack[20..52].copy_from_slice(&binding_arr);

        for (cand_idx, ((sk_id, &id_str), inner)) in candidates
            .iter()
            .zip(id_strs.iter())
            .zip(inners.iter_mut())
            .enumerate()
        {
            inv_ntt256_in_place(inner);

            let mut seed_m = [0u8; 32];
            for bit_idx in 0..MP12_N {
                let diff = sub_mp12_fast(cv_decomp[bit_idx], inner[bit_idx]);
                let centered_abs = center_mp12(diff).abs();
                let bit = (centered_abs > q_quarter) as u8;
                seed_m[bit_idx >> 3] |= bit << (bit_idx & 7);
            }
            inner.zeroize();

            let (mut r_coins, mut k_honest, n_honest) =
                derive_fo_g_coins(&binding_arr, &sk_id.canister_scope, id_str, &seed_m);
            rta_ct::secret_slice(&seed_m);
            rta_ct::secret_slice(&r_coins);
            rta_ct::secret_slice(&k_honest);

            trial_buf.copy_from_slice(payload_slice);
            let scope_b = sk_id.canister_scope.as_bytes();
            let id_b = id_str.as_bytes();
            let aad_len = 60 + scope_b.len() + id_b.len();
            let aead_ok = if aad_len <= aad_stack.len() {
                aad_stack[52..56].copy_from_slice(&(scope_b.len() as u32).to_be_bytes());
                aad_stack[56..56 + scope_b.len()].copy_from_slice(scope_b);
                let off = 56 + scope_b.len();
                aad_stack[off..off + 4].copy_from_slice(&(id_b.len() as u32).to_be_bytes());
                aad_stack[off + 4..off + 4 + id_b.len()].copy_from_slice(id_b);
                ChaCha20Poly1305::new((&k_honest).into())
                    .decrypt_inout_detached(
                        (&n_honest).into(),
                        &aad_stack[..aad_len],
                        trial_buf.as_mut_slice().into(),
                        (&tag_arr).into(),
                    )
                    .is_ok()
            } else {
                let aad_heap = build_ibe_aad(&binding_arr, &sk_id.canister_scope, id_str);
                ChaCha20Poly1305::new((&k_honest).into())
                    .decrypt_inout_detached(
                        (&n_honest).into(),
                        &aad_heap,
                        trial_buf.as_mut_slice().into(),
                        (&tag_arr).into(),
                    )
                    .is_ok()
            };

            // Only the identity may be omitted. Fold routing into the result
            // without skipping any candidate's authentication or the final FO check.
            let route_ok = ct_eq_bytes(ciphertext.canister_scope.as_bytes(), scope_b)
                & (ciphertext.identity.is_empty() | ct_eq_bytes(ciphertext.identity.as_bytes(), id_b));
            let hit = (aead_ok & route_ok) as u8;
            let first_hit_u8 = hit & ((matched_count == 0) as u8);
            let mask_u8 = rta_ct::black_box_mask(0u8.wrapping_sub(first_hit_u8));
            let mask_u32 = rta_ct::black_box_mask(0u32.wrapping_sub(first_hit_u8 as u32));
            matched_count = matched_count.wrapping_add(hit as u32);
            win_idx = rta_ct::ct_select_u32(mask_u32, cand_idx as u32, win_idx as u32) as usize;
            for i in 0..32 {
                win_seed[i] = (seed_m[i] & mask_u8) | (win_seed[i] & !mask_u8);
                win_rcoins[i] = (r_coins[i] & mask_u8) | (win_rcoins[i] & !mask_u8);
            }
            for i in 0..trial_buf.len() {
                win_plain[i] = (trial_buf[i] & mask_u8) | (win_plain[i] & !mask_u8);
            }

            seed_m.zeroize();
            r_coins.zeroize();
            k_honest.zeroize();
        }
        trial_buf.zeroize();

        // Step 3: Execute EXACTLY ONE FO deterministic KEM re-encryption check (on `win_idx`,
        // which is `0` on full miss so 0-match and 1-match scans perform identical KEM work!):
        let open_idx = rta_ct::open(win_idx);
        let chosen = &candidates[open_idx];
        let fo_diff = verify_deterministic_kem_streaming(
            &chosen.cached_mpk,
            &chosen.u_id_mont_centered,
            &win_seed,
            &win_rcoins,
            kem_slice,
        );
        win_seed.zeroize();
        win_rcoins.zeroize();

        let valid_unique_match = rta_ct::open(matched_count == 1 && fo_diff == 0);
        if !valid_unique_match {
            win_plain.zeroize();
            return Ok(None);
        }
        rta_ct::open_slice(&win_plain);
        Ok(Some((open_idx, win_plain)))
    })
}

#[cfg(test)]
mod batch_trial_tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn solinas_compress_27_28_23_identities_match_exact_u128_floor_division() {
        let recip_u128: u128 = ((1u128 << 88) + (Q_MP12 as u128 - 1)) / (Q_MP12 as u128);
        let mut samples = vec![
            0u32,
            1,
            2,
            3,
            5,
            7,
            8,
            9,
            63,
            64,
            255,
            Q_MP12 / 4,
            Q_MP12 / 2 - 1,
            Q_MP12 / 2,
            Q_MP12 / 2 + 1,
            (3 * Q_MP12) / 4,
            Q_MP12 - 2,
            Q_MP12 - 1,
        ];
        let mut rng = ChaCha20Rng::seed_from_u64(0x2728_2301);
        for _ in 0..4_096 {
            samples.push(rng.random_range(0..Q_MP12));
        }
        for x in samples {
            let exp27 = (((((x as u128) << 27) + (Q_MP12 / 2) as u128) * recip_u128) >> 88) as u32
                & 0x07FF_FFFF;
            let exp28 = (((((x as u128) << 28) + (Q_MP12 / 2) as u128) * recip_u128) >> 88) as u32
                & 0x0FFF_FFFF;
            let exp23 = (((((x as u128) << 23) + (Q_MP12 / 2) as u128) * recip_u128) >> 88) as u32
                & 0x007F_FFFF;
            assert_eq!(compress_27(x), exp27, "compress_27 mismatch at x={x}");
            assert_eq!(compress_28(x), exp28, "compress_28 mismatch at x={x}");
            assert_eq!(compress_23(x), exp23, "compress_23 mismatch at x={x}");
        }
    }

    fn batch_fixture() -> (TkdIbeMasterPublicKeyV3, Vec<TkdDerivedIdentityKeyV3>) {
        let mut rng = ChaCha20Rng::seed_from_u64(0xBA7C_0008);
        let rho_a = [0x44u8; 32];
        let mats = expand_mp12_public_matrices(&rho_a);
        let mut r_short = vec![vec![[0i32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12];
        let mut r_ntt = vec![vec![NttPolyMp12::ZERO; TKD_M1_MP12]; TKD_M0_MP12];
        for l in 0..TKD_M0_MP12 {
            for col in 0..TKD_M1_MP12 {
                for m in 0..MP12_N {
                    r_short[l][col][m] = rng.random_range(-TKD_SHORT_ETA..=TKD_SHORT_ETA);
                }
                r_ntt[l][col] =
                    PolyMp12(core::array::from_fn(|m| signed_to_mp12(r_short[l][col][m] as i64)))
                        .ntt();
            }
        }
        let mut b_polys = Vec::with_capacity(TKD_K_MP12 * TKD_M1_MP12);
        for row in 0..TKD_K_MP12 {
            for col in 0..TKD_M1_MP12 {
                let g_row = col / TKD_GADGET_DIGITS;
                let g_dig = col % TKD_GADGET_DIGITS;
                let mut acc = NttPolyMp12::ZERO;
                for l in 0..TKD_M0_MP12 {
                    acc.add_assign(&mats.a0_ntt[row][l].pointwise_mul(&r_ntt[l][col]));
                }
                let mut ar = acc.inv_ntt();
                for v in &mut ar.0 {
                    *v = sub_mp12(0, *v);
                }
                if g_row == row {
                    ar.0[0] = add_mp12(ar.0[0], 1u32 << (6 * g_dig));
                }
                b_polys.push(ar);
            }
        }
        let b_packed = pack_poly_slice_mp12_30(&b_polys);
        let mpk_digest = compute_mpk_digest(&rho_a, &b_packed);
        let mpk = TkdIbeMasterPublicKeyV3 {
            version: 3,
            rho_a: ByteArray::new(rho_a),
            b_packed: Arc::new(ByteBuf::from(b_packed)),
            mpk_digest: ByteArray::new(mpk_digest),
            threshold: 3,
            num_parties: 5,
            dealer_count: 5,
        };

        let build_key = |scope: &str, id: &str| -> TkdDerivedIdentityKeyV3 {
            let u_id = hash_identity_to_syndrome_mp12(&mpk_digest, scope, id);
            let mut z_digits = vec![[0i32; MP12_N]; TKD_M1_MP12];
            for row in 0..TKD_K_MP12 {
                for m in 0..MP12_N {
                    let mut rem = u_id[row].0[m] as i64;
                    for d in 0..TKD_GADGET_DIGITS {
                        let mut dig = if d + 1 < TKD_GADGET_DIGITS {
                            (rem & 63) as i32
                        } else {
                            rem as i32
                        };
                        if dig >= 32 && d + 1 < TKD_GADGET_DIGITS {
                            dig -= 64;
                        }
                        rem = (rem - dig as i64) >> 6;
                        z_digits[row * TKD_GADGET_DIGITS + d][m] = dig;
                    }
                }
            }
            let z_ntt: Vec<NttPolyMp12> = (0..TKD_M1_MP12)
                .map(|col| {
                    PolyMp12(core::array::from_fn(|m| signed_to_mp12(z_digits[col][m] as i64)))
                        .ntt()
                })
                .collect();
            let mut sk_box: Box<[[i32; MP12_N]; TKD_SK_POLYS_MP12]> =
                vec![[0i32; MP12_N]; TKD_SK_POLYS_MP12]
                    .into_boxed_slice()
                    .try_into()
                    .unwrap();
            for l in 0..TKD_M0_MP12 {
                let mut acc = NttPolyMp12::ZERO;
                for col in 0..TKD_M1_MP12 {
                    acc.add_assign(&r_ntt[l][col].pointwise_mul(&z_ntt[col]));
                }
                let p = acc.inv_ntt();
                for m in 0..MP12_N {
                    let raw = p.0[m];
                    sk_box[l][m] = if raw > Q_MP12 / 2 {
                        raw as i32 - Q_MP12 as i32
                    } else {
                        raw as i32
                    };
                }
            }
            for col in 0..TKD_M1_MP12 {
                sk_box[TKD_M0_MP12 + col] = z_digits[col];
            }
            build_derived_identity_key(&mpk, scope, id, sk_box).unwrap()
        };

        let scope = "app:mailbox-v1";
        let keys: Vec<TkdDerivedIdentityKeyV3> = (0..8)
            .map(|i| build_key(scope, &format!("recipient-{i}")))
            .collect();
        (mpk, keys)
    }

    #[test]
    fn batch_trial_decrypt_respects_envelope_and_validated_master() {
        let mut rng = ChaCha20Rng::seed_from_u64(73);
        let (mpk, keys) = batch_fixture();
        let handle = ValidatedTkdMpk::try_new(mpk.clone()).unwrap();
        let mut ct = handle
            .encrypt("app:mailbox-v1", "recipient-3", b"mail", &mut rng)
            .unwrap();
        let hit = Some((3, b"mail".to_vec()));
        assert_eq!(handle.batch_trial_decrypt(&keys, &ct).unwrap(), hit);
        ct.identity = "recipient-4".into();
        assert_eq!(tkd_ibe_batch_trial_decrypt(&mpk, &keys, &ct).unwrap(), None);
        ct.identity.clear();
        assert_eq!(handle.batch_trial_decrypt(&keys, &ct).unwrap(), hit);
        ct.canister_scope = "app:mailbox-v2".into();
        assert_eq!(handle.batch_trial_decrypt(&keys, &ct).unwrap(), None);
        ct.canister_scope = "app:mailbox-v1".into();
        ct.identity = "recipient-3".into();
        ct.beacon_master_key_id = Some(handle.master_key_id().into());
        assert_eq!(
            handle.batch_trial_decrypt(&keys, &ct).unwrap_err(),
            "UNEXPECTED_BEACON_MASTER"
        );
        ct.beacon_master_key_id = None;
        let mut other = mpk;
        other.rho_a = [0x11; 32].into();
        other.mpk_digest = compute_mpk_digest(&other.rho_a, &other.b_packed).into();
        let other = ValidatedTkdMpk::try_new(other).unwrap();
        assert_eq!(
            other.batch_trial_decrypt(&keys, &ct).unwrap_err(),
            "TKD_MPK_DIGEST_MISMATCH"
        );
    }

    #[test]
    fn batch_trial_decrypt_8_identities_matches_fo_and_rejects_tamper() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xBA7C_0009);
        let (mpk, keys) = batch_fixture();
        let scope = "app:mailbox-v1";
        let outsider_ct = tkd_ibe_encrypt(&mpk, scope, "outsider-99", b"not-for-wallet", &mut rng);

        // 1. Hit at every candidate index `0..8` (even when `identity` field is stripped for privacy!):
        for idx in [0usize, 3, 7] {
            let mut ct = tkd_ibe_encrypt(
                &mpk,
                scope,
                &format!("recipient-{idx}"),
                b"secret-appr-record",
                &mut rng,
            );
            ct.identity.clear(); // blind/anonymous envelope!
            let hit = tkd_ibe_batch_trial_decrypt(&mpk, &keys, &ct).unwrap();
            assert_eq!(hit, Some((idx, b"secret-appr-record".to_vec())));

            // Single-poly KEM tamper must STILL be caught by the single FO re-encryption gate!
            let mut tampered = ct.clone();
            tampered.kem_packed =
                ByteBuf::from(__audit_repack_tweaked_first_coeff(&ct.kem_packed, 0, 128).unwrap());
            assert_eq!(tkd_ibe_batch_trial_decrypt(&mpk, &keys, &tampered).unwrap(), None);
        }

        // 2. Full miss returns `Ok(None)`:
        assert_eq!(tkd_ibe_batch_trial_decrypt(&mpk, &keys, &outsider_ct).unwrap(), None);
    }

    #[test]
    #[ignore = "wall-clock benchmark; run `cargo bench -p rta-core --bench crypto_fast_paths`"]
    fn batch_trial_decrypt_8_identities_beats_5x_speedup() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xBA7C_0009);
        let (mpk, keys) = batch_fixture();
        let mut blind_ct =
            tkd_ibe_encrypt(&mpk, "app:mailbox-v1", "recipient-7", b"bench-payload-64b", &mut rng);
        blind_ct.identity.clear();
        let iters = 32usize;

        let mut naive_samples = [(); 5].map(|_| {
            let t0 = std::time::Instant::now();
            for _ in 0..iters {
                let mut found = None;
                for (k_idx, sk) in keys.iter().enumerate() {
                    let mut per_cand_ct = blind_ct.clone();
                    per_cand_ct.identity = format!("recipient-{k_idx}");
                    if let Ok(pt) = tkd_ibe_decrypt(&mpk, sk, &per_cand_ct) {
                        found = Some((k_idx, pt));
                    }
                }
                assert_eq!(found.as_ref().map(|(i, _)| *i), Some(7));
            }
            t0.elapsed()
        });
        naive_samples.sort_unstable();
        let dt_naive8 = naive_samples[2];

        let mut batch_samples = [(); 5].map(|_| {
            let t1 = std::time::Instant::now();
            for _ in 0..iters {
                let res = tkd_ibe_batch_trial_decrypt(&mpk, &keys, &blind_ct).unwrap();
                assert_eq!(res.as_ref().map(|(i, _)| *i), Some(7));
            }
            t1.elapsed()
        });
        batch_samples.sort_unstable();
        let dt_batch8 = batch_samples[2];

        assert!(
            dt_naive8.as_nanos() > dt_batch8.as_nanos() * 5,
            "expected > 5x speedup for 8-identity batch trial decrypt: naive={dt_naive8:?}, batch={dt_batch8:?}"
        );
    }
}

// ============================================================================
// Dynamic `t-of-n` Lagrange Weights (`NodeId` `1..=u32::MAX`), DKG & Resharing
// ============================================================================
