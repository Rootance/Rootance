//! High-Throughput Pre-Expanded FIPS 204 `ML-DSA-65` & `ML-DSA-44` Signer & Verifier
//! (`RTA-CN-UPGRADE` §4.2).
//!
//! Combines all four `crypto-notes/notes/000003-fast-mlkem-mldsa` post-quantum accelerations:
//! 1. **One-time pre-expanded matrix `Â` via 4-way SIMD [`Shake128x4`](crate::keccak_simd::Shake128x4)**: eliminates `fips204`'s
//!    per-`verify()` and per-`sign()` 30-stream / 16-stream scalar `ExpandA` bottleneck.
//! 2. **Fused 64-bit lazy-reduction verification (`dot_ntt_row_sub_ct1_mont`)**: merges
//!    `A * z - c * (t_1 * 2^13)` into one 64-bit row accumulator in the NTT domain before a single
//!    `inv_ntt` per row (`0` hardware `%` divisions, saving `K` inverse NTTs per verification).
//! 3. **Nibble-packed contiguous `[-s, +s, -s]` & `i16` `[-t_0, +t_0, -t_0]` sliding windows**:
//!    evaluates `c * s_1`, `c * s_2`, and `c * t_0` directly in coefficient space with **`0` NTTs on
//!    `c` and `0` inverse NTTs on `c*s_1`, `c*s_2`, `c*t_0`** (saving up to 18 NTT transforms per
//!    signing attempt) plus polynomial-by-polynomial rejection checks.
//! 4. **4-way SIMD [`Shake256x4`] batch `ExpandMask`** inside a `rta_ct::run_and_wipe_stack` frame.
//!
//! Bit-for-bit compatible with `fips204::ml_dsa_65` and `fips204::ml_dsa_44` (August 2024 final FIPS 204).

use crate::keccak_simd::{Shake256x4, SHAKE256_RATE};
use crate::ring::{
    bit_length, bit_pack, canon_32q, compute_mu, decompose, dot_ntt_row_mont,
    dot_ntt_row_sub_ct1_mont, expand_a_dims, mod_q, power2round_vec_generic, sample_in_ball,
    sample_in_ball_generic, sig_encode, sig_within_sample_in_ball_limit, NttPoly,
    PackedShortSecretWindow, PackedT0Window, Poly, SparseChallengeOffsets, BETA, CTILDE_BYTES, D,
    ETA, GAMMA1, GAMMA2, K, L, MAX_SAMPLE_IN_BALL_XOF_BYTES, OMEGA, PK_BYTES, Q, SIG_BYTES, TAU,
};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use zeroize::{Zeroize, Zeroizing};

/// FIPS 204 Appendix C Table 3 deterministic attempt ceiling (`814` attempts, `< 2^{-256}` tail).
const MAX_SIGN_ATTEMPTS: u16 = 814;

/// `ML-DSA-65` secret key encoded byte size (`4,032 B`).
pub const MLDSA65_SK_BYTES: usize = 4_032;

/// `ML-DSA-44` parameter constants (FIPS 204 Table 1).
pub const K44: usize = 4;
pub const L44: usize = 4;
pub const ETA44: i32 = 2;
pub const TAU44: usize = 39;
pub const BETA44: i32 = 78; // TAU44 * ETA44 = 39 * 2
pub const GAMMA1_44: i32 = 1 << 17; // 131,072
pub const GAMMA2_44: i32 = (Q - 1) / 88; // 95,232
pub const OMEGA44: usize = 80;
pub const CTILDE44_BYTES: usize = 32;
pub const W1_44_BYTES: usize = 768; // 4 * 192 bytes (6 bits per coeff in 0..44)
pub const MLDSA44_PK_BYTES: usize = 1_312;
pub const MLDSA44_SK_BYTES: usize = 2_560;
pub const MLDSA44_SIG_BYTES: usize = 2_420;

/// Stack wiped after key generation and private-key parsing: the unpacked secret vectors and packed
/// windows need about 100 KiB (`ML-DSA-65`), more than the 64 KiB used by signing.
const PRIVATE_KEY_STACK_WIPE: usize = 128 * 1024;

// ============================================================================
// Shared Constant-Time Helpers (`ML-DSA-44` & `ML-DSA-65`)
// ============================================================================

/// FIPS 204 Algorithm 36 `Decompose` for `ML-DSA-44` (`GAMMA2 = (Q - 1) / 88 = 95,232`, `m = 44`).
#[inline(always)]
pub fn decompose_44(r: i32) -> (i32, i32) {
    let rp = canon_32q(r);
    let mut r1 = rp.wrapping_add(127) >> 7;
    r1 = r1.wrapping_mul(11_275).wrapping_add(1 << 23) >> 24;
    // Branchless wrap `44 -> 0` without overflow-check branches (`0x2c == 44`):
    r1 = r1.wrapping_sub(0x2c & (43_i32.wrapping_sub(r1) >> 31));
    let r0 = rp.wrapping_sub(r1.wrapping_mul(2 * GAMMA2_44));
    let gt = (((Q - 1) / 2).wrapping_sub(r0)) >> 31;
    let r0_adj = r0.wrapping_sub(gt & Q);
    (r1, r0_adj)
}

#[inline(always)]
fn use_hint_65(h: i32, r: i32) -> i32 {
    let (r1, r0) = decompose(r);
    if h == 0 {
        return r1;
    }
    if r0 > 0 {
        (r1 + 1) & 15
    } else {
        (r1 - 1) & 15
    }
}

#[inline(always)]
fn use_hint_44(h: i32, r: i32) -> i32 {
    let (r1, r0) = decompose_44(r);
    if h == 0 {
        return r1;
    }
    if r0 > 0 {
        if r1 == 43 { 0 } else { r1 + 1 }
    } else if r1 == 0 {
        43
    } else {
        r1 - 1
    }
}

fn w1_encode_44(w1: &[Poly; K44]) -> [u8; W1_44_BYTES] {
    let mut out = [0u8; W1_44_BYTES];
    for i in 0..K44 {
        bit_pack(&w1[i], 0, 43, &mut out[i * 192..(i + 1) * 192]);
    }
    out
}

fn bit_unpack_poly_centered(bytes: &[u8], a: i32, b: i32) -> Poly {
    let width = bit_length(a + b);
    let mask = (1u64 << width) - 1;
    let mut acc = 0u64;
    let mut bits = 0usize;
    let mut idx = 0usize;
    let mut out = [0i32; 256];
    for c in &mut out {
        while bits < width {
            acc |= (bytes[idx] as u64) << bits;
            idx += 1;
            bits += 8;
        }
        let v = (acc & mask) as i32;
        acc >>= width;
        bits -= width;
        *c = b.wrapping_sub(v);
    }
    Poly(out)
}

fn pk_decode_generic<const ROWS: usize, const PK_LEN: usize>(
    pk: &[u8; PK_LEN],
) -> ([u8; 32], [Poly; ROWS]) {
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&pk[0..32]);
    let mut t1 = [Poly::ZERO; ROWS];
    for i in 0..ROWS {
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

fn pk_encode_generic<const ROWS: usize, const PK_LEN: usize>(
    rho: &[u8; 32],
    t1: &[Poly; ROWS],
) -> [u8; PK_LEN] {
    let mut pk = [0u8; PK_LEN];
    pk[0..32].copy_from_slice(rho);
    for i in 0..ROWS {
        bit_pack(
            &t1[i],
            0,
            (1 << 10) - 1,
            &mut pk[32 + i * 320..32 + (i + 1) * 320],
        );
    }
    pk
}

fn sk_encode_generic<const ROWS: usize, const COLS: usize, const SK_LEN: usize>(
    eta: i32,
    rho: &[u8; 32],
    cap_k: &[u8; 32],
    tr: &[u8; 64],
    s1: &[Poly; COLS],
    s2: &[Poly; ROWS],
    t0: &[Poly; ROWS],
) -> [u8; SK_LEN] {
    const TOP: i32 = 1 << (D - 1);
    let mut sk = [0u8; SK_LEN];
    sk[0..32].copy_from_slice(rho);
    sk[32..64].copy_from_slice(cap_k);
    sk[64..128].copy_from_slice(tr);
    let mut off = 128usize;
    let s_step = 32 * bit_length(2 * eta);
    for j in 0..COLS {
        bit_pack(&s1[j], eta, eta, &mut sk[off..off + s_step]);
        off += s_step;
    }
    for i in 0..ROWS {
        bit_pack(&s2[i], eta, eta, &mut sk[off..off + s_step]);
        off += s_step;
    }
    let t0_step = 32 * D;
    for i in 0..ROWS {
        bit_pack(&t0[i], TOP - 1, TOP, &mut sk[off..off + t0_step]);
        off += t0_step;
    }
    debug_assert_eq!(off, SK_LEN);
    sk
}

#[allow(clippy::type_complexity)]
fn sk_decode_generic<const ROWS: usize, const COLS: usize, const SK_LEN: usize>(
    eta: i32,
    sk: &[u8; SK_LEN],
) -> Result<([u8; 32], [u8; 32], [u8; 64], [Poly; COLS], [Poly; ROWS], [Poly; ROWS]), &'static str>
{
    const TOP: i32 = 1 << (D - 1);
    let mut rho = [0u8; 32];
    let mut cap_k = [0u8; 32];
    let mut tr = [0u8; 64];
    rho.copy_from_slice(&sk[0..32]);
    cap_k.copy_from_slice(&sk[32..64]);
    tr.copy_from_slice(&sk[64..128]);

    let mut off = 128usize;
    let s_step = 32 * bit_length(2 * eta);
    let mut s1 = [Poly::ZERO; COLS];
    let mut s2 = [Poly::ZERO; ROWS];
    let mut t0 = [Poly::ZERO; ROWS];

    for p in &mut s1 {
        *p = bit_unpack_poly_centered(&sk[off..off + s_step], eta, eta);
        off += s_step;
    }
    for p in &mut s2 {
        *p = bit_unpack_poly_centered(&sk[off..off + s_step], eta, eta);
        off += s_step;
    }

    // Constant-time bounds validation: `(eta - x) | (x + eta)` has sign bit 1 iff `|x| > eta`!
    let mut bad = 0i32;
    for &x in s1.iter().chain(s2.iter()).flat_map(|p| p.0.iter()) {
        bad |= (eta - x) | (x + eta);
    }
    if rta_ct::open(bad < 0) {
        s1.zeroize();
        s2.zeroize();
        cap_k.zeroize();
        return Err("ML-DSA skDecode: s1 or s2 coefficient outside [-eta, eta]");
    }

    let t0_step = 32 * D;
    for p in &mut t0 {
        *p = bit_unpack_poly_centered(&sk[off..off + t0_step], TOP - 1, TOP);
        off += t0_step;
    }
    debug_assert_eq!(off, SK_LEN);
    Ok((rho, cap_k, tr, s1, s2, t0))
}

#[allow(clippy::type_complexity)]
fn sig_decode_generic<
    const ROWS: usize,
    const COLS: usize,
    const CT_LEN: usize,
    const SIG_LEN: usize,
>(
    gamma1: i32,
    omega: usize,
    sig: &[u8; SIG_LEN],
) -> Option<([u8; CT_LEN], [Poly; COLS], [Poly; ROWS])> {
    let mut c_tilde = [0u8; CT_LEN];
    c_tilde.copy_from_slice(&sig[..CT_LEN]);
    let z_step = 32 * (1 + bit_length(gamma1 - 1));
    let mut z = [Poly::ZERO; COLS];
    for j in 0..COLS {
        let start = CT_LEN + j * z_step;
        z[j] = bit_unpack_poly_centered(&sig[start..start + z_step], gamma1 - 1, gamma1);
    }
    let hint_bytes = &sig[CT_LEN + COLS * z_step..];
    debug_assert_eq!(hint_bytes.len(), omega + ROWS);

    // FIPS 204 Algorithm 21 (`HintBitUnpack`):
    let mut h = [Poly::ZERO; ROWS];
    let mut index = 0usize;
    for i in 0..ROWS {
        let end = hint_bytes[omega + i] as usize;
        if end < index || end > omega {
            return None;
        }
        let first = index;
        while index < end {
            if index > first && hint_bytes[index - 1] >= hint_bytes[index] {
                return None;
            }
            h[i].0[hint_bytes[index] as usize] = 1;
            index += 1;
        }
    }
    for &pad in &hint_bytes[index..omega] {
        if pad != 0 {
            return None;
        }
    }
    Some((c_tilde, z, h))
}

#[inline]
fn coeff_from_half_byte(eta: i32, nib: u8) -> Option<i32> {
    if eta == 2 {
        if nib < 15 {
            Some(2 - ((nib % 5) as i32))
        } else {
            None
        }
    } else if nib < 9 {
        Some(4 - (nib as i32))
    } else {
        None
    }
}

fn expand_s_simd<const ROWS: usize, const COLS: usize>(
    eta: i32,
    rho_prime: &[u8; 64],
) -> ([Poly; COLS], [Poly; ROWS]) {
    let total = COLS + ROWS;
    let mut all = vec![Poly::ZERO; total];
    let mut idx = 0usize;
    while idx < total {
        let batch = (total - idx).min(4);
        let mut seeds = [[0u8; 66]; 4];
        for b in 0..4 {
            let cur = idx + b.min(batch - 1);
            seeds[b][..64].copy_from_slice(rho_prime);
            seeds[b][64] = cur as u8;
            seeds[b][65] = 0;
        }
        let mut xof = Shake256x4::absorb_short([&seeds[0], &seeds[1], &seeds[2], &seeds[3]]);
        seeds.zeroize();
        let mut blocks = [[0u8; 3 * SHAKE256_RATE]; 4];
        let (b0, rest) = blocks.split_at_mut(1);
        let (b1, rest) = rest.split_at_mut(1);
        let (b2, b3) = rest.split_at_mut(1);
        xof.squeeze_lockstep([&mut b0[0], &mut b1[0], &mut b2[0], &mut b3[0]]);

        let mut counts = [0usize; 4];
        for b in 0..batch {
            for &byte in &blocks[b] {
                if counts[b] == 256 {
                    break;
                }
                if let Some(c0) = coeff_from_half_byte(eta, byte & 0x0F) {
                    all[idx + b].0[counts[b]] = c0;
                    counts[b] += 1;
                }
                if counts[b] < 256 {
                    if let Some(c1) = coeff_from_half_byte(eta, byte >> 4) {
                        all[idx + b].0[counts[b]] = c1;
                        counts[b] += 1;
                    }
                }
            }
        }
        blocks.zeroize();

        let mut extra = [[0u8; SHAKE256_RATE]; 4];
        while (0..batch).any(|b| counts[b] < 256) {
            xof.squeeze_next_blocks(&mut extra);
            for b in 0..batch {
                for &byte in &extra[b] {
                    if counts[b] == 256 {
                        break;
                    }
                    if let Some(c0) = coeff_from_half_byte(eta, byte & 0x0F) {
                        all[idx + b].0[counts[b]] = c0;
                        counts[b] += 1;
                    }
                    if counts[b] < 256 {
                        if let Some(c1) = coeff_from_half_byte(eta, byte >> 4) {
                            all[idx + b].0[counts[b]] = c1;
                            counts[b] += 1;
                        }
                    }
                }
            }
        }
        extra.zeroize();
        idx += batch;
    }

    let s1: [Poly; COLS] = core::array::from_fn(|j| all[j]);
    let s2: [Poly; ROWS] = core::array::from_fn(|i| all[COLS + i]);
    for p in &mut all {
        p.zeroize();
    }
    (s1, s2)
}

fn expand_mask_simd<const COLS: usize, const POLY_BYTES: usize>(
    gamma1: i32,
    rho_double_prime: &[u8; 64],
    kappa: u16,
) -> [Poly; COLS] {
    let mut y = [Poly::ZERO; COLS];
    let mut idx = 0usize;
    while idx < COLS {
        let batch = (COLS - idx).min(4);
        let mut seeds = [[0u8; 66]; 4];
        for b in 0..4 {
            let n = kappa + (idx + b.min(batch - 1)) as u16;
            seeds[b][..64].copy_from_slice(rho_double_prime);
            seeds[b][64..66].copy_from_slice(&n.to_le_bytes());
        }
        let mut xof = Shake256x4::absorb_short([&seeds[0], &seeds[1], &seeds[2], &seeds[3]]);
        seeds.zeroize();
        let mut bufs = [[0u8; POLY_BYTES]; 4];
        let (b0, rest) = bufs.split_at_mut(1);
        let (b1, rest) = rest.split_at_mut(1);
        let (b2, b3) = rest.split_at_mut(1);
        xof.squeeze_lockstep([&mut b0[0], &mut b1[0], &mut b2[0], &mut b3[0]]);
        for b in 0..batch {
            y[idx + b] = bit_unpack_poly_centered(&bufs[b], gamma1 - 1, gamma1);
        }
        bufs.zeroize();
        idx += batch;
    }
    y
}

fn compute_tr_generic(pk_bytes: &[u8]) -> [u8; 64] {
    let mut h = Shake256::default();
    h.update(pk_bytes);
    let mut tr = [0u8; 64];
    h.finalize_xof().read(&mut tr);
    tr
}

fn build_t1_2d_hat_mont<const ROWS: usize>(t1: &[Poly; ROWS]) -> [NttPoly; ROWS] {
    core::array::from_fn(|i| {
        let t1_2d = Poly(core::array::from_fn(|n| mod_q((t1[i].0[n] as i64) << D)));
        t1_2d.ntt().to_mont()
    })
}

// ============================================================================
// 1. Pre-Expanded FIPS 204 `ML-DSA-65` (`PreparedMlDsa65PublicKey` & `PrivateKey`)
// ============================================================================

/// Pre-expanded FIPS 204 `ML-DSA-65` public key caching `Â`, `tr = H(pk)`, and `NTT(t_1 · 2^13)` in
/// Montgomery form so `verify()` executes zero `ExpandA` XOF streams and `6` fused row `inv_ntt`s.
#[derive(Clone)]
pub struct PreparedMlDsa65PublicKey {
    pk_bytes: Box<[u8; PK_BYTES]>,
    tr: [u8; 64],
    a_hat: Box<[[NttPoly; L]; K]>,
    t1_2d_hat_mont: Box<[NttPoly; K]>,
}

impl PreparedMlDsa65PublicKey {
    pub fn try_from_bytes(pk_bytes: [u8; PK_BYTES]) -> Result<Self, &'static str> {
        let (rho, t1) = pk_decode_generic::<K, PK_BYTES>(&pk_bytes);
        let tr = compute_tr_generic(&pk_bytes);
        let a_hat = Box::new(expand_a_dims::<K, L>(&rho));
        let t1_2d_hat_mont = Box::new(build_t1_2d_hat_mont(&t1));
        Ok(Self {
            pk_bytes: Box::new(pk_bytes),
            tr,
            a_hat,
            t1_2d_hat_mont,
        })
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; PK_BYTES] {
        &self.pk_bytes
    }

    #[inline]
    pub fn into_bytes(self) -> [u8; PK_BYTES] {
        *self.pk_bytes
    }

    #[inline]
    pub fn tr(&self) -> &[u8; 64] {
        &self.tr
    }

    /// Standard FIPS 204 Algorithm 3 & 8 `ML-DSA-65.Verify(pk, msg, sig, ctx)`.
    pub fn verify(&self, msg: &[u8], sig: &[u8; SIG_BYTES], ctx: &[u8]) -> bool {
        if ctx.len() > 255 {
            return false;
        }
        let mu = compute_mu(&self.tr, msg, ctx);
        self.verify_mu(&mu, sig)
    }

    /// Rootance deterministic verifier enforcing both FIPS 204 `ML-DSA-65.Verify` AND the 256-byte
    /// `SampleInBall` `SHAKE256` halting bound (`MAX_SAMPLE_IN_BALL_XOF_BYTES = 256`).
    #[inline]
    pub fn verify_bounded_256b(&self, msg: &[u8], sig: &[u8; SIG_BYTES], ctx: &[u8]) -> bool {
        sig_within_sample_in_ball_limit(sig) && self.verify(msg, sig, ctx)
    }

    pub fn verify_mu(&self, mu: &[u8; 64], sig: &[u8; SIG_BYTES]) -> bool {
        let Some((c_tilde, z, h)) =
            sig_decode_generic::<K, L, CTILDE_BYTES, SIG_BYTES>(GAMMA1, OMEGA, sig)
        else {
            return false;
        };
        if z.iter().any(|p| p.inf_norm() >= GAMMA1 - BETA) {
            return false;
        }
        let c = sample_in_ball(&c_tilde);
        let c_hat = c.ntt();
        let z_mont: [NttPoly; L] = core::array::from_fn(|j| z[j].ntt().to_mont());
        let neg_c_hat = NttPoly(core::array::from_fn(|i| {
            let v = c_hat.0[i];
            if v == 0 { 0 } else { Q - v }
        }));

        let mut w1_prime = [Poly::ZERO; K];
        for i in 0..K {
            let wp_row =
                dot_ntt_row_sub_ct1_mont(&self.a_hat[i], &z_mont, &neg_c_hat, &self.t1_2d_hat_mont[i])
                    .inv_ntt();
            for n in 0..256 {
                w1_prime[i].0[n] = use_hint_65(h[i].0[n], wp_row.0[n]);
            }
        }
        let w1_bytes = crate::ring::w1_encode(&w1_prime);
        let mut h12 = Shake256::default();
        h12.update(mu);
        h12.update(&w1_bytes);
        let mut c_tilde_p = [0u8; CTILDE_BYTES];
        h12.finalize_xof().read(&mut c_tilde_p);
        c_tilde == c_tilde_p
    }
}

/// Pre-expanded FIPS 204 `ML-DSA-65` secret key caching `Â`, `tr`, nibble-packed `[-s, +s, -s]`
/// sliding windows, and `i16` `[-t_0, +t_0, -t_0]` windows (`Zeroize` on drop).
#[derive(Clone)]
pub struct PreparedMlDsa65PrivateKey {
    sk_bytes: Box<Zeroizing<[u8; MLDSA65_SK_BYTES]>>,
    cap_k: Zeroizing<[u8; 32]>,
    tr: [u8; 64],
    a_hat: Box<[[NttPoly; L]; K]>,
    s1_win: Box<[PackedShortSecretWindow<ETA>; L]>,
    s2_win: Box<[PackedShortSecretWindow<ETA>; K]>,
    t0_win: Box<[PackedT0Window; K]>,
}

impl PreparedMlDsa65PrivateKey {
    /// FIPS 204 Algorithm 6 `ML-DSA-65.KeyGen_internal(xi)` returning `(PreparedPublicKey, PreparedPrivateKey)`.
    pub fn keygen_from_seed(xi: &[u8; 32]) -> (PreparedMlDsa65PublicKey, Self) {
        let _hw = rta_ct::hw::HardwareCtGuard::enter();
        rta_ct::run_and_wipe_stack::<PRIVATE_KEY_STACK_WIPE, _>(|| {
            rta_ct::secret_slice(xi);
            let mut h_seed = Zeroizing::new([0u8; 128]);
            let mut xof = Shake256::default();
            xof.update(xi);
            xof.update(&[K as u8, L as u8]);
            xof.finalize_xof().read(&mut h_seed[..]);

            let mut rho = [0u8; 32];
            let mut rho_prime = Zeroizing::new([0u8; 64]);
            let mut cap_k = Zeroizing::new([0u8; 32]);
            rho.copy_from_slice(&h_seed[0..32]);
            rho_prime.copy_from_slice(&h_seed[32..96]);
            cap_k.copy_from_slice(&h_seed[96..128]);
            rta_ct::open_slice(&rho);

            let a_hat = Box::new(expand_a_dims::<K, L>(&rho));
            let (mut s1, mut s2) = expand_s_simd::<K, L>(ETA, &rho_prime);
            let s1_mont: [NttPoly; L] = core::array::from_fn(|j| s1[j].ntt().to_mont());
            let t_vec: [Poly; K] = core::array::from_fn(|i| {
                dot_ntt_row_mont(&a_hat[i], &s1_mont).inv_ntt().add(&s2[i])
            });
            let (t1, mut t0) = power2round_vec_generic::<K>(&t_vec);
            let pk_raw = pk_encode_generic::<K, PK_BYTES>(&rho, &t1);
            rta_ct::open_slice(&pk_raw);
            let tr = compute_tr_generic(&pk_raw);

            let sk_raw = Zeroizing::new(sk_encode_generic::<K, L, MLDSA65_SK_BYTES>(
                ETA, &rho, &cap_k, &tr, &s1, &s2, &t0,
            ));
            let s1_win = Box::new(core::array::from_fn(|j| PackedShortSecretWindow::from_poly(&s1[j])));
            let s2_win = Box::new(core::array::from_fn(|i| PackedShortSecretWindow::from_poly(&s2[i])));
            let t0_win = Box::new(core::array::from_fn(|i| PackedT0Window::from_poly(&t0[i])));
            s1.zeroize();
            s2.zeroize();
            t0.zeroize();

            let t1_2d_hat_mont = Box::new(build_t1_2d_hat_mont(&t1));
            let pk = PreparedMlDsa65PublicKey {
                pk_bytes: Box::new(pk_raw),
                tr,
                a_hat: a_hat.clone(),
                t1_2d_hat_mont,
            };
            let sk = Self {
                sk_bytes: Box::new(sk_raw),
                cap_k,
                tr,
                a_hat,
                s1_win,
                s2_win,
                t0_win,
            };
            (pk, sk)
        })
    }

    pub fn try_from_bytes(mut sk_bytes: [u8; MLDSA65_SK_BYTES]) -> Result<Self, &'static str> {
        let _hw = rta_ct::hw::HardwareCtGuard::enter();
        rta_ct::run_and_wipe_stack::<PRIVATE_KEY_STACK_WIPE, _>(|| {
            let sk_z = Zeroizing::new(sk_bytes);
            sk_bytes.zeroize();
            let (rho, cap_k, tr, mut s1, mut s2, mut t0) =
                sk_decode_generic::<K, L, MLDSA65_SK_BYTES>(ETA, &sk_z)?;
            rta_ct::open_slice(&rho);
            let a_hat = Box::new(expand_a_dims::<K, L>(&rho));
            let s1_win =
                Box::new(core::array::from_fn(|j| PackedShortSecretWindow::from_poly(&s1[j])));
            let s2_win =
                Box::new(core::array::from_fn(|i| PackedShortSecretWindow::from_poly(&s2[i])));
            let t0_win = Box::new(core::array::from_fn(|i| PackedT0Window::from_poly(&t0[i])));
            s1.zeroize();
            s2.zeroize();
            t0.zeroize();
            Ok(Self {
                sk_bytes: Box::new(sk_z),
                cap_k: Zeroizing::new(cap_k),
                tr,
                a_hat,
                s1_win,
                s2_win,
                t0_win,
            })
        })
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; MLDSA65_SK_BYTES] {
        &self.sk_bytes
    }

    /// FIPS 204 Algorithm 2 & 7 `ML-DSA-65.Sign(sk, msg, ctx)` with explicit 32-byte hedge `rnd`
    /// (`&[0u8; 32]` for deterministic mode). Kept `#[inline(never)]` so dual-sign fault guards
    /// (`sign_twice_and_verify`) always issue two independent machine-code calls even under LTO.
    #[inline(never)]
    pub fn try_sign_with_seed(
        &self,
        rnd: &[u8; 32],
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<[u8; SIG_BYTES], &'static str> {
        if ctx.len() > 255 {
            return Err("ML-DSA.Sign: context > 255 bytes");
        }
        let mu = compute_mu(&self.tr, msg, ctx);
        self.try_sign_mu_with_seed(rnd, &mu)
    }

    pub fn try_sign_mu_with_seed(
        &self,
        rnd: &[u8; 32],
        mu: &[u8; 64],
    ) -> Result<[u8; SIG_BYTES], &'static str> {
        let _hw = rta_ct::hw::HardwareCtGuard::enter();
        rta_ct::run_and_wipe_stack::<65536, _>(|| {
            rta_ct::secret_slice(&*self.cap_k);
            rta_ct::secret_slice(rnd);
            let mut rho_pp = Zeroizing::new([0u8; 64]);
            let mut h_rpp = Shake256::default();
            h_rpp.update(&*self.cap_k);
            h_rpp.update(rnd);
            h_rpp.update(mu);
            h_rpp.finalize_xof().read(&mut rho_pp[..]);

            let mut kappa = 0u16;
            let mut attempts = 0u16;
            let mut c_tilde = [0u8; CTILDE_BYTES];

            loop {
                if attempts == MAX_SIGN_ATTEMPTS {
                    c_tilde.zeroize();
                    return Err("ML-DSA.Sign: too many attempts");
                }
                attempts += 1;

                let mut y = expand_mask_simd::<L, 640>(GAMMA1, &rho_pp, kappa);
                kappa = kappa.wrapping_add(L as u16);

                let y_mont: [NttPoly; L] = core::array::from_fn(|j| y[j].ntt().to_mont());
                let w: [Poly; K] =
                    core::array::from_fn(|i| dot_ntt_row_mont(&self.a_hat[i], &y_mont).inv_ntt());
                let w1: [Poly; K] =
                    core::array::from_fn(|i| Poly(core::array::from_fn(|n| decompose(w[i].0[n]).0)));
                let w1_bytes = crate::ring::w1_encode(&w1);
                rta_ct::open_slice(&w1_bytes);

                let mut hc = Shake256::default();
                hc.update(mu);
                hc.update(&w1_bytes);
                hc.finalize_xof().read(&mut c_tilde);
                rta_ct::open_slice(&c_tilde);

                let c_poly = sample_in_ball(&c_tilde);
                let ch = SparseChallengeOffsets::<TAU>::from_challenge_poly(&c_poly);

                // Polynomial-by-polynomial `z_j = y_j + c * s1_j` check via nibble sliding window (`0` inv_ntt!):
                let mut z = [Poly::ZERO; L];
                let mut z_rejected = false;
                for j in 0..L {
                    let mut cs1 = self.s1_win[j].mul_sparse_centered(&ch);
                    let mut max_abs = 0i32;
                    for n in 0..256 {
                        let zc = y[j].0[n].wrapping_add(cs1[n]);
                        z[j].0[n] = zc;
                        let sign = rta_ct::black_box_mask(zc >> 31);
                        let abs_v = (zc ^ sign).wrapping_sub(sign);
                        let gt = rta_ct::black_box_mask((max_abs - abs_v) >> 31);
                        max_abs = rta_ct::ct_select_i32(gt, abs_v, max_abs);
                    }
                    cs1.zeroize();
                    if rta_ct::open(max_abs >= GAMMA1 - BETA) {
                        z_rejected = true;
                        break;
                    }
                }
                y.zeroize();
                if z_rejected {
                    z.zeroize();
                    continue;
                }

                // Polynomial-by-polynomial `r0_i = LowBits(w_i - c * s2_i)` check via nibble sliding window (`0` inv_ntt!):
                let mut w_minus_cs2 = [Poly::ZERO; K];
                let mut r1_base = [Poly::ZERO; K];
                let mut r0_rejected = false;
                for i in 0..K {
                    let mut cs2 = self.s2_win[i].mul_sparse_centered(&ch);
                    let mut max_r0 = 0i32;
                    for n in 0..256 {
                        let diff = canon_32q(w[i].0[n].wrapping_sub(cs2[n]));
                        w_minus_cs2[i].0[n] = diff;
                        let (r1, r0) = decompose(diff);
                        r1_base[i].0[n] = r1;
                        let sign = rta_ct::black_box_mask(r0 >> 31);
                        let abs_r0 = (r0 ^ sign).wrapping_sub(sign);
                        let gt = rta_ct::black_box_mask((max_r0 - abs_r0) >> 31);
                        max_r0 = rta_ct::ct_select_i32(gt, abs_r0, max_r0);
                    }
                    cs2.zeroize();
                    if rta_ct::open(max_r0 >= GAMMA2 - BETA) {
                        r0_rejected = true;
                        break;
                    }
                }
                if r0_rejected {
                    z.zeroize();
                    w_minus_cs2.zeroize();
                    continue;
                }

                // `c * t0_i` via `i16` sliding window (`0` inv_ntt!) + `MakeHint(-ct0, w - cs2 + ct0)`:
                let mut h = [Poly::ZERO; K];
                let mut hint_ones = 0usize;
                let mut ct0_rejected = false;
                for i in 0..K {
                    let mut ct0 = self.t0_win[i].mul_sparse_centered(&ch);
                    let mut max_ct0 = 0i32;
                    for n in 0..256 {
                        let c0 = ct0[n];
                        let sign = rta_ct::black_box_mask(c0 >> 31);
                        let abs_c0 = (c0 ^ sign).wrapping_sub(sign);
                        let gt = rta_ct::black_box_mask((max_ct0 - abs_c0) >> 31);
                        max_ct0 = rta_ct::ct_select_i32(gt, abs_c0, max_ct0);

                        let shifted = canon_32q(w_minus_cs2[i].0[n].wrapping_add(c0));
                        let r1_shifted = decompose(shifted).0;
                        let bit = (r1_shifted != r1_base[i].0[n]) as i32;
                        h[i].0[n] = bit;
                        hint_ones += bit as usize;
                    }
                    ct0.zeroize();
                    if rta_ct::open(max_ct0 >= GAMMA2) {
                        ct0_rejected = true;
                        break;
                    }
                }
                w_minus_cs2.zeroize();
                if ct0_rejected || rta_ct::open(hint_ones > OMEGA) {
                    z.zeroize();
                    continue;
                }

                rta_ct::open_slice(&c_tilde);
                for p in &z {
                    rta_ct::open_slice(&p.0);
                }
                for p in &h {
                    rta_ct::open_slice(&p.0);
                }
                let sig = sig_encode(&c_tilde, &z, &h);
                return Ok(sig);
            }
        })
    }
}

// ============================================================================
// 2. Pre-Expanded FIPS 204 `ML-DSA-44` (`PreparedMlDsa44PublicKey` & `PrivateKey`)
// ============================================================================

/// Pre-expanded FIPS 204 `ML-DSA-44` public key for high-throughput C2SP / PLANTS MTC cosigner
/// verification (`1,312 B` PK, `2,420 B` signature).
#[derive(Clone)]
pub struct PreparedMlDsa44PublicKey {
    pk_bytes: Box<[u8; MLDSA44_PK_BYTES]>,
    tr: [u8; 64],
    a_hat: Box<[[NttPoly; L44]; K44]>,
    t1_2d_hat_mont: Box<[NttPoly; K44]>,
}

impl PreparedMlDsa44PublicKey {
    pub fn try_from_bytes(pk_bytes: [u8; MLDSA44_PK_BYTES]) -> Result<Self, &'static str> {
        let (rho, t1) = pk_decode_generic::<K44, MLDSA44_PK_BYTES>(&pk_bytes);
        let tr = compute_tr_generic(&pk_bytes);
        let a_hat = Box::new(expand_a_dims::<K44, L44>(&rho));
        let t1_2d_hat_mont = Box::new(build_t1_2d_hat_mont(&t1));
        Ok(Self {
            pk_bytes: Box::new(pk_bytes),
            tr,
            a_hat,
            t1_2d_hat_mont,
        })
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; MLDSA44_PK_BYTES] {
        &self.pk_bytes
    }

    #[inline]
    pub fn tr(&self) -> &[u8; 64] {
        &self.tr
    }

    pub fn verify(&self, msg: &[u8], sig: &[u8; MLDSA44_SIG_BYTES], ctx: &[u8]) -> bool {
        if ctx.len() > 255 {
            return false;
        }
        let mu = compute_mu(&self.tr, msg, ctx);
        self.verify_mu(&mu, sig)
    }

    #[inline]
    pub fn verify_bounded_256b(
        &self,
        msg: &[u8],
        sig: &[u8; MLDSA44_SIG_BYTES],
        ctx: &[u8],
    ) -> bool {
        crate::ring::try_sample_in_ball_generic(
            &sig[..CTILDE44_BYTES],
            TAU44,
            MAX_SAMPLE_IN_BALL_XOF_BYTES,
        )
        .is_some()
            && self.verify(msg, sig, ctx)
    }

    pub fn verify_mu(&self, mu: &[u8; 64], sig: &[u8; MLDSA44_SIG_BYTES]) -> bool {
        let Some((c_tilde, z, h)) = sig_decode_generic::<K44, L44, CTILDE44_BYTES, MLDSA44_SIG_BYTES>(
            GAMMA1_44, OMEGA44, sig,
        ) else {
            return false;
        };
        if z.iter().any(|p| p.inf_norm() >= GAMMA1_44 - BETA44) {
            return false;
        }
        let c = sample_in_ball_generic(&c_tilde, TAU44);
        let c_hat = c.ntt();
        let z_mont: [NttPoly; L44] = core::array::from_fn(|j| z[j].ntt().to_mont());
        let neg_c_hat = NttPoly(core::array::from_fn(|i| {
            let v = c_hat.0[i];
            if v == 0 { 0 } else { Q - v }
        }));

        let mut w1_prime = [Poly::ZERO; K44];
        for i in 0..K44 {
            let wp_row =
                dot_ntt_row_sub_ct1_mont(&self.a_hat[i], &z_mont, &neg_c_hat, &self.t1_2d_hat_mont[i])
                    .inv_ntt();
            for n in 0..256 {
                w1_prime[i].0[n] = use_hint_44(h[i].0[n], wp_row.0[n]);
            }
        }
        let w1_bytes = w1_encode_44(&w1_prime);
        let mut h12 = Shake256::default();
        h12.update(mu);
        h12.update(&w1_bytes);
        let mut c_tilde_p = [0u8; CTILDE44_BYTES];
        h12.finalize_xof().read(&mut c_tilde_p);
        c_tilde == c_tilde_p
    }
}

/// Pre-expanded FIPS 204 `ML-DSA-44` secret key (`Zeroize` on drop).
#[derive(Clone)]
pub struct PreparedMlDsa44PrivateKey {
    sk_bytes: Box<Zeroizing<[u8; MLDSA44_SK_BYTES]>>,
    cap_k: Zeroizing<[u8; 32]>,
    tr: [u8; 64],
    a_hat: Box<[[NttPoly; L44]; K44]>,
    s1_win: Box<[PackedShortSecretWindow<ETA44>; L44]>,
    s2_win: Box<[PackedShortSecretWindow<ETA44>; K44]>,
    t0_win: Box<[PackedT0Window; K44]>,
}

impl PreparedMlDsa44PrivateKey {
    pub fn keygen_from_seed(xi: &[u8; 32]) -> (PreparedMlDsa44PublicKey, Self) {
        let _hw = rta_ct::hw::HardwareCtGuard::enter();
        rta_ct::run_and_wipe_stack::<PRIVATE_KEY_STACK_WIPE, _>(|| {
            rta_ct::secret_slice(xi);
            let mut h_seed = Zeroizing::new([0u8; 128]);
            let mut xof = Shake256::default();
            xof.update(xi);
            xof.update(&[K44 as u8, L44 as u8]);
            xof.finalize_xof().read(&mut h_seed[..]);

            let mut rho = [0u8; 32];
            let mut rho_prime = Zeroizing::new([0u8; 64]);
            let mut cap_k = Zeroizing::new([0u8; 32]);
            rho.copy_from_slice(&h_seed[0..32]);
            rho_prime.copy_from_slice(&h_seed[32..96]);
            cap_k.copy_from_slice(&h_seed[96..128]);
            rta_ct::open_slice(&rho);

            let a_hat = Box::new(expand_a_dims::<K44, L44>(&rho));
            let (mut s1, mut s2) = expand_s_simd::<K44, L44>(ETA44, &rho_prime);
            let s1_mont: [NttPoly; L44] = core::array::from_fn(|j| s1[j].ntt().to_mont());
            let t_vec: [Poly; K44] = core::array::from_fn(|i| {
                dot_ntt_row_mont(&a_hat[i], &s1_mont).inv_ntt().add(&s2[i])
            });
            let (t1, mut t0) = power2round_vec_generic::<K44>(&t_vec);
            let pk_raw = pk_encode_generic::<K44, MLDSA44_PK_BYTES>(&rho, &t1);
            rta_ct::open_slice(&pk_raw);
            let tr = compute_tr_generic(&pk_raw);

            let sk_raw = Zeroizing::new(sk_encode_generic::<K44, L44, MLDSA44_SK_BYTES>(
                ETA44, &rho, &cap_k, &tr, &s1, &s2, &t0,
            ));
            let s1_win =
                Box::new(core::array::from_fn(|j| PackedShortSecretWindow::from_poly(&s1[j])));
            let s2_win =
                Box::new(core::array::from_fn(|i| PackedShortSecretWindow::from_poly(&s2[i])));
            let t0_win = Box::new(core::array::from_fn(|i| PackedT0Window::from_poly(&t0[i])));
            s1.zeroize();
            s2.zeroize();
            t0.zeroize();

            let t1_2d_hat_mont = Box::new(build_t1_2d_hat_mont(&t1));
            let pk = PreparedMlDsa44PublicKey {
                pk_bytes: Box::new(pk_raw),
                tr,
                a_hat: a_hat.clone(),
                t1_2d_hat_mont,
            };
            let sk = Self {
                sk_bytes: Box::new(sk_raw),
                cap_k,
                tr,
                a_hat,
                s1_win,
                s2_win,
                t0_win,
            };
            (pk, sk)
        })
    }

    pub fn try_from_bytes(mut sk_bytes: [u8; MLDSA44_SK_BYTES]) -> Result<Self, &'static str> {
        let _hw = rta_ct::hw::HardwareCtGuard::enter();
        rta_ct::run_and_wipe_stack::<PRIVATE_KEY_STACK_WIPE, _>(|| {
            let sk_z = Zeroizing::new(sk_bytes);
            sk_bytes.zeroize();
            let (rho, cap_k, tr, mut s1, mut s2, mut t0) =
                sk_decode_generic::<K44, L44, MLDSA44_SK_BYTES>(ETA44, &sk_z)?;
            rta_ct::open_slice(&rho);
            let a_hat = Box::new(expand_a_dims::<K44, L44>(&rho));
            let s1_win =
                Box::new(core::array::from_fn(|j| PackedShortSecretWindow::from_poly(&s1[j])));
            let s2_win =
                Box::new(core::array::from_fn(|i| PackedShortSecretWindow::from_poly(&s2[i])));
            let t0_win = Box::new(core::array::from_fn(|i| PackedT0Window::from_poly(&t0[i])));
            s1.zeroize();
            s2.zeroize();
            t0.zeroize();
            Ok(Self {
                sk_bytes: Box::new(sk_z),
                cap_k: Zeroizing::new(cap_k),
                tr,
                a_hat,
                s1_win,
                s2_win,
                t0_win,
            })
        })
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; MLDSA44_SK_BYTES] {
        &self.sk_bytes
    }

    #[inline(never)]
    pub fn try_sign_with_seed(
        &self,
        rnd: &[u8; 32],
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<[u8; MLDSA44_SIG_BYTES], &'static str> {
        if ctx.len() > 255 {
            return Err("ML-DSA.Sign: context > 255 bytes");
        }
        let mu = compute_mu(&self.tr, msg, ctx);
        self.try_sign_mu_with_seed(rnd, &mu)
    }

    pub fn try_sign_mu_with_seed(
        &self,
        rnd: &[u8; 32],
        mu: &[u8; 64],
    ) -> Result<[u8; MLDSA44_SIG_BYTES], &'static str> {
        let _hw = rta_ct::hw::HardwareCtGuard::enter();
        rta_ct::run_and_wipe_stack::<65536, _>(|| {
            rta_ct::secret_slice(&*self.cap_k);
            rta_ct::secret_slice(rnd);
            let mut rho_pp = Zeroizing::new([0u8; 64]);
            let mut h_rpp = Shake256::default();
            h_rpp.update(&*self.cap_k);
            h_rpp.update(rnd);
            h_rpp.update(mu);
            h_rpp.finalize_xof().read(&mut rho_pp[..]);

            let mut kappa = 0u16;
            let mut attempts = 0u16;
            let mut c_tilde = [0u8; CTILDE44_BYTES];

            loop {
                if attempts == MAX_SIGN_ATTEMPTS {
                    c_tilde.zeroize();
                    return Err("ML-DSA.Sign: too many attempts");
                }
                attempts += 1;

                // `ML-DSA-44` `GAMMA1 = 2^17` -> 18 bits per coeff = `576` bytes per polynomial (`1 batch` of 4!):
                let mut y = expand_mask_simd::<L44, 576>(GAMMA1_44, &rho_pp, kappa);
                kappa = kappa.wrapping_add(L44 as u16);

                let y_mont: [NttPoly; L44] = core::array::from_fn(|j| y[j].ntt().to_mont());
                let w: [Poly; K44] =
                    core::array::from_fn(|i| dot_ntt_row_mont(&self.a_hat[i], &y_mont).inv_ntt());
                let w1: [Poly; K44] = core::array::from_fn(|i| {
                    Poly(core::array::from_fn(|n| decompose_44(w[i].0[n]).0))
                });
                let w1_bytes = w1_encode_44(&w1);
                rta_ct::open_slice(&w1_bytes);

                let mut hc = Shake256::default();
                hc.update(mu);
                hc.update(&w1_bytes);
                hc.finalize_xof().read(&mut c_tilde);
                rta_ct::open_slice(&c_tilde);

                let c_poly = sample_in_ball_generic(&c_tilde, TAU44);
                let ch = SparseChallengeOffsets::<TAU44>::from_challenge_poly(&c_poly);

                let mut z = [Poly::ZERO; L44];
                let mut z_rejected = false;
                for j in 0..L44 {
                    let mut cs1 = self.s1_win[j].mul_sparse_centered(&ch);
                    let mut max_abs = 0i32;
                    for n in 0..256 {
                        let zc = y[j].0[n].wrapping_add(cs1[n]);
                        z[j].0[n] = zc;
                        let sign = rta_ct::black_box_mask(zc >> 31);
                        let abs_v = (zc ^ sign).wrapping_sub(sign);
                        let gt = rta_ct::black_box_mask((max_abs - abs_v) >> 31);
                        max_abs = rta_ct::ct_select_i32(gt, abs_v, max_abs);
                    }
                    cs1.zeroize();
                    if rta_ct::open(max_abs >= GAMMA1_44 - BETA44) {
                        z_rejected = true;
                        break;
                    }
                }
                y.zeroize();
                if z_rejected {
                    z.zeroize();
                    continue;
                }

                let mut w_minus_cs2 = [Poly::ZERO; K44];
                let mut r1_base = [Poly::ZERO; K44];
                let mut r0_rejected = false;
                for i in 0..K44 {
                    let mut cs2 = self.s2_win[i].mul_sparse_centered(&ch);
                    let mut max_r0 = 0i32;
                    for n in 0..256 {
                        let diff = canon_32q(w[i].0[n].wrapping_sub(cs2[n]));
                        w_minus_cs2[i].0[n] = diff;
                        let (r1, r0) = decompose_44(diff);
                        r1_base[i].0[n] = r1;
                        let sign = rta_ct::black_box_mask(r0 >> 31);
                        let abs_r0 = (r0 ^ sign).wrapping_sub(sign);
                        let gt = rta_ct::black_box_mask((max_r0 - abs_r0) >> 31);
                        max_r0 = rta_ct::ct_select_i32(gt, abs_r0, max_r0);
                    }
                    cs2.zeroize();
                    if rta_ct::open(max_r0 >= GAMMA2_44 - BETA44) {
                        r0_rejected = true;
                        break;
                    }
                }
                if r0_rejected {
                    z.zeroize();
                    w_minus_cs2.zeroize();
                    continue;
                }

                let mut h = [Poly::ZERO; K44];
                let mut hint_ones = 0usize;
                let mut ct0_rejected = false;
                for i in 0..K44 {
                    let mut ct0 = self.t0_win[i].mul_sparse_centered(&ch);
                    let mut max_ct0 = 0i32;
                    for n in 0..256 {
                        let c0 = ct0[n];
                        let sign = rta_ct::black_box_mask(c0 >> 31);
                        let abs_c0 = (c0 ^ sign).wrapping_sub(sign);
                        let gt = rta_ct::black_box_mask((max_ct0 - abs_c0) >> 31);
                        max_ct0 = rta_ct::ct_select_i32(gt, abs_c0, max_ct0);

                        let shifted = canon_32q(w_minus_cs2[i].0[n].wrapping_add(c0));
                        let r1_shifted = decompose_44(shifted).0;
                        let bit = (r1_shifted != r1_base[i].0[n]) as i32;
                        h[i].0[n] = bit;
                        hint_ones += bit as usize;
                    }
                    ct0.zeroize();
                    if rta_ct::open(max_ct0 >= GAMMA2_44) {
                        ct0_rejected = true;
                        break;
                    }
                }
                w_minus_cs2.zeroize();
                if ct0_rejected || rta_ct::open(hint_ones > OMEGA44) {
                    z.zeroize();
                    continue;
                }

                rta_ct::open_slice(&c_tilde);
                for p in &z {
                    rta_ct::open_slice(&p.0);
                }
                for p in &h {
                    rta_ct::open_slice(&p.0);
                }

                let mut sig = [0u8; MLDSA44_SIG_BYTES];
                sig[..CTILDE44_BYTES].copy_from_slice(&c_tilde);
                for j in 0..L44 {
                    let start = CTILDE44_BYTES + j * 576;
                    bit_pack(&z[j], GAMMA1_44 - 1, GAMMA1_44, &mut sig[start..start + 576]);
                }
                let hint_slice = &mut sig[CTILDE44_BYTES + L44 * 576..];
                hint_slice.fill(0);
                let mut idx = 0usize;
                for i in 0..K44 {
                    for n in 0..256 {
                        if h[i].0[n] != 0 {
                            hint_slice[idx] = n as u8;
                            idx += 1;
                        }
                    }
                    hint_slice[OMEGA44 + i] = idx as u8;
                }
                return Ok(sig);
            }
        })
    }
}

// ============================================================================
// 3. Process-Wide Sharded `PreparedMlDsa{65,44}PublicKey` Caches
// ============================================================================

const MLDSA65_PK_CACHE_SHARDS: usize = 32;
const MLDSA44_PK_CACHE_SHARDS: usize = 16;
const MLDSA_PK_CACHE_PER_SHARD: usize = 8;

type MlDsa65PkShard = std::sync::RwLock<
    Vec<(
        u64,
        Box<[u8; PK_BYTES]>,
        std::sync::Arc<PreparedMlDsa65PublicKey>,
    )>,
>;

type MlDsa44PkShard = std::sync::RwLock<
    Vec<(
        u64,
        Box<[u8; MLDSA44_PK_BYTES]>,
        std::sync::Arc<PreparedMlDsa44PublicKey>,
    )>,
>;

fn ml_dsa_65_cache_shards() -> &'static [MlDsa65PkShard] {
    static CACHE: std::sync::OnceLock<Box<[MlDsa65PkShard]>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| {
        (0..MLDSA65_PK_CACHE_SHARDS)
            .map(|_| std::sync::RwLock::new(Vec::with_capacity(MLDSA_PK_CACHE_PER_SHARD)))
            .collect::<Vec<_>>()
            .into_boxed_slice()
    })
}

fn ml_dsa_44_cache_shards() -> &'static [MlDsa44PkShard] {
    static CACHE: std::sync::OnceLock<Box<[MlDsa44PkShard]>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| {
        (0..MLDSA44_PK_CACHE_SHARDS)
            .map(|_| std::sync::RwLock::new(Vec::with_capacity(MLDSA_PK_CACHE_PER_SHARD)))
            .collect::<Vec<_>>()
            .into_boxed_slice()
    })
}

#[cfg(test)]
pub(crate) fn cached_ml_dsa_65_contains(pk_arr: &[u8; PK_BYTES]) -> bool {
    let shards = ml_dsa_65_cache_shards();
    let shard_idx = (u64::from_le_bytes(pk_arr[0..8].try_into().unwrap()) as usize)
        & (MLDSA65_PK_CACHE_SHARDS - 1);
    let tag = u64::from_le_bytes(pk_arr[8..16].try_into().unwrap());
    shards[shard_idx]
        .read()
        .map(|g| g.iter().any(|(t, k, _)| *t == tag && k.as_slice() == pk_arr))
        .unwrap_or(false)
}

#[cfg(test)]
pub(crate) fn cached_ml_dsa_44_contains(pk_arr: &[u8; MLDSA44_PK_BYTES]) -> bool {
    let shards = ml_dsa_44_cache_shards();
    let shard_idx = (u64::from_le_bytes(pk_arr[0..8].try_into().unwrap()) as usize)
        & (MLDSA44_PK_CACHE_SHARDS - 1);
    let tag = u64::from_le_bytes(pk_arr[8..16].try_into().unwrap());
    shards[shard_idx]
        .read()
        .map(|g| g.iter().any(|(t, k, _)| *t == tag && k.as_slice() == pk_arr))
        .unwrap_or(false)
}

/// 32-shard (`256`-slot, `~10.4 MiB` max) bounded cache of pre-expanded
/// [`PreparedMlDsa65PublicKey`] instances (`tr = SHAKE256(pk)` + SIMD-expanded `Â` +
/// `NTT(t_1 · 2^13)`), using an inline 64-bit tag to skip non-matching entries without
/// dereferencing `Box<[u8; 1952]>` (`RTA-CN-UPGRADE` §4.2.4).
///
/// Reserved for authenticated or committee-pinned keys (validators, L2 signers, registered on-chain
/// credentials). Untrusted one-shot keys (such as inline ACME JWKs) must verify directly with
/// [`PreparedMlDsa65PublicKey::try_from_bytes`] to avoid cache pollution.
pub fn cached_ml_dsa_65_pk(
    raw: &[u8],
) -> Result<std::sync::Arc<PreparedMlDsa65PublicKey>, &'static str> {
    let pk_arr: &[u8; PK_BYTES] = raw
        .try_into()
        .map_err(|_| "bad ML-DSA-65 public key length (expected 1952 B)")?;
    let shards = ml_dsa_65_cache_shards();
    let shard_idx = (u64::from_le_bytes(pk_arr[0..8].try_into().unwrap()) as usize)
        & (MLDSA65_PK_CACHE_SHARDS - 1);
    let tag = u64::from_le_bytes(pk_arr[8..16].try_into().unwrap());
    let shard = &shards[shard_idx];
    if let Ok(guard) = shard.read() {
        for (t, k, parsed) in guard.iter() {
            if *t == tag && k.as_slice() == pk_arr {
                return Ok(std::sync::Arc::clone(parsed));
            }
        }
    }
    let parsed = std::sync::Arc::new(PreparedMlDsa65PublicKey::try_from_bytes(*pk_arr)?);
    if let Ok(mut guard) = shard.write() {
        if let Some((_, _, existing)) = guard
            .iter()
            .find(|(t, k, _)| *t == tag && k.as_slice() == pk_arr)
        {
            return Ok(std::sync::Arc::clone(existing));
        }
        if guard.len() >= MLDSA_PK_CACHE_PER_SHARD {
            guard.remove(0);
        }
        guard.push((tag, Box::new(*pk_arr), std::sync::Arc::clone(&parsed)));
    }
    Ok(parsed)
}

/// 16-shard (`128`-slot, `~2.9 MiB` max) bounded cache of pre-expanded
/// [`PreparedMlDsa44PublicKey`] instances for PLANTS MTC cosigner / revocation-status verification.
///
/// Untrusted one-shot certificate self-revocation JWKs must verify directly via
/// [`PreparedMlDsa44PublicKey::try_from_bytes`] without inserting into this cache.
pub fn cached_ml_dsa_44_pk(
    raw: &[u8],
) -> Result<std::sync::Arc<PreparedMlDsa44PublicKey>, &'static str> {
    let pk_arr: &[u8; MLDSA44_PK_BYTES] = raw
        .try_into()
        .map_err(|_| "bad ML-DSA-44 public key length (expected 1312 B)")?;
    let shards = ml_dsa_44_cache_shards();
    let shard_idx = (u64::from_le_bytes(pk_arr[0..8].try_into().unwrap()) as usize)
        & (MLDSA44_PK_CACHE_SHARDS - 1);
    let tag = u64::from_le_bytes(pk_arr[8..16].try_into().unwrap());
    let shard = &shards[shard_idx];
    if let Ok(guard) = shard.read() {
        for (t, k, parsed) in guard.iter() {
            if *t == tag && k.as_slice() == pk_arr {
                return Ok(std::sync::Arc::clone(parsed));
            }
        }
    }
    let parsed = std::sync::Arc::new(PreparedMlDsa44PublicKey::try_from_bytes(*pk_arr)?);
    if let Ok(mut guard) = shard.write() {
        if let Some((_, _, existing)) = guard
            .iter()
            .find(|(t, k, _)| *t == tag && k.as_slice() == pk_arr)
        {
            return Ok(std::sync::Arc::clone(existing));
        }
        if guard.len() >= MLDSA_PK_CACHE_PER_SHARD {
            guard.remove(0);
        }
        guard.push((tag, Box::new(*pk_arr), std::sync::Arc::clone(&parsed)));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
    use fips204::{ml_dsa_44, ml_dsa_65};

    #[test]
    fn prepared_mldsa65_and_mldsa44_match_fips204_bit_for_bit_across_keygen_sign_and_verify() {
        for seed_byte in 0..16u8 {
            let mut xi = [0u8; 32];
            for (i, b) in xi.iter_mut().enumerate() {
                *b = seed_byte.wrapping_mul(37).wrapping_add(i as u8);
            }
            let rnd = [seed_byte ^ 0xA5; 32];
            let msg = format!("rootance-fast-mldsa-conformance-vector-{seed_byte}");
            let ctx: &[u8] = if seed_byte % 2 == 0 {
                b""
            } else {
                b"RTA-COMMONWARE-SIG-V1"
            };

            // 1. ML-DSA-65 exact byte-for-byte parity with `fips204::ml_dsa_65`:
            let (ref_pk65, ref_sk65) = ml_dsa_65::KG::keygen_from_seed(&xi);
            let (fast_pk65, fast_sk65) = PreparedMlDsa65PrivateKey::keygen_from_seed(&xi);
            assert_eq!(*fast_pk65.as_bytes(), ref_pk65.clone().into_bytes());
            assert_eq!(*fast_sk65.as_bytes(), ref_sk65.clone().into_bytes());

            let parsed_pk65 =
                PreparedMlDsa65PublicKey::try_from_bytes(*fast_pk65.as_bytes()).unwrap();
            let parsed_sk65 =
                PreparedMlDsa65PrivateKey::try_from_bytes(*fast_sk65.as_bytes()).unwrap();

            let ref_sig65 = ref_sk65.try_sign_with_seed(&rnd, msg.as_bytes(), ctx).unwrap();
            let fast_sig65 = parsed_sk65
                .try_sign_with_seed(&rnd, msg.as_bytes(), ctx)
                .unwrap();
            assert_eq!(fast_sig65, ref_sig65, "ML-DSA-65 signature mismatch at seed {seed_byte}");
            assert!(parsed_pk65.verify(msg.as_bytes(), &fast_sig65, ctx));
            assert!(ref_pk65.verify(msg.as_bytes(), &fast_sig65, ctx));

            let mut tampered65 = fast_sig65;
            tampered65[100] ^= 0x01;
            assert!(!parsed_pk65.verify(msg.as_bytes(), &tampered65, ctx));

            // 2. ML-DSA-44 exact byte-for-byte parity with `fips204::ml_dsa_44`:
            let (ref_pk44, ref_sk44) = ml_dsa_44::KG::keygen_from_seed(&xi);
            let (fast_pk44, fast_sk44) = PreparedMlDsa44PrivateKey::keygen_from_seed(&xi);
            assert_eq!(*fast_pk44.as_bytes(), ref_pk44.clone().into_bytes());
            assert_eq!(*fast_sk44.as_bytes(), ref_sk44.clone().into_bytes());

            let c65_a = cached_ml_dsa_65_pk(fast_pk65.as_bytes()).unwrap();
            let c65_b = cached_ml_dsa_65_pk(fast_pk65.as_bytes()).unwrap();
            assert!(std::sync::Arc::ptr_eq(&c65_a, &c65_b));
            let c44_a = cached_ml_dsa_44_pk(fast_pk44.as_bytes()).unwrap();
            let c44_b = cached_ml_dsa_44_pk(fast_pk44.as_bytes()).unwrap();
            assert!(std::sync::Arc::ptr_eq(&c44_a, &c44_b));
            assert!(cached_ml_dsa_65_pk(&[0u8; 16]).is_err());
            assert!(cached_ml_dsa_44_pk(&[0u8; 16]).is_err());

            let parsed_pk44 =
                PreparedMlDsa44PublicKey::try_from_bytes(*fast_pk44.as_bytes()).unwrap();
            let parsed_sk44 =
                PreparedMlDsa44PrivateKey::try_from_bytes(*fast_sk44.as_bytes()).unwrap();

            let ref_sig44 = ref_sk44.try_sign_with_seed(&rnd, msg.as_bytes(), ctx).unwrap();
            let fast_sig44 = parsed_sk44
                .try_sign_with_seed(&rnd, msg.as_bytes(), ctx)
                .unwrap();
            assert_eq!(fast_sig44, ref_sig44, "ML-DSA-44 signature mismatch at seed {seed_byte}");
            assert!(parsed_pk44.verify(msg.as_bytes(), &fast_sig44, ctx));
            assert!(ref_pk44.verify(msg.as_bytes(), &fast_sig44, ctx));

            let mut tampered44 = fast_sig44;
            tampered44[80] ^= 0x01;
            assert!(!parsed_pk44.verify(msg.as_bytes(), &tampered44, ctx));
        }
    }

    #[test]
    #[ignore = "wall-clock benchmark; run `cargo bench -p rta-core --bench crypto_fast_paths`"]
    fn prepared_mldsa_deliver_significant_verify_throughput_speedup_over_fips204() {
        let xi = [0x5Au8; 32];
        let (ref_pk65, ref_sk65) = ml_dsa_65::KG::keygen_from_seed(&xi);
        let (fast_pk65, _) = PreparedMlDsa65PrivateKey::keygen_from_seed(&xi);
        let sig65 = ref_sk65
            .try_sign_with_seed(&[0u8; 32], b"simplex-vote-bench", b"RTA-COMMONWARE-SIG-V1")
            .unwrap();

        // Warm caches:
        assert!(ref_pk65.verify(b"simplex-vote-bench", &sig65, b"RTA-COMMONWARE-SIG-V1"));
        assert!(fast_pk65.verify_bounded_256b(
            b"simplex-vote-bench",
            &sig65,
            b"RTA-COMMONWARE-SIG-V1"
        ));

        let iters = 500usize;
        let mut ref_samples = [(); 5].map(|_| {
            let t0 = std::time::Instant::now();
            for _ in 0..iters {
                assert!(core::hint::black_box(&ref_pk65).verify(
                    core::hint::black_box(b"simplex-vote-bench"),
                    core::hint::black_box(&sig65),
                    b"RTA-COMMONWARE-SIG-V1",
                ));
            }
            t0.elapsed()
        });
        ref_samples.sort_unstable();
        let dt_ref = ref_samples[2];

        let mut fast_samples = [(); 5].map(|_| {
            let t1 = std::time::Instant::now();
            for _ in 0..iters {
                assert!(core::hint::black_box(&fast_pk65).verify_bounded_256b(
                    core::hint::black_box(b"simplex-vote-bench"),
                    core::hint::black_box(&sig65),
                    b"RTA-COMMONWARE-SIG-V1",
                ));
            }
            t1.elapsed()
        });
        fast_samples.sort_unstable();
        let dt_fast = fast_samples[2];
        assert!(
            dt_fast < dt_ref,
            "PreparedMlDsa65PublicKey ({dt_fast:?}) must outperform fips204::ml_dsa_65 ({dt_ref:?})"
        );
    }
}
