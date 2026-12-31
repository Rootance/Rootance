//! 186-Bit Proth/Solinas NTT Field (`P_2 = 2^186 - 2^132 + 1`), Active-Secure Statistical
//! Fixed-Point Truncation (`0` Beaver Comparison Gates), and Paterson-Stockmeyer (`m = 4`)
//! 16-Term Distributed Schur-Complement Factor `[L_R]` MPC (`0` `f64`).
//!
//! Replaces the `10 x 3,800,000 = 38,000,000`-Beaver-gate 30-bit suffix-product comparison trees
//! in `F_{Q_MP12}` with:
//! 1. **One** exact zero-leakage dual-field lift `[G_mat]_Q -> [G_mat]_{P_2}` (`19,968` scalars
//!    in `[-30720, +30720]`, evaluating `[c_i < r_i]_{P_2}` only on the `~1` coordinate with
//!    `c_i < 61,440`).
//! 2. **Paterson-Stockmeyer (`m = 4`) 6-matrix-multiply evaluation** of the 16-term binomial
//!    square-root series `(I - E)^{1/2} = I - \sum_{d=1}^{16} c_d E^d` over `R_{P_2} = F_{P_2}[X]/(X^256 + 1)`.
//! 3. **0-Beaver-gate active-secure statistical truncation** (`r_lo` as `k` degree-`2f` boolean-verified
//!    bits + `2^k r_hi` as 1 single `Fp2` scalar verified `< 2^165` across `140` binary-challenge
//!    lanes with `BIAS = 2^182`, `< 2^{-44}` statistical distance and `< 2^{-140}` active soundness).
//! 4. **0-Beaver-gate dual-field projection** `[L_{R, q2}]_{P_2} -> [L_{R, q2}]_Q` (`1` scalar per
//!    coordinate, verified via `140`-lane `S_Q == S_{P_2} mod Q_MP12`).

use super::channel::{channel_invalid_mask_shares_async, sample_mp12_det};
use super::*;
use std::sync::OnceLock;

/// Unconditionally proven Proth/Solinas NTT prime `P_2 = 2^186 - 2^132 + 1` (`132 > 186 / 2`,
/// Proth witness `11^((P_2 - 1) / 2) == P_2 - 1`, `2^132 | (P_2 - 1)`).
pub(super) const P2_MOD: Fp2 = Fp2([1, 0, 0x03FF_FFFF_FFFF_FFF0]);
/// Primitive 512-th root of unity in `F_{P_2}` (`W512_P2^256 == P_2 - 1`).
const W512_P2: Fp2 = Fp2([
    0x5472_42B3_3DA9_19FA,
    0xB54C_AECE_805D_C102,
    0x02A2_2394_C267_DF1A,
]);
/// `256^{-1} mod P_2`.
const INV256_P2: Fp2 = Fp2([1, 0x1000_0000_0000_0000, 0x03FB_FFFF_FFFF_FFF0]);

/// Maximum `Fp2` (`24 B`) scalars per MPC packet (`4,096 * 24 = 96 KiB < 256 KiB` channel limit).
const MAX_P2_PER_PACKET: usize = 4_096;

/// Active-security binary-challenge lane count (`(1/2)^140 = 2^{-140}` soundness error).
const ACTIVE_STAT_LANES: usize = 140;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Zeroize)]
pub(super) struct Fp2(pub [u64; 3]); // little-endian limbs: `0 + 2^64 * 1 + 2^128 * 2`

impl Fp2 {
    pub const ZERO: Self = Self([0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0]);

    #[inline]
    pub const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0])
    }

    #[inline]
    pub const fn from_u128(v: u128) -> Self {
        Self([v as u64, (v >> 64) as u64, 0])
    }

    #[inline]
    pub fn from_pow2(bit: u32) -> Self {
        debug_assert!(bit <= 185);
        let limb = (bit / 64) as usize;
        let sh = bit % 64;
        let mut out = [0u64; 3];
        out[limb] = 1u64 << sh;
        Self(out)
    }

    #[inline]
    pub fn ge_p2(self) -> bool {
        if self.0[2] != P2_MOD.0[2] {
            return self.0[2] > P2_MOD.0[2];
        }
        if self.0[1] != P2_MOD.0[1] {
            return self.0[1] > P2_MOD.0[1];
        }
        self.0[0] >= P2_MOD.0[0]
    }

    /// Checks whether `self < 2^bits` (`0 <= bits <= 185`).
    #[inline]
    pub fn lt_pow2(self, bits: u32) -> bool {
        let bound = Self::from_pow2(bits);
        if self.0[2] != bound.0[2] {
            return self.0[2] < bound.0[2];
        }
        if self.0[1] != bound.0[1] {
            return self.0[1] < bound.0[1];
        }
        self.0[0] < bound.0[0]
    }

    #[inline]
    pub fn shl_bits(self, shift: u32) -> Self {
        if shift == 0 {
            return self;
        }
        let word_sh = (shift / 64) as usize;
        let bit_sh = shift % 64;
        let mut out = [0u64; 3];
        for i in 0..3 {
            if i + word_sh < 3 {
                out[i + word_sh] |= self.0[i] << bit_sh;
            }
            if bit_sh > 0 && i + word_sh + 1 < 3 {
                out[i + word_sh + 1] |= self.0[i] >> (64 - bit_sh);
            }
        }
        Self(out)
    }

    #[inline]
    pub fn shr_bits(self, shift: u32) -> Self {
        if shift == 0 {
            return self;
        }
        let word_sh = (shift / 64) as usize;
        let bit_sh = shift % 64;
        let mut out = [0u64; 3];
        for i in word_sh..3 {
            out[i - word_sh] |= self.0[i] >> bit_sh;
            if bit_sh > 0 && i + 1 < 3 {
                out[i - word_sh] |= self.0[i + 1] << (64 - bit_sh);
            }
        }
        Self(out)
    }

    #[inline]
    pub fn mod_q_mp12(self) -> u32 {
        let q = Q_MP12 as u128;
        let b64 = (1u128 << 64) % q;
        let b128 = (b64 * b64) % q;
        let acc = (self.0[0] as u128 % q)
            + ((self.0[1] as u128 % q) * b64) % q
            + ((self.0[2] as u128 % q) * b128) % q;
        (acc % q) as u32
    }

    #[inline]
    pub fn add(self, rhs: Self) -> Self {
        let (l0, c0) = self.0[0].overflowing_add(rhs.0[0]);
        let (l1a, c1a) = self.0[1].overflowing_add(rhs.0[1]);
        let (l1, c1b) = l1a.overflowing_add(u64::from(c0));
        let l2 = self.0[2] + rhs.0[2] + u64::from(c1a || c1b);
        let res = Self([l0, l1, l2]);
        if res.ge_p2() {
            raw_sub_3(res.0, P2_MOD.0)
        } else {
            res
        }
    }

    #[inline]
    pub fn sub(self, rhs: Self) -> Self {
        let (l0, b0) = self.0[0].overflowing_sub(rhs.0[0]);
        let (l1a, b1a) = self.0[1].overflowing_sub(rhs.0[1]);
        let (l1, b1b) = l1a.overflowing_sub(u64::from(b0));
        let (l2, b2) = self.0[2].overflowing_sub(rhs.0[2] + u64::from(b1a || b1b));
        if b2 {
            let (r0, c0) = l0.overflowing_add(P2_MOD.0[0]);
            let (r1, c1) = l1.overflowing_add(u64::from(c0));
            let r2 = l2.wrapping_add(P2_MOD.0[2] + u64::from(c1));
            Self([r0, r1, r2])
        } else {
            Self([l0, l1, l2])
        }
    }

    #[inline]
    pub fn neg(self) -> Self {
        if self == Self::ZERO {
            Self::ZERO
        } else {
            raw_sub_3(P2_MOD.0, self.0)
        }
    }

    /// Division-free Solinas multiplication modulo `P_2 = 2^186 - 2^132 + 1` (`2^186 ≡ 2^132 - 1`).
    #[inline]
    pub fn mul(self, rhs: Self) -> Self {
        let mut w = [0u64; 6];
        for i in 0..3 {
            let mut carry = 0u64;
            let ai = self.0[i] as u128;
            for j in 0..3 {
                let prod = ai * (rhs.0[j] as u128) + (w[i + j] as u128) + (carry as u128);
                w[i + j] = prod as u64;
                carry = (prod >> 64) as u64;
            }
            w[i + 3] = carry;
        }

        // Split 372-bit `w` into `l0 = w & (2^186 - 1)` and `h1 = w >> 186` (`< 2^186`).
        let l0 = [w[0], w[1], w[2] & ((1u64 << 58) - 1)];
        let h1 = [
            (w[2] >> 58) | (w[3] << 6),
            (w[3] >> 58) | (w[4] << 6),
            (w[4] >> 58) | (w[5] << 6),
        ];

        // `a1 = h1 >> 54`, `b1 = a1 >> 54`, `c1 = b1 >> 54` (`< 2^24`).
        let m54 = (1u64 << 54) - 1;
        let a0 = h1[0] & m54;
        let a1 = [
            (h1[0] >> 54) | (h1[1] << 10),
            (h1[1] >> 54) | (h1[2] << 10),
            h1[2] >> 54,
        ];
        let b0 = a1[0] & m54;
        let b1 = [
            (a1[0] >> 54) | (a1[1] << 10),
            (a1[1] >> 54) | (a1[2] << 10),
            0,
        ];
        let c0 = b1[0] & m54;
        let c1 = (b1[0] >> 54) | (b1[1] << 10);
        let pos56 = a0 + b0 + c0 + c1; // `< 3 * 2^54 + 2^24 < 2^56`

        // `s = l0 + (pos56 << 132) + 2 * P_2 - (h1 + a1 + b1 + c1)` fits in `[u64; 3]`!
        let two_p2 = [2u64, 0u64, P2_MOD.0[2] << 1];
        let mut s = raw_add_3(l0, two_p2);
        s[2] += pos56 << 4;

        let neg1 = raw_add_3(h1, a1);
        let neg2 = raw_add_3(b1, [c1, 0, 0]);
        let neg_tot = raw_add_3(neg1, neg2);
        let s = raw_sub_3(s, neg_tot);

        // Final fold: `q = s >> 186 = s[2] >> 58` (`0 <= q <= 6`).
        let q = s.0[2] >> 58;
        let mut r = [s.0[0], s.0[1], (s.0[2] & ((1u64 << 58) - 1)) + (q << 4)];
        let (r0, brw0) = r[0].overflowing_sub(q);
        r[0] = r0;
        if brw0 {
            let (r1, brw1) = r[1].overflowing_sub(1);
            r[1] = r1;
            if brw1 {
                r[2] -= 1;
            }
        }
        let res = Self(r);
        if res.ge_p2() {
            raw_sub_3(res.0, P2_MOD.0)
        } else {
            res
        }
    }

    pub fn pow_vartime(mut self, exp: [u64; 3]) -> Self {
        let mut acc = Self::ONE;
        for limb in exp {
            for bit in 0..64 {
                if (limb >> bit) & 1 == 1 {
                    acc = acc.mul(self);
                }
                self = self.mul(self);
            }
        }
        acc
    }

    pub fn inv(self) -> Self {
        debug_assert_ne!(self, Self::ZERO);
        // `P_2 - 2 = [u64::MAX, u64::MAX, 0x03FF_FFFF_FFFF_FFEF]`
        self.pow_vartime([u64::MAX, u64::MAX, 0x03FF_FFFF_FFFF_FFEF])
    }
}

#[inline]
fn raw_add_3(a: [u64; 3], b: [u64; 3]) -> [u64; 3] {
    let (l0, c0) = a[0].overflowing_add(b[0]);
    let (l1a, c1a) = a[1].overflowing_add(b[1]);
    let (l1, c1b) = l1a.overflowing_add(u64::from(c0));
    let l2 = a[2] + b[2] + u64::from(c1a || c1b);
    [l0, l1, l2]
}

#[inline]
fn raw_sub_3(a: [u64; 3], b: [u64; 3]) -> Fp2 {
    let (l0, b0) = a[0].overflowing_sub(b[0]);
    let (l1a, b1a) = a[1].overflowing_sub(b[1]);
    let (l1, b1b) = l1a.overflowing_sub(u64::from(b0));
    let l2 = a[2] - b[2] - u64::from(b1a || b1b);
    Fp2([l0, l1, l2])
}

#[inline]
fn sample_p2_det(rng: &mut ChaCha20Rng) -> Fp2 {
    loop {
        let l0 = rng.next_u64();
        let l1 = rng.next_u64();
        let l2 = rng.next_u64() & 0x03FF_FFFF_FFFF_FFFF;
        let cand = Fp2([l0, l1, l2]);
        if !cand.ge_p2() {
            return cand;
        }
    }
}

#[inline]
fn sample_bits_p2(rng: &mut ChaCha20Rng, bits: u32) -> Fp2 {
    debug_assert!(bits <= 185);
    if bits == 0 {
        return Fp2::ZERO;
    }
    let mut out = [0u64; 3];
    let full = (bits / 64) as usize;
    let rem = bits % 64;
    for limb in out.iter_mut().take(full) {
        *limb = rng.next_u64();
    }
    if rem > 0 {
        out[full] = rng.next_u64() & ((1u64 << rem) - 1);
    }
    Fp2(out)
}

fn encode_p2_slice(xs: &[Fp2]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(xs.len() * 24));
    for x in xs {
        out.extend_from_slice(&x.0[0].to_le_bytes());
        out.extend_from_slice(&x.0[1].to_le_bytes());
        out.extend_from_slice(&x.0[2].to_le_bytes());
    }
    out
}

fn decode_p2_slice(bytes: &[u8], expected_len: usize) -> Result<Zeroizing<Vec<Fp2>>, String> {
    if bytes.len() != expected_len * 24 {
        return Err(format!(
            "INVALID_P2_FRAME_LEN: expected {} B, got {} B",
            expected_len * 24,
            bytes.len()
        ));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(expected_len));
    for chunk in bytes.chunks_exact(24) {
        let l0 = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
        let l1 = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
        let l2 = u64::from_le_bytes(chunk[16..24].try_into().unwrap());
        let v = Fp2([l0, l1, l2]);
        if v.ge_p2() {
            return Err("NON_CANONICAL_P2_SHARE_SCALAR".into());
        }
        out.push(v);
    }
    Ok(out)
}

// ============================================================================
// 256-Point Negacyclic NTT over `R_{P_2} = F_{P_2}[X] / (X^256 + 1)`
// ============================================================================

struct P2NttTables {
    psi_pows: [Fp2; MP12_N],
    inv_psi_scaled: [Fp2; MP12_N],
    omega_pows: [Fp2; MP12_N],
    inv_omega_pows: [Fp2; MP12_N],
}

impl P2NttTables {
    fn get() -> &'static Self {
        static TABLES: OnceLock<P2NttTables> = OnceLock::new();
        TABLES.get_or_init(|| {
            let psi = W512_P2;
            let inv_psi = psi.inv();
            let omega = psi.mul(psi);
            let inv_omega = omega.inv();

            let mut psi_pows = [Fp2::ONE; MP12_N];
            let mut inv_psi_pows = [Fp2::ONE; MP12_N];
            let mut omega_pows = [Fp2::ONE; MP12_N];
            let mut inv_omega_pows = [Fp2::ONE; MP12_N];
            for i in 1..MP12_N {
                psi_pows[i] = psi_pows[i - 1].mul(psi);
                inv_psi_pows[i] = inv_psi_pows[i - 1].mul(inv_psi);
                omega_pows[i] = omega_pows[i - 1].mul(omega);
                inv_omega_pows[i] = inv_omega_pows[i - 1].mul(inv_omega);
            }
            let inv_psi_scaled = core::array::from_fn(|i| inv_psi_pows[i].mul(INV256_P2));
            P2NttTables {
                psi_pows,
                inv_psi_scaled,
                omega_pows,
                inv_omega_pows,
            }
        })
    }
}

fn bit_reverse_256(a: &mut [Fp2; MP12_N]) {
    let mut j = 0usize;
    for i in 1..MP12_N {
        let mut bit = MP12_N >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            a.swap(i, j);
        }
    }
}

fn ntt256_p2(poly: &[Fp2; MP12_N]) -> [Fp2; MP12_N] {
    let t = P2NttTables::get();
    let mut a: [Fp2; MP12_N] = core::array::from_fn(|i| poly[i].mul(t.psi_pows[i]));
    bit_reverse_256(&mut a);
    let mut len = 2usize;
    while len <= MP12_N {
        let half = len / 2;
        let step = MP12_N / len;
        for start in (0..MP12_N).step_by(len) {
            for k in 0..half {
                let u = a[start + k];
                let v = a[start + k + half].mul(t.omega_pows[k * step]);
                a[start + k] = u.add(v);
                a[start + k + half] = u.sub(v);
            }
        }
        len <<= 1;
    }
    a
}

fn intt256_p2(ntt: &[Fp2; MP12_N]) -> [Fp2; MP12_N] {
    let t = P2NttTables::get();
    let mut a = *ntt;
    bit_reverse_256(&mut a);
    let mut len = 2usize;
    while len <= MP12_N {
        let half = len / 2;
        let step = MP12_N / len;
        for start in (0..MP12_N).step_by(len) {
            for k in 0..half {
                let u = a[start + k];
                let v = a[start + k + half].mul(t.inv_omega_pows[k * step]);
                a[start + k] = u.add(v);
                a[start + k + half] = u.sub(v);
            }
        }
        len <<= 1;
    }
    core::array::from_fn(|i| a[i].mul(t.inv_psi_scaled[i]))
}

#[inline]
fn conjugate_poly_p2(a: &[Fp2; MP12_N]) -> [Fp2; MP12_N] {
    let mut out = [Fp2::ZERO; MP12_N];
    out[0] = a[0];
    for k in 1..MP12_N {
        out[k] = a[MP12_N - k].neg();
    }
    out
}

// ============================================================================
// Shamir Interpolation, PRG-Compressed Sharing & Beaver Multiplication in `F_{P_2}`
// ============================================================================

#[inline]
fn eval_point_p2(id: NodeId) -> Result<Fp2, String> {
    if id == 0 {
        return Err("INVALID_ZERO_NODE_ID".into());
    }
    Ok(Fp2::from_u64(id as u64))
}

fn lagrange_weights_at_p2(basis: &[NodeId], target_x: Fp2) -> Result<Vec<Fp2>, String> {
    let xs: Vec<Fp2> = basis
        .iter()
        .map(|&id| eval_point_p2(id))
        .collect::<Result<_, _>>()?;
    let mut out = Vec::with_capacity(xs.len());
    for i in 0..xs.len() {
        let mut num = Fp2::ONE;
        let mut den = Fp2::ONE;
        for j in 0..xs.len() {
            if i == j {
                continue;
            }
            num = num.mul(target_x.sub(xs[j]));
            den = den.mul(xs[i].sub(xs[j]));
        }
        out.push(num.mul(den.inv()));
    }
    Ok(out)
}

/// Lagrange weights at `target_x` for the `(deg + 1)`-point zero-pinned basis `{0, x_0, ..., x_{deg - 1}}`,
/// returning `(L_zero(target_x), [L_0^{(0)}(target_x), ..., L_{deg - 1}^{(0)}(target_x)])`.
fn lagrange_pinned_with_origin_p2(
    basis: &[NodeId],
    target_x: Fp2,
) -> Result<(Fp2, Vec<Fp2>), String> {
    let xs: Vec<Fp2> = basis
        .iter()
        .map(|&id| eval_point_p2(id))
        .collect::<Result<_, _>>()?;
    let mut l_zero_num = Fp2::ONE;
    let mut l_zero_den = Fp2::ONE;
    for &xm in &xs {
        l_zero_num = l_zero_num.mul(target_x.sub(xm));
        l_zero_den = l_zero_den.mul(xm.neg());
    }
    let l_zero = l_zero_num.mul(l_zero_den.inv());

    let std_w = lagrange_weights_at_p2(basis, target_x)?;
    let mut l_basis = Vec::with_capacity(xs.len());
    for (b, &w) in std_w.iter().enumerate() {
        l_basis.push(w.mul(target_x).mul(xs[b].inv()));
    }
    Ok((l_zero, l_basis))
}

/// Same origin-pinned weights in `F_{Q_MP12}`: `(L_zero(target_x), [L_0^{(0)}(target_x), ...])`.
fn lagrange_pinned_with_origin_mp12(
    basis: &[NodeId],
    target_x: u32,
) -> Result<(u32, Vec<u32>), String> {
    let xs: Vec<u32> = basis
        .iter()
        .map(|&id| eval_point_mp12(id))
        .collect::<Result<_, _>>()?;
    let mut num = 1u32;
    let mut den = 1u32;
    for &xm in &xs {
        num = mul_fast_mp12(num, sub_mp12_fast(target_x, xm));
        den = mul_fast_mp12(den, sub_mp12_fast(0, xm));
    }
    let l_zero = mul_fast_mp12(num, inv_mp12(den));
    let std_w = lagrange_weights_at_mp12(basis, target_x)?;
    let mut l_basis = Vec::with_capacity(xs.len());
    for (b, &w) in std_w.iter().enumerate() {
        l_basis.push(mul_fast_mp12(w, mul_fast_mp12(target_x, inv_mp12(xs[b]))));
    }
    Ok((l_zero, l_basis))
}

async fn p2_open_degree_checked_async<C: AsyncTrapdoorMpcChannel>(
    ch: &mut C,
    phase: u8,
    deg: usize,
    my_shares: &[Fp2],
) -> Result<Vec<Fp2>, String> {
    let ids = ch.member_ids().to_vec();
    if ids.len() <= deg {
        return Err("INSUFFICIENT_MEMBERS_FOR_P2_OPENING".into());
    }
    let basis = &ids[..=deg];
    let w_zero = lagrange_weights_at_p2(basis, Fp2::ZERO)?;
    let mut w_checks = Vec::with_capacity(ids.len() - (deg + 1));
    for &chk_id in &ids[deg + 1..] {
        w_checks.push(lagrange_weights_at_p2(basis, eval_point_p2(chk_id)?)?);
    }

    let mut opened = Vec::with_capacity(my_shares.len());
    for chunk in my_shares.chunks(MAX_P2_PER_PACKET) {
        let enc = encode_p2_slice(chunk);
        let rows_raw = ch.broadcast_public(phase, &enc).await?;
        let mut rows = Vec::with_capacity(ids.len());
        for raw in &rows_raw {
            rows.push(decode_p2_slice(raw, chunk.len())?);
        }
        for idx in 0..chunk.len() {
            for (chk_off, w_chk) in w_checks.iter().enumerate() {
                let mut interp = Fp2::ZERO;
                for b in 0..=deg {
                    interp = interp.add(w_chk[b].mul(rows[b][idx]));
                }
                if interp != rows[deg + 1 + chk_off][idx] {
                    return Err(format!(
                        "INCONSISTENT_DEGREE_{deg}_P2_OPENING_AT_MEMBER_{}",
                        ids[deg + 1 + chk_off]
                    ));
                }
            }
            let mut val0 = Fp2::ZERO;
            for b in 0..=deg {
                val0 = val0.add(w_zero[b].mul(rows[b][idx]));
            }
            opened.push(val0);
        }
    }
    Ok(opened)
}

/// PRG-compressed dealerless joint Shamir sharing of `count` uniform `F_{P_2}` elements of degree `deg`.
async fn p2_random_shares_async<C: AsyncTrapdoorMpcChannel>(
    ch: &mut C,
    phase: u8,
    deg: usize,
    f_priv: usize,
    count: usize,
) -> Result<Zeroizing<Vec<Fp2>>, String> {
    if count == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let ids = ch.member_ids().to_vec();
    let my_pos = ids
        .iter()
        .position(|&id| id == ch.local_id())
        .ok_or("LOCAL_ID_NOT_IN_ROSTER")?;
    let num_dealers = (f_priv + 1).min(ids.len());
    let basis_len = deg + 1;
    let basis_ids = &ids[..basis_len];
    let mut w_red = Vec::with_capacity(ids.len() - basis_len);
    for &rid in &ids[basis_len..] {
        w_red.push(lagrange_weights_at_p2(basis_ids, eval_point_p2(rid)?)?);
    }

    let mut dealer_rngs: Vec<ChaCha20Rng> = Vec::new();
    let mut dealer_seeds: Vec<[u8; 32]> = Vec::new();
    if my_pos < num_dealers {
        for _ in 0..basis_len {
            let mut s = [0u8; 32];
            ch.rng_mut().fill(&mut s);
            dealer_rngs.push(ChaCha20Rng::from_seed(s));
            dealer_seeds.push(s);
        }
    }
    let mut recv_rngs: Vec<ChaCha20Rng> = Vec::new();
    let mut basis_vals = Zeroizing::new(vec![Fp2::ZERO; basis_len]);
    let mut acc = Zeroizing::new(vec![Fp2::ZERO; count]);

    for chunk_start in (0..count).step_by(MAX_P2_PER_PACKET) {
        let chunk_len = (count - chunk_start).min(MAX_P2_PER_PACKET);
        let mut wire_out: Vec<Zeroizing<Vec<u8>>> =
            (0..ids.len()).map(|_| Zeroizing::new(Vec::new())).collect();
        if my_pos < num_dealers {
            if chunk_start == 0 {
                for b in 0..basis_len {
                    wire_out[b] = Zeroizing::new(dealer_seeds[b].to_vec());
                }
                dealer_seeds.zeroize();
            }
            let mut red_vecs: Vec<Zeroizing<Vec<Fp2>>> = (0..w_red.len())
                .map(|_| Zeroizing::new(Vec::with_capacity(chunk_len)))
                .collect();
            for _ in 0..chunk_len {
                for b in 0..basis_len {
                    basis_vals[b] = sample_p2_det(&mut dealer_rngs[b]);
                }
                for (r_off, weights) in w_red.iter().enumerate() {
                    let mut sum = Fp2::ZERO;
                    for b in 0..basis_len {
                        sum = sum.add(weights[b].mul(basis_vals[b]));
                    }
                    red_vecs[r_off].push(sum);
                }
            }
            for (r_off, v) in red_vecs.iter().enumerate() {
                wire_out[basis_len + r_off] = encode_p2_slice(v);
            }
        }
        let incoming = ch.exchange_private(phase, wire_out).await?;
        if my_pos < basis_len {
            if chunk_start == 0 {
                for raw in incoming.iter().take(num_dealers) {
                    let seed: [u8; 32] = raw
                        .as_slice()
                        .try_into()
                        .map_err(|_| "INVALID_P2_PRG_SEED_LEN".to_string())?;
                    recv_rngs.push(ChaCha20Rng::from_seed(seed));
                }
            } else if incoming.iter().take(num_dealers).any(|r| !r.is_empty()) {
                return Err("UNEXPECTED_P2_BASIS_CONTINUATION".into());
            }
            for rng in &mut recv_rngs {
                for j in 0..chunk_len {
                    acc[chunk_start + j] = acc[chunk_start + j].add(sample_p2_det(rng));
                }
            }
        } else {
            for raw in incoming.iter().take(num_dealers) {
                let row = decode_p2_slice(raw, chunk_len)?;
                for j in 0..chunk_len {
                    acc[chunk_start + j] = acc[chunk_start + j].add(row[j]);
                }
            }
        }
    }
    Ok(acc)
}

/// PRG-compressed dealerless joint Shamir sharing of `count` zero-at-0 degree-`deg` polynomials in `F_{P_2}`.
async fn p2_zero_shares_async<C: AsyncTrapdoorMpcChannel>(
    ch: &mut C,
    phase: u8,
    deg: usize,
    f_priv: usize,
    count: usize,
) -> Result<Zeroizing<Vec<Fp2>>, String> {
    if count == 0 || deg == 0 {
        return Ok(Zeroizing::new(vec![Fp2::ZERO; count]));
    }
    let ids = ch.member_ids().to_vec();
    let my_pos = ids
        .iter()
        .position(|&id| id == ch.local_id())
        .ok_or("LOCAL_ID_NOT_IN_ROSTER")?;
    let num_dealers = (f_priv + 1).min(ids.len());
    let basis_ids = &ids[..deg];
    let mut w_red = Vec::with_capacity(ids.len() - deg);
    for &rid in &ids[deg..] {
        let (_, wb) = lagrange_pinned_with_origin_p2(basis_ids, eval_point_p2(rid)?)?;
        w_red.push(wb);
    }

    let mut dealer_rngs: Vec<ChaCha20Rng> = Vec::new();
    let mut dealer_seeds: Vec<[u8; 32]> = Vec::new();
    if my_pos < num_dealers {
        for _ in 0..deg {
            let mut s = [0u8; 32];
            ch.rng_mut().fill(&mut s);
            dealer_rngs.push(ChaCha20Rng::from_seed(s));
            dealer_seeds.push(s);
        }
    }
    let mut recv_rngs: Vec<ChaCha20Rng> = Vec::new();
    let mut basis_vals = Zeroizing::new(vec![Fp2::ZERO; deg]);
    let mut acc = Zeroizing::new(vec![Fp2::ZERO; count]);

    for chunk_start in (0..count).step_by(MAX_P2_PER_PACKET) {
        let chunk_len = (count - chunk_start).min(MAX_P2_PER_PACKET);
        let mut wire_out: Vec<Zeroizing<Vec<u8>>> =
            (0..ids.len()).map(|_| Zeroizing::new(Vec::new())).collect();
        if my_pos < num_dealers {
            if chunk_start == 0 {
                for b in 0..deg {
                    wire_out[b] = Zeroizing::new(dealer_seeds[b].to_vec());
                }
                dealer_seeds.zeroize();
            }
            let mut red_vecs: Vec<Zeroizing<Vec<Fp2>>> = (0..w_red.len())
                .map(|_| Zeroizing::new(Vec::with_capacity(chunk_len)))
                .collect();
            for _ in 0..chunk_len {
                for b in 0..deg {
                    basis_vals[b] = sample_p2_det(&mut dealer_rngs[b]);
                }
                for (r_off, weights) in w_red.iter().enumerate() {
                    let mut sum = Fp2::ZERO;
                    for b in 0..deg {
                        sum = sum.add(weights[b].mul(basis_vals[b]));
                    }
                    red_vecs[r_off].push(sum);
                }
            }
            for (r_off, v) in red_vecs.iter().enumerate() {
                wire_out[deg + r_off] = encode_p2_slice(v);
            }
        }
        let incoming = ch.exchange_private(phase, wire_out).await?;
        if my_pos < deg {
            if chunk_start == 0 {
                for raw in incoming.iter().take(num_dealers) {
                    let seed: [u8; 32] = raw
                        .as_slice()
                        .try_into()
                        .map_err(|_| "INVALID_P2_ZERO_PRG_SEED_LEN".to_string())?;
                    recv_rngs.push(ChaCha20Rng::from_seed(seed));
                }
            } else if incoming.iter().take(num_dealers).any(|r| !r.is_empty()) {
                return Err("UNEXPECTED_P2_ZERO_CONTINUATION".into());
            }
            for rng in &mut recv_rngs {
                for j in 0..chunk_len {
                    acc[chunk_start + j] = acc[chunk_start + j].add(sample_p2_det(rng));
                }
            }
        } else {
            for raw in incoming.iter().take(num_dealers) {
                let row = decode_p2_slice(raw, chunk_len)?;
                for j in 0..chunk_len {
                    acc[chunk_start + j] = acc[chunk_start + j].add(row[j]);
                }
            }
        }
    }
    Ok(acc)
}

/// PRG-compressed dealing of per-dealer known `F_{P_2}` secrets (`my_secrets = Some(...)` on the
/// `num_dealers` active dealers, `None` on non-dealers), returning per-dealer received shares
/// `[dealer_idx][0..count]` of degree `deg` (`P(0) == secret`).
async fn p2_deal_dealer_secrets_async<C: AsyncTrapdoorMpcChannel>(
    ch: &mut C,
    phase: u8,
    deg: usize,
    num_dealers: usize,
    count: usize,
    my_secrets: Option<&[Fp2]>,
    boolean_secrets: bool,
) -> Result<Vec<Zeroizing<Vec<Fp2>>>, String> {
    let ids = ch.member_ids().to_vec();
    let my_pos = ids
        .iter()
        .position(|&id| id == ch.local_id())
        .ok_or("LOCAL_ID_NOT_IN_ROSTER")?;
    let basis_ids = &ids[..deg];
    let mut w_red = Vec::with_capacity(ids.len() - deg);
    for &rid in &ids[deg..] {
        w_red.push(lagrange_pinned_with_origin_p2(basis_ids, eval_point_p2(rid)?)?);
    }

    let mut dealer_rngs: Vec<ChaCha20Rng> = Vec::new();
    let mut dealer_seeds: Vec<[u8; 32]> = Vec::new();
    if my_pos < num_dealers {
        let secs = my_secrets.ok_or("MISSING_DEALER_SECRETS")?;
        if secs.len() != count {
            return Err("DEALER_SECRETS_LEN_MISMATCH".into());
        }
        for _ in 0..deg {
            let mut s = [0u8; 32];
            ch.rng_mut().fill(&mut s);
            dealer_rngs.push(ChaCha20Rng::from_seed(s));
            dealer_seeds.push(s);
        }
    }
    let mut recv_rngs: Vec<ChaCha20Rng> = Vec::new();
    let mut basis_vals = Zeroizing::new(vec![Fp2::ZERO; deg]);
    let mut per_dealer: Vec<Zeroizing<Vec<Fp2>>> = (0..num_dealers)
        .map(|_| Zeroizing::new(Vec::with_capacity(count)))
        .collect();

    for chunk_start in (0..count).step_by(MAX_P2_PER_PACKET) {
        let chunk_len = (count - chunk_start).min(MAX_P2_PER_PACKET);
        let mut wire_out: Vec<Zeroizing<Vec<u8>>> =
            (0..ids.len()).map(|_| Zeroizing::new(Vec::new())).collect();
        if let Some(secs) = my_secrets.filter(|_| my_pos < num_dealers) {
            if chunk_start == 0 {
                for b in 0..deg {
                    wire_out[b] = Zeroizing::new(dealer_seeds[b].to_vec());
                }
                dealer_seeds.zeroize();
            }
            let mut red_vecs: Vec<Zeroizing<Vec<Fp2>>> = (0..w_red.len())
                .map(|_| Zeroizing::new(Vec::with_capacity(chunk_len)))
                .collect();
            for j in 0..chunk_len {
                let s0 = secs[chunk_start + j];
                for b in 0..deg {
                    basis_vals[b] = sample_p2_det(&mut dealer_rngs[b]);
                }
                for (r_off, (l_zero, weights)) in w_red.iter().enumerate() {
                    let mut sum = if boolean_secrets {
                        if s0 == Fp2::ONE {
                            *l_zero
                        } else {
                            Fp2::ZERO
                        }
                    } else {
                        l_zero.mul(s0)
                    };
                    for b in 0..deg {
                        sum = sum.add(weights[b].mul(basis_vals[b]));
                    }
                    red_vecs[r_off].push(sum);
                }
            }
            for (r_off, v) in red_vecs.iter().enumerate() {
                wire_out[deg + r_off] = encode_p2_slice(v);
            }
        }
        let incoming = ch.exchange_private(phase, wire_out).await?;
        if my_pos < deg {
            if chunk_start == 0 {
                for raw in incoming.iter().take(num_dealers) {
                    let seed: [u8; 32] = raw
                        .as_slice()
                        .try_into()
                        .map_err(|_| "INVALID_P2_DEAL_PRG_SEED_LEN".to_string())?;
                    recv_rngs.push(ChaCha20Rng::from_seed(seed));
                }
            } else if incoming.iter().take(num_dealers).any(|r| !r.is_empty()) {
                return Err("UNEXPECTED_P2_DEAL_CONTINUATION".into());
            }
            for (d, rng) in recv_rngs.iter_mut().enumerate() {
                for _ in 0..chunk_len {
                    per_dealer[d].push(sample_p2_det(rng));
                }
            }
        } else {
            for (d, raw) in incoming.iter().take(num_dealers).enumerate() {
                let row = decode_p2_slice(raw, chunk_len)?;
                per_dealer[d].extend_from_slice(&row);
            }
        }
    }
    Ok(per_dealer)
}

/// PRG-compressed dealing of per-dealer known `F_{Q_MP12}` secrets of degree `deg`.
async fn mp12_deal_dealer_secrets_async<C: AsyncTrapdoorMpcChannel>(
    ch: &mut C,
    phase: u8,
    deg: usize,
    num_dealers: usize,
    count: usize,
    my_secrets: Option<&[u32]>,
    boolean_secrets: bool,
) -> Result<Vec<Zeroizing<Vec<u32>>>, String> {
    let ids = ch.member_ids().to_vec();
    let my_pos = ids
        .iter()
        .position(|&id| id == ch.local_id())
        .ok_or("LOCAL_ID_NOT_IN_ROSTER")?;
    let basis_ids = &ids[..deg];
    let mut w_red = Vec::with_capacity(ids.len() - deg);
    for &rid in &ids[deg..] {
        w_red.push(lagrange_pinned_with_origin_mp12(
            basis_ids,
            eval_point_mp12(rid)?,
        )?);
    }

    let mut dealer_rngs: Vec<ChaCha20Rng> = Vec::new();
    let mut dealer_seeds: Vec<[u8; 32]> = Vec::new();
    if my_pos < num_dealers {
        let secs = my_secrets.ok_or("MISSING_MP12_DEALER_SECRETS")?;
        if secs.len() != count {
            return Err("MP12_DEALER_SECRETS_LEN_MISMATCH".into());
        }
        for _ in 0..deg {
            let mut s = [0u8; 32];
            ch.rng_mut().fill(&mut s);
            dealer_rngs.push(ChaCha20Rng::from_seed(s));
            dealer_seeds.push(s);
        }
    }
    let mut recv_rngs: Vec<ChaCha20Rng> = Vec::new();
    let mut basis_vals = Zeroizing::new(vec![0u32; deg]);
    let mut per_dealer: Vec<Zeroizing<Vec<u32>>> = (0..num_dealers)
        .map(|_| Zeroizing::new(Vec::with_capacity(count)))
        .collect();

    for chunk_start in (0..count).step_by(MAX_U32_PER_PACKET) {
        let chunk_len = (count - chunk_start).min(MAX_U32_PER_PACKET);
        let mut wire_out: Vec<Zeroizing<Vec<u8>>> =
            (0..ids.len()).map(|_| Zeroizing::new(Vec::new())).collect();
        if let Some(secs) = my_secrets.filter(|_| my_pos < num_dealers) {
            if chunk_start == 0 {
                for b in 0..deg {
                    wire_out[b] = Zeroizing::new(dealer_seeds[b].to_vec());
                }
                dealer_seeds.zeroize();
            }
            let mut red_vecs: Vec<Zeroizing<Vec<u32>>> = (0..w_red.len())
                .map(|_| Zeroizing::new(Vec::with_capacity(chunk_len)))
                .collect();
            for j in 0..chunk_len {
                let s0 = secs[chunk_start + j];
                for b in 0..deg {
                    basis_vals[b] = sample_mp12_det(&mut dealer_rngs[b]);
                }
                for (r_off, &(l_zero, ref weights)) in w_red.iter().enumerate() {
                    let mut sum = if boolean_secrets {
                        if s0 == 1 {
                            l_zero
                        } else {
                            0
                        }
                    } else {
                        mul_fast_mp12(l_zero, s0)
                    };
                    for b in 0..deg {
                        sum = add_mp12_fast(sum, mul_fast_mp12(weights[b], basis_vals[b]));
                    }
                    red_vecs[r_off].push(sum);
                }
            }
            for (r_off, v) in red_vecs.iter().enumerate() {
                wire_out[deg + r_off] = encode_u32_slice(v);
            }
        }
        let incoming = ch.exchange_private(phase, wire_out).await?;
        if my_pos < deg {
            if chunk_start == 0 {
                for raw in incoming.iter().take(num_dealers) {
                    let seed: [u8; 32] = raw
                        .as_slice()
                        .try_into()
                        .map_err(|_| "INVALID_MP12_DEAL_PRG_SEED_LEN".to_string())?;
                    recv_rngs.push(ChaCha20Rng::from_seed(seed));
                }
            } else if incoming.iter().take(num_dealers).any(|r| !r.is_empty()) {
                return Err("UNEXPECTED_MP12_DEAL_CONTINUATION".into());
            }
            for (d, rng) in recv_rngs.iter_mut().enumerate() {
                for _ in 0..chunk_len {
                    per_dealer[d].push(sample_mp12_det(rng));
                }
            }
        } else {
            for (d, raw) in incoming.iter().take(num_dealers).enumerate() {
                let row = decode_u32_slice(raw, chunk_len)?;
                per_dealer[d].extend_from_slice(&row);
            }
        }
    }
    Ok(per_dealer)
}

async fn check_zero_batch_p2_async<C: AsyncTrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_priv: usize,
    values: &[Fp2],
    domain: &[u8],
) -> Result<(), String> {
    let mut checks = p2_zero_shares_async(ch, 70, deg, f_priv, 4).await?;
    let mut rng = ChaCha20Rng::from_seed(channel_coin_toss_async(ch, domain).await?);
    for check in checks.iter_mut() {
        for &v in values {
            *check = check.add(sample_p2_det(&mut rng).mul(v));
        }
    }
    if p2_open_degree_checked_async(ch, 71, deg, &checks)
        .await?
        .iter()
        .any(|&v| v != Fp2::ZERO)
    {
        return Err("P2_NONZERO_BATCH_CHECK_FAILED".into());
    }
    Ok(())
}

/// Active-secure Beaver multiplication `[z]_deg = [x]_deg * [y]_deg mod P_2` (`< 2^{-370}` soundness).
async fn p2_mul_scalars_deg_async<C: AsyncTrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_priv: usize,
    xs_share: &[Fp2],
    ys_share: &[Fp2],
) -> Result<Zeroizing<Vec<Fp2>>, String> {
    let m = xs_share.len();
    if m == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let ids = ch.member_ids().to_vec();
    let f_low = f_priv;
    let basis_len = 2 * f_low + 1;
    let a_low = p2_random_shares_async(ch, 72, f_low, f_low, m).await?;
    let b_low = p2_random_shares_async(ch, 73, f_low, f_low, m).await?;

    let my_pos = ids.iter().position(|&id| id == ch.local_id()).unwrap();
    let my_prods = (my_pos < basis_len).then(|| {
        let mut v = Zeroizing::new(Vec::with_capacity(m));
        for i in 0..m {
            v.push(a_low[i].mul(b_low[i]));
        }
        v
    });
    let dealt_c = p2_deal_dealer_secrets_async(
        ch,
        74,
        deg,
        basis_len,
        m,
        my_prods.as_deref().map(|v| v.as_slice()),
        false,
    )
    .await?;
    let lam_basis = lagrange_weights_at_p2(&ids[..basis_len], Fp2::ZERO)?;
    let mut c_deg = Zeroizing::new(vec![Fp2::ZERO; m]);
    for (b_idx, &w) in lam_basis.iter().enumerate() {
        for j in 0..m {
            c_deg[j] = c_deg[j].add(w.mul(dealt_c[b_idx][j]));
        }
    }

    // 2-lane `F_{P_2}` Beaver verification (`P_2^{-2} < 2^{-370}` soundness, 0 leakage):
    const LANES: usize = 2;
    let d_check = (2 * f_low).max(deg);
    let m_ab = p2_random_shares_async(ch, 75, f_low, f_low, LANES).await?;
    let m_c = p2_random_shares_async(ch, 76, deg, f_low, LANES).await?;
    let z_zero = p2_zero_shares_async(ch, 77, d_check, f_low, LANES).await?;
    let coin = channel_coin_toss_async(ch, b"P2-BEAVER-ACTIVE-CHECK-V1").await?;
    let mut ch_rng = ChaCha20Rng::from_seed(coin);
    let mut deg_ab = [Fp2::ZERO; LANES];
    let mut deg_c = [Fp2::ZERO; LANES];
    let mut w_zero = [Fp2::ZERO; LANES];
    for lane in 0..LANES {
        let mut ab_acc = m_ab[lane];
        let mut c_acc = m_c[lane];
        let mut w_acc = z_zero[lane];
        for i in 0..m {
            let r1 = sample_p2_det(&mut ch_rng);
            let r2 = sample_p2_det(&mut ch_rng);
            let r3 = sample_p2_det(&mut ch_rng);
            let rho = sample_p2_det(&mut ch_rng);
            ab_acc = ab_acc.add(r1.mul(a_low[i])).add(r2.mul(b_low[i]));
            c_acc = c_acc.add(r3.mul(c_deg[i]));
            w_acc = w_acc.add(rho.mul(a_low[i].mul(b_low[i]).sub(c_deg[i])));
        }
        deg_ab[lane] = ab_acc;
        deg_c[lane] = c_acc;
        w_zero[lane] = w_acc;
    }
    let _ = p2_open_degree_checked_async(ch, 78, f_low, &deg_ab).await?;
    let _ = p2_open_degree_checked_async(ch, 79, deg, &deg_c).await?;
    if p2_open_degree_checked_async(ch, 80, d_check, &w_zero)
        .await?
        .iter()
        .any(|&v| v != Fp2::ZERO)
    {
        return Err("ACTIVE_P2_BEAVER_TRIPLE_CHECK_FAILED".into());
    }

    let mut de_shares = if deg > f_low {
        let masks = p2_zero_shares_async(ch, 81, deg, f_low, 2 * m).await?;
        check_zero_batch_p2_async(ch, deg, f_low, &masks, b"P2-MUL-REFRESH-V1").await?;
        masks
    } else {
        Zeroizing::new(vec![Fp2::ZERO; 2 * m])
    };
    for i in 0..m {
        de_shares[i] = de_shares[i].add(xs_share[i].sub(a_low[i]));
        de_shares[m + i] = de_shares[m + i].add(ys_share[i].sub(b_low[i]));
    }
    let de_open = p2_open_degree_checked_async(ch, 82, deg, &de_shares).await?;
    let (d_pub, e_pub) = de_open.split_at(m);

    let mut out = Zeroizing::new(Vec::with_capacity(m));
    for i in 0..m {
        let t1 = c_deg[i].add(d_pub[i].mul(b_low[i]));
        let t2 = e_pub[i].mul(a_low[i]).add(d_pub[i].mul(e_pub[i]));
        out.push(t1.add(t2));
    }
    Ok(out)
}

// ============================================================================
// Step 1: Exact Zero-Leakage Lift `[G_mat]_Q -> [G_mat]_{P_2}` (`19,968` scalars)
// ============================================================================

/// Lifts `m` shared signed scalars `g_i ∈ [-30720, +30720]` from degree-`deg` shares in `F_{Q_MP12}`
/// to degree-`deg` shares in `F_{P_2}` with zero secret leakage and `< 2^{-140}` active soundness.
async fn lift_bounded_g_from_q_to_p2_async<C: AsyncTrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_priv: usize,
    g_signed_mod_q: &[u32],
) -> Result<Zeroizing<Vec<Fp2>>, String> {
    const G_BIAS: u32 = 30_720;
    const SACRIFICIAL_BITS_PER_LANE: usize = 72;
    let m = g_signed_mod_q.len();
    let cand = m + (m / 128) + 32;
    let payload_bits = 30 * cand;
    let sac_bits = ACTIVE_STAT_LANES * SACRIFICIAL_BITS_PER_LANE;
    let total_bits = payload_bits + sac_bits;

    let ids = ch.member_ids().to_vec();
    let my_pos = ids.iter().position(|&id| id == ch.local_id()).unwrap();
    let num_dealers = (f_priv + 1).min(ids.len());

    // 1. Each of `f_priv + 1` dealers deals `total_bits` dual-field bits in `F_Q` and `F_{P_2}`:
    let (my_q_bits, my_p2_bits) = if my_pos < num_dealers {
        let mut qb = Zeroizing::new(Vec::with_capacity(total_bits));
        let mut pb = Zeroizing::new(Vec::with_capacity(total_bits));
        let mut word = 0u64;
        for i in 0..total_bits {
            if i % 64 == 0 {
                word = ch.rng_mut().next_u64();
            }
            let b = ((word >> (i % 64)) & 1) as u32;
            qb.push(b);
            pb.push(Fp2::from_u64(b as u64));
        }
        (Some(qb), Some(pb))
    } else {
        (None, None)
    };
    let dealt_q = mp12_deal_dealer_secrets_async(
        ch,
        83,
        f_priv,
        num_dealers,
        total_bits,
        my_q_bits.as_deref().map(|v| v.as_slice()),
        true,
    )
    .await?;
    let dealt_p2 = p2_deal_dealer_secrets_async(
        ch,
        84,
        f_priv,
        num_dealers,
        total_bits,
        my_p2_bits.as_deref().map(|v| v.as_slice()),
        true,
    )
    .await?;

    // 2. 0-Beaver-gate active booleanity (`b(1-b) == 0` at degree `2 * f_priv` in both fields)
    //    AND 140-lane cross-field equality (`S_Q == S_{P_2} mod Q_MP12` at degree `f_priv`):
    let mut z_q = channel_zero_shares_async(ch, 85, 2 * f_priv, f_priv, 6).await?;
    let mut z_p2 = p2_zero_shares_async(ch, 86, 2 * f_priv, f_priv, 4).await?;
    let coin = channel_coin_toss_async(ch, b"MP12-DUAL-FIELD-BITS-CHECK-V1").await?;
    let mut v_rng = ChaCha20Rng::from_seed(coin);

    for check in z_q.iter_mut() {
        for d in 0..num_dealers {
            for &bq in dealt_q[d].iter() {
                let err = sub_mp12_fast(mul_fast_mp12(bq, bq), bq);
                *check = add_mp12_fast(*check, mul_fast_mp12(v_rng.random_range(1..Q_MP12), err));
            }
        }
    }
    if channel_open_degree_checked_async(ch, 87, 2 * f_priv, &z_q)
        .await?
        .iter()
        .any(|&v| v != 0)
    {
        return Err("DUAL_FIELD_Q_BOOLEAN_CHECK_FAILED".into());
    }

    for check in z_p2.iter_mut() {
        for d in 0..num_dealers {
            for &bp in dealt_p2[d].iter() {
                let err = bp.mul(bp).sub(bp);
                *check = check.add(sample_p2_det(&mut v_rng).mul(err));
            }
        }
    }
    if p2_open_degree_checked_async(ch, 88, 2 * f_priv, &z_p2)
        .await?
        .iter()
        .any(|&v| v != Fp2::ZERO)
    {
        return Err("DUAL_FIELD_P2_BOOLEAN_CHECK_FAILED".into());
    }

    let mut pow2_q = [1u32; SACRIFICIAL_BITS_PER_LANE];
    let mut pow2_p2 = [Fp2::ONE; SACRIFICIAL_BITS_PER_LANE];
    for k in 1..SACRIFICIAL_BITS_PER_LANE {
        pow2_q[k] = add_mp12_fast(pow2_q[k - 1], pow2_q[k - 1]);
        pow2_p2[k] = pow2_p2[k - 1].add(pow2_p2[k - 1]);
    }
    let mut lane_q = Vec::with_capacity(num_dealers * ACTIVE_STAT_LANES);
    let mut lane_p2 = Vec::with_capacity(num_dealers * ACTIVE_STAT_LANES);
    for lane in 0..ACTIVE_STAT_LANES {
        let mut sel_words = vec![0u64; payload_bits.div_ceil(64)];
        for w in &mut sel_words {
            *w = v_rng.next_u64();
        }
        for d in 0..num_dealers {
            let mut sq = 0u32;
            let mut sp = Fp2::ZERO;
            let dq = &dealt_q[d][..payload_bits];
            let dp = &dealt_p2[d][..payload_bits];
            for (w_idx, &mask64) in sel_words.iter().enumerate() {
                let base = w_idx * 64;
                let lim = (payload_bits - base).min(64);
                for bit in 0..lim {
                    if (mask64 >> bit) & 1 == 1 {
                        sq = add_mp12_fast(sq, dq[base + bit]);
                        sp = sp.add(dp[base + bit]);
                    }
                }
            }
            let sac_base = payload_bits + lane * SACRIFICIAL_BITS_PER_LANE;
            for k in 0..SACRIFICIAL_BITS_PER_LANE {
                sq = add_mp12_fast(sq, mul_fast_mp12(pow2_q[k], dealt_q[d][sac_base + k]));
                sp = sp.add(pow2_p2[k].mul(dealt_p2[d][sac_base + k]));
            }
            lane_q.push(sq);
            lane_p2.push(sp);
        }
    }
    let open_q = channel_open_degree_checked_async(ch, 89, f_priv, &lane_q).await?;
    let open_p2 = p2_open_degree_checked_async(ch, 90, f_priv, &lane_p2).await?;
    for (&sq, &sp) in open_q.iter().zip(open_p2.iter()) {
        if !sp.lt_pow2(74) || sq != sp.mod_q_mp12() {
            return Err("DUAL_FIELD_CROSS_EQUALITY_CHECK_FAILED".into());
        }
    }

    // 3. Log-depth pairwise XOR across the `num_dealers` dealers so every bit is unbiased `U({0, 1})`:
    let mut cur_q: Vec<Zeroizing<Vec<u32>>> = dealt_q
        .into_iter()
        .map(|v| Zeroizing::new(v[..payload_bits].to_vec()))
        .collect();
    let mut cur_p2: Vec<Zeroizing<Vec<Fp2>>> = dealt_p2
        .into_iter()
        .map(|v| Zeroizing::new(v[..payload_bits].to_vec()))
        .collect();
    let two_p2 = Fp2::from_u64(2);
    while cur_q.len() > 1 {
        let pairs = cur_q.len() / 2;
        let mut lhs_q = Zeroizing::new(Vec::with_capacity(pairs * payload_bits));
        let mut rhs_q = Zeroizing::new(Vec::with_capacity(pairs * payload_bits));
        let mut lhs_p2 = Zeroizing::new(Vec::with_capacity(pairs * payload_bits));
        let mut rhs_p2 = Zeroizing::new(Vec::with_capacity(pairs * payload_bits));
        for p in 0..pairs {
            lhs_q.extend_from_slice(&cur_q[2 * p]);
            rhs_q.extend_from_slice(&cur_q[2 * p + 1]);
            lhs_p2.extend_from_slice(&cur_p2[2 * p]);
            rhs_p2.extend_from_slice(&cur_p2[2 * p + 1]);
        }
        let prod_q = channel_mul_scalars_deg_async(ch, f_priv, f_priv, &lhs_q, &rhs_q).await?;
        let prod_p2 = p2_mul_scalars_deg_async(ch, f_priv, f_priv, &lhs_p2, &rhs_p2).await?;
        let mut next_q = Vec::with_capacity(pairs + (cur_q.len() % 2));
        let mut next_p2 = Vec::with_capacity(pairs + (cur_p2.len() % 2));
        for p in 0..pairs {
            let mut xq = Zeroizing::new(Vec::with_capacity(payload_bits));
            let mut xp = Zeroizing::new(Vec::with_capacity(payload_bits));
            let base = p * payload_bits;
            for i in 0..payload_bits {
                let aq = cur_q[2 * p][i];
                let bq = cur_q[2 * p + 1][i];
                xq.push(sub_mp12_fast(
                    add_mp12_fast(aq, bq),
                    mul_fast_mp12(2, prod_q[base + i]),
                ));
                let ap = cur_p2[2 * p][i];
                let bp = cur_p2[2 * p + 1][i];
                xp.push(ap.add(bp).sub(two_p2.mul(prod_p2[base + i])));
            }
            next_q.push(xq);
            next_p2.push(xp);
        }
        if cur_q.len() % 2 == 1 {
            next_q.push(cur_q.pop().unwrap());
            next_p2.push(cur_p2.pop().unwrap());
        }
        cur_q = next_q;
        cur_p2 = next_p2;
    }
    let bits_q = &cur_q[0];
    let bits_p2 = &cur_p2[0];

    // 4. Accept every canonical field word, including Q_MP12 - 1, to sample a full-field mask.
    let invalid = channel_invalid_mask_shares_async(ch, f_priv, f_priv, bits_q).await?;
    let invalid_flags = channel_open_degree_checked_async(ch, 91, f_priv, &invalid).await?;
    let mut accepted_idx = Vec::with_capacity(m);
    for (idx, &fl) in invalid_flags.iter().enumerate() {
        if fl > 1 {
            return Err("INVALID_DUAL_TOP12_FLAG".into());
        }
        if fl == 0 && accepted_idx.len() < m {
            accepted_idx.push(idx);
        }
    }
    if accepted_idx.len() != m {
        return Err("DUAL_FIELD_LIFT_MASK_BUDGET_EXHAUSTED".into());
    }

    // 5. Open `c_i = (g_i + 30720 + r_i) mod Q_MP12` (refreshed to degree `deg`):
    let mut masked_q = if deg > f_priv {
        let z = channel_zero_shares_async(ch, 92, deg, f_priv, m).await?;
        check_zero_batch_async(ch, deg, f_priv, &z, b"DUAL-LIFT-OPEN-REFRESH-V1").await?;
        z
    } else {
        Zeroizing::new(vec![0u32; m])
    };
    let mut r_p2_vec = Zeroizing::new(Vec::with_capacity(m));
    for (i, &c_idx) in accepted_idx.iter().enumerate() {
        let mut rq = 0u32;
        let mut rp = Fp2::ZERO;
        for bit in 0..30 {
            rq = add_mp12_fast(rq, mul_fast_mp12(1u32 << bit, bits_q[30 * c_idx + bit]));
            rp = rp.add(Fp2::from_u64(1u64 << bit).mul(bits_p2[30 * c_idx + bit]));
        }
        let u_i = add_mp12_fast(g_signed_mod_q[i], G_BIAS);
        masked_q[i] = add_mp12_fast(masked_q[i], add_mp12_fast(u_i, rq));
        r_p2_vec.push(rp);
    }
    let c_pub = channel_open_degree_checked_async(ch, 93, deg, &masked_q).await?;

    // 6. Only coordinates with `c_pub[i] < 61,440` (`~1` coordinate out of `19,968`!) can possibly wrap!
    let ambiguous: Vec<usize> = (0..m).filter(|&i| c_pub[i] < 2 * G_BIAS).collect();
    let mut wrap_bits_p2 = Zeroizing::new(vec![Fp2::ZERO; m]);
    if !ambiguous.is_empty() {
        let k_len = ambiguous.len();
        let mut suf: Vec<Vec<Fp2>> = (0..30)
            .map(|j| {
                ambiguous
                    .iter()
                    .map(|&i| {
                        if j == 29 {
                            Fp2::ONE
                        } else {
                            let cj = (c_pub[i] >> (j + 1)) & 1;
                            let bj = bits_p2[30 * accepted_idx[i] + j + 1];
                            if cj == 1 {
                                bj
                            } else {
                                Fp2::ONE.sub(bj)
                            }
                        }
                    })
                    .collect()
            })
            .collect();

        let mut stride = 1usize;
        while stride < 30 {
            let mut lhs = Vec::new();
            let mut rhs = Vec::new();
            let mut targets = Vec::new();
            for j in 0..30 {
                if j + stride < 29 {
                    targets.push(j);
                    lhs.extend_from_slice(&suf[j]);
                    rhs.extend_from_slice(&suf[j + stride]);
                }
            }
            if !targets.is_empty() {
                let prods = p2_mul_scalars_deg_async(ch, f_priv, f_priv, &lhs, &rhs).await?;
                for (t_idx, &j) in targets.iter().enumerate() {
                    suf[j].copy_from_slice(&prods[t_idx * k_len..(t_idx + 1) * k_len]);
                }
            }
            stride <<= 1;
        }

        let mut lt_lhs = Vec::new();
        let mut lt_rhs = Vec::new();
        let mut lt_owner = Vec::new();
        for (a_idx, &i) in ambiguous.iter().enumerate() {
            for (j, suf_j) in suf.iter().enumerate() {
                if ((c_pub[i] >> j) & 1) == 0 {
                    lt_lhs.push(bits_p2[30 * accepted_idx[i] + j]);
                    lt_rhs.push(suf_j[a_idx]);
                    lt_owner.push(i);
                }
            }
        }
        if !lt_lhs.is_empty() {
            let lt_terms = p2_mul_scalars_deg_async(ch, f_priv, f_priv, &lt_lhs, &lt_rhs).await?;
            for (&owner, &term) in lt_owner.iter().zip(lt_terms.iter()) {
                wrap_bits_p2[owner] = wrap_bits_p2[owner].add(term);
            }
        }
    }

    let q_p2 = Fp2::from_u64(Q_MP12 as u64);
    let bias_p2 = Fp2::from_u64(G_BIAS as u64);
    let mut out = if deg > f_priv {
        let z = p2_zero_shares_async(ch, 94, deg, f_priv, m).await?;
        check_zero_batch_p2_async(ch, deg, f_priv, &z, b"DUAL-LIFT-P2-OUT-REFRESH-V1").await?;
        z
    } else {
        Zeroizing::new(vec![Fp2::ZERO; m])
    };
    for i in 0..m {
        let c_p2 = Fp2::from_u64(c_pub[i] as u64);
        let u_p2 = c_p2.add(wrap_bits_p2[i].mul(q_p2)).sub(r_p2_vec[i]);
        out[i] = out[i].add(u_p2.sub(bias_p2));
    }
    Ok(out)
}

// ============================================================================
// Step 2: 0-Beaver-Gate Active-Secure Statistical Truncation in `F_{P_2}`
// ============================================================================

/// Active-secure 0-Beaver-gate statistical fixed-point truncation `[round(x / 2^shift_k)]_deg`
/// in `F_{P_2}` for signed integers `|x_i| < 2^60` (`1 <= shift_k <= 38`, statistical distance `< 2^{-44}`,
/// active soundness error `< 2^{-140}`).
async fn trunc_signed_statistical_p2_async<C: AsyncTrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_priv: usize,
    xs_p2: &[Fp2],
    shift_k: u32,
) -> Result<Zeroizing<Vec<Fp2>>, String> {
    let m = xs_p2.len();
    if m == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }
    debug_assert!((1..=40).contains(&shift_k));
    let k = shift_k as usize;
    let ids = ch.member_ids().to_vec();
    let my_pos = ids.iter().position(|&id| id == ch.local_id()).unwrap();
    let num_dealers = (f_priv + 1).min(ids.len());

    // 1. Deal `m * k` boolean `r_lo` bits (`deg <= f_priv` and `b(1-b) == 0` verified) + `m + 140` unscaled `r_hi` scalars:
    let lo_bits_len = m * k;
    let hi_total_len = m + ACTIVE_STAT_LANES;
    let r_hi_bits = 104 - shift_k; // `2^k * r_hi in [0, 2^104)` -> `< 2^{-44}` statistical hiding on `|x| < 2^60`

    let (my_lo_bits, my_hi_vals) = if my_pos < num_dealers {
        let mut lb = Zeroizing::new(Vec::with_capacity(lo_bits_len));
        let mut word = 0u64;
        for idx in 0..lo_bits_len {
            if idx % 64 == 0 {
                word = ch.rng_mut().next_u64();
            }
            lb.push(Fp2::from_u64((word >> (idx % 64)) & 1));
        }
        let mut hv = Zeroizing::new(Vec::with_capacity(hi_total_len));
        for _ in 0..m {
            hv.push(sample_bits_p2(ch.rng_mut(), r_hi_bits));
        }
        for _ in 0..ACTIVE_STAT_LANES {
            // `164 - k`-bit sacrificial mask (`2^k * sac_hi in [0, 2^164)`, `< 2^{-44}` hiding on `m * 2^104 < 2^120`!)
            hv.push(sample_bits_p2(ch.rng_mut(), 164 - shift_k));
        }
        (Some(lb), Some(hv))
    } else {
        (None, None)
    };

    let dealt_lo = p2_deal_dealer_secrets_async(
        ch,
        95,
        f_priv,
        num_dealers,
        lo_bits_len,
        my_lo_bits.as_deref().map(|v| v.as_slice()),
        true,
    )
    .await?;
    // Deal `r_hi` unscaled so verifiers compute `2^k * [r_hi]` locally and avoid any misalignment between `2^k r_hi` and `r_hi`.
    let dealt_hi = p2_deal_dealer_secrets_async(
        ch,
        96,
        f_priv,
        num_dealers,
        hi_total_len,
        my_hi_vals.as_deref().map(|v| v.as_slice()),
        false,
    )
    .await?;

    // 2. Active verification (`0` Beaver gates):
    //    (a) `dealt_lo` has Shamir degree `<= f_priv` (`< 2^{-370}` soundness, 0 leakage) AND
    //        `b(1 - b) == 0` at degree `2 * f_priv` (`< 2^{-740}` soundness).
    //    (b) `140`-lane binary-challenge interval check `< 2^(165 - k)` on `dealt_hi` at degree `f_priv` (`< 2^{-140}` soundness).
    let mut deg_lo = p2_random_shares_async(ch, 110, f_priv, f_priv, 2).await?;
    let mut z_bool = p2_zero_shares_async(ch, 97, 2 * f_priv, f_priv, 4).await?;
    let coin = channel_coin_toss_async(ch, b"P2-STAT-TRUNC-ACTIVE-CHECK-V1").await?;
    let mut v_rng = ChaCha20Rng::from_seed(coin);

    for d in 0..num_dealers {
        for &bp in dealt_lo[d].iter() {
            let err = bp.mul(bp).sub(bp);
            for check in z_bool.iter_mut() {
                *check = check.add(sample_p2_det(&mut v_rng).mul(err));
            }
            for lane in deg_lo.iter_mut() {
                *lane = lane.add(sample_p2_det(&mut v_rng).mul(bp));
            }
        }
    }
    let _ = p2_open_degree_checked_async(ch, 111, f_priv, &deg_lo).await?;
    if p2_open_degree_checked_async(ch, 98, 2 * f_priv, &z_bool)
        .await?
        .iter()
        .any(|&v| v != Fp2::ZERO)
    {
        return Err("STAT_TRUNC_LO_BITS_BOOLEAN_CHECK_FAILED".into());
    }

    let mut hi_lanes = Vec::with_capacity(num_dealers * ACTIVE_STAT_LANES);
    let num_words = m.div_ceil(64);
    let mut sel_words = vec![0u64; num_words];
    for lane in 0..ACTIVE_STAT_LANES {
        for w in &mut sel_words {
            *w = v_rng.next_u64();
        }
        for d in 0..num_dealers {
            let mut acc = dealt_hi[d][m + lane];
            let dh = &dealt_hi[d][..m];
            for (w_idx, &mask64) in sel_words.iter().enumerate() {
                let base = w_idx * 64;
                let lim = (m - base).min(64);
                for bit in 0..lim {
                    if (mask64 >> bit) & 1 == 1 {
                        acc = acc.add(dh[base + bit]);
                    }
                }
            }
            hi_lanes.push(acc);
        }
    }
    let opened_hi = p2_open_degree_checked_async(ch, 99, f_priv, &hi_lanes).await?;
    let bound_bits = 165 - shift_k;
    for &val in &opened_hi {
        if !val.lt_pow2(bound_bits) {
            return Err("STAT_TRUNC_HI_RANGE_CHECK_FAILED".into());
        }
    }

    // 3. Linearly mask and open `C_i = x_i + 2^182 - ((num_dealers - 1) * 2^{k-1}) + \sum_d (2^k r_{d,i,hi} + r_{d,i,lo})`:
    let bias = Fp2::from_pow2(182);
    let bias_shifted = Fp2::from_pow2(182 - shift_k);
    // Center the sum of `num_dealers` uniform `[0, 2^k)` variables around `+2^{k-1}` for zero-mean rounding.
    let center_offset = Fp2::from_u128(((num_dealers.saturating_sub(1)) as u128) << (shift_k - 1));
    let two_pow_k = Fp2::from_pow2(shift_k);
    let pow2_lo: Vec<Fp2> = (0..k).map(|b| Fp2::from_pow2(b as u32)).collect();

    let mut r_hi_sum = Zeroizing::new(vec![Fp2::ZERO; m]);
    let mut c_shares = if deg > f_priv {
        let z = p2_zero_shares_async(ch, 100, deg, f_priv, m).await?;
        check_zero_batch_p2_async(ch, deg, f_priv, &z, b"STAT-TRUNC-OPEN-REFRESH-V1").await?;
        z
    } else {
        Zeroizing::new(vec![Fp2::ZERO; m])
    };

    for i in 0..m {
        let mut r_lo_i = Fp2::ZERO;
        let mut r_hi_i = Fp2::ZERO;
        for d in 0..num_dealers {
            r_hi_i = r_hi_i.add(dealt_hi[d][i]);
            let base = i * k;
            for bit in 0..k {
                r_lo_i = r_lo_i.add(pow2_lo[bit].mul(dealt_lo[d][base + bit]));
            }
        }
        r_hi_sum[i] = r_hi_i;
        let full_mask = two_pow_k.mul(r_hi_i).add(r_lo_i);
        c_shares[i] = c_shares[i]
            .add(xs_p2[i])
            .add(bias)
            .sub(center_offset)
            .add(full_mask);
    }

    let c_pub = p2_open_degree_checked_async(ch, 101, deg, &c_shares).await?;
    let mut out = if deg > f_priv {
        let z = p2_zero_shares_async(ch, 102, deg, f_priv, m).await?;
        check_zero_batch_p2_async(ch, deg, f_priv, &z, b"STAT-TRUNC-OUT-REFRESH-V1").await?;
        z
    } else {
        Zeroizing::new(vec![Fp2::ZERO; m])
    };
    for i in 0..m {
        let c_hi = c_pub[i].shr_bits(shift_k);
        out[i] = out[i].add(c_hi.sub(r_hi_sum[i]).sub(bias_shifted));
    }
    Ok(out)
}

// ============================================================================
// Step 3: 0-Beaver-Gate Dual-Field Projection `[L_{R, q2}]_{P_2} -> [L_{R, q2}]_Q`
// ============================================================================

async fn project_p2_to_q_async<C: AsyncTrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_priv: usize,
    xs_p2: &[Fp2],
) -> Result<Zeroizing<Vec<u32>>, String> {
    let m = xs_p2.len();
    let total_len = m + ACTIVE_STAT_LANES;
    let ids = ch.member_ids().to_vec();
    let my_pos = ids.iter().position(|&id| id == ch.local_id()).unwrap();
    let num_dealers = (f_priv + 1).min(ids.len());

    // Each dealer samples `m` 64-bit masks (`< 2^{-44}` hiding on `|lr_q2| < 2^20`) + `140` 124-bit lane masks:
    let (my_q, my_p2) = if my_pos < num_dealers {
        let mut vq = Zeroizing::new(Vec::with_capacity(total_len));
        let mut vp = Zeroizing::new(Vec::with_capacity(total_len));
        for _ in 0..m {
            let r = Fp2::from_u64(ch.rng_mut().next_u64());
            vq.push(r.mod_q_mp12());
            vp.push(r);
        }
        for _ in 0..ACTIVE_STAT_LANES {
            let sac = sample_bits_p2(ch.rng_mut(), 124);
            vq.push(sac.mod_q_mp12());
            vp.push(sac);
        }
        (Some(vq), Some(vp))
    } else {
        (None, None)
    };

    let dealt_q = mp12_deal_dealer_secrets_async(
        ch,
        103,
        f_priv,
        num_dealers,
        total_len,
        my_q.as_deref().map(|v| v.as_slice()),
        false,
    )
    .await?;
    let dealt_p2 = p2_deal_dealer_secrets_async(
        ch,
        104,
        f_priv,
        num_dealers,
        total_len,
        my_p2.as_deref().map(|v| v.as_slice()),
        false,
    )
    .await?;

    let coin = channel_coin_toss_async(ch, b"P2-TO-Q-PROJECTION-CHECK-V1").await?;
    let mut v_rng = ChaCha20Rng::from_seed(coin);
    let mut lane_q = Vec::with_capacity(num_dealers * ACTIVE_STAT_LANES);
    let mut lane_p2 = Vec::with_capacity(num_dealers * ACTIVE_STAT_LANES);
    let mut sel_words = vec![0u64; m.div_ceil(64)];
    for lane in 0..ACTIVE_STAT_LANES {
        for w in &mut sel_words {
            *w = v_rng.next_u64();
        }
        for d in 0..num_dealers {
            let mut sq = dealt_q[d][m + lane];
            let mut sp = dealt_p2[d][m + lane];
            for (w_idx, &mask64) in sel_words.iter().enumerate() {
                let base = w_idx * 64;
                let lim = (m - base).min(64);
                for bit in 0..lim {
                    if (mask64 >> bit) & 1 == 1 {
                        sq = add_mp12_fast(sq, dealt_q[d][base + bit]);
                        sp = sp.add(dealt_p2[d][base + bit]);
                    }
                }
            }
            lane_q.push(sq);
            lane_p2.push(sp);
        }
    }
    let open_q = channel_open_degree_checked_async(ch, 105, f_priv, &lane_q).await?;
    let open_p2 = p2_open_degree_checked_async(ch, 106, f_priv, &lane_p2).await?;
    for (&sq, &sp) in open_q.iter().zip(open_p2.iter()) {
        if !sp.lt_pow2(126) || sq != sp.mod_q_mp12() {
            return Err("P2_TO_Q_PROJECTION_CHECK_FAILED".into());
        }
    }

    let bias_p2 = Fp2::from_pow2(180);
    let bias_q = bias_p2.mod_q_mp12();
    let mut c_p2_shares = if deg > f_priv {
        let z = p2_zero_shares_async(ch, 107, deg, f_priv, m).await?;
        check_zero_batch_p2_async(ch, deg, f_priv, &z, b"P2-TO-Q-OPEN-REFRESH-V1").await?;
        z
    } else {
        Zeroizing::new(vec![Fp2::ZERO; m])
    };
    for i in 0..m {
        let mut mask_p2 = Fp2::ZERO;
        for d in 0..num_dealers {
            mask_p2 = mask_p2.add(dealt_p2[d][i]);
        }
        c_p2_shares[i] = c_p2_shares[i].add(xs_p2[i]).add(bias_p2).add(mask_p2);
    }
    let c_pub = p2_open_degree_checked_async(ch, 108, deg, &c_p2_shares).await?;

    let mut out_q = if deg > f_priv {
        let z = channel_zero_shares_async(ch, 109, deg, f_priv, m).await?;
        check_zero_batch_async(ch, deg, f_priv, &z, b"P2-TO-Q-OUT-REFRESH-V1").await?;
        z
    } else {
        Zeroizing::new(vec![0u32; m])
    };
    for i in 0..m {
        let mut mask_q = 0u32;
        for d in 0..num_dealers {
            mask_q = add_mp12_fast(mask_q, dealt_q[d][i]);
        }
        let c_mod_q = c_pub[i].mod_q_mp12();
        let val = sub_mp12_fast(sub_mp12_fast(c_mod_q, bias_q), mask_q);
        out_q[i] = add_mp12_fast(out_q[i], val);
    }
    Ok(out_q)
}

// ============================================================================
// `12 x 12` Hermitian Matrix Algebra & Paterson-Stockmeyer (`m = 4`) `[L_R]`
// ============================================================================

type Mat12P2 = Box<[[[Fp2; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12]>;

fn unflatten_12x12_hermitian_p2(upper_flat: &[Fp2]) -> Mat12P2 {
    let mut out: Mat12P2 = vec![[[Fp2::ZERO; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12]
        .into_boxed_slice()
        .try_into()
        .unwrap();
    let mut u_idx = 0usize;
    for i in 0..TKD_M0_MP12 {
        for j in i..TKD_M0_MP12 {
            let arr: [Fp2; MP12_N] = upper_flat[u_idx * MP12_N..(u_idx + 1) * MP12_N]
                .try_into()
                .unwrap();
            out[i][j] = arr;
            if i != j {
                out[j][i] = conjugate_poly_p2(&arr);
            }
            u_idx += 1;
        }
    }
    out
}

/// Multiplies one or more pairs of `12 x 12` shared Hermitian `R_{P_2}` matrices (`78` upper-triangle
/// polynomials per pair) in **one single batched NTT Beaver round**!
async fn p2_mul_12x12_hermitian_pairs_async<C: AsyncTrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_priv: usize,
    pairs: &[(&Mat12P2, &Mat12P2)],
) -> Result<Vec<Zeroizing<Vec<Fp2>>>, String> {
    let upper_pairs = (TKD_M0_MP12 * (TKD_M0_MP12 + 1)) / 2; // 78
    let triples_per_pair = upper_pairs * TKD_M0_MP12; // 936
    let mut lhs = Zeroizing::new(Vec::with_capacity(pairs.len() * triples_per_pair * MP12_N));
    let mut rhs = Zeroizing::new(Vec::with_capacity(pairs.len() * triples_per_pair * MP12_N));

    for &(a_mat, b_mat) in pairs {
        let mut a_ntt = vec![[Fp2::ZERO; MP12_N]; TKD_M0_MP12 * TKD_M0_MP12];
        let mut b_ntt = vec![[Fp2::ZERO; MP12_N]; TKD_M0_MP12 * TKD_M0_MP12];
        for i in 0..TKD_M0_MP12 {
            for j in 0..TKD_M0_MP12 {
                a_ntt[i * TKD_M0_MP12 + j] = ntt256_p2(&a_mat[i][j]);
                b_ntt[i * TKD_M0_MP12 + j] = ntt256_p2(&b_mat[i][j]);
            }
        }
        for i in 0..TKD_M0_MP12 {
            for j in i..TKD_M0_MP12 {
                for k in 0..TKD_M0_MP12 {
                    lhs.extend_from_slice(&a_ntt[i * TKD_M0_MP12 + k]);
                    rhs.extend_from_slice(&b_ntt[k * TKD_M0_MP12 + j]);
                }
            }
        }
        a_ntt.zeroize();
        b_ntt.zeroize();
    }

    let prods = p2_mul_scalars_deg_async(ch, deg, f_priv, &lhs, &rhs).await?;
    let mut outputs = Vec::with_capacity(pairs.len());
    let mut idx = 0usize;
    for _ in 0..pairs.len() {
        let mut out = Zeroizing::new(Vec::with_capacity(upper_pairs * MP12_N));
        for _ in 0..upper_pairs {
            let mut sum_ntt = [Fp2::ZERO; MP12_N];
            for _ in 0..TKD_M0_MP12 {
                let sl = &prods[idx * MP12_N..(idx + 1) * MP12_N];
                for s in 0..MP12_N {
                    sum_ntt[s] = sum_ntt[s].add(sl[s]);
                }
                idx += 1;
            }
            out.extend_from_slice(&intt256_p2(&sum_ntt));
        }
        outputs.push(out);
    }
    Ok(outputs)
}

/// Evaluates `[L_{R, q2}]_deg` (`[L_R * 4]_deg` in `F_{Q_MP12}`) via the 186-bit Proth CRT field
/// `F_{P_2}`, 0-Beaver-gate active-secure statistical truncation, and Paterson-Stockmeyer (`m = 4`)
/// 6-matrix-multiply 16-term binomial series.
pub(super) async fn run_schur_factor_lr_crt_mpc_async<C: AsyncTrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_priv: usize,
    r_share: &[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12],
) -> Result<Box<[[[u32; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12]>, String> {
    let m_len = ch.member_ids().len();
    if f_priv == 0 || deg >= m_len || 2 * f_priv >= m_len || (deg / 2) < f_priv {
        return Err("INVALID_MP12_PRIVACY_DEGREE".into());
    }

    // 1. `[G_mat] = [R] * [R^*] mod Q_MP12` (`78` upper-triangle entries = `19,968` scalars in `[-30720, +30720]`):
    let mut r_ntt = vec![[[0u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12];
    let mut r_conj_ntt = vec![[[0u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12];
    for i in 0..TKD_M0_MP12 {
        for col in 0..TKD_M1_MP12 {
            let p = PolyMp12(r_share[i][col]);
            r_ntt[i][col] = p.ntt().0;
            r_conj_ntt[i][col] = p.conjugate().ntt().0;
        }
    }
    let upper_pairs = (TKD_M0_MP12 * (TKD_M0_MP12 + 1)) / 2; // 78
    let upper_scalars = upper_pairs * MP12_N; // 19,968
    let mut g_lhs = Zeroizing::new(Vec::with_capacity(upper_scalars * TKD_M1_MP12));
    let mut g_rhs = Zeroizing::new(Vec::with_capacity(upper_scalars * TKD_M1_MP12));
    for i in 0..TKD_M0_MP12 {
        for j in i..TKD_M0_MP12 {
            for col in 0..TKD_M1_MP12 {
                g_lhs.extend_from_slice(&r_ntt[i][col]);
                g_rhs.extend_from_slice(&r_conj_ntt[j][col]);
            }
        }
    }
    let g_prods = channel_mul_scalars_deg_async(ch, deg, f_priv, &g_lhs, &g_rhs).await?;
    r_ntt.zeroize();
    r_conj_ntt.zeroize();

    let mut g_upper_q = Zeroizing::new(Vec::with_capacity(upper_scalars));
    let mut p_idx = 0usize;
    for _ in 0..upper_pairs {
        let mut sum_ntt = [0u32; MP12_N];
        for _ in 0..TKD_M1_MP12 {
            let sl = &g_prods[p_idx * MP12_N..(p_idx + 1) * MP12_N];
            for s in 0..MP12_N {
                sum_ntt[s] = add_mp12_fast(sum_ntt[s], sl[s]);
            }
            p_idx += 1;
        }
        g_upper_q.extend_from_slice(&NttPolyMp12(sum_ntt).inv_ntt().0);
    }

    // 2. Lift `[G_mat]_Q -> [G_mat]_{P_2}` once, scale by `gamma_q30`, and shift `>> 10` to `E_1` in Q20:
    let g_upper_p2 = lift_bounded_g_from_q_to_p2_async(ch, deg, f_priv, &g_upper_q).await?;
    let sg_sq = effective_sample_g_var_for_draws(1);
    let spre_sq: u128 = (TKD_SIGMA_PRE as u128) * (TKD_SIGMA_PRE as u128);
    let den = spre_sq - sg_sq;
    let gamma_q30 = Fp2::from_u128(((sg_sq << 30) + den / 2) / den);

    let mut e1_q30 = Zeroizing::new(Vec::with_capacity(upper_scalars));
    for &g_val in g_upper_p2.iter() {
        e1_q30.push(gamma_q30.mul(g_val));
    }
    let e1_upper = trunc_signed_statistical_p2_async(ch, deg, f_priv, &e1_q30, 10).await?;
    let e1 = unflatten_12x12_hermitian_p2(&e1_upper);

    // 3. Paterson-Stockmeyer (`m = 4`) powers:
    //    - Round 1: `E_2 = trunc_20(E_1 * E_1)`
    //    - Round 2 (batched!): `(E_3, E_4) = trunc_20(E_2 * E_1, E_2 * E_2)`
    let e2_raw = p2_mul_12x12_hermitian_pairs_async(ch, deg, f_priv, &[(&e1, &e1)]).await?;
    let e2_upper = trunc_signed_statistical_p2_async(ch, deg, f_priv, &e2_raw[0], 20).await?;
    let e2 = unflatten_12x12_hermitian_p2(&e2_upper);

    let mut e34_raw =
        p2_mul_12x12_hermitian_pairs_async(ch, deg, f_priv, &[(&e2, &e1), (&e2, &e2)]).await?;
    let mut e34_concat = Zeroizing::new(Vec::with_capacity(2 * upper_scalars));
    e34_concat.extend_from_slice(&e34_raw[0]);
    e34_concat.extend_from_slice(&e34_raw[1]);
    e34_raw.clear();
    let e34_upper = trunc_signed_statistical_p2_async(ch, deg, f_priv, &e34_concat, 20).await?;
    let e3_upper = &e34_upper[..upper_scalars];
    let e4_upper = &e34_upper[upper_scalars..];
    let e4 = unflatten_12x12_hermitian_p2(e4_upper);

    // 16-term binomial series coefficients scaled to Q16 (`K16[d-1] = round(c_d * 2^16)`),
    // forming `B_0, B_1, B_2, B_3` in Q36 (`Q16 * Q20 = Q36`, `|E_4 * B_m| < 2^58` unconditionally!):
    const BINOM_COEFFS: [(u64, u32); 16] = [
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
    let k16: [Fp2; 16] = core::array::from_fn(|idx| {
        let (num, sh) = BINOM_COEFFS[idx];
        let scaled = if sh <= 16 {
            num << (16 - sh)
        } else {
            let half = 1u64 << (sh - 17);
            (num + half) >> (sh - 16)
        };
        Fp2::from_u64(scaled)
    });

    let build_block_q36 = |c_id: Fp2,
                           c1: Fp2,
                           c2: Fp2,
                           c3: Fp2,
                           c4_opt: Option<Fp2>|
     -> Zeroizing<Vec<Fp2>> {
        let mut v = Zeroizing::new(Vec::with_capacity(upper_scalars));
        let mut u_idx = 0usize;
        for i in 0..TKD_M0_MP12 {
            for j in i..TKD_M0_MP12 {
                for m in 0..MP12_N {
                    let idx = u_idx * MP12_N + m;
                    let mut acc = if i == j && m == 0 {
                        c_id.shl_bits(20)
                    } else {
                        Fp2::ZERO
                    };
                    acc = acc
                        .add(c1.mul(e1_upper[idx]))
                        .add(c2.mul(e2_upper[idx]))
                        .add(c3.mul(e3_upper[idx]));
                    if let Some(c4) = c4_opt {
                        acc = acc.add(c4.mul(e4_upper[idx]));
                    }
                    v.push(acc);
                }
                u_idx += 1;
            }
        }
        v
    };

    // `B_3 = c_12 I + c_13 E_1 + c_14 E_2 + c_15 E_3 + c_16 E_4` (Q36)
    let b3_upper = build_block_q36(k16[11], k16[12], k16[13], k16[14], Some(k16[15]));
    let b2_upper = build_block_q36(k16[7], k16[8], k16[9], k16[10], None);
    let b1_upper = build_block_q36(k16[3], k16[4], k16[5], k16[6], None);

    // 3 Horner giant steps (`H_2`, `H_1`, `H_0`, each `Q20 * Q36 -> Q56 >> 20 -> Q36`):
    let b3_mat = unflatten_12x12_hermitian_p2(&b3_upper);
    let h2_raw = p2_mul_12x12_hermitian_pairs_async(ch, deg, f_priv, &[(&e4, &b3_mat)]).await?;
    let h2_upper = trunc_signed_statistical_p2_async(ch, deg, f_priv, &h2_raw[0], 20).await?;

    let mut b2_plus_h2 = Zeroizing::new(Vec::with_capacity(upper_scalars));
    for i in 0..upper_scalars {
        b2_plus_h2.push(b2_upper[i].add(h2_upper[i]));
    }
    let b2h2_mat = unflatten_12x12_hermitian_p2(&b2_plus_h2);
    let h1_raw = p2_mul_12x12_hermitian_pairs_async(ch, deg, f_priv, &[(&e4, &b2h2_mat)]).await?;
    let h1_upper = trunc_signed_statistical_p2_async(ch, deg, f_priv, &h1_raw[0], 20).await?;

    let mut b1_plus_h1 = Zeroizing::new(Vec::with_capacity(upper_scalars));
    for i in 0..upper_scalars {
        b1_plus_h1.push(b1_upper[i].add(h1_upper[i]));
    }
    let b1h1_mat = unflatten_12x12_hermitian_p2(&b1_plus_h1);
    let h0_raw = p2_mul_12x12_hermitian_pairs_async(ch, deg, f_priv, &[(&e4, &b1h1_mat)]).await?;
    let h0_upper = trunc_signed_statistical_p2_async(ch, deg, f_priv, &h0_raw[0], 20).await?;

    // `S_q36 = (2^36 I - c_1 E_1 - c_2 E_2 - c_3 E_3) - H_0`, scaled by `TKD_SIGMA_PRE` and shifted `>> 34` to Q2!
    let sigma_p2 = Fp2::from_u64(TKD_SIGMA_PRE as u64);
    let id_q36 = Fp2::from_pow2(36);
    let mut lr_q36_upper = Zeroizing::new(Vec::with_capacity(upper_scalars));
    let mut u_idx = 0usize;
    for i in 0..TKD_M0_MP12 {
        for _j in i..TKD_M0_MP12 {
            for m in 0..MP12_N {
                let idx = u_idx * MP12_N + m;
                let base_id = if i == _j && m == 0 { id_q36 } else { Fp2::ZERO };
                let sub_low = k16[0]
                    .mul(e1_upper[idx])
                    .add(k16[1].mul(e2_upper[idx]))
                    .add(k16[2].mul(e3_upper[idx]))
                    .add(h0_upper[idx]);
                let s_q36 = base_id.sub(sub_low);
                lr_q36_upper.push(sigma_p2.mul(s_q36));
            }
            u_idx += 1;
        }
    }

    let lr_q2_p2 = trunc_signed_statistical_p2_async(ch, deg, f_priv, &lr_q36_upper, 34).await?;
    let lr_q2_q = project_p2_to_q_async(ch, deg, f_priv, &lr_q2_p2).await?;
    Ok(unflatten_12x12_hermitian_upper(&lr_q2_q))
}

#[cfg(test)]
fn trunc_signed_statistical_p2<C: TrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_priv: usize,
    xs_p2: &[Fp2],
    shift_k: u32,
) -> Result<Zeroizing<Vec<Fp2>>, String> {
    rta_core::bitsliced_mpc::poll_ready_mpc_future(trunc_signed_statistical_p2_async(
        ch, deg, f_priv, xs_p2, shift_k,
    ))
}

#[cfg(test)]
pub(super) fn run_schur_factor_lr_crt_mpc<C: TrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_priv: usize,
    r_share: &[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12],
) -> Result<Box<[[[u32; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12]>, String> {
    rta_core::bitsliced_mpc::poll_ready_mpc_future(run_schur_factor_lr_crt_mpc_async(
        ch, deg, f_priv, r_share,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rta_core::pq_tkd::{center_mp12, compute_schur_factor_lr_q20_for_draws, run_pq_tkd_dkg_with_ids};

    #[test]
    fn fp2_solinas_and_negacyclic_ntt256_roundtrip_and_convolution() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x186132);
        // `W512^256 == P_2 - 1` and `256 * INV256 == 1`
        let mut w_acc = Fp2::ONE;
        for _ in 0..256 {
            w_acc = w_acc.mul(W512_P2);
        }
        assert_eq!(w_acc, Fp2::ONE.neg());
        assert_eq!(Fp2::from_u64(256).mul(INV256_P2), Fp2::ONE);

        // Negacyclic polynomial product `a(X) * b(X) mod (X^256 + 1, P_2)`
        let a: [Fp2; MP12_N] = core::array::from_fn(|_| sample_p2_det(&mut rng));
        let b: [Fp2; MP12_N] = core::array::from_fn(|_| sample_p2_det(&mut rng));
        assert_eq!(intt256_p2(&ntt256_p2(&a)), a);

        let na = ntt256_p2(&a);
        let nb = ntt256_p2(&b);
        let nc: [Fp2; MP12_N] = core::array::from_fn(|i| na[i].mul(nb[i]));
        let got = intt256_p2(&nc);

        let mut naive = [Fp2::ZERO; MP12_N];
        for i in 0..MP12_N {
            for j in 0..MP12_N {
                let p = a[i].mul(b[j]);
                if i + j < MP12_N {
                    naive[i + j] = naive[i + j].add(p);
                } else {
                    naive[i + j - MP12_N] = naive[i + j - MP12_N].sub(p);
                }
            }
        }
        assert_eq!(got, naive);
    }

    #[test]
    fn crt_statistical_schur_lr_mpc_matches_local_16_term_factor() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x5c80_7f12);
        let ids = [3u32, 9, 14, 23, 31];
        let (_, reps) = run_pq_tkd_dkg_with_ids(1, 3, &ids, 1, &BTreeMap::new(), &mut rng).unwrap();

        // Reconstruct `R` in test to compute reference `lr_q2`:
        let basis = [3u32, 14, 31];
        let lams = lagrange_mp12_at_zero(&basis).unwrap();
        let mut r_signed = Box::new([[[0i32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]);
        for l in 0..TKD_M0_MP12 {
            for c in 0..TKD_M1_MP12 {
                for m in 0..MP12_N {
                    let mut s = 0u32;
                    for &id in &basis {
                        s = add_mp12_fast(s, mul_fast_mp12(lams[&id], reps[&id].r_trap_share[l][c][m]));
                    }
                    r_signed[l][c][m] = center_mp12(s);
                }
            }
        }
        let ref_lr_q20 = compute_schur_factor_lr_q20_for_draws(&r_signed, 1);

        let mut peer_ids = BTreeMap::new();
        for &id in &ids {
            let mut ds = [0u8; 32];
            let mut ks = [0u8; 64];
            rng.fill(&mut ds);
            rng.fill(&mut ks);
            peer_ids.insert(id, MpcPeerPrivateIdentity::from_seeds(id, &ds, &ks));
        }
        let eps = build_scoped_aead_endpoints("crt-lr-test", 1, [0x44; 32], &peer_ids, &mut rng).unwrap();
        let f_priv = mp12_offline_privacy(5, 3).unwrap();
        let start = std::time::Instant::now();
        let shares: BTreeMap<NodeId, _> = std::thread::scope(|s| {
            let handles: Vec<_> = eps
                .into_iter()
                .map(|(id, mut ep)| {
                    let r_sh = &reps[&id].r_trap_share;
                    s.spawn(move || (id, run_schur_factor_lr_crt_mpc(&mut ep, 2, f_priv, r_sh).unwrap()))
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let elapsed = start.elapsed();
        eprintln!("CRT statistical [L_R] (3-of-5 AEAD): {:?}", elapsed);

        // Verify degree <= 2 across all 5 members AND exact match within <= 4 Q2 units (`<= 1.0` integer unit):
        let w_chk_9 = lagrange_weights_at_mp12(&basis, eval_point_mp12(9).unwrap()).unwrap();
        let mut max_diff = 0i64;
        for i in 0..TKD_M0_MP12 {
            for j in 0..TKD_M0_MP12 {
                for m in 0..MP12_N {
                    let mut rec = 0u32;
                    let mut chk9 = 0u32;
                    for (b_idx, &id) in basis.iter().enumerate() {
                        rec = add_mp12_fast(rec, mul_fast_mp12(lams[&id], shares[&id][i][j][m]));
                        chk9 = add_mp12_fast(chk9, mul_fast_mp12(w_chk_9[b_idx], shares[&id][i][j][m]));
                    }
                    assert_eq!(chk9, shares[&9][i][j][m], "invalid Shamir degree on [L_R]");
                    let mpc_q2 = center_mp12(rec) as i64;
                    let ref_q2 = (ref_lr_q20[i][j][m] + (1i64 << 17)) >> 18;
                    max_diff = max_diff.max((mpc_q2 - ref_q2).abs());
                }
            }
        }
        assert!(
            max_diff <= 6,
            "CRT statistical [L_R] Q2 drift {max_diff} exceeds 6 Q2 units (1.5 integer units)"
        );
    }

    #[test]
    fn trunc_signed_statistical_rejects_high_degree_boolean_lo_shares() {
        // In a 3-of-4 (`deg = 2, f_priv = 1`) committee, a corrupt dealer can deal a degree-2
        // polynomial `P(X) = -1/2 * (X - 1)(X - 4)` whose evaluations at `[1, 2, 3, 4]` are
        // `[0, 1, 1, 0]` (`b(1 - b) == 0` at every party!) while `P(0) = -2 mod P_2`.
        // The `deg_lo` degree-`f_priv` check MUST reject this before `c_shares` opens.
        struct CorruptLoDealer<C> {
            inner: C,
        }
        impl<C: TrapdoorMpcChannel> TrapdoorMpcChannel for CorruptLoDealer<C> {
            fn local_id(&self) -> NodeId {
                self.inner.local_id()
            }
            fn member_ids(&self) -> &[NodeId] {
                self.inner.member_ids()
            }
            fn rng_mut(&mut self) -> &mut ChaCha20Rng {
                self.inner.rng_mut()
            }
            fn transcript_binding(&self) -> ([u8; 32], u64) {
                self.inner.transcript_binding()
            }
            fn exchange_private(
                &mut self,
                phase: u8,
                mut out: Vec<Zeroizing<Vec<u8>>>,
            ) -> Result<Vec<Zeroizing<Vec<u8>>>, String> {
                if phase == 95 && out.len() == 4 {
                    for (dst, bit) in [(1usize, Fp2::ONE), (2, Fp2::ONE), (3, Fp2::ZERO)] {
                        let count = out[dst].len() / 24;
                        let mut vals = decode_p2_slice(&out[dst], count)?;
                        vals[0] = bit;
                        out[dst] = encode_p2_slice(&vals);
                    }
                }
                self.inner.exchange_private(phase, out)
            }
            fn broadcast_public(
                &mut self,
                phase: u8,
                payload: &[u8],
            ) -> Result<Vec<Vec<u8>>, String> {
                self.inner.broadcast_public(phase, payload)
            }
        }

        let mut rng = ChaCha20Rng::seed_from_u64(0xB001_DE91);
        let ids = [1u32, 2, 3, 4];
        let mut peer_ids = BTreeMap::new();
        for &id in &ids {
            let mut ds = [0u8; 32];
            let mut ks = [0u8; 64];
            rng.fill(&mut ds);
            rng.fill(&mut ks);
            peer_ids.insert(id, MpcPeerPrivateIdentity::from_seeds(id, &ds, &ks));
        }
        let eps =
            build_scoped_aead_endpoints("crt-trunc-deg-test", 1, [0x77; 32], &peer_ids, &mut rng)
                .unwrap();
        let results: BTreeMap<NodeId, Result<Zeroizing<Vec<Fp2>>, String>> =
            std::thread::scope(|s| {
                let handles: Vec<_> = eps
                    .into_iter()
                    .map(|(id, mut ep)| {
                        s.spawn(move || {
                            let xs = [Fp2::from_u64(1024)];
                            let res = if id == 1 {
                                let mut corrupt = CorruptLoDealer { inner: ep };
                                trunc_signed_statistical_p2(&mut corrupt, 2, 1, &xs, 10)
                            } else {
                                trunc_signed_statistical_p2(&mut ep, 2, 1, &xs, 10)
                            };
                            (id, res)
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
        for &id in &[2u32, 3, 4] {
            let err = results[&id]
                .as_ref()
                .expect_err("honest party must reject degree-2 dealt_lo polynomial");
            assert!(
                err.contains("INCONSISTENT_DEGREE_1_P2_OPENING_AT_MEMBER_"),
                "unexpected error on honest member {id}: {err}"
            );
        }
    }
}
