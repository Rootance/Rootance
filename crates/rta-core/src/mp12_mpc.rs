//! Active-Secure Oblivious MPC Engine & Zero-Leakage `SampleG` over `F_{Q_MP12}`
//! (`R2-VK-01`, `V03`, `V08`, `R2-VK-04`).
//!
//! ## Security Properties
//! 1. **Zero Coalition Leakage of `z` (`R2-VK-01`)**:
//!    Replaces local per-signer plaintext `SampleG(w_j)` draws (where each signer `j` knew its own
//!    additive component `z_j` correlated with `x_0 = p_0 + R z`) with an oblivious degree-`f`
//!    (`f = (t - 1) / 2`) active-secure MPC over `F_{Q_MP12}` (`Q_MP12 = 2^30 - 2^18 + 1`):
//!    - Every random mask bit (`m`, `s`) is generated via DFKNT06 random-square (`[r]^2`), making
//!      it information-theoretically independent of any coalition of `<= f` signers.
//!    - Pre-staged slot shares `v_off`, `b_slot`, and Q12 Gaussian `r_g` are degree-`f` Shamir
//!      shares. Prefix comparisons at six-bit boundaries give base-64
//!      digits of `[w] = u_id - [v_off]` and linear Q12 offsets `[c_q12]`.
//!    - Exact integer rounding `[y] = floor(([r_g] - [c_q12] + 2048 + 2^17) / 2^12) - 32` is
//!      evaluated mod `Q_MP12` without revealing a single bit of `w`, `v`, `r_g`, `y`, or `z`.
//!    - Only the one-time-pad-masked `\Delta = (v + B_q y - b_slot) mod Q_MP12` is opened — and
//!      **only after** the seven-lane fan-in-32 polynomial inner-product check verifies every
//!      multiplication triple and the masked syndrome check succeeds.
//! 2. **Authenticated Transcript Consistency (`V03`)**:
//!    Every participant independently hashes all prior round messages in canonical sorted order
//!    into `prev_transcript_digest`. Authenticated Mesh connections bind this
//!    digest as associated data. The relayed transport signs each message.
//! 3. **Exact Quorum Enforcement (`R2-VK-04`)**:
//!    `sample_g_draws = 1` at `VETKD_SIGMA_G = 150` (`> 148`-bit rounding smoothing via `BQ_MATRIX`),
//!    and every session enforces `|S| == mpk.threshold`.

use crate::pq_vetkd::{
    add_mp12, box_array, canonicalize_sample_g_signers, compute_vetkd_delta_z_digest,
    hash_identity_to_syndrome_mp12, mul_fast_mp12, pack_poly_slice_mp12_30,
    unpack_poly_vec_mp12_30, Mp12ReplicaPerturbationSlot, PolyMp12, ReplicaVetKdShare, MP12_N,
    Q_MP12, VETKD_DELTA_Z_PACKED_BYTES, VETKD_GADGET_DIGITS, VETKD_K_MP12, VETKD_M1_MP12,
    VETKD_RESHARE_SELFTEST_SLOT_ID,
};
use crate::ring::{os_seeded_rng, PK_BYTES};
use crate::shamir::NodeId;
use cbor2::Cbor;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use rta_zk::{inv_mp12, sub_mp12};
use rand::{Rng, RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, XofReader};
use std::collections::BTreeMap;
use zeroize::{Zeroize, Zeroizing};

mod preparation;
pub use preparation::{
    prepare_batch_on_links, prepare_on_links, sample_g_batch_slot_digest, PreparedSampleG,
    DEFAULT_SAMPLE_G_BATCH_SIZE,
};
use preparation::{Blind, Masks};

/// `Q_MP12 = 2^30 - 2^18 + 1 = Q_HI * 2^12 + 1` (`Q_HI = 262,080`, `Q_LO = 1`).
const Q_HI_12: u32 = Q_MP12 >> 12;
const _: () = assert!((Q_MP12 & 0xFFF) == 1);

/// Exact Q12 Cholesky factor `L_q12` of `\Sigma_{r_g} = 150^2 B_q^{-1} B_q^{-T} - (1/12) I_5`
/// normalized for 22-bit oblivious `xi = 128 * (popcount(16) - 8) + (2 * u6 - 63)` (`mean = 0`, `std = sqrt(66901)`).
pub const OBLIVIOUS_RG_L_Q12: [[i32; 5]; 5] = [
    [37, 0, 0, 0, 0],
    [1, 37, 0, 0, 0],
    [0, 1, 37, 0, 0],
    [0, 0, 1, 37, 0],
    [-1, 0, 0, 1, 37],
];

/// Number of DFKNT06 oblivious random bits per `r_g` coordinate (`16` CBD_8 bits + `6` uniform dither bits).
const RG_OBLIVIOUS_BITS_PER_COORD: usize = 22;

/// Exact sparse integer basis `B_q` of `\Lambda^\perp([1, 64, 64^2, 64^3, 64^4])` (`g^T B_q = [0,0,0,0,Q_MP12]`).
const BQ_I32: [[i32; 5]; 5] = [
    [64, 0, 0, 0, 1],
    [-1, 64, 0, 0, 0],
    [0, -1, 64, 0, 0],
    [0, 0, -1, 64, -1],
    [0, 0, 0, -1, 64],
];

/// Independent degree and folding challenges. The wider fold increases the
/// polynomial degree, so we also increase the number of independent lanes.
pub const MP12_ACTIVE_CHECK_LANES: usize = 7;
/// Fan-in for recursive root-of-unity NTT polynomial inner-product folding
/// (`1024` nodes -> `1024^2 = 1,048,576` gates in 2 folds, `> 133`-bit soundness across 7 lanes).
const FOLD_FAN_IN: usize = 1024;
const FOLD_EVALS: usize = 2 * FOLD_FAN_IN - 1;
/// Primitive `2048`-th root of unity mod `Q_MP12` (`11^((Q_MP12 - 1) / 2048) mod Q_MP12`).
const FOLD_ZETA_2048: u32 = 530_309_095;
/// Primitive `1024`-th root of unity mod `Q_MP12` (`FOLD_ZETA_2048^2 mod Q_MP12`).
const FOLD_OMEGA_1024: u32 = 561_564_687;
const FOLD_OMEGA_1024_INV: u32 = 502_894_179;
const FOLD_INV_1024: u32 = 1_072_431_361;
const FOLD_INV_2048: u32 = 1_072_955_521;

/// Number of `w` syndrome scalars (`6 * 256 = 1,536`).
const NUM_W: usize = VETKD_K_MP12 * MP12_N;
/// Oversampled uniform mask candidates for `w` (`1,536 + 48`, failure prob `< 2^{-250}`).
const NUM_M_CAND: usize = NUM_W + 48;
/// Number of `y` rounding scalars (`30 * 256 = 7,680`).
const NUM_Y: usize = VETKD_M1_MP12 * MP12_N;
/// Oversampled uniform mask candidates for `y` (`7,680 + 96`, failure prob `< 2^{-300}`).
const NUM_S_CAND: usize = NUM_Y + 96;
const TOTAL_MASK_CANDS: usize = NUM_M_CAND + NUM_S_CAND;

const SAMPLEG_ROUND_SIG_CTX: &[u8] = b"QTN-VETKD-OBLIVIOUS-SAMPLEG-ROUND-V5";

#[inline]
pub fn signed_to_mp12_i64(v: i64) -> u32 {
    v.rem_euclid(Q_MP12 as i64) as u32
}

pub const MAX_VETKD_MPC_PACKET_SCALARS: usize = 262_144;

// Budget 16 MiB for all parties' scalar data, leaving 2 MiB for the
// envelopes, signatures and CBOR in an 18 MiB worker frame. A double-random
// column emits t-f-1 P points and t-2f Q points per dealer for f+1 outputs.
// Split BEFORE sealing so each chunk uses its own signed transcript round.
fn round_scalar_limit(t: usize, f: usize) -> usize {
    let words = (16 * 1024 * 1024) / (4 * t);
    words.min(words / ((t - f - 1) + (t - 2 * f)) * (f + 1))
}

#[test]
fn sample_g_round_budget_covers_all_quorums() {
    for t in 2..=crate::pq_vetkd::MAX_VETKD_THRESHOLD {
        let f = (t - 1) / 2;
        let limit = round_scalar_limit(t, f);
        assert!(limit > 0);
        let private = limit.div_ceil(f + 1) * (2 * t - 3 * f - 1);
        assert!(4 * t * limit.max(private) <= 16 * 1024 * 1024);
        if t == 9 {
            assert!(limit >= 449_776);
        }
        if t >= 11 {
            assert!(limit < 449_776);
        }
    }
}

/// Computes Lagrange weights `\lambda_j(target)` over `eval_xs` in `F_{Q_MP12}`.
pub fn lagrange_weights_at_mp12_slice(eval_xs: &[u32], target: u32) -> Result<Vec<u32>, String> {
    let k = eval_xs.len();
    if k == 0 {
        return Err("EMPTY_LAGRANGE_DOMAIN".into());
    }
    let mut out = Vec::with_capacity(k);
    for i in 0..k {
        let mut num = 1u32;
        let mut den = 1u32;
        for j in 0..k {
            if i == j {
                continue;
            }
            let diff = sub_mp12(eval_xs[i], eval_xs[j]);
            if diff == 0 {
                return Err("COLLIDING_MP12_EVAL_POINTS".into());
            }
            num = mul_fast_mp12(num, sub_mp12(target, eval_xs[j]));
            den = mul_fast_mp12(den, diff);
        }
        out.push(mul_fast_mp12(num, inv_mp12(den)));
    }
    Ok(out)
}

struct FoldNttTables {
    omega_pows: [u32; FOLD_FAN_IN],
    zeta_twist: [u32; FOLD_FAN_IN],
    eval_pts: [u32; FOLD_EVALS],
    p_omit: u32,
    bit_rev: [u16; FOLD_FAN_IN],
    fwd_wlen: [u32; 11],
    inv_wlen: [u32; 11],
}

impl FoldNttTables {
    fn get() -> &'static Self {
        static TABLES: std::sync::OnceLock<FoldNttTables> = std::sync::OnceLock::new();
        TABLES.get_or_init(|| {
            let mut omega_pows = [0u32; FOLD_FAN_IN];
            let mut zeta_twist = [0u32; FOLD_FAN_IN];
            let mut cur_w = 1u32;
            let mut cur_z = 1u32;
            for i in 0..FOLD_FAN_IN {
                omega_pows[i] = cur_w;
                zeta_twist[i] = cur_z;
                cur_w = mul_fast_mp12(cur_w, FOLD_OMEGA_1024);
                cur_z = mul_fast_mp12(cur_z, FOLD_ZETA_2048);
            }
            let mut eval_pts = [0u32; FOLD_EVALS];
            eval_pts[..FOLD_FAN_IN].copy_from_slice(&omega_pows);
            for u in 0..(FOLD_FAN_IN - 1) {
                eval_pts[FOLD_FAN_IN + u] = mul_fast_mp12(FOLD_ZETA_2048, omega_pows[u]);
            }
            let p_omit = mul_fast_mp12(FOLD_ZETA_2048, omega_pows[FOLD_FAN_IN - 1]);
            let mut bit_rev = [0u16; FOLD_FAN_IN];
            let mut j = 0usize;
            for i in 1..FOLD_FAN_IN {
                let mut bit = FOLD_FAN_IN >> 1;
                while (j & bit) != 0 {
                    j ^= bit;
                    bit >>= 1;
                }
                j ^= bit;
                bit_rev[i] = j as u16;
            }
            let mut fwd_wlen = [1u32; 11];
            let mut inv_wlen = [1u32; 11];
            for stage in 1..=10 {
                let length = 1usize << stage;
                let step = (FOLD_FAN_IN / length) as u64;
                fwd_wlen[stage] = pow_mod_mp12(FOLD_OMEGA_1024, step);
                inv_wlen[stage] = pow_mod_mp12(FOLD_OMEGA_1024_INV, step);
            }
            Self {
                omega_pows,
                zeta_twist,
                eval_pts,
                p_omit,
                bit_rev,
                fwd_wlen,
                inv_wlen,
            }
        })
    }

    #[inline]
    fn transform_1024(&self, a: &mut [u32; FOLD_FAN_IN], inverse: bool) {
        for i in 1..FOLD_FAN_IN {
            let j = self.bit_rev[i] as usize;
            if i < j {
                a.swap(i, j);
            }
        }
        let wlens = if inverse {
            &self.inv_wlen
        } else {
            &self.fwd_wlen
        };
        for stage in 1..=10 {
            let length = 1usize << stage;
            let half = length >> 1;
            let wlen = wlens[stage];
            for base in (0..FOLD_FAN_IN).step_by(length) {
                let mut w = 1u32;
                for k in 0..half {
                    let u = a[base + k];
                    let v = mul_fast_mp12(a[base + k + half], w);
                    a[base + k] = add_mp12(u, v);
                    a[base + k + half] = sub_mp12(u, v);
                    w = mul_fast_mp12(w, wlen);
                }
            }
        }
        if inverse {
            for x in a.iter_mut() {
                *x = mul_fast_mp12(*x, FOLD_INV_1024);
            }
        }
    }

    /// Evaluates degree-`< 1024` polynomial defined by `vals` on `D_K = {omega^u}` at the
    /// `1023` coset points `{zeta * omega^u}_{u=0..1022}` in `O(K log K)` via INTT + twist + NTT.
    #[inline]
    fn coset_eval_1023(&self, vals: &[u32; FOLD_FAN_IN], out: &mut [u32; FOLD_FAN_IN - 1]) {
        let mut buf = *vals;
        self.transform_1024(&mut buf, true);
        for j in 0..FOLD_FAN_IN {
            buf[j] = mul_fast_mp12(buf[j], self.zeta_twist[j]);
        }
        self.transform_1024(&mut buf, false);
        out.copy_from_slice(&buf[..FOLD_FAN_IN - 1]);
    }

    /// Computes closed-form Lagrange weights on `D_K` (`1024` pts) and `E` (`2047` pts) at `r`
    /// (`r^{2048} != 1 mod Q_MP12`) using a single Montgomery batch inversion (`1` `inv_mp12`).
    fn weights_at(&self, r: u32) -> (Vec<u32>, Vec<u32>) {
        const M: usize = FOLD_EVALS + 1; // 2048
        let mut diffs = [0u32; M];
        for i in 0..FOLD_EVALS {
            diffs[i] = sub_mp12(r, self.eval_pts[i]);
        }
        diffs[FOLD_EVALS] = sub_mp12(r, self.p_omit);

        let mut pref = [0u32; M];
        let mut acc = 1u32;
        for i in 0..M {
            pref[i] = acc;
            acc = mul_fast_mp12(acc, diffs[i]);
        }
        let mut inv_acc = inv_mp12(acc);
        let mut invs = [0u32; M];
        for i in (0..M).rev() {
            invs[i] = mul_fast_mp12(inv_acc, pref[i]);
            inv_acc = mul_fast_mp12(inv_acc, diffs[i]);
        }

        let r_k = pow_mod_mp12(r, FOLD_FAN_IN as u64);
        let r_2k = mul_fast_mp12(r_k, r_k);
        let num_k = mul_fast_mp12(sub_mp12(r_k, 1), FOLD_INV_1024);
        let mut wk = Vec::with_capacity(FOLD_FAN_IN);
        for u in 0..FOLD_FAN_IN {
            wk.push(mul_fast_mp12(
                mul_fast_mp12(num_k, self.omega_pows[u]),
                invs[u],
            ));
        }

        let num_e = mul_fast_mp12(
            mul_fast_mp12(sub_mp12(r_2k, 1), FOLD_INV_2048),
            invs[FOLD_EVALS],
        );
        let mut we = Vec::with_capacity(FOLD_EVALS);
        for i in 0..FOLD_EVALS {
            let xv = self.eval_pts[i];
            let factor = mul_fast_mp12(xv, sub_mp12(xv, self.p_omit));
            we.push(mul_fast_mp12(mul_fast_mp12(num_e, factor), invs[i]));
        }
        (wk, we)
    }
}

#[cfg(test)]
#[test]
fn fold_basis_matches_generic_interpolation() {
    let tables = FoldNttTables::get();
    for x in [2u32, 113, 953_133, Q_MP12 - 2] {
        assert_ne!(pow_mod_mp12(x, 2048), 1);
        let (wk, we) = tables.weights_at(x);
        assert_eq!(
            wk.as_slice(),
            lagrange_weights_at_mp12_slice(&tables.omega_pows, x)
                .unwrap()
                .as_slice()
        );
        assert_eq!(
            we.as_slice(),
            lagrange_weights_at_mp12_slice(&tables.eval_pts, x)
                .unwrap()
                .as_slice()
        );
    }
    let vals: [u32; FOLD_FAN_IN] =
        core::array::from_fn(|i| ((i as u64 * 173 + 19) % Q_MP12 as u64) as u32);
    let mut coset = [0u32; FOLD_FAN_IN - 1];
    tables.coset_eval_1023(&vals, &mut coset);
    for idx in [0usize, 1, 17, 511, 1022] {
        let pt = tables.eval_pts[FOLD_FAN_IN + idx];
        let w = lagrange_weights_at_mp12_slice(&tables.omega_pows, pt).unwrap();
        let mut expected = 0u32;
        for (v, wi) in vals.iter().zip(w.iter()) {
            expected = add_mp12(expected, mul_fast_mp12(*v, *wi));
        }
        assert_eq!(coset[idx], expected);
    }
}

/// Computes `x^exp mod Q_MP12`.
#[inline]
fn pow_mod_mp12(mut base: u32, mut exp: u64) -> u32 {
    let mut acc = 1u32;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = mul_fast_mp12(acc, base);
        }
        base = mul_fast_mp12(base, base);
        exp >>= 1;
    }
    acc
}

/// Deterministic canonical square root in `F_{Q_MP12}` (`Q_MP12 - 1 = 2^18 * 4095`, Tonelli-Shanks).
pub fn sqrt_canonical_mp12(a: u32) -> Option<u32> {
    if a == 0 {
        return Some(0);
    }
    if pow_mod_mp12(a, ((Q_MP12 - 1) / 2) as u64) != 1 {
        return None;
    }
    const S: u32 = 18;
    const Q_ODD: u64 = ((Q_MP12 - 1) >> S) as u64; // 4095
                                                   // Find first quadratic non-residue `z` (small constant search, `z = 3` works for Q_MP12):
    let mut z = 2u32;
    while pow_mod_mp12(z, ((Q_MP12 - 1) / 2) as u64) != Q_MP12 - 1 {
        z += 1;
    }
    let mut m = S;
    let mut c = pow_mod_mp12(z, Q_ODD);
    let mut t = pow_mod_mp12(a, Q_ODD);
    let mut r = pow_mod_mp12(a, (Q_ODD + 1) / 2);
    while t != 1 {
        let mut i = 1u32;
        let mut t2 = mul_fast_mp12(t, t);
        while t2 != 1 {
            t2 = mul_fast_mp12(t2, t2);
            i += 1;
            if i >= m {
                return None;
            }
        }
        let b = pow_mod_mp12(c, 1u64 << (m - i - 1));
        m = i;
        c = mul_fast_mp12(b, b);
        t = mul_fast_mp12(t, c);
        r = mul_fast_mp12(r, b);
    }
    let neg = sub_mp12(0, r);
    Some(r.min(neg))
}

/// Samples one slot's oblivious Q12 Gaussian `r_g ∈ R^{30}` (`30 x 256` signed scalars in mod `Q_MP12`)
/// using `CBD_8 + 6-bit uniform dither` (`sample_g_draws = 1`) and [`OBLIVIOUS_RG_L_Q12`] (`R2-VK-01`).
pub fn sample_oblivious_rg_q12_polys<R: Rng>(rng: &mut R) -> Box<[[u32; MP12_N]; VETKD_M1_MP12]> {
    let mut out: Box<[[u32; MP12_N]; VETKD_M1_MP12]> = box_array([0u32; MP12_N]);
    for row in 0..VETKD_K_MP12 {
        for m in 0..MP12_N {
            let mut xi = [0i32; 5];
            for k in 0..5 {
                let r16: u16 = rng.random();
                let r6: u8 = rng.random::<u8>() & 0x3F;
                let cbd8 = (r16.count_ones() as i32) - 8;
                xi[k] = 128 * cbd8 + (2 * (r6 as i32) - 63);
            }
            for d in 0..VETKD_GADGET_DIGITS {
                let mut acc = 0i64;
                for k in 0..=d {
                    acc += (OBLIVIOUS_RG_L_Q12[d][k] as i64) * (xi[k] as i64);
                }
                out[row * VETKD_GADGET_DIGITS + d][m] = signed_to_mp12_i64(acc);
            }
        }
    }
    out
}

/// Pack/unpack a `Vec<u32>` of canonical `< Q_MP12` scalars tightly (`4` bytes each, validated `< Q_MP12`).
fn pack_u32_vec(v: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len() * 4);
    for &x in v {
        out.extend_from_slice(&x.to_le_bytes());
    }
    out
}

fn unpack_u32_vec(raw: &[u8], expected: usize) -> Result<Vec<u32>, String> {
    if raw.len() != expected * 4 {
        return Err(format!(
            "MP12_MPC_WIRE_LEN_MISMATCH: expected {} B, got {} B",
            expected * 4,
            raw.len()
        ));
    }
    let mut out = Vec::with_capacity(expected);
    for ch in raw.chunks_exact(4) {
        let v = u32::from_le_bytes(ch.try_into().unwrap());
        if v >= Q_MP12 {
            return Err("MP12_MPC_NON_CANONICAL_SCALAR".into());
        }
        out.push(v);
    }
    Ok(out)
}

/// Recipient-specific encrypted DN07 traffic.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SampleGEnvelope {
    #[cbor(key = 1)]
    pub dealer_id: NodeId,
    #[cbor(key = 2)]
    pub receiver_id: NodeId,
    #[cbor(key = 3)]
    pub ciphertext: ByteBuf,
    #[cbor(key = 4)]
    pub aead_tag: ByteArray<16>,
    #[cbor(key = 5)]
    pub ciphertext_digest: ByteArray<32>,
}

/// Authenticated round message for Oblivious Active-Secure `SampleG` (`R2-VK-01`, `V03`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdSampleGRoundMsg {
    #[cbor(key = 1)]
    pub sender_id: NodeId,
    #[cbor(key = 2)]
    pub round: u16,
    #[cbor(key = 3)]
    pub epoch: u64,
    #[cbor(key = 4)]
    pub session_id: u64,
    #[cbor(key = 5)]
    pub slot_id: u64,
    #[cbor(key = 6)]
    pub prev_transcript_digest: ByteArray<32>,
    #[cbor(key = 7)]
    pub broadcast_payload: ByteBuf,
    #[cbor(key = 8)]
    pub private_envelopes: BTreeMap<NodeId, SampleGEnvelope>,
    #[cbor(key = 9)]
    pub auth_sig: ByteBuf,
}

impl VetKdSampleGRoundMsg {
    /// All recipients see the same commitments. Only the addressed envelope
    /// carries ciphertext, including in the local loopback packet.
    pub fn for_recipient(&self, recipient: NodeId) -> Self {
        let private_envelopes = self
            .private_envelopes
            .iter()
            .map(|(&id, env)| {
                (
                    id,
                    SampleGEnvelope {
                        dealer_id: env.dealer_id,
                        receiver_id: id,
                        aead_tag: env.aead_tag,
                        ciphertext_digest: env.ciphertext_digest,
                        ciphertext: if id == recipient {
                            env.ciphertext.clone()
                        } else {
                            ByteBuf::new()
                        },
                    },
                )
            })
            .collect();
        Self {
            sender_id: self.sender_id,
            round: self.round,
            epoch: self.epoch,
            session_id: self.session_id,
            slot_id: self.slot_id,
            prev_transcript_digest: self.prev_transcript_digest,
            broadcast_payload: self.broadcast_payload.clone(),
            private_envelopes,
            auth_sig: self.auth_sig.clone(),
        }
    }

    pub fn canonical_body_digest(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"QTN-VETKD-OBL-SAMPLEG-MSG-V5|");
        h.update(self.sender_id.to_be_bytes());
        h.update(self.round.to_be_bytes());
        h.update(self.epoch.to_be_bytes());
        h.update(self.session_id.to_be_bytes());
        h.update(self.slot_id.to_be_bytes());
        h.update(&*self.prev_transcript_digest);
        h.update((self.broadcast_payload.len() as u64).to_be_bytes());
        h.update(&self.broadcast_payload);
        h.update((self.private_envelopes.len() as u32).to_be_bytes());
        for (&rid, env) in &self.private_envelopes {
            h.update(rid.to_be_bytes());
            h.update(env.dealer_id.to_be_bytes());
            h.update(env.receiver_id.to_be_bytes());
            h.update(&*env.aead_tag);
            h.update(&*env.ciphertext_digest);
        }
        h.finalize().into()
    }

    fn sign_in_place(&mut self, sk: &ml_dsa_65::PrivateKey) -> Result<(), String> {
        let digest = self.canonical_body_digest();
        let sig = sk
            .try_sign(&digest, SAMPLEG_ROUND_SIG_CTX)
            .map_err(|_| "SIGN_SAMPLEG_ROUND_MSG_FAILED".to_string())?;
        self.auth_sig = ByteBuf::from(sig.to_vec());
        Ok(())
    }

    fn verify_sig(&self, pk: &ml_dsa_65::PublicKey) -> Result<(), String> {
        let sig: [u8; crate::ring::SIG_BYTES] = self
            .auth_sig
            .as_slice()
            .try_into()
            .map_err(|_| "INVALID_SAMPLEG_ROUND_SIG_LEN".to_string())?;
        let digest = self.canonical_body_digest();
        if !pk.verify(&digest, &sig, SAMPLEG_ROUND_SIG_CTX) {
            return Err(format!(
                "VETKD_SAMPLEG_ROUND_SIG_INVALID: sender={} round={}",
                self.sender_id, self.round
            ));
        }
        Ok(())
    }
}

/// Computes the deterministic next transcript digest chaining `prev` with all `t` sorted round messages.
pub fn chain_sample_g_round_transcript(
    prev: &[u8; 32],
    round: u16,
    sorted_signers: &[NodeId],
    msgs: &BTreeMap<NodeId, &VetKdSampleGRoundMsg>,
) -> Result<[u8; 32], String> {
    if msgs.len() != sorted_signers.len() {
        return Err("SAMPLEG_ROUND_MSG_COUNT_MISMATCH".into());
    }
    let mut h = Sha3_256::new();
    h.update(b"QTN-VETKD-OBL-SAMPLEG-CHAIN-V5|");
    h.update(prev);
    h.update(round.to_be_bytes());
    for &id in sorted_signers {
        let msg = msgs
            .get(&id)
            .ok_or_else(|| format!("SAMPLEG_MISSING_SENDER_MSG: {id}"))?;
        if msg.sender_id != id || msg.round != round || *msg.prev_transcript_digest != *prev {
            return Err(format!(
                "SAMPLEG_TRANSCRIPT_DIVERGENCE: sender={id} round={round}"
            ));
        }
        h.update(id.to_be_bytes());
        h.update(msg.canonical_body_digest());
    }
    Ok(h.finalize().into())
}

/// Output of advancing [`InteractiveObliviousSampleG`] by one round.
#[derive(Clone, Debug)]
pub enum ObliviousSampleGStepOut {
    /// Protocol requires another round; send this message to all peers (with private envelopes routed).
    NextRound(VetKdSampleGRoundMsg),
    /// Active check passed and `Delta = z - b_slot mod Q_MP12` (`28,800 B`) is verified & complete!
    Done {
        delta_z_packed: Vec<u8>,
        delta_z_digest: [u8; 32],
        final_transcript_digest: [u8; 32],
    },
}

/// Pairwise AEAD stream helper for oblivious MPC round envelopes.
fn derive_round_aead_key(
    pair_seed: &[u8; 32],
    epoch: u64,
    session_id: u64,
    slot_id: u64,
    round: u16,
    dealer_id: NodeId,
    receiver_id: NodeId,
) -> ([u8; 32], [u8; 12], [u8; 41]) {
    let lo = dealer_id.min(receiver_id);
    let hi = dealer_id.max(receiver_id);
    let mut h = Shake256::default();
    shake::Update::update(&mut h, b"QTN-MP12-MPC-AEAD-V5|");
    shake::Update::update(&mut h, pair_seed);
    shake::Update::update(&mut h, &epoch.to_be_bytes());
    shake::Update::update(&mut h, &session_id.to_be_bytes());
    shake::Update::update(&mut h, &slot_id.to_be_bytes());
    shake::Update::update(&mut h, &round.to_be_bytes());
    shake::Update::update(&mut h, &lo.to_be_bytes());
    shake::Update::update(&mut h, &hi.to_be_bytes());
    shake::Update::update(&mut h, &dealer_id.to_be_bytes());
    shake::Update::update(&mut h, &receiver_id.to_be_bytes());
    let mut xof = h.finalize_xof();
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    xof.read(&mut key);
    xof.read(&mut nonce);

    let mut aad = [0u8; 41];
    aad[0..7].copy_from_slice(b"MP12MPC");
    aad[7..9].copy_from_slice(&round.to_be_bytes());
    aad[9..17].copy_from_slice(&epoch.to_be_bytes());
    aad[17..25].copy_from_slice(&session_id.to_be_bytes());
    aad[25..33].copy_from_slice(&slot_id.to_be_bytes());
    aad[33..37].copy_from_slice(&dealer_id.to_be_bytes());
    aad[37..41].copy_from_slice(&receiver_id.to_be_bytes());
    (key, nonce, aad)
}

fn derive_prg_scalars(
    pair_seed: &[u8; 32],
    domain: &[u8],
    epoch: u64,
    session_id: u64,
    slot_id: u64,
    round: u16,
    dealer_id: NodeId,
    receiver_id: NodeId,
    count: usize,
) -> Vec<u32> {
    let mut h = Shake256::default();
    shake::Update::update(&mut h, b"QTN-MP12-MPC-PRG-V5|");
    shake::Update::update(&mut h, domain);
    shake::Update::update(&mut h, pair_seed);
    shake::Update::update(&mut h, &epoch.to_be_bytes());
    shake::Update::update(&mut h, &session_id.to_be_bytes());
    shake::Update::update(&mut h, &slot_id.to_be_bytes());
    shake::Update::update(&mut h, &round.to_be_bytes());
    shake::Update::update(&mut h, &dealer_id.to_be_bytes());
    shake::Update::update(&mut h, &receiver_id.to_be_bytes());
    let mut xof = h.finalize_xof();
    let mut out = Vec::with_capacity(count);
    let mut buf = [0u8; 64];
    let mut idx = buf.len();
    const REJ_LIMIT: u32 = (u32::MAX / Q_MP12) * Q_MP12;
    while out.len() < count {
        if idx + 4 > buf.len() {
            xof.read(&mut buf);
            idx = 0;
        }
        let w = u32::from_le_bytes(buf[idx..idx + 4].try_into().unwrap());
        idx += 4;
        if w < REJ_LIMIT {
            out.push(w % Q_MP12);
        }
    }
    out
}

/// Generic round-based active-secure `F_{Q_MP12}` MPC engine supporting PRG-compressed DN07
/// multiplications, RS degree-`f` openings, and seven-lane fan-in-32 polynomial inner-product check
/// (`R2-VK-01`, `V08`).
pub struct Mp12ActiveMpcContext<F>
where
    F: FnMut(
        u16,
        Vec<u8>,
        BTreeMap<NodeId, Vec<u8>>,
    ) -> Result<(Vec<(NodeId, Vec<u8>)>, BTreeMap<NodeId, Vec<u8>>, [u8; 32]), String>,
{
    pub my_id: NodeId,
    pub my_pos: usize,
    pub epoch: u64,
    pub session_id: u64,
    pub slot_id: u64,
    pub signers: Vec<NodeId>,
    pub eval_xs: Vec<u32>,
    pub f: usize,
    pub basis_len: usize,
    pub lam_f_at_0: Vec<u32>,
    pub lam_2f_at_0: Vec<u32>,
    pub lam_f_to_peers: Vec<Vec<u32>>,
    pub vandermonde: Vec<Vec<u32>>,
    pub pair_seeds: BTreeMap<NodeId, [u8; 32]>,
    pub self_seed: [u8; 32],
    pub round: u16,
    scalar_limit: usize,
    /// Two parallel arrays for one-pass consumption and in-place wiping.
    preallocated_double_random: (Zeroizing<Vec<u32>>, Zeroizing<Vec<u32>>),
    direct: bool,
    blind: Option<Blind>,
    tables: Option<Zeroizing<Vec<u32>>>,
    pub last_transcript: [u8; 32],
    pub rng: ChaCha20Rng,
    /// Recorded multiplication triples `(x_i, y_i, z_i)` verified before releasing any output.
    pub mul_tape_x: Zeroizing<Vec<u32>>,
    pub mul_tape_y: Zeroizing<Vec<u32>>,
    pub mul_tape_z: Zeroizing<Vec<u32>>,
    pub exchange: F,
}

impl<F> Drop for Mp12ActiveMpcContext<F>
where
    F: FnMut(
        u16,
        Vec<u8>,
        BTreeMap<NodeId, Vec<u8>>,
    ) -> Result<(Vec<(NodeId, Vec<u8>)>, BTreeMap<NodeId, Vec<u8>>, [u8; 32]), String>,
{
    fn drop(&mut self) {
        self.self_seed.zeroize();
        for seed in self.pair_seeds.values_mut() {
            seed.zeroize();
        }
    }
}

impl<F> Mp12ActiveMpcContext<F>
where
    F: FnMut(
        u16,
        Vec<u8>,
        BTreeMap<NodeId, Vec<u8>>,
    ) -> Result<(Vec<(NodeId, Vec<u8>)>, BTreeMap<NodeId, Vec<u8>>, [u8; 32]), String>,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        my_id: NodeId,
        epoch: u64,
        session_id: u64,
        slot_id: u64,
        signers: Vec<NodeId>,
        f: usize,
        pair_seeds: BTreeMap<NodeId, [u8; 32]>,
        rng: ChaCha20Rng,
        exchange: F,
    ) -> Result<Self, String> {
        let t = signers.len();
        let basis_len = 2 * f + 1;
        if t < basis_len {
            return Err("MP12_MPC_ROSTER_TOO_SMALL".into());
        }
        let my_pos = signers
            .iter()
            .position(|&id| id == my_id)
            .ok_or("MP12_MPC_LOCAL_NOT_IN_ROSTER")?;
        let eval_xs: Vec<u32> = signers
            .iter()
            .map(|&id| {
                let x = ((id as u64) % (Q_MP12 as u64)) as u32;
                if x == 0 {
                    Err("ZERO_MP12_EVAL_POINT".into())
                } else {
                    Ok(x)
                }
            })
            .collect::<Result<_, String>>()?;
        let lam_f_at_0 = lagrange_weights_at_mp12_slice(&eval_xs[..=f], 0)?;
        let lam_2f_at_0 = lagrange_weights_at_mp12_slice(&eval_xs[..basis_len], 0)?;
        let mut lam_f_to_peers = Vec::with_capacity(t);
        for &target in &eval_xs {
            lam_f_to_peers.push(lagrange_weights_at_mp12_slice(&eval_xs[..=f], target)?);
        }
        // `(t - f) x t` Vandermonde matrix extracting `t - f >= f + 1` uniform shares from `t` dealers:
        let batch_out = t - f;
        let mut vandermonde = vec![vec![0u32; t]; batch_out];
        for r in 0..batch_out {
            for c in 0..t {
                vandermonde[r][c] = pow_mod_mp12(eval_xs[c], r as u64);
            }
        }
        let mut rng_mut = rng;
        let mut self_seed = [0u8; 32];
        rng_mut.fill(&mut self_seed);
        Ok(Self {
            my_id,
            my_pos,
            epoch,
            session_id,
            slot_id,
            signers,
            eval_xs,
            f,
            basis_len,
            lam_f_at_0,
            lam_2f_at_0,
            lam_f_to_peers,
            vandermonde,
            pair_seeds,
            self_seed,
            round: 0,
            scalar_limit: round_scalar_limit(t, f),
            preallocated_double_random: Default::default(),
            direct: false,
            blind: None,
            tables: None,
            last_transcript: [0u8; 32],
            rng: rng_mut,
            mul_tape_x: Zeroizing::new(Vec::new()),
            mul_tape_y: Zeroizing::new(Vec::new()),
            mul_tape_z: Zeroizing::new(Vec::new()),
            exchange,
        })
    }

    fn seed_for(&self, peer_id: NodeId) -> Result<&[u8; 32], String> {
        if peer_id == self.my_id {
            Ok(&self.self_seed)
        } else {
            self.pair_seeds.get(&peer_id).ok_or_else(|| {
                format!(
                    "MISSING_MP12_MPC_PAIR_SEED: self={} peer={peer_id}",
                    self.my_id
                )
            })
        }
    }

    fn next_round(&mut self) -> Result<u16, String> {
        let r = self.round;
        self.round = r.checked_add(1).ok_or("VETKD_MPC_ROUND_OVERFLOW")?;
        Ok(r)
    }

    /// Generates `count` PRG-compressed DN07 double-random sharings `([r]_f, [r]_{2f})` in 1 round!
    pub fn gen_double_random(
        &mut self,
        count: usize,
    ) -> Result<(Zeroizing<Vec<u32>>, Zeroizing<Vec<u32>>), String> {
        if count == 0 {
            return Ok((Zeroizing::new(Vec::new()), Zeroizing::new(Vec::new())));
        }
        let t = self.signers.len();
        let f = self.f;
        let limit = if self.direct {
            (MAX_VETKD_MPC_PACKET_SCALARS / 2) * (t - f)
        } else {
            round_scalar_limit(t, f)
        };
        if count > limit {
            let mut left = Zeroizing::new(Vec::with_capacity(count));
            let mut right = Zeroizing::new(Vec::with_capacity(count));
            while left.len() < count {
                let (x, y) = self.gen_double_random(limit.min(count - left.len()))?;
                left.extend_from_slice(&x);
                right.extend_from_slice(&y);
            }
            return Ok((left, right));
        }
        let round = self.next_round()?;
        let batch_out = t - f;
        let cols = count.div_ceil(batch_out);

        // 1. Each party `p` generates `cols` random degree-`f` sharings `P_p` and matching degree-`2f`
        //    sharings `Q_p` (`P_p(0) == Q_p(0)`), using PRG for the first `f + 1` points of `P_p`
        //    and first `2f` points of `Q_p`, sending only the remaining points!
        let mut p_init = Zeroizing::new(Vec::with_capacity(f + 1));
        for j in 0..=f {
            let pid = self.signers[j];
            let seed = *self.seed_for(pid)?;
            p_init.push(derive_prg_scalars(
                &seed,
                b"DN07-RF",
                self.epoch,
                self.session_id,
                self.slot_id,
                round,
                self.my_id,
                pid,
                cols,
            ));
        }
        let mut secrets = Zeroizing::new(vec![0u32; cols]);
        for c in 0..cols {
            let mut s = 0u32;
            for j in 0..=f {
                s = add_mp12(s, mul_fast_mp12(self.lam_f_at_0[j], p_init[j][c]));
            }
            secrets[c] = s;
        }

        let mut priv_out: BTreeMap<NodeId, Vec<u8>> = BTreeMap::new();
        // Send remaining `P_p(x_j)` to `j in (f + 1)..t`:
        let mut p_rem_map: BTreeMap<NodeId, Vec<u32>> = BTreeMap::new();
        for j in (f + 1)..t {
            let mut vals = Vec::with_capacity(cols);
            let w = &self.lam_f_to_peers[j];
            for c in 0..cols {
                let mut acc = 0u32;
                for u in 0..=f {
                    acc = add_mp12(acc, mul_fast_mp12(w[u], p_init[u][c]));
                }
                vals.push(acc);
            }
            p_rem_map.insert(self.signers[j], vals);
        }

        // For `Q_p` (degree `2f`, `Q_p(0) = s`):
        // Points `0..(2f)` come from PRG; point `2f` is solved so `sum_{u=0}^{2f} lam_2f[u] Q_p(x_u) = s`!
        let mut q_init = Zeroizing::new(Vec::with_capacity(2 * f));
        for j in 0..(2 * f) {
            let pid = self.signers[j];
            let seed = *self.seed_for(pid)?;
            q_init.push(derive_prg_scalars(
                &seed,
                b"DN07-R2F",
                self.epoch,
                self.session_id,
                self.slot_id,
                round,
                self.my_id,
                pid,
                cols,
            ));
        }
        let inv_lam_last = inv_mp12(self.lam_2f_at_0[2 * f]);
        let mut q_last = Vec::with_capacity(cols);
        for c in 0..cols {
            let mut partial = 0u32;
            for u in 0..(2 * f) {
                partial = add_mp12(partial, mul_fast_mp12(self.lam_2f_at_0[u], q_init[u][c]));
            }
            q_last.push(mul_fast_mp12(sub_mp12(secrets[c], partial), inv_lam_last));
        }
        // Any peers `j > 2f` (when `t > 2f + 1`) also receive their evaluated `Q_p(x_j)`:
        let mut q_extra_map: BTreeMap<NodeId, Vec<u32>> = BTreeMap::new();
        q_extra_map.insert(self.signers[2 * f], q_last.clone());
        if t > self.basis_len {
            for j in self.basis_len..t {
                let w2f = lagrange_weights_at_mp12_slice(
                    &self.eval_xs[..self.basis_len],
                    self.eval_xs[j],
                )?;
                let mut vals = Vec::with_capacity(cols);
                for c in 0..cols {
                    let mut acc = mul_fast_mp12(w2f[2 * f], q_last[c]);
                    for u in 0..(2 * f) {
                        acc = add_mp12(acc, mul_fast_mp12(w2f[u], q_init[u][c]));
                    }
                    vals.push(acc);
                }
                q_extra_map.insert(self.signers[j], vals);
            }
        }

        // Pack per-recipient private message (`p_rem` then `q_extra` if present for that peer):
        for &pid in &self.signers {
            let mut buf = Vec::new();
            if let Some(pv) = p_rem_map.get(&pid) {
                buf.extend_from_slice(&pack_u32_vec(pv));
            }
            if let Some(qv) = q_extra_map.get(&pid) {
                buf.extend_from_slice(&pack_u32_vec(qv));
            }
            if !buf.is_empty() {
                priv_out.insert(pid, buf);
            }
        }

        let (_bcast, priv_in, tr) = (self.exchange)(round, Vec::new(), priv_out)?;
        self.last_transcript = tr;

        // Recover our own shares `(P_dealer(x_me), Q_dealer(x_me))` from each dealer `d in 0..t`:
        let mut p_from_dealer = Zeroizing::new(Vec::with_capacity(t));
        let mut q_from_dealer = Zeroizing::new(Vec::with_capacity(t));
        let need_p_net = self.my_pos > f;
        let need_q_net = self.my_pos >= 2 * f;

        for (d_idx, &dealer_id) in self.signers.iter().enumerate() {
            let mut raw_offset = 0usize;
            let raw_bytes = priv_in.get(&dealer_id).map(|v| v.as_slice()).unwrap_or(&[]);
            let p_vec = if need_p_net {
                let slice = raw_bytes
                    .get(raw_offset..raw_offset + cols * 4)
                    .ok_or("DN07_MISSING_P_NET_BYTES")?;
                raw_offset += cols * 4;
                unpack_u32_vec(slice, cols)?
            } else {
                let seed = *self.seed_for(dealer_id)?;
                derive_prg_scalars(
                    &seed,
                    b"DN07-RF",
                    self.epoch,
                    self.session_id,
                    self.slot_id,
                    round,
                    dealer_id,
                    self.my_id,
                    cols,
                )
            };
            let q_vec = if need_q_net {
                let slice = raw_bytes
                    .get(raw_offset..raw_offset + cols * 4)
                    .ok_or("DN07_MISSING_Q_NET_BYTES")?;
                unpack_u32_vec(slice, cols)?
            } else {
                let seed = *self.seed_for(dealer_id)?;
                derive_prg_scalars(
                    &seed,
                    b"DN07-R2F",
                    self.epoch,
                    self.session_id,
                    self.slot_id,
                    round,
                    dealer_id,
                    self.my_id,
                    cols,
                )
            };
            let _ = d_idx;
            p_from_dealer.push(p_vec);
            q_from_dealer.push(q_vec);
        }

        // Apply Vandermonde extraction to yield `count` independent uniform `([r]_f, [r]_{2f})`:
        let mut r_f = Zeroizing::new(Vec::with_capacity(count));
        let mut r_2f = Zeroizing::new(Vec::with_capacity(count));
        'outer: for c in 0..cols {
            for r in 0..batch_out {
                let mut af = 0u32;
                let mut a2f = 0u32;
                for d in 0..t {
                    let v = self.vandermonde[r][d];
                    af = add_mp12(af, mul_fast_mp12(v, p_from_dealer[d][c]));
                    a2f = add_mp12(a2f, mul_fast_mp12(v, q_from_dealer[d][c]));
                }
                r_f.push(af);
                r_2f.push(a2f);
                if r_f.len() == count {
                    break 'outer;
                }
            }
        }
        Ok((r_f, r_2f))
    }

    fn take_masks(
        &mut self,
        count: usize,
    ) -> Result<(Zeroizing<Vec<u32>>, Zeroizing<Vec<u32>>), String> {
        let pool = &mut self.preallocated_double_random;
        if let Some(start) = pool.0.len().checked_sub(count) {
            let take = |buf: &mut Zeroizing<Vec<u32>>| {
                let out = Zeroizing::new(buf[start..].to_vec());
                buf[start..].zeroize();
                buf.truncate(start);
                out
            };
            return Ok((take(&mut pool.0), take(&mut pool.1)));
        }
        // Only a fresh draw can fill a shortfall. A rejected bit batch never
        // rewinds either the mask cursor or the round counter.
        self.gen_double_random(count)
    }

    /// Generates `count` degree-`f` uniform random shares `[r]_f` (Vandermonde-extracted, 1 round).
    pub fn gen_random_f(&mut self, count: usize) -> Result<Zeroizing<Vec<u32>>, String> {
        Ok(self.take_masks(count)?.0)
    }

    /// Multiplies `xs` and `ys` (degree-`f` shares -> degree-`f` shares) using multi-king DN07,
    /// optionally recording triples onto `mul_tape` for active verification (`R2-VK-01`, `V08`).
    pub fn mul_batch(
        &mut self,
        xs: &[u32],
        ys: &[u32],
        record_tape: bool,
    ) -> Result<Zeroizing<Vec<u32>>, String> {
        if xs.len() != ys.len() {
            return Err("MP12_MUL_LEN_MISMATCH".into());
        }
        let n = xs.len();
        if n == 0 {
            return Ok(Zeroizing::new(Vec::new()));
        }
        let limit = if self.direct {
            MAX_VETKD_MPC_PACKET_SCALARS
        } else {
            self.scalar_limit
        };
        if n > limit {
            let mut values = Zeroizing::new(Vec::with_capacity(n));
            for (x, y) in xs.chunks(limit).zip(ys.chunks(limit)) {
                values.extend_from_slice(&self.mul_batch(x, y, record_tape)?);
            }
            return Ok(values);
        }
        let (r_f, r_2f) = self.take_masks(n)?;
        let t = self.signers.len();
        let in_basis = self.my_pos < self.basis_len;

        // Over direct authenticated Mesh links (`n <= MAX_VETKD_MPC_PACKET_SCALARS`), broadcast
        // the masked DN07 residuals in 1 single round without a 2-hop multi-king relay.
        if self.direct && n <= MAX_VETKD_MPC_PACKET_SCALARS {
            // An even quorum has one extra recipient beyond the 2f+1
            // interpolation basis. It participates but sends no evaluation.
            let payload = if in_basis {
                let d = Zeroizing::new(
                    (0..n)
                        .map(|i| sub_mp12(mul_fast_mp12(xs[i], ys[i]), r_2f[i]))
                        .collect::<Vec<_>>(),
                );
                pack_u32_vec(&d)
            } else {
                Vec::new()
            };
            let round = self.next_round()?;
            let (rows, _, tr) = (self.exchange)(round, payload, BTreeMap::new())?;
            self.last_transcript = tr;
            if !rows.iter().map(|p| p.0).eq(self.signers.iter().copied()) {
                return Err("invalid DN07 basis".into());
            }
            let mut out = r_f;
            for (i, (_, raw)) in rows.iter().enumerate() {
                let Some(&w) = self.lam_2f_at_0.get(i) else {
                    if !raw.is_empty() {
                        return Err("unexpected DN07 non-basis evaluation".into());
                    }
                    continue;
                };
                for (v, d) in out.iter_mut().zip(unpack_u32_vec(raw, n)?) {
                    *v = add_mp12(*v, mul_fast_mp12(w, d));
                }
            }
            if record_tape {
                self.mul_tape_x.extend_from_slice(xs);
                self.mul_tape_y.extend_from_slice(ys);
                self.mul_tape_z.extend_from_slice(&out);
            }
            return Ok(out);
        }

        // Round A: each basis party computes `d_i = x_i * y_i - r_{2f, i}` and sends slice `k` to king `k`:
        let round_a = self.next_round()?;
        let mut priv_out: BTreeMap<NodeId, Vec<u8>> = BTreeMap::new();
        if in_basis {
            let mut per_king: Vec<Vec<u32>> =
                (0..t).map(|_| Vec::with_capacity(n.div_ceil(t))).collect();
            for idx in 0..n {
                let d_val = sub_mp12(mul_fast_mp12(xs[idx], ys[idx]), r_2f[idx]);
                per_king[idx % t].push(d_val);
            }
            for (k_idx, vals) in per_king.into_iter().enumerate() {
                if !vals.is_empty() {
                    priv_out.insert(self.signers[k_idx], pack_u32_vec(&vals));
                }
            }
        }
        let (_bcast_a, priv_in_a, tr_a) = (self.exchange)(round_a, Vec::new(), priv_out)?;
        self.last_transcript = tr_a;

        // King `my_pos` interpolates its `my_len` entries `d[idx]` and broadcasts them in Round B:
        let my_len = if self.my_pos < n {
            (n - 1 - self.my_pos) / t + 1
        } else {
            0
        };
        let mut my_king_d = Vec::with_capacity(my_len);
        if my_len > 0 {
            let mut basis_rows = Vec::with_capacity(self.basis_len);
            for b in 0..self.basis_len {
                let bid = self.signers[b];
                let raw = priv_in_a.get(&bid).ok_or("DN07_KING_MISSING_BASIS_SHARE")?;
                basis_rows.push(unpack_u32_vec(raw, my_len)?);
            }
            for rel in 0..my_len {
                let mut acc = 0u32;
                for b in 0..self.basis_len {
                    acc = add_mp12(acc, mul_fast_mp12(self.lam_2f_at_0[b], basis_rows[b][rel]));
                }
                my_king_d.push(acc);
            }
        }

        let round_b = self.next_round()?;
        let (bcast_b, _priv_b, tr_b) =
            (self.exchange)(round_b, pack_u32_vec(&my_king_d), BTreeMap::new())?;
        self.last_transcript = tr_b;

        let mut out = Zeroizing::new(vec![0u32; n]);
        for (k_idx, (_kid, raw)) in bcast_b.iter().enumerate() {
            let k_len = if k_idx < n {
                (n - 1 - k_idx) / t + 1
            } else {
                0
            };
            let vals = unpack_u32_vec(raw, k_len)?;
            for (rel, &d_pub) in vals.iter().enumerate() {
                let idx = rel * t + k_idx;
                out[idx] = add_mp12(d_pub, r_f[idx]);
            }
        }
        if record_tape {
            self.mul_tape_x.extend_from_slice(xs);
            self.mul_tape_y.extend_from_slice(ys);
            self.mul_tape_z.extend_from_slice(&out);
        }
        Ok(out)
    }

    /// Opens degree-`f` shares with full Reed-Solomon degree-`<= f` verification across all `t` parties.
    pub fn open_degree_f(&mut self, shares: &[u32]) -> Result<Vec<u32>, String> {
        let n = shares.len();
        if n == 0 {
            return Ok(Vec::new());
        }
        let limit = self.scalar_limit;
        if n > limit {
            let mut values = Vec::with_capacity(n);
            for chunk in shares.chunks(limit) {
                values.extend(self.open_degree_f(chunk)?);
            }
            return Ok(values);
        }
        let round = self.next_round()?;
        let (bcast, _priv, tr) = (self.exchange)(round, pack_u32_vec(shares), BTreeMap::new())?;
        self.last_transcript = tr;
        if !bcast.iter().map(|(id, _)| id).eq(self.signers.iter()) {
            return Err("MP12_MPC_OPEN_ROSTER_MISMATCH".into());
        }
        // All columns use the same ordered evaluation points. Keep only
        // the interpolation basis and check each remaining row as it arrives.
        let mut basis = Vec::with_capacity(self.f + 1);
        let mut out = vec![0; n];
        for (p, (_, raw)) in bcast.into_iter().enumerate() {
            let row = unpack_u32_vec(&raw, n)?;
            if p <= self.f {
                let weight = self.lam_f_at_0[p];
                for (dst, &x) in out.iter_mut().zip(&row) {
                    *dst = add_mp12(*dst, mul_fast_mp12(weight, x));
                }
                basis.push(row);
            } else {
                for (i, &actual) in row.iter().enumerate() {
                    let expected = basis
                        .iter()
                        .zip(&self.lam_f_to_peers[p])
                        .fold(0, |acc, (r, &w)| add_mp12(acc, mul_fast_mp12(w, r[i])));
                    if actual != expected {
                        return Err(format!("MP12_MPC_DEGREE_F_RS_CHECK_FAILED: index={i}"));
                    }
                }
            }
        }
        Ok(out)
    }

    /// 2-round commit-and-reveal public coin (0 rushing bias, transcript-bound).
    pub fn sample_public_coin(&mut self, tag: &[u8]) -> Result<[u8; 32], String> {
        Ok(self.coin_with_payload(tag, Vec::new())?.0)
    }

    fn coin_with_payload(
        &mut self,
        tag: &[u8],
        mut payload: Vec<u8>,
    ) -> Result<([u8; 32], Vec<(NodeId, Vec<u8>)>), String> {
        let mut my_seed = Zeroizing::new([0u8; 32]);
        self.rng.fill(&mut *my_seed);
        let commit_of = |id: NodeId, seed: &[u8], tr: &[u8; 32]| -> [u8; 32] {
            let mut h = Sha3_256::new();
            h.update(b"QTN-MP12-COIN-COM-V5|");
            h.update(tag);
            h.update(tr);
            h.update(id.to_be_bytes());
            h.update(seed);
            h.finalize().into()
        };
        let tr_com = self.last_transcript;
        let my_com = commit_of(self.my_id, &*my_seed, &tr_com);
        let r1 = self.next_round()?;
        payload.extend_from_slice(&my_com);
        let (mut coms, _, tr1) = (self.exchange)(r1, payload, BTreeMap::new())?;
        if !coms.iter().map(|r| r.0).eq(self.signers.iter().copied()) {
            return Err("invalid coin roster".into());
        }
        self.last_transcript = tr1;
        let r2 = self.next_round()?;
        let (revs, _, tr2) = (self.exchange)(r2, my_seed.to_vec(), BTreeMap::new())?;
        self.last_transcript = tr2;
        my_seed.zeroize();

        let mut joint = Sha3_256::new();
        joint.update(b"QTN-MP12-COIN-OUT-V5|");
        joint.update(tag);
        joint.update(tr1);
        if revs.len() != coms.len() {
            return Err("missing coin reveal".into());
        }
        for ((id_c, com), (id_r, rev)) in coms.iter_mut().zip(revs.iter()) {
            if id_c != id_r || com.len() < 32 || rev.len() != 32 {
                return Err("MP12_COIN_INVALID_LEN".into());
            }
            let expected = commit_of(*id_r, rev, &tr_com);
            if expected.as_slice() != &com[com.len() - 32..] {
                return Err("MP12_COIN_COMMITMENT_MISMATCH".into());
            }
            com.truncate(com.len() - 32);
            joint.update(rev);
        }
        Ok((joint.finalize().into(), coms))
    }

    /// Generates `count` oblivious random bits `[b]_f ∈ {0, 1}` via DFKNT06 random-square (`R2-VK-01`).
    pub fn gen_oblivious_bits(&mut self, count: usize) -> Result<Zeroizing<Vec<u32>>, String> {
        let inv2 = (Q_MP12 + 1) / 2;
        let mut out = Zeroizing::new(Vec::with_capacity(count));
        for _attempt in 0..4 {
            let need = count - out.len();
            if need == 0 {
                break;
            }
            // Oversample slightly so `r == 0` (prob 10^{-9}) never stalls in 1 attempt:
            let batch = need + 16;
            let r = self.gen_random_f(batch)?;
            let sq = self.mul_batch(&r, &r, true)?;
            let opened = self.open_degree_f(&sq)?;
            for (&r_sh, &a_pub) in r.iter().zip(opened.iter()) {
                if a_pub == 0 || out.len() == count {
                    continue;
                }
                let root = sqrt_canonical_mp12(a_pub).ok_or("MP12_OBLIVIOUS_BIT_SQUARE_NOT_QR")?;
                let pm1 = mul_fast_mp12(r_sh, inv_mp12(root));
                out.push(mul_fast_mp12(add_mp12(pm1, 1), inv2));
            }
        }
        if out.len() != count {
            return Err("MP12_OBLIVIOUS_BIT_GEN_SHORTFALL".into());
        }
        Ok(out)
    }

    /// Open only the weighted sum (optionally prefixed with degree-`f` RS-checked shares in Fold 0).
    /// Each pair in the interpolation basis contributes opposite fresh masks, so no unblinded local
    /// product is broadcast. The post-opening coin still uses commit then reveal.
    fn open_blinded_products(
        &mut self,
        values: &[u32],
        deg_f_prefix: Option<&[u32]>,
        step: u8,
    ) -> Result<(Option<Vec<u32>>, Vec<u32>, [u8; 32]), String> {
        let round = self.round;
        let prefix_len = deg_f_prefix.map_or(0, <[u32]>::len);
        let mut row = Zeroizing::new(Vec::with_capacity(
            prefix_len + if self.my_pos < self.basis_len { values.len() } else { 0 },
        ));
        if let Some(pref) = deg_f_prefix {
            row.extend_from_slice(pref);
        }
        if self.my_pos < self.basis_len {
            let lambda = self.lam_2f_at_0[self.my_pos];
            let h_start = row.len();
            row.extend(values.iter().map(|&x| mul_fast_mp12(lambda, x)));
            for &peer in &self.signers[..self.basis_len] {
                if peer == self.my_id {
                    continue;
                }
                let masks = Zeroizing::new(derive_prg_scalars(
                    self.seed_for(peer)?,
                    b"FOLD-PRZS",
                    self.epoch,
                    self.session_id,
                    self.slot_id,
                    round,
                    peer.min(self.my_id),
                    peer.max(self.my_id),
                    values.len(),
                ));
                for (x, &m) in row[h_start..].iter_mut().zip(masks.iter()) {
                    *x = if self.my_id < peer {
                        add_mp12(*x, m)
                    } else {
                        sub_mp12(*x, m)
                    };
                }
            }
        }
        let (coin, rows) = self.coin_with_payload(&[b'F', step], pack_u32_vec(&row))?;
        if !rows.iter().map(|r| r.0).eq(self.signers.iter().copied()) {
            return Err("invalid fold roster".into());
        }
        let mut opened_pref = (prefix_len > 0).then(|| vec![0u32; prefix_len]);
        let mut pref_basis: Vec<Vec<u32>> = Vec::with_capacity(if prefix_len > 0 { self.f + 1 } else { 0 });
        let mut result = vec![0; values.len()];
        for (i, (_, raw)) in rows.into_iter().enumerate() {
            let h_len = if i < self.basis_len { values.len() } else { 0 };
            let unpacked = unpack_u32_vec(&raw, prefix_len + h_len)?;
            if let Some(ref mut out_p) = opened_pref {
                let p_row = &unpacked[..prefix_len];
                if i <= self.f {
                    let weight = self.lam_f_at_0[i];
                    for (dst, &x) in out_p.iter_mut().zip(p_row) {
                        *dst = add_mp12(*dst, mul_fast_mp12(weight, x));
                    }
                    pref_basis.push(p_row.to_vec());
                } else {
                    for (idx, &actual) in p_row.iter().enumerate() {
                        let expected = pref_basis
                            .iter()
                            .zip(&self.lam_f_to_peers[i])
                            .fold(0, |acc, (r, &w)| add_mp12(acc, mul_fast_mp12(w, r[idx])));
                        if actual != expected {
                            return Err(format!("MP12_MPC_DEGREE_F_RS_CHECK_FAILED: index={idx}"));
                        }
                    }
                }
            }
            for (dst, &src) in result.iter_mut().zip(&unpacked[prefix_len..]) {
                *dst = add_mp12(*dst, src);
            }
        }
        Ok((opened_pref, result, coin))
    }

    /// Seven-lane fan-in-1024 NTT active-secure Polynomial Inner-Product Verification over ALL triples
    /// in `mul_tape` (`R2-VK-01`, `V08`), fusing Fold 0's degree-`f` opening to save an extra round.
    pub fn verify_mul_tape_active(&mut self) -> Result<(), String> {
        let tape_x = core::mem::take(&mut self.mul_tape_x);
        let tape_y = core::mem::take(&mut self.mul_tape_y);
        let tape_z = core::mem::take(&mut self.mul_tape_z);
        let n = tape_x.len();
        if n == 0 {
            return Ok(());
        }

        let blind_n = MP12_ACTIVE_CHECK_LANES * FOLD_FAN_IN;
        let (bx, by, bz, deg_masks) = match self.blind.take() {
            Some(blind) => blind,
            None => self.blinding_triples()?,
        };

        let coin_seed = self.sample_public_coin(b"MP12-ACTIVE-IP-CHECK")?;
        let mut ch_rng = ChaCha20Rng::from_seed(coin_seed);

        let mut deg_checks = Vec::with_capacity(2 * MP12_ACTIVE_CHECK_LANES);
        for lane in 0..MP12_ACTIVE_CHECK_LANES {
            let mut acc = deg_masks[lane];
            for i in 0..blind_n {
                let c1 = ch_rng.random_range(1..Q_MP12);
                let c2 = ch_rng.random_range(1..Q_MP12);
                let c3 = ch_rng.random_range(1..Q_MP12);
                acc = add_mp12(acc, mul_fast_mp12(c1, bx[i]));
                acc = add_mp12(acc, mul_fast_mp12(c2, by[i]));
                acc = add_mp12(acc, mul_fast_mp12(c3, bz[i]));
            }
            for i in 0..n {
                let c1 = ch_rng.random_range(1..Q_MP12);
                let c2 = ch_rng.random_range(1..Q_MP12);
                let c3 = ch_rng.random_range(1..Q_MP12);
                acc = add_mp12(acc, mul_fast_mp12(c1, tape_x[i]));
                acc = add_mp12(acc, mul_fast_mp12(c2, tape_y[i]));
                acc = add_mp12(acc, mul_fast_mp12(c3, tape_z[i]));
            }
            deg_checks.push(acc);
        }

        let total_len = FOLD_FAN_IN + n;
        let mut a_lanes = Zeroizing::new(Vec::with_capacity(MP12_ACTIVE_CHECK_LANES));
        let mut b_lanes = Zeroizing::new(Vec::with_capacity(MP12_ACTIVE_CHECK_LANES));
        let mut t_lanes = vec![0u32; MP12_ACTIVE_CHECK_LANES];

        for lane in 0..MP12_ACTIVE_CHECK_LANES {
            let mut a = Vec::with_capacity(total_len);
            let mut b = Vec::with_capacity(FOLD_FAN_IN);
            let mut t_acc = 0u32;
            let b_off = lane * FOLD_FAN_IN;
            for u in 0..FOLD_FAN_IN {
                a.push(bx[b_off + u]);
                b.push(by[b_off + u]);
                t_acc = add_mp12(t_acc, bz[b_off + u]);
            }
            for i in 0..n {
                let rho = ch_rng.random_range(1..Q_MP12);
                a.push(mul_fast_mp12(rho, tape_x[i]));
                t_acc = add_mp12(t_acc, mul_fast_mp12(rho, tape_z[i]));
            }
            a_lanes.push(a);
            b_lanes.push(b);
            t_lanes[lane] = t_acc;
        }
        drop(tape_x);
        let mut shared_y = tape_y;
        drop(tape_z);

        let ntt = FoldNttTables::get();
        deg_checks.extend_from_slice(&t_lanes);
        let mut pending_deg_prefix = Some(deg_checks);
        let mut pub_targets = vec![0u32; MP12_ACTIVE_CHECK_LANES];

        let mut fold_step = 0u8;
        let mut fa_buf = Zeroizing::new(vec![0u32; FOLD_FAN_IN]);
        let mut gb_buf = Zeroizing::new(vec![0u32; FOLD_FAN_IN]);
        let mut fa_coset = Zeroizing::new(vec![0u32; FOLD_FAN_IN - 1]);
        let mut shared_gb_coset = Zeroizing::new(vec![0u32; FOLD_FAN_IN - 1]);

        while a_lanes[0].len() > 1 {
            let cur_len = a_lanes[0].len();
            let blocks = cur_len.div_ceil(FOLD_FAN_IN);
            let mut h_2f_local = vec![0u32; MP12_ACTIVE_CHECK_LANES * FOLD_EVALS];
            for blk in 0..blocks {
                let base = blk * FOLD_FAN_IN;
                let shared = fold_step == 0 && blk != 0;
                for lane in 0..MP12_ACTIVE_CHECK_LANES {
                    let a = &a_lanes[lane];
                    let b = &b_lanes[lane];
                    let h_slice = &mut h_2f_local[lane * FOLD_EVALS..(lane + 1) * FOLD_EVALS];
                    let valid_u = (cur_len - base).min(FOLD_FAN_IN);
                    fa_buf[..valid_u].copy_from_slice(&a[base..base + valid_u]);
                    fa_buf[valid_u..].fill(0);
                    if !shared || lane == 0 {
                        if shared {
                            let y_base = base - FOLD_FAN_IN;
                            gb_buf[..valid_u].copy_from_slice(&shared_y[y_base..y_base + valid_u]);
                        } else {
                            gb_buf[..valid_u].copy_from_slice(&b[base..base + valid_u]);
                        }
                        gb_buf[valid_u..].fill(0);
                        ntt.coset_eval_1023(
                            gb_buf.as_slice().try_into().unwrap(),
                            shared_gb_coset.as_mut_slice().try_into().unwrap(),
                        );
                    }
                    for u in 0..valid_u {
                        let y_val = if shared {
                            shared_y[base - FOLD_FAN_IN + u]
                        } else {
                            b[base + u]
                        };
                        h_slice[u] = add_mp12(h_slice[u], mul_fast_mp12(fa_buf[u], y_val));
                    }
                    ntt.coset_eval_1023(
                        fa_buf.as_slice().try_into().unwrap(),
                        fa_coset.as_mut_slice().try_into().unwrap(),
                    );
                    for e_idx in 0..(FOLD_FAN_IN - 1) {
                        let pt = FOLD_FAN_IN + e_idx;
                        h_slice[pt] = add_mp12(
                            h_slice[pt],
                            mul_fast_mp12(fa_coset[e_idx], shared_gb_coset[e_idx]),
                        );
                    }
                }
            }

            let pref_ref = pending_deg_prefix.take();
            let (opened_pref, h_opened, f_coin) =
                self.open_blinded_products(&h_2f_local, pref_ref.as_deref(), fold_step)?;
            if let Some(mut opened_dt) = opened_pref {
                pub_targets = opened_dt.split_off(MP12_ACTIVE_CHECK_LANES);
            }

            for lane in 0..MP12_ACTIVE_CHECK_LANES {
                let h_slice = &h_opened[lane * FOLD_EVALS..(lane + 1) * FOLD_EVALS];
                let mut sum_u = 0u32;
                for u in 0..FOLD_FAN_IN {
                    sum_u = add_mp12(sum_u, h_slice[u]);
                }
                if sum_u != pub_targets[lane] {
                    return Err(format!(
                        "MP12_ACTIVE_IP_SUM_CHECK_FAILED: step={fold_step} lane={lane}"
                    ));
                }
            }

            let mut f_rng = ChaCha20Rng::from_seed(f_coin);
            for lane in 0..MP12_ACTIVE_CHECK_LANES {
                let r_fold = loop {
                    let cand = f_rng.random_range(2..Q_MP12);
                    if pow_mod_mp12(cand, (2 * FOLD_FAN_IN) as u64) != 1 {
                        break cand;
                    }
                };
                let (weights, extended_weights) = ntt.weights_at(r_fold);
                let h_slice = &h_opened[lane * FOLD_EVALS..(lane + 1) * FOLD_EVALS];
                let mut new_t = 0u32;
                for u in 0..FOLD_EVALS {
                    new_t = add_mp12(new_t, mul_fast_mp12(extended_weights[u], h_slice[u]));
                }
                pub_targets[lane] = new_t;

                let a = &a_lanes[lane];
                let b = &b_lanes[lane];
                let mut next_a = Vec::with_capacity(blocks);
                let mut next_b = Vec::with_capacity(blocks);
                for blk in 0..blocks {
                    let base = blk * FOLD_FAN_IN;
                    let valid_u = (cur_len - base).min(FOLD_FAN_IN);
                    let mut fa = 0u32;
                    let mut gb = 0u32;
                    for u in 0..valid_u {
                        fa = add_mp12(fa, mul_fast_mp12(weights[u], a[base + u]));
                        let y = if fold_step == 0 && base != 0 {
                            shared_y[base + u - FOLD_FAN_IN]
                        } else {
                            b[base + u]
                        };
                        gb = add_mp12(gb, mul_fast_mp12(weights[u], y));
                    }
                    next_a.push(fa);
                    next_b.push(gb);
                }
                a_lanes[lane].zeroize();
                b_lanes[lane].zeroize();
                a_lanes[lane] = next_a;
                b_lanes[lane] = next_b;
            }
            if fold_step == 0 {
                drop(core::mem::take(&mut shared_y));
            }
            fold_step = fold_step.checked_add(1).ok_or("VETKD_MPC_FOLD_OVERFLOW")?;
        }

        let mut final_ab = Vec::with_capacity(2 * MP12_ACTIVE_CHECK_LANES);
        for lane in 0..MP12_ACTIVE_CHECK_LANES {
            final_ab.push(a_lanes[lane][0]);
            final_ab.push(b_lanes[lane][0]);
        }
        let opened_ab = self.open_degree_f(&final_ab)?;
        for lane in 0..MP12_ACTIVE_CHECK_LANES {
            let a0 = opened_ab[2 * lane];
            let b0 = opened_ab[2 * lane + 1];
            if mul_fast_mp12(a0, b0) != pub_targets[lane] {
                return Err(format!("MP12_ACTIVE_IP_FINAL_PRODUCT_FAILED: lane={lane}"));
            }
        }
        Ok(())
    }

    /// Evaluate independent public-vs-secret comparisons in lockstep. Each
    /// level consumes one batch, even for trees with different widths.
    /// Each result is either [public < secret] or [public == secret].
    fn comparisons(
        &mut self,
        bits: &[u32],
        n: usize,
        queries: &[(&[u32], usize, bool)],
    ) -> Result<Vec<Zeroizing<Vec<u32>>>, String> {
        type Row = Zeroizing<Vec<u32>>;
        let mut forest = Vec::with_capacity(queries.len());
        for &(public, width, equality) in queries {
            if public.len() != n || width == 0 || width > 30 || bits.len() < n * width {
                return Err("invalid comparison dimensions".into());
            }
            let mut tree = Vec::with_capacity(width);
            for (k, row) in bits.chunks_exact(n).take(width).enumerate() {
                let mut lt = Row::new(Vec::with_capacity(n));
                let mut eq = Row::new(Vec::with_capacity(n));
                for (&b, &a) in row.iter().zip(public) {
                    if (a >> k) & 1 == 0 {
                        if !equality {
                            lt.push(b);
                        }
                        eq.push(sub_mp12(1, b));
                    } else {
                        if !equality {
                            lt.push(0);
                        }
                        eq.push(b);
                    }
                }
                tree.push((lt, eq));
            }
            forest.push((tree, equality));
        }
        while forest.iter().any(|(tree, _)| tree.len() > 1) {
            let mut x = Row::new(Vec::new());
            let mut y = Row::new(Vec::new());
            for (tree, eq_only) in &forest {
                for pair in tree.chunks_exact(2) {
                    if !eq_only {
                        x.extend_from_slice(&pair[1].1);
                        y.extend_from_slice(&pair[0].0);
                    }
                    if *eq_only || tree.len() > 2 {
                        x.extend_from_slice(&pair[1].1);
                        y.extend_from_slice(&pair[0].1);
                    }
                }
            }
            let products = self.mul_batch(&x, &y, true)?;
            let mut rows = products.chunks_exact(n);
            for (tree, eq_only) in &mut forest {
                if tree.len() == 1 {
                    continue;
                }
                let keep_eq = *eq_only || tree.len() > 2;
                let mut next = Vec::with_capacity(tree.len().div_ceil(2));
                for pair in tree.chunks_exact(2) {
                    let mut lt = Row::default();
                    if !*eq_only {
                        lt.extend(
                            pair[1]
                                .0
                                .iter()
                                .zip(rows.next().unwrap())
                                .map(|(&a, &b)| add_mp12(a, b)),
                        );
                    }
                    let eq = if keep_eq {
                        Row::new(rows.next().unwrap().to_vec())
                    } else {
                        Row::default()
                    };
                    next.push((lt, eq));
                }
                if tree.len() % 2 == 1 {
                    next.push(tree.pop().unwrap());
                }
                *tree = next;
            }
            debug_assert!(rows.next().is_none());
        }
        Ok(forest
            .into_iter()
            .map(|(mut tree, eq_only)| {
                let (lt, eq) = tree.pop().unwrap();
                if eq_only {
                    eq
                } else {
                    lt
                }
            })
            .collect())
    }

    /// For Q = 2^30 - 2^18 + 1, the only invalid words are those with
    /// twelve leading ones and a nonzero low part. Compute both products
    /// in parallel, including the exceptional valid word Q-1.
    fn invalid_masks(&mut self, bits: &[u32], n: usize) -> Result<Zeroizing<Vec<u32>>, String> {
        let high = vec![4095; n];
        let reordered = Zeroizing::new([&bits[18 * n..], &bits[..18 * n]].concat());
        let mut result =
            self.comparisons(&reordered, n, &[(&high, 12, true), (&high, 30, true)])?;
        let exact = result.pop().unwrap();
        let mut invalid = result.pop().unwrap();
        for (x, &y) in invalid.iter_mut().zip(exact.iter()) {
            *x = sub_mp12(*x, y);
        }
        Ok(invalid)
    }

    /// Evaluate all digit-boundary borrows for both c and c+Q. The sole
    /// secret selection bit is [c < m]. No bitwise subtractor or sequential
    /// carry chain is needed: digit = a - m - borrow_in + 64 * borrow_out.
    fn masked_digits(&mut self, c: &[u32], bits: &[u32]) -> Result<Zeroizing<Vec<u32>>, String> {
        let n = c.len();
        let plus: Vec<_> = c.iter().map(|&x| x + Q_MP12).collect();
        let mut queries = Vec::new();
        for public in [c, plus.as_slice()] {
            for width in [6, 12, 18, 24] {
                queries.push((public, width, false));
            }
        }
        queries.push((c, 30, false));
        let borrows = if let Some(tables) = self.tables.take() {
            let flags = self.digit_borrows(c, &tables)?;
            self.tables = Some(tables);
            flags
        } else {
            self.comparisons(bits, n, &queries)?
        };
        let mut digits = Zeroizing::new(Vec::with_capacity(5 * n));
        let mut correction = Zeroizing::new(Vec::with_capacity(5 * n));
        for d in 0..5 {
            for i in 0..n {
                let mut m = 0;
                for k in 0..6 {
                    m = add_mp12(m, mul_fast_mp12(1 << k, bits[(d * 6 + k) * n + i]));
                }
                let branch = |a: u32, base: usize| {
                    let before = if d == 0 { 0 } else { borrows[base + d - 1][i] };
                    let after = if d == 4 {
                        a >> 30
                    } else {
                        borrows[base + d][i]
                    };
                    sub_mp12(
                        add_mp12((a >> (6 * d)) & 63, mul_fast_mp12(64, after)),
                        add_mp12(m, before),
                    )
                };
                let lo = branch(c[i], 0);
                digits.push(lo);
                correction.push(sub_mp12(branch(plus[i], 4), lo));
            }
        }
        let wrap = Zeroizing::new(borrows[8].repeat(5));
        let selected = self.mul_batch(&wrap, &correction, true)?;
        for (digit, &adjust) in digits.iter_mut().zip(selected.iter()) {
            *digit = add_mp12(*digit, adjust);
        }
        Ok(digits)
    }

    /// M lies in [0,2^18). If d=(M+s) mod Q wraps then d < 2^18 and
    /// s >= Q-2^18, hence bit 29 of s is set. Without wrap, d < 2^18
    /// implies s <= d. This removes the entire 30-bit wrap comparator.
    fn rounded_y(
        &mut self,
        d: &[u32],
        bits: &[u32],
        hi: &[u32],
    ) -> Result<Zeroizing<Vec<u32>>, String> {
        let n = d.len();
        let next: Vec<_> = d.iter().map(|&v| (v + 1) & 4095).collect();
        let lo = if let Some(tables) = self.tables.take() {
            self.rounding_flags(d, &tables)?
        } else {
            self.comparisons(bits, n, &[(d, 12, false), (&next, 12, true)])?
        };
        let wrap = Zeroizing::new(
            d.iter()
                .enumerate()
                .map(|(i, &v)| if v < 1 << 18 { bits[29 * n + i] } else { 0 })
                .collect::<Vec<_>>(),
        );
        // Q mod 4096 = 1. Adding that one cancels one borrow exactly
        // when s_lo == d_lo + 1 (mod 4096), including d_lo == 4095.
        let correction = self.mul_batch(&wrap, &lo[1], true)?;
        let mut y = Zeroizing::new(Vec::with_capacity(n));
        for i in 0..n {
            let a = add_mp12(d[i] >> 12, mul_fast_mp12(wrap[i], Q_HI_12));
            y.push(sub_mp12(
                add_mp12(a, correction[i]),
                add_mp12(32, add_mp12(hi[i], lo[0][i])),
            ));
        }
        Ok(y)
    }

    fn generate_masks(&mut self, extra: usize) -> Result<Masks, String> {
        let mut batch = self.generate_masks_batch(1, extra)?;
        batch
            .pop()
            .ok_or_else(|| "MP12_OBLIVIOUS_MASK_UNDERSAMPLE".into())
    }

    fn generate_masks_batch(
        &mut self,
        batch_size: usize,
        extra_per_slot: usize,
    ) -> Result<Vec<Masks>, String> {
        let mask_bits_per_slot = TOTAL_MASK_CANDS * 30;
        let rg_bits_per_slot = NUM_Y * RG_OBLIVIOUS_BITS_PER_COORD;
        let total_mask_cands = batch_size * TOTAL_MASK_CANDS;
        let total_mask_bits = batch_size * mask_bits_per_slot;
        let total_rg_bits = batch_size * rg_bits_per_slot;
        let bits = total_mask_bits + total_rg_bits + 16;
        let masks = 2 * bits
            + (11 + 29) * total_mask_cands
            + batch_size * extra_per_slot
            + (3 * FOLD_FAN_IN + 1) * MP12_ACTIVE_CHECK_LANES;
        self.preallocated_double_random = self.gen_double_random(masks)?;

        let all_bits = self.gen_oblivious_bits(total_mask_bits + total_rg_bits)?;
        let mut cand_bits = Zeroizing::new(vec![0u32; total_mask_bits]);
        for i in 0..total_mask_cands {
            for k in 0..30 {
                cand_bits[k * total_mask_cands + i] = all_bits[i * 30 + k];
            }
        }
        let rg_all_slice = &all_bits[total_mask_bits..];
        let mut rg_shares = Vec::with_capacity(batch_size);
        let neg_1087 = sub_mp12(0, 1087);
        for slot_idx in 0..batch_size {
            let rg_bits_slice =
                &rg_all_slice[slot_idx * rg_bits_per_slot..(slot_idx + 1) * rg_bits_per_slot];
            let mut rg_q12_share = Zeroizing::new(vec![0u32; NUM_Y]);
            for r in 0..VETKD_K_MP12 {
                for coeff in 0..MP12_N {
                    let mut xi = [0u32; 5];
                    for k in 0..5 {
                        let y_idx = (r * VETKD_GADGET_DIGITS + k) * MP12_N + coeff;
                        let b_off = y_idx * RG_OBLIVIOUS_BITS_PER_COORD;
                        let mut pop16 = 0u32;
                        for j in 0..16 {
                            pop16 = add_mp12(pop16, rg_bits_slice[b_off + j]);
                        }
                        let mut u6 = 0u32;
                        for j in 0..6 {
                            u6 = add_mp12(
                                u6,
                                mul_fast_mp12(rg_bits_slice[b_off + 16 + j], 1u32 << j),
                            );
                        }
                        let term = add_mp12(mul_fast_mp12(128, pop16), add_mp12(u6, u6));
                        xi[k] = add_mp12(term, neg_1087);
                    }
                    for d in 0..VETKD_GADGET_DIGITS {
                        let y_idx = (r * VETKD_GADGET_DIGITS + d) * MP12_N + coeff;
                        let mut rg_val = 0u32;
                        for k in 0..=d {
                            let l_dk = OBLIVIOUS_RG_L_Q12[d][k];
                            if l_dk > 0 {
                                rg_val = add_mp12(rg_val, mul_fast_mp12(l_dk as u32, xi[k]));
                            } else if l_dk < 0 {
                                rg_val = sub_mp12(rg_val, mul_fast_mp12((-l_dk) as u32, xi[k]));
                            }
                        }
                        rg_q12_share[y_idx] = rg_val;
                    }
                }
            }
            rg_shares.push(rg_q12_share);
        }
        drop(all_bits);

        let ge_q = self.invalid_masks(&cand_bits, total_mask_cands)?;
        let ge_q_opened = self.open_degree_f(&ge_q)?;

        let mut out = Vec::with_capacity(batch_size);
        for (slot_idx, rg_q12_share) in rg_shares.into_iter().enumerate() {
            let cand_base = slot_idx * TOTAL_MASK_CANDS;
            let mut valid_m_indices = Vec::with_capacity(NUM_W);
            for i in 0..NUM_M_CAND {
                let idx = cand_base + i;
                if ge_q_opened[idx] == 0 && valid_m_indices.len() < NUM_W {
                    valid_m_indices.push(idx);
                }
            }
            let mut valid_s_indices = Vec::with_capacity(NUM_Y);
            for i in NUM_M_CAND..TOTAL_MASK_CANDS {
                let idx = cand_base + i;
                if ge_q_opened[idx] == 0 && valid_s_indices.len() < NUM_Y {
                    valid_s_indices.push(idx);
                }
            }
            if valid_m_indices.len() < NUM_W || valid_s_indices.len() < NUM_Y {
                return Err("MP12_OBLIVIOUS_MASK_UNDERSAMPLE".into());
            }

            let mut m_bits = Zeroizing::new(vec![0u32; 30 * NUM_W]);
            let mut m_arith = Zeroizing::new(vec![0u32; NUM_W]);
            for (dst, &src) in valid_m_indices.iter().enumerate() {
                let mut val = 0u32;
                for k in 0..30 {
                    let bk = cand_bits[k * total_mask_cands + src];
                    m_bits[k * NUM_W + dst] = bk;
                    val = add_mp12(val, mul_fast_mp12(bk, 1u32 << k));
                }
                m_arith[dst] = val;
            }
            let mut s_bits = Zeroizing::new(vec![0u32; 30 * NUM_Y]);
            let mut s_arith = Zeroizing::new(vec![0u32; NUM_Y]);
            let mut s_hi = Zeroizing::new(vec![0u32; NUM_Y]);
            for (dst, &src) in valid_s_indices.iter().enumerate() {
                let mut val = 0u32;
                let mut hi = 0u32;
                for k in 0..30 {
                    let bk = cand_bits[k * total_mask_cands + src];
                    s_bits[k * NUM_Y + dst] = bk;
                    val = add_mp12(val, mul_fast_mp12(bk, 1u32 << k));
                    if k >= 12 {
                        hi = add_mp12(hi, mul_fast_mp12(bk, 1u32 << (k - 12)));
                    }
                }
                s_arith[dst] = val;
                s_hi[dst] = hi;
            }
            out.push(Masks {
                m_bits,
                s_bits,
                m_arith,
                s_arith,
                s_hi,
                rg_q12_share,
            });
        }
        drop(cand_bits);
        Ok(out)
    }

    /// Executes the full Oblivious Active-Secure `SampleG` protocol for one replica inside `self`,
    /// returning the verified `28,800`-byte `\Delta = (z - b_{slot}) mod Q_MP12` (`R2-VK-01`).
    pub fn execute_oblivious_sample_g(
        &mut self,
        slot: &Mp12ReplicaPerturbationSlot,
        u_id: &[PolyMp12; VETKD_K_MP12],
    ) -> Result<(Vec<u8>, [u8; 32]), String> {
        self.execute_prepared(slot, u_id, None)
    }

    fn execute_prepared(
        &mut self,
        slot: &Mp12ReplicaPerturbationSlot,
        u_id: &[PolyMp12; VETKD_K_MP12],
        prepared: Option<PreparedSampleG>,
    ) -> Result<(Vec<u8>, [u8; 32]), String> {
        let v_off_share_vec = Zeroizing::new(unpack_poly_vec_mp12_30(
            &slot.v_off_share_packed,
            VETKD_K_MP12,
        )?);
        let mut w_share = Zeroizing::new(Vec::with_capacity(NUM_W));
        for r in 0..VETKD_K_MP12 {
            for m in 0..MP12_N {
                w_share.push(sub_mp12(u_id[r].0[m], v_off_share_vec[r].0[m]));
            }
        }

        let Masks {
            m_bits,
            s_bits,
            m_arith,
            s_arith,
            s_hi,
            rg_q12_share,
        } = if let Some(p) = prepared {
            if p.epoch != self.epoch
                || p.node != self.my_id
                || p.degree_f != self.f
                || !self.signers.iter().all(|id| p.roster.binary_search(id).is_ok())
            {
                return Err("foreign SampleG preparation".into());
            }
            self.preallocated_double_random = p.double;
            self.blind = Some(p.blind);
            self.tables = Some(p.tables);
            p.masks
        } else {
            self.generate_masks((2 * (9 + 21 + 33 + 45) + 57 + 5) * NUM_W + (21 + 11 + 1) * NUM_Y)?
        };
        // 3. Open `c = (w + m) mod Q_MP12` (100% uniform, 0 bits of `w` leaked!), compute `wrap_w = (c < m)`
        //    and all five secret base-64 digits of c + wrap_w * Q - m.
        let mut wm_share = Zeroizing::new(vec![0u32; NUM_W]);
        for i in 0..NUM_W {
            wm_share[i] = add_mp12(w_share[i], m_arith[i]);
        }
        let c_pub = self.open_degree_f(&wm_share)?;
        let w_digits = self.masked_digits(&c_pub, &m_bits)?;
        drop(m_bits);
        drop(m_arith);

        // 4. Purely linear (0 muls!) base-64 digits `[v]` and Q12 offsets `[c_q12]`, then
        //    `[M] = [rg_q12] - [c_q12] + 2048 + 2^17` (strictly in `[0, 2^18)`):
        let mut v_share = Zeroizing::new(vec![0u32; NUM_Y]);
        let mut m_val_share = Zeroizing::new(vec![0u32; NUM_Y]);
        let offset_const = 2048u32 + (1u32 << 17);
        for r in 0..VETKD_K_MP12 {
            for coeff in 0..MP12_N {
                let w_idx = r * MP12_N + coeff;
                let vs: [u32; 5] = core::array::from_fn(|d| w_digits[d * NUM_W + w_idx]);
                let [v0, v1, v2, v3, v4] = vs;
                let pair = |lo, hi| add_mp12(lo, mul_fast_mp12(64, hi));
                let c0 = sub_mp12(mul_fast_mp12(v0, 64), v4);
                let c1 = pair(v0, v1);
                let c2 = pair(v1, v2);
                let c3 = add_mp12(pair(v2, v3), v4);
                let c4 = pair(v3, v4);
                let cs = [c0, c1, c2, c3, c4];

                for d in 0..VETKD_GADGET_DIGITS {
                    let col = r * VETKD_GADGET_DIGITS + d;
                    let y_idx = col * MP12_N + coeff;
                    v_share[y_idx] = vs[d];
                    let rg_val = rg_q12_share[y_idx];
                    m_val_share[y_idx] = add_mp12(sub_mp12(rg_val, cs[d]), offset_const);
                }
            }
        }
        drop(w_digits);

        // 5. Open `d = (M + s) mod Q_MP12` (100% uniform, 0 bits of `M` leaked!), compute exact
        //    floor `y = floor(M / 2^12) - 32`:
        let mut ms_share = Zeroizing::new(vec![0u32; NUM_Y]);
        for i in 0..NUM_Y {
            ms_share[i] = add_mp12(m_val_share[i], s_arith[i]);
        }
        let d_pub = self.open_degree_f(&ms_share)?;
        let y_share = self.rounded_y(&d_pub, &s_bits, &s_hi)?;
        drop(s_bits);
        drop(s_arith);

        // 6. Compute `[z] = [v] + B_q * [y]` and `[\Delta] = [z] - [b_slot] mod Q_MP12` (0 muls!):
        let mut delta_share = Zeroizing::new(vec![0u32; NUM_Y]);
        for r in 0..VETKD_K_MP12 {
            for coeff in 0..MP12_N {
                let ys: [u32; 5] = core::array::from_fn(|k| {
                    y_share[(r * VETKD_GADGET_DIGITS + k) * MP12_N + coeff]
                });
                for d in 0..VETKD_GADGET_DIGITS {
                    let col = r * VETKD_GADGET_DIGITS + d;
                    let idx = col * MP12_N + coeff;
                    let mut z_val = v_share[idx];
                    for k in 0..5 {
                        let b_dk = BQ_I32[d][k];
                        if b_dk > 0 {
                            z_val = add_mp12(z_val, mul_fast_mp12(b_dk as u32, ys[k]));
                        } else if b_dk < 0 {
                            z_val = sub_mp12(z_val, mul_fast_mp12((-b_dk) as u32, ys[k]));
                        }
                    }
                    delta_share[idx] = sub_mp12(z_val, slot.b_mask_polys[col][coeff]);
                }
            }
        }

        // 7. CRITICAL: Verify ALL recorded multiplications via seven-lane active check BEFORE opening `\Delta`!
        self.verify_mul_tape_active()?;

        // G * Delta should already be public. Open only the zero residual
        // against the slot's public masked offset, never z or its shares.
        let offsets = unpack_poly_vec_mp12_30(&slot.v_off_packed, 2 * VETKD_K_MP12)?;
        let mut residual = Zeroizing::new(Vec::with_capacity(NUM_W));
        for r in 0..VETKD_K_MP12 {
            for m in 0..MP12_N {
                let mut value = sub_mp12(offsets[r].0[m], u_id[r].0[m]);
                for j in 0..VETKD_GADGET_DIGITS {
                    value = add_mp12(
                        value,
                        mul_fast_mp12(
                            1 << (6 * j),
                            delta_share[(r * VETKD_GADGET_DIGITS + j) * MP12_N + m],
                        ),
                    );
                }
                residual.push(value);
            }
        }
        let z_ok = self.open_degree_f(&residual)?.into_iter().all(|v| v == 0);
        if !z_ok {
            return Err("VETKD_DELTA_Z_SYNDROME_MISMATCH".into());
        }

        // 8. Open `\Delta = (z - b_slot) mod Q_MP12` with full degree-`f` RS verification across all `t` signers!
        let delta_opened = self.open_degree_f(&delta_share)?;
        let mut delta_polys = Vec::with_capacity(VETKD_M1_MP12);
        for col in 0..VETKD_M1_MP12 {
            let mut arr = [0u32; MP12_N];
            arr.copy_from_slice(&delta_opened[col * MP12_N..(col + 1) * MP12_N]);
            delta_polys.push(PolyMp12(arr));
        }
        let packed = pack_poly_slice_mp12_30(&delta_polys);
        debug_assert_eq!(packed.len(), VETKD_DELTA_Z_PACKED_BYTES);
        let digest = compute_vetkd_delta_z_digest(&packed);
        Ok((packed, digest))
    }
}

/// Encrypts per-peer payloads into pairwise AEAD envelopes and wraps them into a [`VetKdSampleGRoundMsg`].
#[allow(clippy::too_many_arguments)]
fn seal_sample_g_round_msg(
    rep: &ReplicaVetKdShare,
    self_seed: &[u8; 32],
    session_id: u64,
    slot_id: u64,
    round: u16,
    prev_transcript_digest: [u8; 32],
    broadcast_payload: Vec<u8>,
    private_plaintexts: BTreeMap<NodeId, Vec<u8>>,
    auth_sk_bytes: Option<&ml_dsa_65::PrivateKey>,
) -> Result<VetKdSampleGRoundMsg, String> {
    let mut private_envelopes = BTreeMap::new();
    for (rid, mut pt) in private_plaintexts {
        let pair_seed = if rid == rep.node_id {
            self_seed
        } else {
            rep.prf_book
                .peer_seeds
                .get(&rid)
                .ok_or_else(|| format!("MISSING_SAMPLEG_PAIR_SEED: {} -> {rid}", rep.node_id))?
        };
        let (mut key, nonce, aad) = derive_round_aead_key(
            pair_seed,
            rep.epoch,
            session_id,
            slot_id,
            round,
            rep.node_id,
            rid,
        );
        let cipher = ChaCha20Poly1305::new((&key).into());
        let tag = cipher
            .encrypt_inout_detached((&nonce).into(), &aad, pt.as_mut_slice().into())
            .map_err(|_| "SAMPLEG_ROUND_AEAD_ENCRYPT_FAILED".to_string())?;
        key.zeroize();
        private_envelopes.insert(
            rid,
            SampleGEnvelope {
                dealer_id: rep.node_id,
                receiver_id: rid,
                ciphertext_digest: ByteArray::new(Sha3_256::digest(&pt).into()),
                ciphertext: ByteBuf::from(pt),
                aead_tag: ByteArray::new(tag.into()),
            },
        );
    }
    let mut msg = VetKdSampleGRoundMsg {
        sender_id: rep.node_id,
        round,
        epoch: rep.epoch,
        session_id,
        slot_id,
        prev_transcript_digest: ByteArray::new(prev_transcript_digest),
        broadcast_payload: ByteBuf::from(broadcast_payload),
        private_envelopes,
        auth_sig: ByteBuf::new(),
    };
    if let Some(sk) = auth_sk_bytes {
        msg.sign_in_place(sk)?;
    }
    Ok(msg)
}

/// Verifies transcript consistency, optional ML-DSA-65 signatures (`V03`), and decrypts all private
/// envelopes addressed to `rep.node_id` from a completed round's incoming messages.
#[allow(clippy::too_many_arguments)]
fn open_sample_g_round_msgs(
    rep: &ReplicaVetKdShare,
    self_seed: &[u8; 32],
    sorted_signers: &[NodeId],
    session_id: u64,
    slot_id: u64,
    round: u16,
    prev_transcript_digest: &[u8; 32],
    incoming: &[VetKdSampleGRoundMsg],
    peer_auth_pks: Option<&BTreeMap<NodeId, ml_dsa_65::PublicKey>>,
) -> Result<(Vec<(NodeId, Vec<u8>)>, BTreeMap<NodeId, Vec<u8>>, [u8; 32]), String> {
    let mut by_sender: BTreeMap<NodeId, &VetKdSampleGRoundMsg> = BTreeMap::new();
    for msg in incoming {
        if msg.epoch != rep.epoch
            || msg.session_id != session_id
            || msg.slot_id != slot_id
            || msg.round != round
        {
            return Err("SAMPLEG_ROUND_METADATA_MISMATCH".into());
        }
        if by_sender.insert(msg.sender_id, msg).is_some() {
            return Err("SAMPLEG_DUPLICATE_SENDER_IN_ROUND".into());
        }
    }
    if let Some(pks) = peer_auth_pks {
        for &sid in sorted_signers {
            let msg = by_sender
                .get(&sid)
                .ok_or_else(|| format!("SAMPLEG_MISSING_SENDER_MSG: {sid}"))?;
            let pk = pks
                .get(&sid)
                .ok_or_else(|| format!("SAMPLEG_MISSING_PEER_AUTH_PK: {sid}"))?;
            msg.verify_sig(pk)?;
        }
    }
    let next_tr =
        chain_sample_g_round_transcript(prev_transcript_digest, round, sorted_signers, &by_sender)?;

    let mut bcasts = Vec::with_capacity(sorted_signers.len());
    let mut privs = BTreeMap::new();
    for &sid in sorted_signers {
        let msg = by_sender[&sid];
        bcasts.push((sid, msg.broadcast_payload.to_vec()));
        if let Some(env) = msg.private_envelopes.get(&rep.node_id) {
            if env.dealer_id != sid || env.receiver_id != rep.node_id {
                return Err("SAMPLEG_ENVELOPE_ENDPOINT_MISMATCH".into());
            }
            if Sha3_256::digest(&env.ciphertext).as_slice() != env.ciphertext_digest.as_slice() {
                return Err("SAMPLEG_ROUND_AEAD_AUTH_FAILED: ciphertext commitment".into());
            }
            let pair_seed = if sid == rep.node_id {
                self_seed
            } else {
                rep.prf_book
                    .peer_seeds
                    .get(&sid)
                    .ok_or_else(|| format!("MISSING_SAMPLEG_PAIR_SEED: {} <- {sid}", rep.node_id))?
            };
            let (mut key, nonce, aad) = derive_round_aead_key(
                pair_seed,
                rep.epoch,
                session_id,
                slot_id,
                round,
                sid,
                rep.node_id,
            );
            let mut pt = env.ciphertext.to_vec();
            let cipher = ChaCha20Poly1305::new((&key).into());
            let res = cipher.decrypt_inout_detached(
                (&nonce).into(),
                &aad,
                pt.as_mut_slice().into(),
                (&*env.aead_tag).into(),
            );
            key.zeroize();
            if res.is_err() {
                pt.zeroize();
                return Err(format!(
                    "SAMPLEG_ROUND_AEAD_AUTH_FAILED: from={sid} round={round}"
                ));
            }
            privs.insert(sid, pt);
        }
    }
    Ok((bcasts, privs, next_tr))
}

/// Runs Oblivious Active-Secure `SampleG` across all `t = mpk.threshold` replicas in-memory (`R2-VK-01`, `R2-VK-04`).
pub fn run_quorum_oblivious_sample_g<R: Rng>(
    reps: &BTreeMap<NodeId, ReplicaVetKdShare>,
    signer_set: &[NodeId],
    session_id: u64,
    slot_id: u64,
    enforced_scope: &str,
    enforced_identity: &str,
    rng: &mut R,
) -> Result<(Vec<u8>, [u8; 32]), String> {
    run_quorum_from_round(
        reps,
        signer_set,
        session_id,
        slot_id,
        enforced_scope,
        enforced_identity,
        rng,
        0,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_quorum_from_round<R: Rng>(
    reps: &BTreeMap<NodeId, ReplicaVetKdShare>,
    signer_set: &[NodeId],
    session_id: u64,
    slot_id: u64,
    enforced_scope: &str,
    enforced_identity: &str,
    rng: &mut R,
    first_round: u16,
) -> Result<(Vec<u8>, [u8; 32]), String> {
    if enforced_scope.is_empty() || enforced_identity.is_empty() {
        return Err("EMPTY_VETKD_SCOPE_OR_IDENTITY".into());
    }
    if slot_id == VETKD_RESHARE_SELFTEST_SLOT_ID {
        return Err("VETKD_RESERVED_SELFTEST_SLOT_FORBIDDEN".into());
    }
    let sorted_s = canonicalize_sample_g_signers(signer_set)?;
    let first = reps
        .get(&sorted_s[0])
        .ok_or_else(|| format!("UNKNOWN_VETKD_REPLICA: {}", sorted_s[0]))?;
    // `R2-VK-04`: Enforce exact `|S| == mpk.threshold`!
    if sorted_s.len() != first.mpk.threshold {
        return Err(format!(
            "VETKD_SIGNER_SET_THRESHOLD_MISMATCH: got {}, expected threshold {}",
            sorted_s.len(),
            first.mpk.threshold
        ));
    }
    let epoch = first.epoch;
    let mpk_digest = *first.mpk.mpk_digest;
    for &id in &sorted_s {
        reps.get(&id)
            .ok_or_else(|| format!("UNKNOWN_VETKD_REPLICA: {id}"))?
            .ensure_slot_unconsumed_for_session(slot_id, session_id)?;
    }
    let u_id = hash_identity_to_syndrome_mp12(&mpk_digest, enforced_scope, enforced_identity);
    let f = (sorted_s.len() - 1) / 2;

    // Initial domain-separated transcript anchor binding `(mpk, epoch, session, slot, S, scope, identity)`:
    let mut init_h = Sha3_256::new();
    init_h.update(b"QTN-VETKD-OBL-SAMPLEG-INIT-V5|");
    init_h.update(mpk_digest);
    init_h.update(epoch.to_be_bytes());
    init_h.update(session_id.to_be_bytes());
    init_h.update(slot_id.to_be_bytes());
    init_h.update((sorted_s.len() as u32).to_be_bytes());
    for &id in &sorted_s {
        init_h.update(id.to_be_bytes());
    }
    init_h.update((enforced_scope.len() as u32).to_be_bytes());
    init_h.update(enforced_scope.as_bytes());
    init_h.update((enforced_identity.len() as u32).to_be_bytes());
    init_h.update(enforced_identity.as_bytes());
    let init_tr: [u8; 32] = init_h.finalize().into();

    // Pre-seed per-party deterministic RNGs from caller `rng`:
    let mut party_rngs: BTreeMap<NodeId, ChaCha20Rng> = BTreeMap::new();
    for &id in &sorted_s {
        let mut s = [0u8; 32];
        rng.fill(&mut s);
        party_rngs.insert(id, ChaCha20Rng::from_seed(s));
        s.zeroize();
    }

    // Channel-based local mesh across the `t` signers with per-round inbox buffering (preventing
    // out-of-order round `k+1` messages from racing ahead of round `k` under OS preemption) and
    // shared abort flag (preventing any thread from blocking forever if a peer exits early).
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc};
    use std::time::Duration;
    let mut txs: BTreeMap<NodeId, mpsc::Sender<VetKdSampleGRoundMsg>> = BTreeMap::new();
    let mut rxs: BTreeMap<NodeId, mpsc::Receiver<VetKdSampleGRoundMsg>> = BTreeMap::new();
    for &id in &sorted_s {
        let (tx, rx) = mpsc::channel();
        txs.insert(id, tx);
        rxs.insert(id, rx);
    }
    let aborted = Arc::new(AtomicBool::new(false));

    let results: Vec<Result<(Vec<u8>, [u8; 32]), String>> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(sorted_s.len());
        for &id in &sorted_s {
            let rep = reps.get(&id).expect("checked signer present");
            let slot_res = rep.load_slot_clone_pub(slot_id);
            let rx = rxs.remove(&id).unwrap();
            let txs_c = txs.clone();
            let sorted_c = sorted_s.clone();
            let prng = party_rngs.remove(&id).unwrap();
            let aborted_c = Arc::clone(&aborted);
            let mut self_seed = [0u8; 32];
            let mut prng_copy = prng;
            prng_copy.fill(&mut self_seed);
            handles.push(s.spawn(move || -> Result<(Vec<u8>, [u8; 32]), String> {
                let run_party = || -> Result<(Vec<u8>, [u8; 32]), String> {
                    let slot = slot_res?;
                    let mut cur_tr = init_tr;
                    let mut inbox_by_round: BTreeMap<u16, Vec<VetKdSampleGRoundMsg>> =
                        BTreeMap::new();
                    let mut ctx = Mp12ActiveMpcContext::new(
                        id,
                        epoch,
                        session_id,
                        slot_id,
                        sorted_c.clone(),
                        f,
                        rep.prf_book.peer_seeds.clone(),
                        prng_copy,
                        |round, bcast, privs| {
                            let msg = seal_sample_g_round_msg(
                                rep, &self_seed, session_id, slot_id, round, cur_tr, bcast, privs,
                                None,
                            )?;
                            for &tid in &sorted_c {
                                txs_c[&tid]
                                    .send(msg.for_recipient(tid))
                                    .map_err(|_| "SAMPLEG_LOCAL_CHANNEL_CLOSED".to_string())?;
                            }
                            loop {
                                if inbox_by_round
                                    .get(&round)
                                    .is_some_and(|v| v.len() >= sorted_c.len())
                                {
                                    break;
                                }
                                if aborted_c.load(Ordering::Acquire) {
                                    return Err("SAMPLEG_PEER_ABORTED".to_string());
                                }
                                match rx.recv_timeout(Duration::from_millis(50)) {
                                    Ok(m) => {
                                        inbox_by_round.entry(m.round).or_default().push(m);
                                    }
                                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                                        return Err("SAMPLEG_LOCAL_CHANNEL_RECV_CLOSED".to_string());
                                    }
                                }
                            }
                            let incoming = inbox_by_round.remove(&round).unwrap_or_default();
                            let (b_out, p_out, next_tr) = open_sample_g_round_msgs(
                                rep, &self_seed, &sorted_c, session_id, slot_id, round, &cur_tr,
                                &incoming, None,
                            )?;
                            cur_tr = next_tr;
                            Ok((b_out, p_out, next_tr))
                        },
                    )?;
                    ctx.self_seed = self_seed;
                    ctx.last_transcript = init_tr;
                    ctx.round = first_round;
                    ctx.execute_oblivious_sample_g(&slot, &u_id)
                };
                let res = run_party();
                if res.is_err() {
                    aborted_c.store(true, Ordering::Release);
                }
                res
            }));
        }
        drop(txs);
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .map_err(|_| "SAMPLEG_THREAD_PANICKED".to_string())?
            })
            .collect()
    });

    let mut agreed: Option<(Vec<u8>, [u8; 32])> = None;
    for res in results {
        let pair = res?;
        if let Some(ref prev) = agreed {
            if prev.1 != pair.1 || prev.0 != pair.0 {
                return Err("VETKD_OBLIVIOUS_SAMPLEG_DELTA_DISAGREEMENT".into());
            }
        } else {
            agreed = Some(pair);
        }
    }
    agreed.ok_or_else(|| "EMPTY_SAMPLEG_QUORUM_RESULT".into())
}

/// Interactive step-by-step handle wrapping [`Mp12ActiveMpcContext::execute_oblivious_sample_g`] so
/// `p2p_node` and `worker_rpc` can drive the exact same active-secure oblivious `SampleG` protocol
/// over either a mutually authenticated Mesh or signed request/response rounds.
pub struct InteractiveObliviousSampleG {
    pub node_id: NodeId,
    pub epoch: u64,
    pub session_id: u64,
    pub slot_id: u64,
    pub signer_set: Vec<NodeId>,
    pub enforced_scope: String,
    pub enforced_identity: String,
    in_tx: Option<std::sync::mpsc::SyncSender<Vec<VetKdSampleGRoundMsg>>>,
    out_rx: std::sync::mpsc::Receiver<Result<ObliviousSampleGStepOut, String>>,
    worker_thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for InteractiveObliviousSampleG {
    fn drop(&mut self) {
        self.in_tx.take();
        if let Some(h) = self.worker_thread.take() {
            let _ = h.join();
        }
    }
}

impl InteractiveObliviousSampleG {
    /// Starts an interactive Oblivious Active-Secure `SampleG` session for one replica, returning
    /// `(session_handle, round_0_msg)`.
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        rep: &ReplicaVetKdShare,
        signer_set: &[NodeId],
        session_id: u64,
        slot_id: u64,
        enforced_scope: &str,
        enforced_identity: &str,
        auth_sk_bytes: Option<[u8; ml_dsa_65::SK_LEN]>,
        peer_auth_pks: Option<BTreeMap<NodeId, [u8; PK_BYTES]>>,
    ) -> Result<(Self, VetKdSampleGRoundMsg), String> {
        Self::start_prepared(
            rep,
            signer_set,
            session_id,
            slot_id,
            enforced_scope,
            enforced_identity,
            auth_sk_bytes,
            peer_auth_pks,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_prepared(
        rep: &ReplicaVetKdShare,
        signer_set: &[NodeId],
        session_id: u64,
        slot_id: u64,
        enforced_scope: &str,
        enforced_identity: &str,
        auth_sk_bytes: Option<[u8; ml_dsa_65::SK_LEN]>,
        peer_auth_pks: Option<BTreeMap<NodeId, [u8; PK_BYTES]>>,
        prepared: Option<PreparedSampleG>,
    ) -> Result<(Self, VetKdSampleGRoundMsg), String> {
        if enforced_scope.is_empty() || enforced_identity.is_empty() {
            return Err("EMPTY_VETKD_SCOPE_OR_IDENTITY".into());
        }
        if slot_id == VETKD_RESHARE_SELFTEST_SLOT_ID {
            return Err("VETKD_RESERVED_SELFTEST_SLOT_FORBIDDEN".into());
        }
        let sorted_s = canonicalize_sample_g_signers(signer_set)?;
        if sorted_s.len() != rep.mpk.threshold {
            return Err(format!(
                "VETKD_SIGNER_SET_THRESHOLD_MISMATCH: got {}, expected threshold {}",
                sorted_s.len(),
                rep.mpk.threshold
            ));
        }
        if !sorted_s.contains(&rep.node_id) {
            return Err(format!(
                "REPLICA_NOT_IN_SIGNER_SET: node_id={}",
                rep.node_id
            ));
        }
        rep.ensure_slot_unconsumed_for_session(slot_id, session_id)?;
        let slot = rep.load_slot_clone_pub(slot_id)?;
        let epoch = rep.epoch;
        let node_id = rep.node_id;
        let mpk_digest = *rep.mpk.mpk_digest;
        let u_id = hash_identity_to_syndrome_mp12(&mpk_digest, enforced_scope, enforced_identity);
        let f = (sorted_s.len() - 1) / 2;

        let mut init_h = Sha3_256::new();
        init_h.update(b"QTN-VETKD-OBL-SAMPLEG-INIT-V5|");
        init_h.update(mpk_digest);
        init_h.update(epoch.to_be_bytes());
        init_h.update(session_id.to_be_bytes());
        init_h.update(slot_id.to_be_bytes());
        init_h.update((sorted_s.len() as u32).to_be_bytes());
        for &id in &sorted_s {
            init_h.update(id.to_be_bytes());
        }
        init_h.update((enforced_scope.len() as u32).to_be_bytes());
        init_h.update(enforced_scope.as_bytes());
        init_h.update((enforced_identity.len() as u32).to_be_bytes());
        init_h.update(enforced_identity.as_bytes());
        if let Some(prep) = &prepared {
            init_h.update(prep.digest());
        }
        let init_tr: [u8; 32] = init_h.finalize().into();

        let (in_tx, in_rx) = std::sync::mpsc::sync_channel::<Vec<VetKdSampleGRoundMsg>>(1);
        let (out_tx, out_rx) =
            std::sync::mpsc::sync_channel::<Result<ObliviousSampleGStepOut, String>>(1);

        if auth_sk_bytes.is_some() != peer_auth_pks.is_some() {
            return Err("incomplete SampleG authentication".into());
        }
        let sk = auth_sk_bytes
            .map(|raw| {
                let bytes = Zeroizing::new(raw);
                ml_dsa_65::PrivateKey::try_from_bytes(*bytes)
                    .map_err(|_| "invalid SampleG signing key")
            })
            .transpose()?;
        let peer_auth_pks = peer_auth_pks
            .map(|pks| {
                sorted_s
                    .iter()
                    .map(|id| {
                        let raw = pks.get(id).ok_or("missing SampleG verification key")?;
                        let pk = ml_dsa_65::PublicKey::try_from_bytes(*raw)
                            .map_err(|_| "invalid SampleG verification key")?;
                        Ok::<_, String>((*id, pk))
                    })
                    .collect::<Result<BTreeMap<_, _>, _>>()
            })
            .transpose()?;
        let rep_clone = rep.clone_lightweight_for_sample_g();
        let sorted_c = sorted_s.clone();
        let worker_thread = std::thread::Builder::new()
            .name(format!("vetkd-sampleg-n{node_id}-s{session_id}"))
            .spawn(move || {
                let auth_sk_owned = sk;
                let mut prng = os_seeded_rng();
                let mut self_seed = [0u8; 32];
                prng.fill(&mut self_seed);
                let mut cur_tr = init_tr;
                let run_res = (|| -> Result<ObliviousSampleGStepOut, String> {
                    let mut ctx = Mp12ActiveMpcContext::new(
                        node_id,
                        epoch,
                        session_id,
                        slot_id,
                        sorted_c.clone(),
                        f,
                        rep_clone.prf_book.peer_seeds.clone(),
                        prng,
                        |round, bcast, privs| {
                            let msg = seal_sample_g_round_msg(
                                &rep_clone,
                                &self_seed,
                                session_id,
                                slot_id,
                                round,
                                cur_tr,
                                bcast,
                                privs,
                                auth_sk_owned.as_ref(),
                            )?;
                            out_tx
                                .send(Ok(ObliviousSampleGStepOut::NextRound(msg)))
                                .map_err(|_| "SAMPLEG_SESSION_ABORTED".to_string())?;
                            let incoming = in_rx
                                .recv()
                                .map_err(|_| "SAMPLEG_SESSION_CANCELLED".to_string())?;
                            let (b_out, p_out, next_tr) = open_sample_g_round_msgs(
                                &rep_clone,
                                &self_seed,
                                &sorted_c,
                                session_id,
                                slot_id,
                                round,
                                &cur_tr,
                                &incoming,
                                peer_auth_pks.as_ref(),
                            )?;
                            cur_tr = next_tr;
                            Ok((b_out, p_out, next_tr))
                        },
                    )?;
                    ctx.self_seed = self_seed;
                    ctx.last_transcript = init_tr;
                    if auth_sk_owned.is_none() {
                        ctx.direct = true;
                        ctx.scalar_limit = MAX_VETKD_MPC_PACKET_SCALARS;
                    }
                    let (delta_z_packed, delta_z_digest) =
                        ctx.execute_prepared(&slot, &u_id, prepared)?;
                    Ok(ObliviousSampleGStepOut::Done {
                        delta_z_packed,
                        delta_z_digest,
                        final_transcript_digest: ctx.last_transcript,
                    })
                })();
                self_seed.zeroize();
                let _ = out_tx.send(run_res);
            })
            .map_err(|e| format!("SPAWN_SAMPLEG_WORKER_FAILED: {e}"))?;

        let first_step = out_rx
            .recv()
            .map_err(|_| "SAMPLEG_WORKER_CLOSED_EARLY".to_string())??;
        let ObliviousSampleGStepOut::NextRound(round0_msg) = first_step else {
            return Err("SAMPLEG_UNEXPECTED_IMMEDIATE_DONE".into());
        };
        Ok((
            Self {
                node_id,
                epoch,
                session_id,
                slot_id,
                signer_set: sorted_s,
                enforced_scope: enforced_scope.to_string(),
                enforced_identity: enforced_identity.to_string(),
                in_tx: Some(in_tx),
                out_rx,
                worker_thread: Some(worker_thread),
            },
            round0_msg,
        ))
    }

    /// Feeds the peer messages for the current round and returns either the next round message or `Done`.
    pub fn step(
        &mut self,
        incoming: Vec<VetKdSampleGRoundMsg>,
    ) -> Result<ObliviousSampleGStepOut, String> {
        let tx = self
            .in_tx
            .as_ref()
            .ok_or("SAMPLEG_SESSION_ALREADY_FINISHED")?;
        tx.send(incoming)
            .map_err(|_| "SAMPLEG_WORKER_INPUT_CLOSED".to_string())?;
        let out = self
            .out_rx
            .recv()
            .map_err(|_| "SAMPLEG_WORKER_OUTPUT_CLOSED".to_string())??;
        if matches!(out, ObliviousSampleGStepOut::Done { .. }) {
            self.in_tx.take();
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests;

/// One local order. Inject one delay per lock-step exchange, without
/// simulating validator execution, disk latency or transport bandwidth.
#[cfg(test)]
#[test]
#[ignore = "opt-in single-order 9-of-13 latency measurement"]
fn sample_g_order_latency() {
    let delays = if std::env::var("QTN_BENCH_REVERSE_RTT").as_deref() == Ok("1") {
        [10, 2]
    } else {
        [2, 10]
    };
    check_prepared_orders(&(1..=13).collect::<Vec<_>>(), 9, &delays);
}

#[cfg(test)]
#[test]
fn prepared_three_of_five_and_four_of_six_recover_identity_keys() {
    check_prepared_orders(&[2, 9, 23, 31, 40], 3, &[0]);
    check_prepared_orders(&[2, 9, 23, 31, 40, 47], 4, &[0]);
}

#[cfg(test)]
fn check_prepared_orders(members: &[NodeId], threshold: usize, delays: &[u64]) {
    use crate::pq_vetkd::*;
    use crate::shamir::setup_pairwise_prf_network_for_ids;
    use fips204::traits::KeyGen;
    use std::time::{Duration, Instant};

    let mut rng = ChaCha20Rng::seed_from_u64(7710);
    let books = setup_pairwise_prf_network_for_ids(members, &mut rng);
    let (master, reps) =
        run_pq_vetkd_dkg_with_ids(1, threshold, members, delays.len(), &books, &mut rng).unwrap();
    let ids = &members[..threshold];
    let mut auth = BTreeMap::new();
    let mut keys = BTreeMap::new();
    let mut roots = BTreeMap::new();
    for &id in ids {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[id as u8; 32]);
        auth.insert(id, pk.into_bytes());
        keys.insert(id, Zeroizing::new(sk.into_bytes()));
        roots.insert(
            id,
            ByteArray::new(reps[&id].public_anchor.anchor_commitment(1, id).unwrap()),
        );
    }
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let ct = pq_vetkd_encrypt(&master, "test", "acct", b"sealed", &mut rng);
    for (slot, &rtt) in delays.iter().enumerate() {
        let sid = slot as u64 + 1;
        let session = protocol::Session {
            chain: "bench",
            epoch: 1,
            sid,
            use_index: sid,
            slot_id: slot as u64,
            decision: [4; 32],
            request: [5; 32],
            signers: ids,
            master: &master,
            scope: "test",
            identity: "acct",
            ct: Some(&ct),
            tpk: &tpk,
            versions: &BTreeMap::new(),
        };
        let offline = Instant::now();
        let fresh = setup_pairwise_prf_network_for_ids(ids, &mut rng);
        let mut channels = BTreeMap::new();
        let mut inputs = BTreeMap::new();
        for &id in ids {
            let mut tx = BTreeMap::new();
            for &dest in ids {
                let (send, recv) = std::sync::mpsc::sync_channel(1);
                tx.insert(dest, send);
                inputs
                    .entry(dest)
                    .or_insert_with(BTreeMap::new)
                    .insert(id, recv);
            }
            channels.insert(id, tx);
        }
        let mut prepared = std::thread::scope(|scope| {
            let mut handles = vec![];
            for (id, tx) in channels {
                let rx = inputs.remove(&id).unwrap();
                let seeds = fresh[&id].peer_seeds.clone();
                handles.push(scope.spawn(move || {
                    let p = prepare_on_links(id, 1, ids, seeds, [9; 32], |r, tr, packets| {
                        for (dest, bytes) in packets {
                            tx[&dest].send((r, tr, bytes)).unwrap();
                        }
                        Ok(rx
                            .iter()
                            .map(|(&sender, ch)| {
                                let (rr, prev, bytes) =
                                    ch.recv_timeout(Duration::from_secs(45)).unwrap();
                                assert_eq!((r, tr), (rr, prev));
                                (sender, bytes)
                            })
                            .collect())
                    })
                    .unwrap();
                    (id, p)
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<BTreeMap<_, _>>()
        });
        let digest = prepared[&ids[0]].digest();
        assert!(prepared.values().all(|p| p.digest() == digest));
        eprintln!("offline preparation={:?}", offline.elapsed());
        let start = Instant::now();
        let (mut states, mut msgs): (Vec<_>, Vec<_>) = ids
            .iter()
            .map(|id| {
                InteractiveObliviousSampleG::start_prepared(
                    &reps[id],
                    ids,
                    sid,
                    slot as u64,
                    "test",
                    "acct",
                    None,
                    None,
                    Some(prepared.remove(id).unwrap()),
                )
                .unwrap()
            })
            .unzip();
        let mut rounds = 0;
        let mut deltas = vec![];
        while !msgs.is_empty() {
            rounds += 1;
            std::thread::sleep(Duration::from_millis(rtt));
            let mut next = vec![];
            for state in &states {
                state
                    .in_tx
                    .as_ref()
                    .unwrap()
                    .send(
                        msgs.iter()
                            .map(|m| m.for_recipient(state.node_id))
                            .collect(),
                    )
                    .unwrap();
            }
            for state in &mut states {
                match state.out_rx.recv().unwrap().unwrap() {
                    ObliviousSampleGStepOut::NextRound(m) => next.push(m),
                    ObliviousSampleGStepOut::Done { delta_z_packed, .. } => {
                        deltas.push(delta_z_packed)
                    }
                }
            }
            msgs = next;
        }
        let sample = start.elapsed();
        assert!(rounds <= 26, "online rounds={rounds}");
        let shares: Vec<_> = ids
            .iter()
            .zip(deltas)
            .map(|(id, delta)| session.contribute(&reps[id], &delta, &keys[id]).unwrap())
            .collect();
        let contributed = start.elapsed();
        let agg = session.aggregate(&shares, &auth, &roots).unwrap();
        let aggregated = start.elapsed();
        assert_eq!(
            client_decrypt_with_vetkd_share(&master, &tsk, &ct, &agg).unwrap(),
            b"sealed"
        );
        let total = start.elapsed();
        eprintln!(
            "{threshold}-of-{} RTT={rtt}ms rounds={rounds} SampleG={sample:?} through client={total:?}",
            members.len()
        );
        eprintln!(
            "stages_ns,{},{},{}",
            (contributed - sample).as_nanos(),
            (aggregated - contributed).as_nanos(),
            (total - aggregated).as_nanos(),
        );
    }
}
