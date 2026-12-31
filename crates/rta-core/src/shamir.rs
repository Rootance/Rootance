//! Shamir Secret Sharing over `R_q = Z_q[X]/(X^256 + 1)` and Pairwise-Canceling
//! PRF Zero-Sum Masks (`arXiv:2601.20917` secondary technique) with domain-bound
//! signer-set hashing, branchless modular exponentiation, and `Zeroize` on drop.

use crate::ring::{mod_q, Poly, Q};
use rand::{Rng, RngExt};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroize;

pub type NodeId = u32; // 1-indexed evaluation point x_i = i in Z_q^*

/// Branchless modular exponentiation `a^exp mod Q`.
pub fn pow_mod_q(mut base: i64, exp: u32) -> i32 {
    base = mod_q(base) as i64;
    let mut acc = 1i64;
    for bit in 0..32 {
        let take = -(((exp >> bit) & 1) as i64); // -1 if bit == 1 else 0
        let prod = (acc * base) % (Q as i64);
        acc = (prod & take) | (acc & !take);
        base = (base * base) % (Q as i64);
    }
    acc as i32
}

#[inline]
pub fn inv_mod_q(a: i32) -> i32 {
    let r = mod_q(a as i64);
    assert!(r != 0, "cannot invert 0 in Z_q");
    pow_mod_q(r as i64, (Q - 2) as u32)
}

/// Validates that `signer_set` has no duplicates and all IDs are nonzero evaluation points `< Q`.
pub fn validate_signer_set(signer_set: &[NodeId], expected_len: usize) -> Result<(), String> {
    if signer_set.len() != expected_len {
        return Err(format!(
            "invalid signer_set length: expected {}, got {}",
            expected_len,
            signer_set.len()
        ));
    }
    let mut seen = BTreeSet::new();
    for &id in signer_set {
        if id == 0 || (id as i64) >= (Q as i64) {
            return Err(format!("invalid NodeId evaluation point: {}", id));
        }
        if !seen.insert(id) {
            return Err(format!("duplicate NodeId in signer_set: {}", id));
        }
    }
    Ok(())
}

/// Computes Lagrange interpolation coefficients lambda_{i, S} at x = 0 for a T-subset S.
pub fn lagrange_coefficients(signer_set: &[NodeId]) -> BTreeMap<NodeId, i32> {
    let mut out = BTreeMap::new();
    for &i in signer_set {
        let xi = i as i64;
        let mut num = 1i64;
        let mut den = 1i64;
        for &j in signer_set {
            if i == j {
                continue;
            }
            let xj = j as i64;
            num = mod_q(num * (-xj)) as i64;
            den = mod_q(den * (xi - xj)) as i64;
        }
        let coeff = mod_q(num * inv_mod_q(den as i32) as i64);
        out.insert(i, coeff);
    }
    out
}

/// Fallible Shamir secret sharing over `Z_q` onto arbitrary distinct `node_ids` (`0 < id < Q`),
/// returning an explicit error instead of panicking on out-of-field or duplicate `NodeId`s (`T09`).
pub fn try_share_poly_for_ids<R: Rng>(
    secret: &Poly,
    threshold: usize,
    node_ids: &[NodeId],
    rng: &mut R,
) -> Result<BTreeMap<NodeId, Poly>, String> {
    if threshold < 1 || threshold > node_ids.len() {
        return Err(format!(
            "INVALID_SHAMIR_THRESHOLD: threshold={threshold}, parties={}",
            node_ids.len()
        ));
    }
    validate_signer_set(node_ids, node_ids.len())?;
    let mut coeffs: Vec<Poly> = Vec::with_capacity(threshold);
    coeffs.push(Poly(core::array::from_fn(|k| mod_q(secret.0[k] as i64))));
    for _ in 1..threshold {
        let rand_poly = Poly(core::array::from_fn(|_| rng.random_range(0..Q)));
        coeffs.push(rand_poly);
    }

    let mut shares = BTreeMap::new();
    for &party in node_ids {
        let x = party as i64;
        let mut eval = [0i32; 256];
        for k in 0..256 {
            let mut acc = 0i64;
            for deg in (0..threshold).rev() {
                acc = mod_q(acc * x + coeffs[deg].0[k] as i64) as i64;
            }
            eval[k] = acc as i32;
        }
        shares.insert(party, Poly(eval));
    }
    for c in &mut coeffs {
        c.zeroize();
    }
    Ok(shares)
}

/// Shares a secret polynomial `secret` onto arbitrary distinct `node_ids` (`0 < id < Q`) using
/// degree `threshold - 1` Shamir secret sharing over `Z_q`.
pub fn share_poly_for_ids<R: Rng>(
    secret: &Poly,
    threshold: usize,
    node_ids: &[NodeId],
    rng: &mut R,
) -> BTreeMap<NodeId, Poly> {
    try_share_poly_for_ids(secret, threshold, node_ids, rng)
        .expect("valid Shamir evaluation points in 1..Q")
}

/// Shares a secret polynomial `secret` into `1..=num_parties` shares using degree `threshold - 1`
/// Shamir secret sharing over `Z_q` independently on each of the 256 coefficients.
pub fn share_poly<R: Rng>(
    secret: &Poly,
    threshold: usize,
    num_parties: usize,
    rng: &mut R,
) -> BTreeMap<NodeId, Poly> {
    let ids: Vec<NodeId> = (1..=(num_parties as u32)).collect();
    share_poly_for_ids(secret, threshold, &ids, rng)
}

pub fn try_share_poly_vec_for_ids<const N: usize, R: Rng>(
    secret: &[Poly; N],
    threshold: usize,
    node_ids: &[NodeId],
    rng: &mut R,
) -> Result<BTreeMap<NodeId, [Poly; N]>, String> {
    let mut per_coord = Vec::with_capacity(N);
    for s in secret {
        per_coord.push(try_share_poly_for_ids(s, threshold, node_ids, rng)?);
    }
    let mut result = BTreeMap::new();
    for &party in node_ids {
        let arr: [Poly; N] = core::array::from_fn(|idx| per_coord[idx][&party]);
        result.insert(party, arr);
    }
    Ok(result)
}

pub fn share_poly_vec_for_ids<const N: usize, R: Rng>(
    secret: &[Poly; N],
    threshold: usize,
    node_ids: &[NodeId],
    rng: &mut R,
) -> BTreeMap<NodeId, [Poly; N]> {
    try_share_poly_vec_for_ids(secret, threshold, node_ids, rng)
        .expect("valid Shamir evaluation points in 1..Q")
}

pub fn share_poly_vec<const N: usize, R: Rng>(
    secret: &[Poly; N],
    threshold: usize,
    num_parties: usize,
    rng: &mut R,
) -> BTreeMap<NodeId, [Poly; N]> {
    let ids: Vec<NodeId> = (1..=(num_parties as u32)).collect();
    share_poly_vec_for_ids(secret, threshold, &ids, rng)
}

/// Symmetric pairwise seed store established between every pair of committee replicas
/// (intended to be negotiated via ML-KEM-768 / Noise_PQ in multi-host production deployments).
/// Automatically zeroized on drop.
#[derive(Clone)]
pub struct PairwisePrfBook {
    /// For replica `self_id`, maps peer `peer_id != self_id` -> 32-byte shared secret.
    pub peer_seeds: BTreeMap<NodeId, [u8; 32]>,
}

impl Drop for PairwisePrfBook {
    fn drop(&mut self) {
        for seed in self.peer_seeds.values_mut() {
            seed.zeroize();
        }
    }
}

pub fn setup_pairwise_prf_network_for_ids<R: Rng>(
    node_ids: &[NodeId],
    rng: &mut R,
) -> BTreeMap<NodeId, PairwisePrfBook> {
    let mut raw = BTreeMap::new();
    for (idx_i, &i) in node_ids.iter().enumerate() {
        for &j in &node_ids[(idx_i + 1)..] {
            let mut seed = [0u8; 32];
            rng.fill(&mut seed);
            let key = if i < j { (i, j) } else { (j, i) };
            raw.insert(key, seed);
        }
    }

    let mut books = BTreeMap::new();
    for &i in node_ids {
        let mut peer_seeds = BTreeMap::new();
        for &j in node_ids {
            if i == j {
                continue;
            }
            let key = if i < j { (i, j) } else { (j, i) };
            peer_seeds.insert(j, raw[&key]);
        }
        books.insert(i, PairwisePrfBook { peer_seeds });
    }
    for s in raw.values_mut() {
        s.zeroize();
    }
    books
}

pub fn setup_pairwise_prf_network<R: Rng>(
    num_parties: usize,
    rng: &mut R,
) -> BTreeMap<NodeId, PairwisePrfBook> {
    let ids: Vec<NodeId> = (1..=(num_parties as u32)).collect();
    setup_pairwise_prf_network_for_ids(&ids, rng)
}

/// Canonical order-independent hash of `signer_set` so masks are domain-bound to the exact quorum.
pub fn signer_set_digest(signer_set: &[NodeId]) -> [u8; 32] {
    let mut sorted = signer_set.to_vec();
    sorted.sort_unstable();
    let mut h = Shake256::default();
    h.update(b"rta-signer-set-v3/");
    h.update(&(sorted.len() as u32).to_le_bytes());
    for id in sorted {
        h.update(&id.to_le_bytes());
    }
    let mut out = [0u8; 32];
    h.finalize_xof().read(&mut out);
    out
}

/// Derives a single-use pairwise mask polynomial for `(domain, signer_set, session_id, slot_idx, coord_idx)`.
/// During identifiable-abort disputes, peers reveal ONLY the derived slot polynomial(s) — NEVER `seed`!
fn prf_poly(
    seed: &[u8; 32],
    domain: &[u8],
    set_hash: &[u8; 32],
    session_id: u64,
    slot_idx: u32,
    coord_idx: u32,
) -> Poly {
    let mut h = Shake256::default();
    h.update(b"rta-pairwise-mask-v3/");
    h.update(&(domain.len() as u32).to_le_bytes());
    h.update(domain);
    h.update(set_hash);
    h.update(seed);
    h.update(&session_id.to_le_bytes());
    h.update(&slot_idx.to_le_bytes());
    h.update(&coord_idx.to_le_bytes());
    let mut xof = h.finalize_xof();

    let mut coeffs = [0i32; 256];
    let mut idx = 0usize;
    while idx < 256 {
        let mut b = [0u8; 3];
        xof.read(&mut b);
        let z = ((b[2] as i32 & 0x7F) << 16) | ((b[1] as i32) << 8) | (b[0] as i32);
        if z < Q {
            coeffs[idx] = z;
            idx += 1;
        }
    }
    Poly(coeffs)
}

impl PairwisePrfBook {
    /// Generates node `self_id`'s pairwise-canceling mask vector over `signer_set` such that
    /// summing over all `i in signer_set` yields identically `[Poly::ZERO; N] (mod q)`.
    pub fn zero_sum_mask_vec<const N: usize>(
        &self,
        self_id: NodeId,
        signer_set: &[NodeId],
        domain: &[u8],
        session_id: u64,
        slot_idx: u32,
    ) -> [Poly; N] {
        let set_hash = signer_set_digest(signer_set);
        let mut acc = [Poly::ZERO; N];
        for &peer_id in signer_set {
            if peer_id == self_id {
                continue;
            }
            let Some(seed) = self.peer_seeds.get(&peer_id) else {
                continue;
            };
            for coord in 0..N {
                let p = prf_poly(seed, domain, &set_hash, session_id, slot_idx, coord as u32);
                if self_id < peer_id {
                    acc[coord] = acc[coord].add(&p);
                } else {
                    acc[coord] = acc[coord].sub(&p);
                }
            }
        }
        acc
    }

    /// Derives ONLY the one-time pairwise term between `self_id` and `peer_id` for a single
    /// disputed `(session_id, slot_idx)` so complaint resolution NEVER reveals the long-term seed.
    pub fn derive_single_pair_slot_mask<const N: usize>(
        &self,
        self_id: NodeId,
        peer_id: NodeId,
        signer_set: &[NodeId],
        domain: &[u8],
        session_id: u64,
        slot_idx: u32,
    ) -> Option<[Poly; N]> {
        let seed = self.peer_seeds.get(&peer_id)?;
        Some(derive_pair_slot_mask_from_seed(
            seed, self_id, peer_id, signer_set, domain, session_id, slot_idx,
        ))
    }

    /// Returns the shared 32-byte pairwise PRF seed with `peer_id` (used only when filing an
    /// on-chain `PairwiseMaskForgery` fraud proof after a signed pairwise opening mismatch).
    pub fn peer_seed(&self, peer_id: NodeId) -> Option<&[u8; 32]> {
        self.peer_seeds.get(&peer_id)
    }
}

/// Deterministically derives `self_id`'s signed pairwise mask term with `peer_id` from their
/// shared 32-byte `seed` (used both locally and during on-chain `PairwiseMaskForgery` replay).
pub fn derive_pair_slot_mask_from_seed<const N: usize>(
    seed: &[u8; 32],
    self_id: NodeId,
    peer_id: NodeId,
    signer_set: &[NodeId],
    domain: &[u8],
    session_id: u64,
    slot_idx: u32,
) -> [Poly; N] {
    let set_hash = signer_set_digest(signer_set);
    core::array::from_fn(|coord| {
        let p = prf_poly(seed, domain, &set_hash, session_id, slot_idx, coord as u32);
        if self_id < peer_id {
            p
        } else {
            Poly::ZERO.sub(&p)
        }
    })
}

/// Canonical on-chain SHA3-256 commitment to the shared pairwise PRF seed between `node_a` and
/// `node_b` in `(key_slot_tag, epoch)` (`RTA-PAIRWISE-SEED-COM-V1|`), invariant to argument order.
pub fn compute_pairwise_seed_commitment(
    key_slot_tag: u8,
    epoch: u64,
    node_a: NodeId,
    node_b: NodeId,
    seed: &[u8; 32],
) -> [u8; 32] {
    let (lo, hi) = if node_a <= node_b {
        (node_a, node_b)
    } else {
        (node_b, node_a)
    };
    let mut h = <sha3::Sha3_256 as sha3::Digest>::new();
    sha3::Digest::update(&mut h, b"RTA-PAIRWISE-SEED-COM-V1|");
    sha3::Digest::update(&mut h, [key_slot_tag]);
    sha3::Digest::update(&mut h, epoch.to_be_bytes());
    sha3::Digest::update(&mut h, lo.to_be_bytes());
    sha3::Digest::update(&mut h, hi.to_be_bytes());
    sha3::Digest::update(&mut h, seed);
    sha3::Digest::finalize(h).into()
}

/// Computes canonical `(lo, hi) -> commitment` entries across all ordered pairs in `prf_books` (`TS-06`).
pub fn compute_pairwise_seed_commitments_map(
    key_slot_tag: u8,
    epoch: u64,
    prf_books: &BTreeMap<NodeId, PairwisePrfBook>,
) -> BTreeMap<(NodeId, NodeId), [u8; 32]> {
    let mut out = BTreeMap::new();
    for (&a, book) in prf_books {
        for (&b, seed) in &book.peer_seeds {
            if a < b {
                out.insert(
                    (a, b),
                    compute_pairwise_seed_commitment(key_slot_tag, epoch, a, b, seed),
                );
            }
        }
    }
    out
}

// ============================================================================
// Cyclotomic Roots-of-Unity Short Lagrange Interpolation Over `Z[X]/(X^256 + 1)`
// (`RTA-CN-UPGRADE` §4.4.2, Albrecht–Lai / Tulva / `000001` `seeds-from-one-key.md`)
// ============================================================================

/// Order of the monomial group `<X>` in `Z[X]/(X^256 + 1)` (`X^256 = -1`, `X^512 = 1`).
#[cfg(any(test, feature = "experimental-cyclotomic-lagrange"))]
pub const CYCLOTOMIC_MONOMIAL_ORDER: usize = 512;
/// Exponent stride (`16`) placing up to `32` dynamic committee slots at roots `\omega_i = X^{16(i - 1)}`
/// so every pairwise exponent difference `d = (e_i - e_j) mod 512` has `2^4 | d` (`v >= 4`),
/// bounding every cleared factor `2 / (1 - X^d) = \sum_{m=0}^{2^{8-v}-1} X^{m d}` to `<= 16` unit terms!
#[cfg(any(test, feature = "experimental-cyclotomic-lagrange"))]
pub const CYCLOTOMIC_SHORT_LAGRANGE_STRIDE: usize = 16;
/// Maximum committee size supported at stride `16` (`512 / 16 = 32 >= MAX_TKD_THRESHOLD = 21`).
#[cfg(any(test, feature = "experimental-cyclotomic-lagrange"))]
pub const CYCLOTOMIC_SHORT_LAGRANGE_MAX_PARTIES: usize = 32;
#[cfg(any(test, feature = "experimental-cyclotomic-lagrange"))]
const _: () = assert!(
    CYCLOTOMIC_SHORT_LAGRANGE_MAX_PARTIES * CYCLOTOMIC_SHORT_LAGRANGE_STRIDE
        == CYCLOTOMIC_MONOMIAL_ORDER
);

/// Multiplies a signed integer polynomial `p(X) \in Z[X]/(X^256 + 1)` by the monomial `X^{exp mod 512}`.
#[cfg(any(test, feature = "experimental-cyclotomic-lagrange"))]
#[inline]
pub fn cyclotomic_monomial_mul_z(p: &[i64; 256], exp: isize) -> [i64; 256] {
    let e = exp.rem_euclid(CYCLOTOMIC_MONOMIAL_ORDER as isize) as usize;
    let (neg, shift) = if e >= 256 { (true, e - 256) } else { (false, e) };
    let mut out = [0i64; 256];
    for m in 0..256 {
        let v = if neg { -p[m] } else { p[m] };
        if m + shift < 256 {
            out[m + shift] += v;
        } else {
            out[m + shift - 256] -= v;
        }
    }
    out
}

/// Negacyclic schoolbook multiplication in `Z[X]/(X^256 + 1)` over exact `i64` integers.
#[cfg(any(test, feature = "experimental-cyclotomic-lagrange"))]
pub fn cyclotomic_poly_mul_z(a: &[i64; 256], b: &[i64; 256]) -> [i64; 256] {
    let mut out = [0i64; 256];
    for i in 0..256 {
        if a[i] == 0 {
            continue;
        }
        let ai = a[i];
        for j in 0..256 {
            if b[j] == 0 {
                continue;
            }
            let prod = ai * b[j];
            if i + j < 256 {
                out[i + j] += prod;
            } else {
                out[i + j - 256] -= prod;
            }
        }
    }
    out
}

/// Maps `party_slot \in 1..=CYCLOTOMIC_SHORT_LAGRANGE_MAX_PARTIES` to its cyclotomic exponent
/// `e_i = 16 * (party_slot - 1) \in {0, 16, ..., 496}`.
#[cfg(any(test, feature = "experimental-cyclotomic-lagrange"))]
#[inline]
pub fn cyclotomic_party_exponent(party_slot: NodeId) -> Result<usize, String> {
    if party_slot == 0 || (party_slot as usize) > CYCLOTOMIC_SHORT_LAGRANGE_MAX_PARTIES {
        return Err(format!(
            "CYCLOTOMIC_PARTY_SLOT_OUT_OF_RANGE: {party_slot} not in 1..={CYCLOTOMIC_SHORT_LAGRANGE_MAX_PARTIES}"
        ));
    }
    Ok(((party_slot as usize) - 1) * CYCLOTOMIC_SHORT_LAGRANGE_STRIDE)
}

/// Computes exact modulus-independent cleared short Lagrange basis polynomials
/// `\tilde{\lambda}_{i, S}(X) = 2^{|S| - 1} \prod_{j \in S \setminus \{i\}} \frac{-\omega_j}{\omega_i - \omega_j} \in Z[X]/(X^256 + 1)`
/// for evaluation points `\omega_i = X^{16(i - 1)}`.
///
/// Using the exact cyclotomic identity
/// `\frac{-2 \omega_j}{\omega_i - \omega_j} = \frac{2}{1 - X^{e_i - e_j}} = \sum_{m=0}^{2^{8-v}-1} X^{m(e_i - e_j) \bmod 512}`,
/// every pairwise factor has `<= 16` coefficients in `{-1, 0, +1}`, eliminating `O(Q)` modular
/// inverse noise explosion completely and satisfying `\sum_{i \in S} \tilde{\lambda}_{i, S}(X) == 2^{|S| - 1}` over `Z`!
#[cfg(any(test, feature = "experimental-cyclotomic-lagrange"))]
pub fn cyclotomic_cleared_lagrange_polys(
    signer_slots: &[NodeId],
) -> Result<(i64, BTreeMap<NodeId, [i64; 256]>), String> {
    if signer_slots.is_empty() || signer_slots.len() > 21 {
        return Err(format!(
            "INVALID_CYCLOTOMIC_QUORUM_LEN: {}",
            signer_slots.len()
        ));
    }
    let mut seen = BTreeSet::new();
    let mut exps = BTreeMap::new();
    for &id in signer_slots {
        if !seen.insert(id) {
            return Err(format!("DUPLICATE_CYCLOTOMIC_PARTY_SLOT: {id}"));
        }
        exps.insert(id, cyclotomic_party_exponent(id)?);
    }

    let clearing_scalar = 1i64 << (signer_slots.len() - 1);
    let mut out = BTreeMap::new();
    for &i in signer_slots {
        let ei = exps[&i] as isize;
        let mut acc = [0i64; 256];
        acc[0] = 1;
        for &j in signer_slots {
            if i == j {
                continue;
            }
            let ej = exps[&j] as isize;
            let d = (ei - ej).rem_euclid(CYCLOTOMIC_MONOMIAL_ORDER as isize) as usize;
            let v = d.trailing_zeros() as usize;
            debug_assert!((4..=8).contains(&v));
            let terms = 1usize << (8 - v);
            let mut factor = [0i64; 256];
            for m in 0..terms {
                let exp = (m * d) % CYCLOTOMIC_MONOMIAL_ORDER;
                if exp < 256 {
                    factor[exp] += 1;
                } else {
                    factor[exp - 256] -= 1;
                }
            }
            acc = cyclotomic_poly_mul_z(&acc, &factor);
        }
        out.insert(i, acc);
    }
    Ok((clearing_scalar, out))
}

/// Shares `secret \in R_q` (`q = modulus`) across `party_slots \subseteq 1..=32` by evaluating a
/// degree-`< threshold` polynomial `F(Y) \in R_q[Y]` at cyclotomic roots `Y = \omega_i = X^{16(i - 1)}`.
#[cfg(any(test, feature = "experimental-cyclotomic-lagrange"))]
pub fn share_poly_cyclotomic_roots<R: Rng>(
    secret: &[i64; 256],
    threshold: usize,
    party_slots: &[NodeId],
    modulus: i64,
    rng: &mut R,
) -> Result<BTreeMap<NodeId, [i64; 256]>, String> {
    if threshold == 0 || threshold > party_slots.len() || modulus <= 2 {
        return Err("INVALID_CYCLOTOMIC_SHARE_PARAMS".into());
    }
    let mut seen = BTreeSet::new();
    let mut exps = Vec::with_capacity(party_slots.len());
    for &id in party_slots {
        if !seen.insert(id) {
            return Err(format!("DUPLICATE_CYCLOTOMIC_PARTY_SLOT: {id}"));
        }
        exps.push((id, cyclotomic_party_exponent(id)? as isize));
    }

    let mut coeffs: Vec<[i64; 256]> = Vec::with_capacity(threshold);
    coeffs.push(core::array::from_fn(|k| secret[k].rem_euclid(modulus)));
    for _ in 1..threshold {
        coeffs.push(core::array::from_fn(|_| rng.random_range(0..modulus)));
    }

    let mut shares = BTreeMap::new();
    for (id, exp) in exps {
        let mut acc = [0i64; 256];
        for deg in (0..threshold).rev() {
            acc = cyclotomic_monomial_mul_z(&acc, exp);
            for k in 0..256 {
                acc[k] = (acc[k] + coeffs[deg][k]).rem_euclid(modulus);
            }
        }
        shares.insert(id, acc);
    }
    for c in &mut coeffs {
        c.zeroize();
    }
    Ok(shares)
}

/// Reconstructs a noisy lattice secret `s \in [-modulus / 4, modulus / 4]^{256}` from `threshold`
/// noisy cyclotomic shares `y_i = \Delta \cdot F(\omega_i) + e_i \pmod{modulus}` by applying the
/// short integer Lagrange weights `\tilde{\lambda}_{i, S}(X)` mod `modulus`, centering into
/// `(-modulus/2, modulus/2]`, and rounding by `2^{|S| - 1} * signal_scale` without `O(modulus)` noise blow-up!
#[cfg(any(test, feature = "experimental-cyclotomic-lagrange"))]
pub fn reconstruct_noisy_cyclotomic_shares(
    noisy_shares: &BTreeMap<NodeId, [i64; 256]>,
    subset: &[NodeId],
    modulus: i64,
    signal_scale: i64,
) -> Result<[i64; 256], String> {
    if signal_scale <= 0 || modulus <= 2 {
        return Err("INVALID_CYCLOTOMIC_RECONSTRUCT_SCALE".into());
    }
    let (clearing_scalar, lambdas) = cyclotomic_cleared_lagrange_polys(subset)?;
    let denom = clearing_scalar
        .checked_mul(signal_scale)
        .ok_or("CYCLOTOMIC_DENOM_OVERFLOW")?;
    let mut sum_mod = [0i128; 256];
    let m128 = modulus as i128;

    for &id in subset {
        let sh = noisy_shares
            .get(&id)
            .ok_or_else(|| format!("MISSING_CYCLOTOMIC_SHARE_FOR_SLOT_{id}"))?;
        let lam = &lambdas[&id];
        for i in 0..256 {
            if lam[i] == 0 {
                continue;
            }
            let li = lam[i] as i128;
            for j in 0..256 {
                let prod = li * (sh[j].rem_euclid(modulus) as i128);
                if i + j < 256 {
                    sum_mod[i + j] = (sum_mod[i + j] + prod).rem_euclid(m128);
                } else {
                    sum_mod[i + j - 256] = (sum_mod[i + j - 256] - prod).rem_euclid(m128);
                }
            }
        }
    }

    let half_m = m128 / 2;
    let d128 = denom as i128;
    let mut recovered = [0i64; 256];
    for k in 0..256 {
        let centered = if sum_mod[k] > half_m {
            sum_mod[k] - m128
        } else {
            sum_mod[k]
        };
        let rounded = if centered >= 0 {
            (centered + d128 / 2) / d128
        } else {
            -(((-centered) + d128 / 2) / d128)
        };
        recovered[k] = rounded as i64;
    }
    Ok(recovered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::seq::SliceRandom;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn random_poly(rng: &mut ChaCha20Rng) -> Poly {
        Poly(core::array::from_fn(|_| rng.random_range(0..Q)))
    }

    fn interpolate<const N: usize>(shares: &BTreeMap<NodeId, [Poly; N]>, subset: &[NodeId]) -> [Poly; N] {
        let lam = lagrange_coefficients(subset);
        core::array::from_fn(|j| {
            subset
                .iter()
                .fold(Poly::ZERO, |acc, id| acc.add(&shares[id][j].scale(lam[id])))
        })
    }

    #[test]
    fn any_threshold_subset_reconstructs_and_smaller_subsets_do_not() {
        let mut rng = ChaCha20Rng::seed_from_u64(11);
        let secret: [Poly; 3] = core::array::from_fn(|_| random_poly(&mut rng));
        for (t, n) in [(2usize, 3usize), (3, 5), (9, 13)] {
            let shares = share_poly_vec(&secret, t, n, &mut rng);
            assert_eq!(shares.len(), n);
            assert!(shares.keys().copied().eq(1..=n as u32));
            for trial in 0..4 {
                let mut ids: Vec<NodeId> = (1..=n as u32).collect();
                ids.shuffle(&mut rng);
                assert_eq!(interpolate(&shares, &ids[..t]), secret, "{t}-of-{n} trial {trial}");
                assert_ne!(interpolate(&shares, &ids[..t - 1]), secret, "{t}-of-{n} trial {trial}");
            }
        }
    }

    #[test]
    fn threshold_one_degenerates_to_replication() {
        let mut rng = ChaCha20Rng::seed_from_u64(12);
        let secret = Poly(core::array::from_fn(|i| mod_q(i as i64 - 128)));
        let shares = share_poly(&secret, 1, 4, &mut rng);
        assert!(shares.values().all(|s| *s == secret));
    }

    #[test]
    fn lagrange_coefficients_interpolate_constants_and_ignore_order() {
        let sets: [&[NodeId]; 4] = [&[1, 2], &[3, 7, 11], &[1, 2, 3, 4, 5, 6, 7, 8, 9], &[13, 1, 5, 9, 2, 8, 4, 12, 6]];
        for set in sets {
            let lam = lagrange_coefficients(set);
            assert_eq!(lam.len(), set.len());
            let sum = lam.values().fold(0i64, |acc, &l| mod_q(acc + l as i64) as i64);
            assert_eq!(sum, 1, "sum of lambda_i(0) must be 1 for {set:?}");
            let reversed: Vec<NodeId> = set.iter().rev().copied().collect();
            assert_eq!(lagrange_coefficients(&reversed), lam);
        }
    }

    #[test]
    fn modular_inverse_and_exponentiation() {
        for a in [1i32, 2, 3, 1753, 4_190_208, Q - 1] {
            assert_eq!(mod_q(a as i64 * inv_mod_q(a) as i64), 1, "a = {a}");
        }
        assert_eq!(inv_mod_q(-1), Q - 1);
        assert_eq!(pow_mod_q(5, 0), 1);
        // ZETA = 1753 is a primitive 512-th root of unity mod q (FIPS 204).
        assert_eq!(pow_mod_q(1753, 256), Q - 1);
        assert_eq!(pow_mod_q(1753, 512), 1);
    }

    #[test]
    #[should_panic(expected = "cannot invert 0")]
    fn inverting_zero_panics() {
        let _ = inv_mod_q(Q);
    }

    #[test]
    fn signer_set_validation_rejects_malformed_quorums() {
        assert!(validate_signer_set(&[1, 2, 3], 3).is_ok());
        assert!(validate_signer_set(&[1, 2], 3).unwrap_err().contains("length"));
        assert!(validate_signer_set(&[1, 2, 2], 3).unwrap_err().contains("duplicate"));
        assert!(validate_signer_set(&[0, 1, 2], 3).unwrap_err().contains("evaluation point"));
        assert!(validate_signer_set(&[1, 2, Q as u32], 3).unwrap_err().contains("evaluation point"));
    }

    #[test]
    fn signer_set_digest_is_order_independent_and_set_bound() {
        assert_eq!(
            hex::encode(signer_set_digest(&[1, 2, 3])),
            "d1673a86cbe41ee0985b6232a94bca999a9334845adac3d1250615c02b0478c7"
        );
        assert_eq!(signer_set_digest(&[3, 1, 2]), signer_set_digest(&[1, 2, 3]));
        assert_ne!(signer_set_digest(&[1, 2, 3]), signer_set_digest(&[1, 2, 4]));
        assert_ne!(signer_set_digest(&[1, 2]), signer_set_digest(&[1, 2, 3]));
    }

    #[test]
    fn pairwise_books_are_symmetric_and_zero_sum_masks_cancel() {
        let mut rng = ChaCha20Rng::seed_from_u64(13);
        let books = setup_pairwise_prf_network(7, &mut rng);
        for i in 1..=7u32 {
            assert_eq!(books[&i].peer_seeds.len(), 6);
            assert!(!books[&i].peer_seeds.contains_key(&i));
            for j in (1..=7u32).filter(|&j| j != i) {
                assert_eq!(books[&i].peer_seeds[&j], books[&j].peer_seeds[&i]);
            }
        }
        let set = [1u32, 3, 4, 6, 7];
        let sum = set.iter().fold([Poly::ZERO; 2], |acc, &id| {
            let m = books[&id].zero_sum_mask_vec::<2>(id, &set, b"dom", 9, 4);
            [acc[0].add(&m[0]), acc[1].add(&m[1])]
        });
        assert_eq!(sum, [Poly::ZERO; 2]);

        let base = books[&3].zero_sum_mask_vec::<1>(3, &set, b"dom", 9, 4);
        assert_ne!(base[0], Poly::ZERO);
        assert_ne!(base, books[&3].zero_sum_mask_vec::<1>(3, &set, b"other", 9, 4));
        assert_ne!(base, books[&3].zero_sum_mask_vec::<1>(3, &set, b"dom", 10, 4));
        assert_ne!(base, books[&3].zero_sum_mask_vec::<1>(3, &set, b"dom", 9, 5));
        assert_ne!(base, books[&3].zero_sum_mask_vec::<1>(3, &[1, 3, 4, 6, 2], b"dom", 9, 4));
    }

    #[test]
    fn single_pair_openings_add_up_to_the_full_mask() {
        let mut rng = ChaCha20Rng::seed_from_u64(14);
        let books = setup_pairwise_prf_network(5, &mut rng);
        let set = [1u32, 2, 4, 5];
        for &me in &set {
            let full = books[&me].zero_sum_mask_vec::<2>(me, &set, b"online-z-resp", 3, 1);
            let summed = set.iter().filter(|&&p| p != me).fold([Poly::ZERO; 2], |acc, &peer| {
                let m = books[&me]
                    .derive_single_pair_slot_mask::<2>(me, peer, &set, b"online-z-resp", 3, 1)
                    .unwrap();
                [acc[0].add(&m[0]), acc[1].add(&m[1])]
            });
            assert_eq!(summed, full, "node {me}");
        }
        assert!(books[&1].derive_single_pair_slot_mask::<1>(1, 99, &set, b"d", 0, 0).is_none());
    }

    #[test]
    fn cyclotomic_roots_of_unity_short_lagrange_recovers_noisy_shares_without_wraparound() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xC1C1_0512);
        let q_mp12: i64 = (1 << 30) - (1 << 18) + 1;
        let signal_scale: i64 = 1 << 16; // 65,536
        let secret_bits: [i64; 256] = core::array::from_fn(|i| ((i * 7 + 3) % 3) as i64 - 1);
        let scaled_secret: [i64; 256] =
            core::array::from_fn(|i| (secret_bits[i] * signal_scale).rem_euclid(q_mp12));

        let all_slots: Vec<NodeId> = (1..=9).collect();
        let exact_shares =
            share_poly_cyclotomic_roots(&scaled_secret, 3, &all_slots, q_mp12, &mut rng).unwrap();

        // Inject realistic Ring-LWE decryption error `e_i \in [-64, 64]` onto every party's share:
        let mut noisy_shares = BTreeMap::new();
        for (&id, sh) in &exact_shares {
            let noisy: [i64; 256] = core::array::from_fn(|k| {
                let err = rng.random_range(-64i64..=64i64);
                (sh[k] + err).rem_euclid(q_mp12)
            });
            noisy_shares.insert(id, noisy);
        }

        // Verify algebraic clearing identity `\sum_{i \in S} \tilde{\lambda}_{i, S}(X) == 2^{t - 1}`
        // AND exact zero-error recovery across arbitrary dynamic 3-subsets:
        for subset in [[1u32, 4, 9], [2, 5, 7], [3, 6, 8]] {
            let (clearing, lambdas) = cyclotomic_cleared_lagrange_polys(&subset).unwrap();
            assert_eq!(clearing, 4);
            let mut sum_poly = [0i64; 256];
            for lam in lambdas.values() {
                let l1: i64 = lam.iter().map(|v| v.abs()).sum();
                assert!(l1 <= 256, "short Lagrange L1 norm must stay <= 16^2 = 256, got {l1}");
                for k in 0..256 {
                    sum_poly[k] += lam[k];
                }
            }
            assert_eq!(sum_poly[0], clearing);
            assert!(sum_poly[1..].iter().all(|&c| c == 0));

            let rec = reconstruct_noisy_cyclotomic_shares(
                &noisy_shares,
                &subset,
                q_mp12,
                signal_scale,
            )
            .unwrap();
            assert_eq!(rec, secret_bits, "subset {subset:?} failed noisy reconstruction");
        }
    }
}
