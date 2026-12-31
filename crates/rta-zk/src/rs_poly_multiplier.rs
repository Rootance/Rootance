//! Conjecture-Free Reed–Solomon Polynomial-Multiplier Commitment & Batch Opening Engine
//! (`RTA-CN-UPGRADE` §4.3, adapted from `crypto-notes/notes/000012-pq-zcash` Theorem 1 / Theorem 1G).
//!
//! ### Why Polynomial Multipliers Over `KoalaBear^5` (`Q = p^5 ≈ 2^154.94`)?
//! Under standard scalar random linear combinations (`deg(z_i) = 0`), unconditional proximity
//! analysis stops at the **Johnson bound** $\Theta = \sqrt{k n}$ (`2.0` bits/query at blowup `16`,
//! `2.5` bits/query at blowup `32`), requiring `47..58` Merkle openings unless one assumes an
//! unproven random-words proximity-gap conjecture.
//!
//! By replacing scalar multipliers with **power-seeded degree-$\le r$ polynomial multipliers**
//! $$z_i(X) = \sum_{j=0}^r \xi_j \alpha_j^{i - 1} X^j \in K\[X\]_{\le r} \qquad (i = 1, \dots, w)$$
//! and transmitting the clear degree-$< (k + r)$ response polynomial
//! $$g(X) = U_0(X) + \sum_{i=1}^w z_i(X) f_i(X) \in K\[X\]_{< k + r},$$
//! **Theorem 1G** (`000012`) proves **without any cryptographic or coding-theoretic conjecture**
//! that if a committed table of $w$ rows over a size-$n$ Reed–Solomon evaluation domain $H$ matches
//! $g(X)$ on at least $A \ge k + 3r$ points, then except with probability at most
//! $$\epsilon_1 = \left(\frac{w}{|K|}\right)^{r + 1} \frac{\binom{n}{k + 2r + 1}}{\binom{A - r - 1}{k + r}},$$
//! all committed rows share a single monic denominator $D(X) \in K\[X\]$ of degree $d \le r$ with
//! numerators $P_i(X)$ of degree $< k + d$.
//!
//! Because $|K| = (2^{31} - 2^{24} + 1)^5 \approx 2^{154.943}$ is huge:
//! - At the default profile (`k = 256`, `log_blowup = 5` -> `n = 8,192`, `w <= 64`, `r = 12`,
//!   `A = k + 3r = 292`), $(w / |K|)^{13} \approx 2^{-1936.3}$ overwhelms $\binom{8192}{281} \approx 2^{1765.4}$,
//!   giving $\epsilon_1 < 2^{-228.2}$ even at the minimum threshold $A = 292$!
//! - Every random column query therefore contributes $-\log_2(291 / 8192) = \mathbf{4.815}$
//!   **unconditional bits/query**, reaching `> 150.8` query bits (`> 139.4` composite bits limited
//!   only by the 9-limb `Perm24` Merkle collision bound!) in just **`28` column openings** (`16`-bit
//!   query PoW) — cutting column openings by **51.7%** vs 58-query scalar Johnson openings!

use crate::secret_trace::wipe;
use crate::stark_config::{
    os_seeded_std_rng, shared_dft, shared_perms, Challenge, Challenger, FieldCompress, FieldHash,
    Val, HIDING_LEAF_SALTS, MMCS_DIGEST_ELEMS,
};
use cbor2::Cbor;
use p3_challenger::{CanObserve, CanSampleBits, FieldChallenger, GrindingChallenger};
use p3_dft::TwoAdicSubgroupDft;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32, TwoAdicField};
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use p3_symmetric::{CryptographicHasher, PseudoCompressionFunction};
use rand::RngExt;
use std::collections::BTreeMap;

/// Clean-slate wire format version (`1`) for [`RsPolyMultiplierProofV1`].
pub const RS_POLY_PCS_VERSION: u8 = 1;

/// Default log2 polynomial degree bound (`k = 2^8 = 256` coefficients per row).
pub const RS_PM_DEFAULT_LOG_K: usize = 8;
/// Default log2 Reed-Solomon blowup (`n = 256 * 32 = 8,192` evaluation points).
pub const RS_PM_DEFAULT_LOG_BLOWUP: usize = 5;
/// Default maximum committed data rows per table (`w <= 64`).
pub const RS_PM_DEFAULT_MAX_ROWS: usize = 64;
/// Default polynomial-multiplier degree (`r = 12`, giving `epsilon_1 < 2^{-228}` at `A = 292`).
pub const RS_PM_DEFAULT_MULT_DEG: usize = 12;
/// Default Theorem 1G agreement threshold (`A = k + 3*r = 256 + 36 = 292` -> `4.815` bits/query).
pub const RS_PM_DEFAULT_AGREEMENT_A: usize = (1 << RS_PM_DEFAULT_LOG_K) + 3 * RS_PM_DEFAULT_MULT_DEG;
/// Default unconditional column query count (`28 * 4.815 + 16 = 150.8` query bits, `> 139.4` composite bits).
pub const RS_PM_DEFAULT_NUM_QUERIES: usize = 28;
/// Default query-phase Fiat-Shamir grinding PoW bits (`16` bits).
pub const RS_PM_DEFAULT_QUERY_POW_BITS: usize = 16;

const EXT_DEG: usize = 5;
const DOMAIN_TAG_U32: u32 = 0x5253_504D; // "RSPM"

/// Configuration parameters for the conjecture-free Reed–Solomon polynomial-multiplier PCS.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct RsPolyMultiplierConfig {
    #[cbor(key = 1)]
    pub log_k: u8,
    #[cbor(key = 2)]
    pub log_blowup: u8,
    #[cbor(key = 3)]
    pub max_rows: u16,
    #[cbor(key = 4)]
    pub multiplier_degree: u16,
    #[cbor(key = 5)]
    pub num_queries: u16,
    #[cbor(key = 6)]
    pub query_pow_bits: u8,
}

impl Default for RsPolyMultiplierConfig {
    fn default() -> Self {
        Self::audited_default()
    }
}

impl RsPolyMultiplierConfig {
    /// Returns the audited 128-bit conjecture-free Theorem 1G configuration cross-checked by
    /// `scripts/verify_lattice_security.py`.
    pub const fn audited_default() -> Self {
        Self {
            log_k: RS_PM_DEFAULT_LOG_K as u8,
            log_blowup: RS_PM_DEFAULT_LOG_BLOWUP as u8,
            max_rows: RS_PM_DEFAULT_MAX_ROWS as u16,
            multiplier_degree: RS_PM_DEFAULT_MULT_DEG as u16,
            num_queries: RS_PM_DEFAULT_NUM_QUERIES as u16,
            query_pow_bits: RS_PM_DEFAULT_QUERY_POW_BITS as u8,
        }
    }

    #[inline]
    pub const fn k(self) -> usize {
        1usize << (self.log_k as usize)
    }

    #[inline]
    pub const fn log_n(self) -> usize {
        (self.log_k as usize) + (self.log_blowup as usize)
    }

    #[inline]
    pub const fn n(self) -> usize {
        1usize << self.log_n()
    }

    #[inline]
    pub const fn r(self) -> usize {
        self.multiplier_degree as usize
    }

    #[inline]
    pub const fn response_len(self) -> usize {
        self.k() + self.r()
    }

    pub fn validate(self, num_rows: usize) -> Result<(), String> {
        if self.log_k < 2 || self.log_k > 16 {
            return Err(format!("INVALID_RS_PM_LOG_K: {}", self.log_k));
        }
        if self.log_blowup < 2 || self.log_blowup > 8 {
            return Err(format!("INVALID_RS_PM_LOG_BLOWUP: {}", self.log_blowup));
        }
        if self.log_n() > 22 {
            return Err(format!("RS_PM_DOMAIN_TOO_LARGE: log_n={}", self.log_n()));
        }
        if num_rows == 0 || num_rows > (self.max_rows as usize) || self.max_rows == 0 {
            return Err(format!(
                "INVALID_RS_PM_ROW_COUNT: rows={num_rows}, max_rows={}",
                self.max_rows
            ));
        }
        let r = self.r();
        if r == 0 || self.k() + 3 * r >= self.n() {
            return Err(format!(
                "INVALID_RS_PM_MULTIPLIER_DEGREE: r={r}, k={}, n={}",
                self.k(),
                self.n()
            ));
        }
        if self.num_queries == 0 || (self.num_queries as usize) > self.n() {
            return Err(format!("INVALID_RS_PM_NUM_QUERIES: {}", self.num_queries));
        }
        if self.query_pow_bits > 28 {
            return Err(format!("INVALID_RS_PM_POW_BITS: {}", self.query_pow_bits));
        }
        Ok(())
    }
}

#[inline]
fn ext_to_u32_limbs(x: Challenge) -> [u32; EXT_DEG] {
    let slice: &[Val] = <Challenge as BasedVectorSpace<Val>>::as_basis_coefficients_slice(&x);
    core::array::from_fn(|i| slice[i].as_canonical_u32())
}

#[inline]
fn ext_from_u32_limbs(limbs: &[u32; EXT_DEG]) -> Result<Challenge, String> {
    for &v in limbs {
        if v >= Val::ORDER_U32 {
            return Err(format!("NON_CANONICAL_KOALABEAR_LIMB: {v}"));
        }
    }
    Ok(Challenge::from_basis_coefficients_fn(|i| Val::new(limbs[i])))
}

#[inline]
fn observe_ext(challenger: &mut Challenger, x: Challenge) {
    let slice: &[Val] = <Challenge as BasedVectorSpace<Val>>::as_basis_coefficients_slice(&x);
    for &c in slice {
        challenger.observe(c);
    }
}

#[inline]
fn eval_base_poly_at_ext(coeffs: &[Val], point: Challenge) -> Challenge {
    let mut acc = Challenge::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc * point + Challenge::from(c);
    }
    acc
}

#[inline]
fn eval_ext_poly_at_ext(coeffs: &[Challenge], point: Challenge) -> Challenge {
    let mut acc = Challenge::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc * point + c;
    }
    acc
}

#[inline]
fn eval_ext_poly_at_base(coeffs: &[Challenge], point: Val) -> Challenge {
    let p = Challenge::from(point);
    let mut acc = Challenge::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc * p + c;
    }
    acc
}

/// Evaluates the power-seeded polynomial multipliers
/// $z_i(x) = \sum_{j=0}^r \xi_j \alpha_j^{i - 1} x^j$ for $i = 1, \dots, w$ at a point $x \in K$.
fn eval_power_seeded_multipliers_at(
    xis: &[Challenge],
    alphas: &[Challenge],
    w: usize,
    x: Challenge,
) -> Vec<Challenge> {
    let r = xis.len() - 1;
    let mut x_pows = Vec::with_capacity(r + 1);
    let mut xp = Challenge::ONE;
    for _ in 0..=r {
        x_pows.push(xp);
        xp *= x;
    }
    // `alpha_pows[j]` holds `\alpha_j^{i - 1}` across rows `i = 1..=w`.
    let mut alpha_pows: Vec<Challenge> = vec![Challenge::ONE; r + 1];
    let mut out = Vec::with_capacity(w);
    for _row in 0..w {
        let mut z_val = Challenge::ZERO;
        for j in 0..=r {
            z_val += xis[j] * alpha_pows[j] * x_pows[j];
            alpha_pows[j] *= alphas[j];
        }
        out.push(z_val);
    }
    out
}

/// Public commitment to a $w \times k$ base-field polynomial table under [`RsPolyMultiplierConfig`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct RsPolyMultiplierCommitmentV1 {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub config: RsPolyMultiplierConfig,
    #[cbor(key = 3)]
    pub num_rows: u16,
    #[cbor(key = 4)]
    pub merkle_root: [u32; MMCS_DIGEST_ELEMS],
}

/// Secret prover state retained between [`commit_rs_table`] and [`prove_rs_poly_multiplier_opening`].
pub struct RsPolyMultiplierProverData {
    pub commitment: RsPolyMultiplierCommitmentV1,
    row_coeffs: Vec<Vec<Val>>,
    mask_u0_coeffs: Vec<Challenge>,
    /// Row-major `n × (w + 5)` codeword evaluations (`col_evals[t * (w + 5) .. (t + 1) * (w + 5)]`).
    codeword_cols: Vec<Val>,
    leaf_salts: Vec<[Val; HIDING_LEAF_SALTS]>,
    /// Full binary Merkle tree layers (`layers[0]` has `n` leaf digests, `layers[log_n]` has `1` root).
    merkle_layers: Vec<Vec<[Val; MMCS_DIGEST_ELEMS]>>,
}

impl Drop for RsPolyMultiplierProverData {
    fn drop(&mut self) {
        for row in &mut self.row_coeffs {
            wipe(row);
        }
        wipe(&mut self.mask_u0_coeffs);
        wipe(&mut self.codeword_cols);
        for salt in &mut self.leaf_salts {
            wipe(salt);
        }
    }
}

/// Opened column values at one queried evaluation point $\omega^t \in H$.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct RsQueriedColumnV1 {
    #[cbor(key = 1)]
    pub col_index: u32,
    #[cbor(key = 2)]
    pub row_evals: Vec<u32>,
    #[cbor(key = 3)]
    pub mask_u0_eval: [u32; EXT_DEG],
    #[cbor(key = 4)]
    pub leaf_salt: [u32; HIDING_LEAF_SALTS],
}

/// Canonical RFC 8949 CBOR `version = 1` conjecture-free Reed–Solomon polynomial-multiplier
/// opening proof (`RTA-CN-UPGRADE` §4.3).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct RsPolyMultiplierProofV1 {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub config: RsPolyMultiplierConfig,
    #[cbor(key = 3)]
    pub merkle_root: [u32; MMCS_DIGEST_ELEMS],
    /// Blinded out-of-domain evaluation $y_0 = U_0(\chi) \in K$.
    #[cbor(key = 4)]
    pub mask_ood_eval: [u32; EXT_DEG],
    /// Clear response polynomial `g(X) = U_0(X) + sum_{i=1..w} z_i(X) f_i(X)` in `K[X]_{< k + r}`
    /// (`k + r` quintic extension elements).
    #[cbor(key = 5)]
    pub response_poly_coeffs: Vec<[u32; EXT_DEG]>,
    /// 16-bit Fiat-Shamir query PoW witness (`Val` canonical `u32`).
    #[cbor(key = 6)]
    pub query_pow_witness: u32,
    /// Opened columns (deduplicated in query order).
    #[cbor(key = 7)]
    pub opened_columns: Vec<RsQueriedColumnV1>,
    /// Deduplicated internal Merkle authentication sibling nodes keyed by `(level, node_idx)` in
    /// deterministic BFS `(level_asc, node_idx_asc)` order (no index overhead needed!).
    #[cbor(key = 8)]
    pub multiproof_siblings: Vec<[u32; MMCS_DIGEST_ELEMS]>,
}

fn hash_column_leaf(
    hasher: &FieldHash,
    row_evals: &[Val],
    u0_limbs: &[Val; EXT_DEG],
    salt: &[Val; HIDING_LEAF_SALTS],
) -> [Val; MMCS_DIGEST_ELEMS] {
    let mut preimage = Vec::with_capacity(row_evals.len() + EXT_DEG + HIDING_LEAF_SALTS);
    preimage.extend_from_slice(row_evals);
    preimage.extend_from_slice(u0_limbs);
    preimage.extend_from_slice(salt);
    let digest = hasher.hash_iter(preimage.iter().copied());
    wipe(&mut preimage);
    digest
}

/// Commits $w$ base-field polynomials (`deg < k`) over the two-adic Reed–Solomon subgroup of size
/// $n = k \cdot 2^{\text{log\_blowup}}$ with a fresh zero-knowledge extension mask polynomial
/// `U_0(X)` in `K[X]_{< k + r}` and per-column 8-limb Poseidon2 leaf salts.
pub fn commit_rs_table(
    config: RsPolyMultiplierConfig,
    polynomials: &[Vec<Val>],
) -> Result<(RsPolyMultiplierCommitmentV1, RsPolyMultiplierProverData), String> {
    let w = polynomials.len();
    config.validate(w)?;
    let k = config.k();
    let n = config.n();
    let resp_len = config.response_len();

    for (idx, poly) in polynomials.iter().enumerate() {
        if poly.len() > k {
            return Err(format!(
                "RS_PM_POLY_DEGREE_EXCEEDS_K: row {idx} has len {} > k={k}",
                poly.len()
            ));
        }
    }

    let mut rng = os_seeded_std_rng();
    let mut mask_u0_coeffs = Vec::with_capacity(resp_len);
    for _ in 0..resp_len {
        let limbs: [Val; EXT_DEG] =
            core::array::from_fn(|_| Val::new(rng.random_range(0..Val::ORDER_U32)));
        mask_u0_coeffs.push(Challenge::from_basis_coefficients_fn(|d| limbs[d]));
    }

    let total_cols = w + EXT_DEG;
    let mut coeff_matrix = vec![Val::ZERO; n * total_cols];
    let mut clean_rows = Vec::with_capacity(w);
    for (col, poly) in polynomials.iter().enumerate() {
        let mut padded_k = vec![Val::ZERO; k];
        padded_k[..poly.len()].copy_from_slice(poly);
        for (deg, &c) in poly.iter().enumerate() {
            coeff_matrix[deg * total_cols + col] = c;
        }
        clean_rows.push(padded_k);
    }
    for (deg, u_coeff) in mask_u0_coeffs.iter().enumerate() {
        let basis: &[Val] =
            <Challenge as BasedVectorSpace<Val>>::as_basis_coefficients_slice(u_coeff);
        for d in 0..EXT_DEG {
            coeff_matrix[deg * total_cols + w + d] = basis[d];
        }
    }

    let eval_mat = shared_dft()
        .dft_batch(RowMajorMatrix::new(coeff_matrix, total_cols))
        .to_row_major_matrix();
    let codeword_cols = eval_mat.values;

    let mut leaf_salts = Vec::with_capacity(n);
    for _ in 0..n {
        leaf_salts.push(core::array::from_fn(|_| {
            Val::new(rng.random_range(0..Val::ORDER_U32))
        }));
    }

    let (_perm16, perm24) = shared_perms();
    let hasher = FieldHash::new(perm24.clone());
    let compressor = FieldCompress::new(perm24.clone());

    let mut level0 = Vec::with_capacity(n);
    for t in 0..n {
        let row_slice = &codeword_cols[t * total_cols..t * total_cols + w];
        let u0_slice: [Val; EXT_DEG] = codeword_cols[t * total_cols + w..(t + 1) * total_cols]
            .try_into()
            .unwrap();
        level0.push(hash_column_leaf(&hasher, row_slice, &u0_slice, &leaf_salts[t]));
    }

    let log_n = config.log_n();
    let mut merkle_layers = Vec::with_capacity(log_n + 1);
    merkle_layers.push(level0);
    for lvl in 0..log_n {
        let prev = &merkle_layers[lvl];
        let mut next = Vec::with_capacity(prev.len() >> 1);
        for pair in prev.chunks_exact(2) {
            next.push(compressor.compress([pair[0], pair[1]]));
        }
        merkle_layers.push(next);
    }

    let root_vals = merkle_layers[log_n][0];
    let merkle_root: [u32; MMCS_DIGEST_ELEMS] =
        core::array::from_fn(|i| root_vals[i].as_canonical_u32());

    let commitment = RsPolyMultiplierCommitmentV1 {
        version: RS_POLY_PCS_VERSION,
        config,
        num_rows: w as u16,
        merkle_root,
    };
    let prover_data = RsPolyMultiplierProverData {
        commitment,
        row_coeffs: clean_rows,
        mask_u0_coeffs,
        codeword_cols,
        leaf_salts,
        merkle_layers,
    };
    Ok((commitment, prover_data))
}

fn seed_challenger(
    commitment: &RsPolyMultiplierCommitmentV1,
    statement_digest: &[u8; 32],
) -> Challenger {
    let (_perm16, perm24) = shared_perms();
    let mut challenger = Challenger::new(perm24.clone());
    challenger.observe(Val::new(DOMAIN_TAG_U32));
    challenger.observe(Val::new(commitment.version as u32));
    challenger.observe(Val::new(commitment.config.log_k as u32));
    challenger.observe(Val::new(commitment.config.log_blowup as u32));
    challenger.observe(Val::new(commitment.config.max_rows as u32));
    challenger.observe(Val::new(commitment.config.multiplier_degree as u32));
    challenger.observe(Val::new(commitment.config.num_queries as u32));
    challenger.observe(Val::new(commitment.config.query_pow_bits as u32));
    challenger.observe(Val::new(commitment.num_rows as u32));
    for chunk in statement_digest.chunks_exact(2) {
        let word16 = u16::from_le_bytes([chunk[0], chunk[1]]) as u32;
        challenger.observe(Val::new(word16));
    }
    for &limb in &commitment.merkle_root {
        challenger.observe(Val::new(limb));
    }
    challenger
}

/// Samples a canonical out-of-domain evaluation point $\chi \in K \setminus H$ from the committed
/// Fiat–Shamir transcript (guaranteed outside the base-field subgroup $H$ by ensuring a nonzero
/// upper quintic basis coordinate).
pub fn derive_ood_evaluation_point(
    commitment: &RsPolyMultiplierCommitmentV1,
    statement_digest: &[u8; 32],
) -> Challenge {
    let mut challenger = seed_challenger(commitment, statement_digest);
    let raw: Challenge = challenger.sample_algebra_element();
    let mut limbs = ext_to_u32_limbs(raw);
    if limbs[1] == 0 && limbs[2] == 0 && limbs[3] == 0 && limbs[4] == 0 {
        limbs[1] = 1;
    }
    Challenge::from_basis_coefficients_fn(|i| Val::new(limbs[i]))
}

/// Evaluates all $w$ committed polynomials at $\chi \in K$, returning $(f_1(\chi), \dots, f_w(\chi))$.
pub fn evaluate_committed_rows(
    prover_data: &RsPolyMultiplierProverData,
    ood_point: Challenge,
) -> Vec<Challenge> {
    prover_data
        .row_coeffs
        .iter()
        .map(|coeffs| eval_base_poly_at_ext(coeffs, ood_point))
        .collect()
}

/// Collects the deterministic BFS sequence of sibling node positions `(level, sib_idx)` required
/// to verify `unique_sorted_leaves` against a depth-`log_n` binary Merkle root without redundant
/// sibling hashes.
fn multiproof_sibling_positions(unique_sorted_leaves: &[usize], log_n: usize) -> Vec<(usize, usize)> {
    let mut active: Vec<usize> = unique_sorted_leaves.to_vec();
    let mut positions = Vec::new();
    for lvl in 0..log_n {
        let mut next = Vec::with_capacity((active.len() + 1) >> 1);
        let mut idx = 0usize;
        while idx < active.len() {
            let cur = active[idx];
            let sib = cur ^ 1;
            if idx + 1 < active.len() && active[idx + 1] == sib {
                next.push(cur >> 1);
                idx += 2;
            } else {
                positions.push((lvl, sib));
                next.push(cur >> 1);
                idx += 1;
            }
        }
        active = next;
    }
    positions
}

/// Produces a canonical RFC 8949 CBOR `version = 1` conjecture-free Theorem 1G opening proof
/// attesting both Reed–Solomon degree $< k$ proximity AND the out-of-domain evaluations
/// `claimed_ood_evals[i] == f_i(ood_point)` for all $i \in [0, w)$.
pub fn prove_rs_poly_multiplier_opening(
    prover_data: &RsPolyMultiplierProverData,
    statement_digest: &[u8; 32],
    ood_point: Challenge,
    claimed_ood_evals: &[Challenge],
) -> Result<Vec<u8>, String> {
    let commitment = &prover_data.commitment;
    let config = commitment.config;
    let w = commitment.num_rows as usize;
    config.validate(w)?;
    if claimed_ood_evals.len() != w {
        return Err(format!(
            "RS_PM_OOD_EVAL_COUNT_MISMATCH: expected {w}, got {}",
            claimed_ood_evals.len()
        ));
    }
    let n = config.n();
    if ood_point.exp_u64(n as u64) == Challenge::ONE {
        return Err("RS_PM_OOD_POINT_LIES_IN_EVALUATION_SUBGROUP".into());
    }

    let mut challenger = seed_challenger(commitment, statement_digest);
    observe_ext(&mut challenger, ood_point);
    let y0 = eval_ext_poly_at_ext(&prover_data.mask_u0_coeffs, ood_point);
    observe_ext(&mut challenger, y0);
    for &yi in claimed_ood_evals {
        observe_ext(&mut challenger, yi);
    }

    // Draw power-seeded degree-`<= r` polynomial multipliers (`000012` Theorem 1G):
    let r = config.r();
    let xis: Vec<Challenge> = (0..=r)
        .map(|_| challenger.sample_algebra_element())
        .collect();
    let alphas: Vec<Challenge> = (0..=r)
        .map(|_| challenger.sample_algebra_element())
        .collect();

    // Form `g(X) = U_0(X) + \sum_{i=1}^w z_i(X) f_i(X) \in K[X]_{< k + r}`:
    let resp_len = config.response_len();
    let mut g_coeffs = prover_data.mask_u0_coeffs.clone();
    debug_assert_eq!(g_coeffs.len(), resp_len);
    let mut alpha_pows = vec![Challenge::ONE; r + 1];
    for row in 0..w {
        let mut z_row_coeffs = vec![Challenge::ZERO; r + 1];
        for j in 0..=r {
            z_row_coeffs[j] = xis[j] * alpha_pows[j];
            alpha_pows[j] *= alphas[j];
        }
        let f_row = &prover_data.row_coeffs[row];
        for (deg_f, &f_c) in f_row.iter().enumerate() {
            if f_c == Val::ZERO {
                continue;
            }
            let fc_ext = Challenge::from(f_c);
            for (deg_z, &zc) in z_row_coeffs.iter().enumerate() {
                g_coeffs[deg_f + deg_z] += zc * fc_ext;
            }
        }
    }

    // Self-check algebraic OOD consistency before emitting proof:
    let z_at_ood = eval_power_seeded_multipliers_at(&xis, &alphas, w, ood_point);
    let mut expected_g_ood = y0;
    for i in 0..w {
        expected_g_ood += z_at_ood[i] * claimed_ood_evals[i];
    }
    if eval_ext_poly_at_ext(&g_coeffs, ood_point) != expected_g_ood {
        return Err("RS_PM_PROVER_OOD_EVALUATION_INCONSISTENT".into());
    }

    for &gc in &g_coeffs {
        observe_ext(&mut challenger, gc);
    }

    let pow_witness_val = if config.query_pow_bits > 0 {
        challenger.grind(config.query_pow_bits as usize)
    } else {
        Val::ZERO
    };

    let log_n = config.log_n();
    let mut unique_cols = BTreeMap::<usize, ()>::new();
    for _ in 0..(config.num_queries as usize) {
        let idx = challenger.sample_bits(log_n) & (n - 1);
        unique_cols.insert(idx, ());
    }
    let sorted_indices: Vec<usize> = unique_cols.keys().copied().collect();

    let total_cols = w + EXT_DEG;
    let mut opened_columns = Vec::with_capacity(sorted_indices.len());
    for &t in &sorted_indices {
        let base = t * total_cols;
        let row_evals: Vec<u32> = prover_data.codeword_cols[base..base + w]
            .iter()
            .map(|v| v.as_canonical_u32())
            .collect();
        let mask_u0_eval: [u32; EXT_DEG] = core::array::from_fn(|d| {
            prover_data.codeword_cols[base + w + d].as_canonical_u32()
        });
        let leaf_salt: [u32; HIDING_LEAF_SALTS] =
            core::array::from_fn(|s| prover_data.leaf_salts[t][s].as_canonical_u32());
        opened_columns.push(RsQueriedColumnV1 {
            col_index: t as u32,
            row_evals,
            mask_u0_eval,
            leaf_salt,
        });
    }

    let sib_positions = multiproof_sibling_positions(&sorted_indices, log_n);
    let mut multiproof_siblings = Vec::with_capacity(sib_positions.len());
    for (lvl, sib_idx) in sib_positions {
        let d = prover_data.merkle_layers[lvl][sib_idx];
        multiproof_siblings.push(core::array::from_fn(|i| d[i].as_canonical_u32()));
    }

    let proof = RsPolyMultiplierProofV1 {
        version: RS_POLY_PCS_VERSION,
        config,
        merkle_root: commitment.merkle_root,
        mask_ood_eval: ext_to_u32_limbs(y0),
        response_poly_coeffs: g_coeffs.iter().copied().map(ext_to_u32_limbs).collect(),
        query_pow_witness: pow_witness_val.as_canonical_u32(),
        opened_columns,
        multiproof_siblings,
    };
    cbor2::to_canonical_vec(&proof).map_err(|e| format!("RS_PM_CBOR_ENCODE: {e}"))
}

/// Verifies a serialized [`RsPolyMultiplierProofV1`] against `commitment`, `statement_digest`,
/// `ood_point`, and `claimed_ood_evals` with **zero conjectures** (`000012` Theorem 1G).
///
/// `expected_config` is the verifier's own security policy (normally
/// [`RsPolyMultiplierConfig::audited_default`]). `commitment.config` is chosen by the prover, so it
/// must match exactly.
pub fn verify_rs_poly_multiplier_opening(
    expected_config: RsPolyMultiplierConfig,
    commitment: &RsPolyMultiplierCommitmentV1,
    statement_digest: &[u8; 32],
    ood_point: Challenge,
    claimed_ood_evals: &[Challenge],
    proof_bytes: &[u8],
) -> Result<(), String> {
    if commitment.version != RS_POLY_PCS_VERSION {
        return Err(format!(
            "RS_PM_COMMITMENT_VERSION_MISMATCH: {}",
            commitment.version
        ));
    }
    let config = commitment.config;
    if config != expected_config {
        return Err("RS_PM_CONFIG_MISMATCH".into());
    }
    let w = commitment.num_rows as usize;
    config.validate(w)?;
    if claimed_ood_evals.len() != w {
        return Err("RS_PM_OOD_EVAL_COUNT_MISMATCH".into());
    }
    for &limb in &commitment.merkle_root {
        if limb >= Val::ORDER_U32 {
            return Err("NON_CANONICAL_RS_PM_MERKLE_ROOT".into());
        }
    }
    let n = config.n();
    if ood_point.exp_u64(n as u64) == Challenge::ONE {
        return Err("RS_PM_OOD_POINT_LIES_IN_EVALUATION_SUBGROUP".into());
    }

    let proof: RsPolyMultiplierProofV1 =
        cbor2::from_slice(proof_bytes).map_err(|e| format!("RS_PM_CBOR_DECODE: {e}"))?;
    let canonical =
        cbor2::to_canonical_vec(&proof).map_err(|e| format!("RS_PM_CBOR_REENCODE: {e}"))?;
    if canonical != proof_bytes {
        return Err("NON_CANONICAL_RS_PM_PROOF_CBOR".into());
    }
    if proof.version != RS_POLY_PCS_VERSION {
        return Err(format!("RS_PM_PROOF_VERSION_MISMATCH: {}", proof.version));
    }
    if proof.config != config || proof.merkle_root != commitment.merkle_root {
        return Err("RS_PM_PROOF_HEADER_MISMATCH".into());
    }
    if proof.response_poly_coeffs.len() != config.response_len() {
        return Err("RS_PM_RESPONSE_POLY_DEGREE_MISMATCH".into());
    }
    if proof.query_pow_witness >= Val::ORDER_U32 {
        return Err("NON_CANONICAL_RS_PM_POW_WITNESS".into());
    }

    let y0 = ext_from_u32_limbs(&proof.mask_ood_eval)?;
    let mut g_coeffs = Vec::with_capacity(proof.response_poly_coeffs.len());
    for limbs in &proof.response_poly_coeffs {
        g_coeffs.push(ext_from_u32_limbs(limbs)?);
    }

    // Replay Fiat-Shamir transcript:
    let mut challenger = seed_challenger(commitment, statement_digest);
    observe_ext(&mut challenger, ood_point);
    observe_ext(&mut challenger, y0);
    for &yi in claimed_ood_evals {
        observe_ext(&mut challenger, yi);
    }

    let r = config.r();
    let xis: Vec<Challenge> = (0..=r)
        .map(|_| challenger.sample_algebra_element())
        .collect();
    let alphas: Vec<Challenge> = (0..=r)
        .map(|_| challenger.sample_algebra_element())
        .collect();

    // 1. Verify algebraic out-of-domain consistency `g(\chi) == y_0 + \sum_{i=1}^w z_i(\chi) y_i`:
    let z_at_ood = eval_power_seeded_multipliers_at(&xis, &alphas, w, ood_point);
    let mut expected_g_ood = y0;
    for i in 0..w {
        expected_g_ood += z_at_ood[i] * claimed_ood_evals[i];
    }
    if eval_ext_poly_at_ext(&g_coeffs, ood_point) != expected_g_ood {
        return Err("RS_PM_OOD_EVALUATION_MISMATCH".into());
    }

    for &gc in &g_coeffs {
        observe_ext(&mut challenger, gc);
    }

    if config.query_pow_bits > 0 {
        if !challenger.check_witness(
            config.query_pow_bits as usize,
            Val::new(proof.query_pow_witness),
        ) {
            return Err("RS_PM_QUERY_POW_WITNESS_INVALID".into());
        }
    } else if proof.query_pow_witness != 0 {
        return Err("RS_PM_UNEXPECTED_NONZERO_POW_WITNESS".into());
    }

    let log_n = config.log_n();
    let mut unique_cols = BTreeMap::<usize, ()>::new();
    for _ in 0..(config.num_queries as usize) {
        let idx = challenger.sample_bits(log_n) & (n - 1);
        unique_cols.insert(idx, ());
    }
    let expected_indices: Vec<usize> = unique_cols.keys().copied().collect();

    if proof.opened_columns.len() != expected_indices.len() {
        return Err("RS_PM_OPENED_COLUMN_COUNT_MISMATCH".into());
    }

    let (_perm16, perm24) = shared_perms();
    let hasher = FieldHash::new(perm24.clone());
    let compressor = FieldCompress::new(perm24.clone());
    let omega = Val::two_adic_generator(log_n);

    let mut active_nodes: Vec<(usize, [Val; MMCS_DIGEST_ELEMS])> =
        Vec::with_capacity(expected_indices.len());

    for (col_entry, &expected_idx) in proof.opened_columns.iter().zip(expected_indices.iter()) {
        if (col_entry.col_index as usize) != expected_idx || col_entry.row_evals.len() != w {
            return Err("RS_PM_COLUMN_INDEX_OR_WIDTH_MISMATCH".into());
        }
        let mut row_vals = Vec::with_capacity(w);
        for &rv in &col_entry.row_evals {
            if rv >= Val::ORDER_U32 {
                return Err("NON_CANONICAL_RS_PM_ROW_EVAL".into());
            }
            row_vals.push(Val::new(rv));
        }
        let u0_ext = ext_from_u32_limbs(&col_entry.mask_u0_eval)?;
        let u0_limbs: [Val; EXT_DEG] = core::array::from_fn(|d| Val::new(col_entry.mask_u0_eval[d]));
        let mut salt_vals = [Val::ZERO; HIDING_LEAF_SALTS];
        for (s_idx, &sv) in col_entry.leaf_salt.iter().enumerate() {
            if sv >= Val::ORDER_U32 {
                return Err("NON_CANONICAL_RS_PM_LEAF_SALT".into());
            }
            salt_vals[s_idx] = Val::new(sv);
        }

        // 2. Verify Theorem 1G polynomial-multiplier column equation at `x = \omega^{expected_idx}`:
        let x_val = omega.exp_u64(expected_idx as u64);
        let x_ext = Challenge::from(x_val);
        let z_at_x = eval_power_seeded_multipliers_at(&xis, &alphas, w, x_ext);
        let mut rhs = u0_ext;
        for i in 0..w {
            rhs += z_at_x[i] * Challenge::from(row_vals[i]);
        }
        let lhs = eval_ext_poly_at_base(&g_coeffs, x_val);
        if lhs != rhs {
            return Err(format!("RS_PM_MULTIPLIER_CHECK_FAILED_AT_COL_{expected_idx}"));
        }

        let leaf_digest = hash_column_leaf(&hasher, &row_vals, &u0_limbs, &salt_vals);
        active_nodes.push((expected_idx, leaf_digest));
    }

    // 3. Reconstruct deduplicated binary Merkle multiproof up to `commitment.merkle_root`:
    let expected_sib_positions = multiproof_sibling_positions(&expected_indices, log_n);
    if proof.multiproof_siblings.len() != expected_sib_positions.len() {
        return Err("RS_PM_MULTIPROOF_SIBLING_COUNT_MISMATCH".into());
    }
    let mut sib_iter = proof.multiproof_siblings.iter().zip(expected_sib_positions.iter());

    for lvl in 0..log_n {
        let mut next = Vec::with_capacity((active_nodes.len() + 1) >> 1);
        let mut idx = 0usize;
        while idx < active_nodes.len() {
            let (cur_pos, cur_dig) = active_nodes[idx];
            let sib_pos = cur_pos ^ 1;
            if idx + 1 < active_nodes.len() && active_nodes[idx + 1].0 == sib_pos {
                let (_, right_dig) = active_nodes[idx + 1];
                next.push((cur_pos >> 1, compressor.compress([cur_dig, right_dig])));
                idx += 2;
            } else {
                let (raw_sib, &(exp_lvl, exp_sib_pos)) = sib_iter
                    .next()
                    .ok_or_else(|| "RS_PM_MULTIPROOF_UNDERFLOW".to_string())?;
                debug_assert_eq!((lvl, sib_pos), (exp_lvl, exp_sib_pos));
                let mut sib_dig = [Val::ZERO; MMCS_DIGEST_ELEMS];
                for i in 0..MMCS_DIGEST_ELEMS {
                    if raw_sib[i] >= Val::ORDER_U32 {
                        return Err("NON_CANONICAL_RS_PM_SIBLING_LIMB".into());
                    }
                    sib_dig[i] = Val::new(raw_sib[i]);
                }
                let pair = if (cur_pos & 1) == 0 {
                    [cur_dig, sib_dig]
                } else {
                    [sib_dig, cur_dig]
                };
                next.push((cur_pos >> 1, compressor.compress(pair)));
                idx += 1;
            }
        }
        active_nodes = next;
    }

    if sib_iter.next().is_some() || active_nodes.len() != 1 {
        return Err("RS_PM_MULTIPROOF_TRAILING_NODES".into());
    }
    let computed_root: [u32; MMCS_DIGEST_ELEMS] =
        core::array::from_fn(|i| active_nodes[0].1[i].as_canonical_u32());
    if computed_root != commitment.merkle_root {
        return Err("RS_PM_MERKLE_ROOT_MISMATCH".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    #[test]
    fn rs_poly_multiplier_v1_proves_64x256_table_rejects_tampering_and_shrinks_proof_size() {
        let cfg = RsPolyMultiplierConfig::audited_default();
        let w = 64usize;
        let k = cfg.k();
        let mut rng = StdRng::seed_from_u64(0x0012_1A58);

        let polys: Vec<Vec<Val>> = (0..w)
            .map(|_| {
                (0..k)
                    .map(|_| Val::new(rng.random_range(0..Val::ORDER_U32)))
                    .collect()
            })
            .collect();

        let stmt = [0x42u8; 32];
        let (com, pdata) = commit_rs_table(cfg, &polys).unwrap();
        let chi = derive_ood_evaluation_point(&com, &stmt);
        let evals = evaluate_committed_rows(&pdata, chi);

        let proof_bytes =
            prove_rs_poly_multiplier_opening(&pdata, &stmt, chi, &evals).unwrap();
        verify_rs_poly_multiplier_opening(cfg, &com, &stmt, chi, &evals, &proof_bytes).unwrap();

        // Compare serialized proof size against a 58-query scalar Johnson opening (`r = 1`, `num_queries = 58`, `log_blowup = 4`):
        let johnson58_cfg = RsPolyMultiplierConfig {
            log_k: cfg.log_k,
            log_blowup: 4,
            max_rows: cfg.max_rows,
            multiplier_degree: 1,
            num_queries: 58,
            query_pow_bits: 16,
        };
        let (com58, pdata58) = commit_rs_table(johnson58_cfg, &polys).unwrap();
        let chi58 = derive_ood_evaluation_point(&com58, &stmt);
        let evals58 = evaluate_committed_rows(&pdata58, chi58);
        let proof58_bytes =
            prove_rs_poly_multiplier_opening(&pdata58, &stmt, chi58, &evals58).unwrap();
        verify_rs_poly_multiplier_opening(
            johnson58_cfg,
            &com58,
            &stmt,
            chi58,
            &evals58,
            &proof58_bytes,
        )
        .unwrap();

        eprintln!(
            "RsPolyMultiplier V1 (64x256, Q=28 Theorem 1G): {} B vs 58-query Johnson: {} B",
            proof_bytes.len(),
            proof58_bytes.len()
        );
        // Must shrink unconditional proof bytes by >= 20% (integer check: `proof_bytes * 100 <= proof58_bytes * 80`):
        assert!(
            proof_bytes.len() * 100 <= proof58_bytes.len() * 80,
            "expected >= 20% smaller proof than 58-query Johnson opening: got {} B vs {} B",
            proof_bytes.len(),
            proof58_bytes.len()
        );

        // 1. Tampered claimed evaluation must fail OOD multiplier check:
        let mut bad_evals = evals.clone();
        bad_evals[17] += Challenge::ONE;
        assert!(
            verify_rs_poly_multiplier_opening(cfg, &com, &stmt, chi, &bad_evals, &proof_bytes).is_err()
        );

        // 2. Tampered response polynomial coefficient must fail:
        let mut decoded: RsPolyMultiplierProofV1 = cbor2::from_slice(&proof_bytes).unwrap();
        decoded.response_poly_coeffs[5][0] =
            (decoded.response_poly_coeffs[5][0] + 1) % Val::ORDER_U32;
        let tampered_resp = cbor2::to_canonical_vec(&decoded).unwrap();
        assert!(
            verify_rs_poly_multiplier_opening(cfg, &com, &stmt, chi, &evals, &tampered_resp).is_err()
        );

        // 3. Tampered column evaluation must fail both multiplier check and Merkle root:
        let mut decoded2: RsPolyMultiplierProofV1 = cbor2::from_slice(&proof_bytes).unwrap();
        decoded2.opened_columns[0].row_evals[0] =
            (decoded2.opened_columns[0].row_evals[0] + 1) % Val::ORDER_U32;
        let tampered_col = cbor2::to_canonical_vec(&decoded2).unwrap();
        assert!(
            verify_rs_poly_multiplier_opening(cfg, &com, &stmt, chi, &evals, &tampered_col).is_err()
        );

        // 4. A valid proof under a prover-chosen weak config must not pass the verifier's policy:
        let weak_cfg = RsPolyMultiplierConfig {
            num_queries: 1,
            query_pow_bits: 0,
            ..cfg
        };
        let (weak_com, weak_data) = commit_rs_table(weak_cfg, &polys).unwrap();
        let weak_chi = derive_ood_evaluation_point(&weak_com, &stmt);
        let weak_evals = evaluate_committed_rows(&weak_data, weak_chi);
        let weak_proof =
            prove_rs_poly_multiplier_opening(&weak_data, &stmt, weak_chi, &weak_evals).unwrap();
        assert_eq!(
            verify_rs_poly_multiplier_opening(
                cfg,
                &weak_com,
                &stmt,
                weak_chi,
                &weak_evals,
                &weak_proof,
            ),
            Err("RS_PM_CONFIG_MISMATCH".into())
        );

        // 5. Out-of-degree polynomial (`len > k`) must be rejected at commitment time:
        let bad_poly = vec![vec![Val::ONE; k + 1]];
        assert!(commit_rs_table(cfg, &bad_poly).is_err());
    }
}
