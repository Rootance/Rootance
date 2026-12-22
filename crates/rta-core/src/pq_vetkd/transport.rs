use super::*;

/// Expands `a(Y) ∈ Z_Q[Y]/(Y^2048 + 1) ≅ R_Q^8` into its `8 x 8` `R_Q`-module multiplication matrix:
/// column `m` has `(l, m) = a_{m - l}(X)` for `l <= m` and `X * a_{8 + m - l}(X)` for `l > m`.
pub fn expand_rlwe2048_block_8x8(
    block: &[PolyMp12; VETKD_K_TPK],
) -> [[[u32; MP12_N]; VETKD_K_TPK]; VETKD_K_TPK] {
    let shifted: [PolyMp12; VETKD_K_TPK] = core::array::from_fn(|u| block[u].mul_by_x());
    let mut mat = [[[0u32; MP12_N]; VETKD_K_TPK]; VETKD_K_TPK];
    for l in 0..VETKD_K_TPK {
        for m in 0..VETKD_K_TPK {
            mat[l][m] = if l <= m {
                block[m - l].0
            } else {
                shifted[VETKD_K_TPK + m - l].0
            };
        }
    }
    mat
}

/// Expands `PqTransportPublicKey` into `(A_tpk ∈ R_Q^{8 x 8}, B_tpk ∈ R_Q^{8 x 84})` matching `VetKdExtractShareAir`.
pub fn expand_transport_public_key_matrices(
    tpk: &PqTransportPublicKey,
) -> Result<
    (
        Box<[[[u32; MP12_N]; VETKD_K_TPK]; VETKD_K_TPK]>,
        Box<[[[u32; MP12_N]; VETKD_TPK_COLS]; VETKD_K_TPK]>,
    ),
    String,
> {
    let b_polys = unpack_poly_vec_mp12_30(&tpk.b_tpk_packed, VETKD_TPK_BLOCKS * VETKD_K_TPK)?;
    let mut ha = Shake256::default();
    ha.update(b"QTN-VETKD-TPK-A-V3|");
    ha.update(&*tpk.rho_tpk);
    let mut xofa = ha.finalize_xof();
    let a_base: [PolyMp12; VETKD_K_TPK] = core::array::from_fn(|_| sample_uniform_poly_xof(&mut xofa));
    let a_raw = expand_rlwe2048_block_8x8(&a_base);
    let a_mat = box_array_from_fn(|l| a_raw[l]);

    let mut b_mat = box_array([[0u32; MP12_N]; VETKD_TPK_COLS]);
    for blk in 0..VETKD_TPK_BLOCKS {
        let slice8: [PolyMp12; VETKD_K_TPK] =
            core::array::from_fn(|u| b_polys[blk * VETKD_K_TPK + u]);
        let blk_mat = expand_rlwe2048_block_8x8(&slice8);
        let col_start = blk * VETKD_K_TPK;
        let col_count = (VETKD_TPK_COLS - col_start).min(VETKD_K_TPK);
        for l in 0..VETKD_K_TPK {
            for m in 0..col_count {
                b_mat[l][col_start + m] = blk_mat[l][m];
            }
        }
    }
    Ok((a_mat, b_mat))
}

#[inline(always)]
fn byte_to_dense_trit_ct(byte: u8) -> i8 {
    let pos = (byte & 1) & ((byte >> 1) & 1) & ((byte >> 2) & 1);
    let neg = ((byte >> 3) & 1) & ((byte >> 4) & 1) & ((byte >> 5) & 1);
    (pos as i8) - (neg as i8)
}

/// Constant-time dense i.i.d. ternary sampler (`P(±1) = 7/64, P(0) = 50/64`, `Var = 7/32`) over `2,048` slots.
fn sample_dense_ternary_2048(seed: &[u8; 32], domain: &[u8], idx: u8) -> [[i8; MP12_N]; VETKD_K_TPK] {
    let mut h = Shake256::default();
    h.update(domain);
    h.update(seed);
    h.update(&[idx]);
    let mut xof = h.finalize_xof();

    let mut raw = [0u8; VETKD_K_TPK * MP12_N];
    xof.read(&mut raw);
    let out = core::array::from_fn(|u| {
        let mut p = [0i8; MP12_N];
        for m in 0..MP12_N {
            p[m] = byte_to_dense_trit_ct(raw[8 * m + u]);
        }
        p
    });
    raw.zeroize();
    out
}

pub fn sample_dense_ternary_poly_rng<R: Rng>(rng: &mut R) -> [i8; MP12_N] {
    let mut raw = [0u8; MP12_N];
    rng.fill(&mut raw);
    let out = core::array::from_fn(|m| byte_to_dense_trit_ct(raw[m]));
    raw.zeroize();
    out
}

pub(super) fn transport_trits_ntt(s: &TransportTritBlock) -> TransportNttBlock {
    core::array::from_fn(|l| {
        let mut p = PolyMp12(core::array::from_fn(|m| signed_to_mp12(s[l][m] as i64)));
        let out = p.ntt();
        p.zeroize();
        out
    })
}

// Only eight distinct polynomials occur in the circulant matrix. The wrapped
// diagonals are X times those polynomials in the same negacyclic ring.
pub(super) struct TransportMultiplier {
    base: TransportNttBlock,
    wrapped: TransportNttBlock,
}

impl TransportMultiplier {
    pub(super) fn new(a: &[PolyMp12; VETKD_K_TPK]) -> Self {
        static X: OnceLock<NttPolyMp12> = OnceLock::new();
        let x = X.get_or_init(|| {
            let mut p = PolyMp12([0; MP12_N]);
            p.0[1] = 1;
            p.ntt()
        });
        let base: TransportNttBlock = core::array::from_fn(|i| a[i].ntt());
        let wrapped = core::array::from_fn(|i| base[i].pointwise_mul(x));
        Self { base, wrapped }
    }

    pub(super) fn mul(&self, s: &TransportNttBlock) -> [PolyMp12; VETKD_K_TPK] {
        core::array::from_fn(|m| {
            let mut acc = NttPolyMp12::ZERO;
            for (l, poly) in s.iter().enumerate() {
                let a = if l <= m {
                    &self.base[m - l]
                } else {
                    &self.wrapped[VETKD_K_TPK + m - l]
                };
                acc.add_assign(&a.pointwise_mul(poly));
            }
            let product = acc.inv_ntt();
            acc.zeroize();
            product
        })
    }
}

pub(super) fn rlwe2048_mul(a: &[PolyMp12; VETKD_K_TPK], s: &TransportTritBlock) -> [PolyMp12; VETKD_K_TPK] {
    TransportMultiplier::new(a).mul(&Zeroizing::new(transport_trits_ntt(s)))
}

/// Generates an ephemeral `Z_Q[Y]/(Y^2048 + 1)` Ring-LWE transport keypair (`82.5 KiB` `tpk`).
pub fn generate_transport_keypair<R: Rng>(
    rng: &mut R,
) -> (PqTransportPublicKey, PqTransportSecretKey) {
    let mut rho_tpk = [0u8; 32];
    let mut secret_seed = [0u8; 32];
    rng.fill(&mut rho_tpk);
    rng.fill(&mut secret_seed);

    let mut ha = Shake256::default();
    ha.update(b"QTN-VETKD-TPK-A-V3|");
    ha.update(&rho_tpk);
    let mut xofa = ha.finalize_xof();
    let a_base: [PolyMp12; VETKD_K_TPK] = core::array::from_fn(|_| sample_uniform_poly_xof(&mut xofa));

    // Ring-LWE transport key layout over `\mathcal{R}_Q = Z_Q[Y]/(Y^2048 + 1)` (`VK-02`, `X-04`):
    // In `expand_rlwe2048_block_8x8(&p)`, `(mat(p)^T * r)[m] = (p(Y) * r(Y))_m`. By commutativity
    // and associativity in `\mathcal{R}_Q`, setting `U(Y) = a_base(Y) * r(Y) + e_U(Y)` and
    // `b_blk(Y) = a_base(Y) * s_blk(Y) + e_blk(Y)` for each block `blk in 0..VETKD_TPK_BLOCKS`
    // with independent dense ternary `(s_blk, e_blk)` yields 11 independent Ring-LWE instances
    // satisfying `V_blk(Y) - U(Y) * s_blk(Y) = Delta * y_blk(Y) + e_V(Y) + r(Y) * e_blk(Y) - e_U(Y) * s_blk(Y)`.
    let mut b_polys = Vec::with_capacity(VETKD_TPK_BLOCKS * VETKD_K_TPK);
    let multiplier = TransportMultiplier::new(&a_base);
    let tsk = PqTransportSecretKey::new(box_array_from_fn(|blk| {
        sample_dense_ternary_2048(&secret_seed, b"QTN-VETKD-TPK-S-V4|", blk as u8)
    }));
    for blk in 0..VETKD_TPK_BLOCKS {
        let mut e_blk = sample_dense_ternary_2048(&secret_seed, b"QTN-VETKD-TPK-E-V4|", blk as u8);
        let mut prod = multiplier.mul(&tsk.0.ntt[blk]);
        for u in 0..VETKD_K_TPK {
            let e_poly = PolyMp12(core::array::from_fn(|m| signed_to_mp12(e_blk[u][m] as i64)));
            prod[u] = prod[u].add(&e_poly);
            b_polys.push(prod[u]);
        }
        e_blk.zeroize();
    }
    secret_seed.zeroize();

    (
        PqTransportPublicKey {
            rho_tpk: ByteArray::new(rho_tpk),
            b_tpk_packed: Arc::new(ByteBuf::from(pack_poly_slice_mp12_30(&b_polys))),
        },
        tsk,
    )
}

/// Maximum combined non-zero trit Hamming weight `||s_blk||_1 + ||e_blk||_1` per 2,048-slot
/// Ring-LWE transport block (`Binomial(4096, 14/64)` has mean `896`, std `26.46`, so `1,150`
/// (`+9.6 sigma`) accepts honest keys with `> 1 - 2^{-60}` probability while tightly bounding
/// 28-bit `u_sum` modulus-switching cross-term noise and blocking adversarial `tpk` refund proofs).
pub const MAX_TPK_BLOCK_HAMMING_WEIGHT: usize = 1_150;

/// Verifies that `tsk` is the valid short ternary Ring-LWE secret opening (`s_blk, e_blk ∈ {-1, 0, 1}`)
/// of `tpk` (`b_blk(Y) == a_base(Y) * s_blk(Y) + e_blk(Y) mod (Y^2048 + 1, Q_MP12)`) and satisfies
/// the honest ternary sparsity bound [`MAX_TPK_BLOCK_HAMMING_WEIGHT`].
pub fn verify_transport_keypair(
    tpk: &PqTransportPublicKey,
    tsk: &PqTransportSecretKey,
) -> Result<(), String> {
    let b_polys = unpack_poly_vec_mp12_30(&tpk.b_tpk_packed, VETKD_TPK_BLOCKS * VETKD_K_TPK)?;
    let mut ha = Shake256::default();
    ha.update(b"QTN-VETKD-TPK-A-V3|");
    ha.update(&*tpk.rho_tpk);
    let mut xofa = ha.finalize_xof();
    let a_base: [PolyMp12; VETKD_K_TPK] =
        core::array::from_fn(|_| sample_uniform_poly_xof(&mut xofa));

    let multiplier = TransportMultiplier::new(&a_base);
    for blk in 0..VETKD_TPK_BLOCKS {
        let mut s_weight = 0usize;
        for k in 0..VETKD_K_TPK {
            for m in 0..MP12_N {
                let sv = tsk.0.s_blocks[blk][k][m];
                if !(-1..=1).contains(&sv) {
                    return Err("TSK_TRIT_OUT_OF_RANGE".into());
                }
                if sv != 0 {
                    s_weight += 1;
                }
            }
        }
        let prod = multiplier.mul(&tsk.0.ntt[blk]);
        let mut e_weight = 0usize;
        for u in 0..VETKD_K_TPK {
            let diff = b_polys[blk * VETKD_K_TPK + u].sub(&prod[u]);
            for m in 0..MP12_N {
                let e = center_mp12(diff.0[m]);
                if !(-1..=1).contains(&e) {
                    return Err("TPK_TSK_RLWE_NOISE_BOUND_MISMATCH".into());
                }
                if e != 0 {
                    e_weight += 1;
                }
            }
        }
        if s_weight == 0 || s_weight + e_weight > MAX_TPK_BLOCK_HAMMING_WEIGHT {
            return Err("TPK_TSK_HAMMING_WEIGHT_OUT_OF_RANGE".into());
        }
    }
    Ok(())
}

/// Deterministically derives the 32-byte public transport seed for a public-opening `PQ-vetKD`
/// ceremony (`StrongBeacon` round or public `TimeLockUnixSec` pulse).
pub fn derive_public_transport_rho(
    chain_id: &str,
    enforced_scope: &str,
    identity: &str,
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-VETKD-PUBLIC-TPK-SEED-V1|");
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    h.update((enforced_scope.len() as u32).to_be_bytes());
    h.update(enforced_scope.as_bytes());
    h.update((identity.len() as u32).to_be_bytes());
    h.update(identity.as_bytes());
    h.finalize()
}

/// Deterministically derives a public-opening Ring-LWE transport keypair `(tpk_pub, tsk_pub)`
/// for public `PQ-vetKD` ceremonies (`StrongBeacon` and `TimeLockUnixSec`).
///
/// Requires **zero** changes to L2 `rta-signer` vaults, `VetKdSessionKey` WAL tombstones, or
/// Plonky3 `VetKdExtractShareAir` STARK circuits while enabling L1 consensus and offline light
/// clients to unblind and algebraically verify the extracted identity key `sk_id`.
pub fn derive_public_transport_keypair(
    chain_id: &str,
    enforced_scope: &str,
    identity: &str,
) -> (PqTransportPublicKey, PqTransportSecretKey) {
    use rand::SeedableRng;
    // Only public ceremonies use this function. Never admit a random client keypair.
    // One OnceLock per draw coalesces concurrent misses without locking during NTT.
    type Pair = (PqTransportPublicKey, PqTransportSecretKey);
    type Entry = ((String, String, String), Arc<OnceLock<Pair>>);
    static CACHE: OnceLock<std::sync::Mutex<std::collections::VecDeque<Entry>>> = OnceLock::new();
    let derive = || {
        let seed = derive_public_transport_rho(chain_id, enforced_scope, identity);
        generate_transport_keypair(&mut rand_chacha::ChaCha20Rng::from_seed(seed))
    };
    if chain_id
        .len()
        .saturating_add(enforced_scope.len())
        .saturating_add(identity.len())
        > 4096
    {
        return derive();
    }
    let cell = {
        let mut cache = CACHE.get_or_init(Default::default).lock().unwrap();
        let idx = cache
            .iter()
            .position(|((c, s, i), _)| c == chain_id && s == enforced_scope && i == identity);
        if let Some(idx) = idx {
            if idx != 0 {
                let entry = cache.remove(idx).unwrap();
                cache.push_front(entry);
            }
        } else {
            if cache.len() == 64 {
                cache.pop_back();
            }
            cache.push_front((
                (chain_id.into(), enforced_scope.into(), identity.into()),
                Arc::default(),
            ));
        }
        cache[0].1.clone()
    };
    cell.get_or_init(derive).clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn verify_transport_keypair_rejects_excessive_hamming_weight() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x5174_6E01);
        let (honest_tpk, honest_tsk) = generate_transport_keypair(&mut rng);
        verify_transport_keypair(&honest_tpk, &honest_tsk).expect("honest tpk/tsk must verify");

        // Construct an algebraically consistent `b_blk = a_base * s_blk` with full-weight
        // `s_blk = [1; 2048]` (`s_weight = 2048 > MAX_TPK_BLOCK_HAMMING_WEIGHT = 1250`).
        let rho_tpk = *honest_tpk.rho_tpk;
        let mut ha = Shake256::default();
        ha.update(b"QTN-VETKD-TPK-A-V3|");
        ha.update(&rho_tpk);
        let mut xofa = ha.finalize_xof();
        let a_base: [PolyMp12; VETKD_K_TPK] =
            core::array::from_fn(|_| sample_uniform_poly_xof(&mut xofa));
        let multiplier = TransportMultiplier::new(&a_base);
        let dense_tsk =
            PqTransportSecretKey::new(box_array_from_fn(|_| [[1i8; MP12_N]; VETKD_K_TPK]));
        let mut b_polys = Vec::with_capacity(VETKD_TPK_BLOCKS * VETKD_K_TPK);
        for blk in 0..VETKD_TPK_BLOCKS {
            let prod = multiplier.mul(&dense_tsk.0.ntt[blk]);
            b_polys.extend_from_slice(&prod);
        }
        let dense_tpk = PqTransportPublicKey {
            rho_tpk: ByteArray::new(rho_tpk),
            b_tpk_packed: Arc::new(ByteBuf::from(pack_poly_slice_mp12_30(&b_polys))),
        };
        let err = verify_transport_keypair(&dense_tpk, &dense_tsk).unwrap_err();
        assert_eq!(err, "TPK_TSK_HAMMING_WEIGHT_OUT_OF_RANGE");
    }
}
