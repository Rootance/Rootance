use super::*;

/// Public parameters of one ephemeral batch keygen. Every member checks them before dealing,
/// accepting shares, or signing the resulting manifest.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct BeaconBatchParams {
    #[cbor(key = 1)]
    pub batch_id: u64,
    #[cbor(key = 2)]
    pub epoch: u64,
    #[cbor(key = 3)]
    pub start_round: u64,
    #[cbor(key = 4)]
    pub count: u64,
    #[cbor(key = 5)]
    pub threshold: u32,
    /// Strictly ascending dealer / share-holder `NodeId`s.
    #[cbor(key = 6)]
    pub members: Vec<NodeId>,
}

impl BeaconBatchParams {
    /// Validates the parameters and returns `end_round`.
    pub fn validate(&self) -> Result<u64, String> {
        if self.batch_id == 0
            || self.epoch == 0
            || self.start_round == 0
            || self.count == 0
            || self.count > BEACON_PKE_MAX_BATCH_ROUNDS
        {
            return Err("INVALID_BEACON_BATCH_PARAMS".into());
        }
        let n = self.members.len();
        if self.threshold < 2 || self.threshold as usize > n || n > BEACON_PKE_MAX_DEALERS {
            return Err("INVALID_BEACON_BATCH_THRESHOLD".into());
        }
        if self.members.first() == Some(&0) || self.members.windows(2).any(|w| w[0] >= w[1]) {
            return Err("INVALID_OR_DUPLICATE_BEACON_NODE_ID".into());
        }
        self.start_round
            .checked_add(self.count)
            .ok_or_else(|| "BEACON_BATCH_ROUND_OVERFLOW".into())
    }
}

/// Number of independent 20-bit Fiat-Shamir linear-combination challenges (`7 * 20 = 140`-bit soundness).
pub const BEACON_DEALER_MASK_COUNT: usize = rta_zk::BEACON_AIR_NUM_MASKS;
/// Rounds proven per `4,096 x 438` `BeaconShortnessAir` STARK chunk (`16`).
pub const BEACON_DEALER_CHUNK_ROUNDS: usize = rta_zk::BEACON_AIR_CHUNK_ROUNDS;

/// Per-chunk (`<= 16` rounds) constant-term commitment, additive one-time-pad masked constant terms,
/// and 128-bit Proven Johnson-Bound `BeaconShortnessAir` STARK proof (`||s_{r,0}||_\infty, ||e_{r,0}||_\infty <= 4`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct BeaconShortnessChunkProof {
    #[cbor(key = 1)]
    pub const_commitment: ByteArray<32>,
    #[cbor(key = 2)]
    pub chunk_masked_consts: Vec<ByteBuf>,
    #[cbor(key = 3)]
    pub stark_proof: ByteBuf,
}

/// Zero-knowledge `>= 128`-bit sound dealer proof for one dealer's ephemeral `StrongBeacon` batch (`P1-3`).
///
/// Proves simultaneously across all `count` rounds:
/// 1. **Exact constant-term shortness (`||s_{r,0}||_\infty <= 4, ||e_{r,0}||_\infty <= 4`)**: via
///    per-chunk `BeaconShortnessAir` STARK proofs bound to `const_commitment` BEFORE Fiat-Shamir
///    challenges `\alpha_{c,r} \in [0, 2^{20})` are drawn (`2^{-140}` algebraic + `131.8b` Johnson bound).
/// 2. **Public-key opening (`A * s_{r,0} + e_{r,0} == pk_{r,j} mod Q`)**: via `mask_pks[c] =
///    A * U_c(0) + V_c(0)` committed BEFORE `\alpha_{c,r}`.
/// 3. **Individual Shamir degree `< t` of BOTH `S_r(x)` AND `E_r(x)`**: via `7` sacrificial uniform
///    degree-`< t` masking sharings `(U_c(x), V_c(x))` committed in `member_share_hashes[i]` BEFORE
///    `\alpha_{c,r}`, then opened explicitly as degree-`< t` polynomials `(S^*_c(x), E^*_c(x))`
///    (eliminating the `(x^t \delta, -x^t A \delta)` linear-image kernel gap of RFC 9591 Appendix C.2).
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct BeaconDealerProof {
    #[cbor(key = 1)]
    pub member_share_hashes: BTreeMap<NodeId, ByteArray<32>>,
    #[cbor(key = 2)]
    pub mask_pks: Vec<ByteBuf>,
    #[cbor(key = 3)]
    pub masked_higher_degrees: Vec<ByteBuf>,
    #[cbor(key = 4)]
    pub chunk_proofs: Vec<BeaconShortnessChunkProof>,
    /// Seven masked degree-<t projections of all private binding pads.
    #[cbor(key = 5)]
    pub pad_polynomials: ByteBuf,
}

pub(super) fn member_share_hash(
    batch_id: u64,
    recipient_id: NodeId,
    real_share_bytes: &[u8],
    mask_share_bytes: &[u8],
    pad_bytes: &[u8],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-BEACON-MEMBER-SHARE-V3|");
    h.update(batch_id.to_be_bytes());
    h.update(recipient_id.to_be_bytes());
    h.update((real_share_bytes.len() as u64).to_be_bytes());
    h.update(real_share_bytes);
    h.update((mask_share_bytes.len() as u64).to_be_bytes());
    h.update(mask_share_bytes);
    h.update((pad_bytes.len() as u64).to_be_bytes());
    h.update(pad_bytes);
    h.finalize().into()
}

fn derive_dealer_stage1_alphas(
    chain_id: &str,
    params: &BeaconBatchParams,
    pk_contributions: &[ByteBuf],
    member_share_hashes: &BTreeMap<NodeId, ByteArray<32>>,
    mask_pks: &[ByteBuf],
    chunk_const_commitments: &[[u8; 32]],
) -> Result<([u8; 32], Vec<[u32; BEACON_DEALER_MASK_COUNT]>), String> {
    let params_raw = cbor2::to_canonical_vec(params).map_err(|e| e.to_string())?;
    let mut h = Sha3_256::new();
    h.update(b"QTN-BEACON-DEALER-FS-STAGE1-V2|");
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    h.update((params_raw.len() as u32).to_be_bytes());
    h.update(&params_raw);
    h.update((pk_contributions.len() as u32).to_be_bytes());
    for pk in pk_contributions {
        h.update((pk.len() as u32).to_be_bytes());
        h.update(pk.as_slice());
    }
    h.update((member_share_hashes.len() as u32).to_be_bytes());
    for (&id, digest) in member_share_hashes {
        h.update(id.to_be_bytes());
        h.update(digest.as_slice());
    }
    h.update((mask_pks.len() as u32).to_be_bytes());
    for mpk in mask_pks {
        h.update((mpk.len() as u32).to_be_bytes());
        h.update(mpk.as_slice());
    }
    h.update((chunk_const_commitments.len() as u32).to_be_bytes());
    for com in chunk_const_commitments {
        h.update(com);
    }
    let stage1_seed: [u8; 32] = h.finalize().into();

    let mut xof_h = Shake256::default();
    shake::Update::update(&mut xof_h, b"QTN-BEACON-DEALER-ALPHAS-V2|");
    shake::Update::update(&mut xof_h, &stage1_seed);
    let mut xof = xof_h.finalize_xof();
    let count = params.count as usize;
    let mask = rta_zk::BEACON_AIR_ALPHA_BOUND - 1;
    let mut out = vec![[0u32; BEACON_DEALER_MASK_COUNT]; count];
    let mut buf = [0u8; 4];
    for row in &mut out {
        for slot in row.iter_mut() {
            shake::XofReader::read(&mut xof, &mut buf);
            *slot = u32::from_le_bytes(buf) & mask;
        }
    }
    Ok((stage1_seed, out))
}

fn derive_dealer_stage2_rlc_betas(
    stage1_seed: &[u8; 32],
    chunk_idx: u32,
    chunk_masked_consts: &[ByteBuf],
) -> [u32; rta_zk::BEACON_AIR_NUM_RLC] {
    let mut h = Shake256::default();
    shake::Update::update(&mut h, b"QTN-BEACON-DEALER-RLC-V2|");
    shake::Update::update(&mut h, stage1_seed);
    shake::Update::update(&mut h, &chunk_idx.to_be_bytes());
    for raw in chunk_masked_consts {
        shake::Update::update(&mut h, &(raw.len() as u32).to_be_bytes());
        shake::Update::update(&mut h, raw.as_slice());
    }
    let mut xof = h.finalize_xof();
    let p_order = 2_130_706_433u32; // KoalaBear::ORDER_U32
    let mut betas = [0u32; rta_zk::BEACON_AIR_NUM_RLC];
    let mut buf = [0u8; 4];
    for slot in &mut betas {
        loop {
            shake::XofReader::read(&mut xof, &mut buf);
            let cand = u32::from_le_bytes(buf) & 0x7FFF_FFFF;
            if cand > 0 && cand < p_order {
                *slot = cand;
                break;
            }
        }
    }
    betas
}

/// Computes the canonical SHA3-256 transcript digest over all dealers' `(pk_contributions, dealer_proof)`
/// bundles for `params` (`P1-4`), ensuring every signer commits to the identical verified dealing set.
pub fn compute_beacon_dealer_transcript_root(
    chain_id: &str,
    params: &BeaconBatchParams,
    dealer_outputs: &BTreeMap<NodeId, (Vec<ByteBuf>, BeaconDealerProof)>,
) -> Result<[u8; 32], String> {
    params.validate()?;
    if !dealer_outputs.keys().eq(params.members.iter()) {
        return Err("BEACON_DEALER_TRANSCRIPT_INCOMPLETE".into());
    }
    let params_raw = cbor2::to_canonical_vec(params).map_err(|e| e.to_string())?;
    let mut h = Sha3_256::new();
    h.update(b"QTN-BEACON-DEALER-TRANSCRIPT-V2|");
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    h.update((params_raw.len() as u32).to_be_bytes());
    h.update(&params_raw);
    for (&dealer, (pks, proof)) in dealer_outputs {
        let proof_raw = cbor2::to_canonical_vec(proof).map_err(|e| e.to_string())?;
        h.update(dealer.to_be_bytes());
        h.update((pks.len() as u32).to_be_bytes());
        for pk in pks {
            h.update((pk.len() as u32).to_be_bytes());
            h.update(pk.as_slice());
        }
        h.update((proof_raw.len() as u64).to_be_bytes());
        h.update(&proof_raw);
    }
    Ok(h.finalize().into())
}

pub(super) fn pack_pair_23(s: &[Poly; BEACON_PKE_K], e: &[Poly; BEACON_PKE_K]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 * BEACON_PKE_VEC_PACKED_BYTES);
    out.extend_from_slice(&pack_vec_23(s));
    out.extend_from_slice(&pack_vec_23(e));
    out
}

pub(super) fn unpack_pair_23(raw: &[u8]) -> Result<([Poly; BEACON_PKE_K], [Poly; BEACON_PKE_K]), String> {
    if raw.len() != 2 * BEACON_PKE_VEC_PACKED_BYTES {
        return Err("INVALID_BEACON_SHARE_PAIR_LEN".into());
    }
    Ok((
        unpack_vec_23(&raw[..BEACON_PKE_VEC_PACKED_BYTES])?,
        unpack_vec_23(&raw[BEACON_PKE_VEC_PACKED_BYTES..])?,
    ))
}

/// Verifies one dealer's private batch share (`real_share_bytes` + `mask_share_bytes`) for
/// `recipient_id` against its public `pk_contributions` and [`BeaconDealerProof`] (`>= 131.8`-bit
/// Proven Johnson-Bound STARK + `2^{-140}` Schwartz-Zippel soundness across all rounds, `P1-3`).
pub fn verify_beacon_dealer_share(
    chain_id: &str,
    params: &BeaconBatchParams,
    recipient_id: NodeId,
    real_share_bytes: &[u8],
    mask_share_bytes: &[u8],
    pad_bytes: &[u8],
    pk_contributions: &[ByteBuf],
    proof: &BeaconDealerProof,
) -> Result<(), String> {
    params.validate()?;
    let t = params.threshold as usize;
    let count = params.count as usize;
    let pair_len = 2 * BEACON_PKE_VEC_PACKED_BYTES;
    let num_chunks = count.div_ceil(BEACON_DEALER_CHUNK_ROUNDS);
    if !params.members.contains(&recipient_id)
        || real_share_bytes.len() != count * pair_len
        || mask_share_bytes.len() != BEACON_DEALER_MASK_COUNT * pair_len
        || pk_contributions.len() != count
        || !proof.member_share_hashes.keys().eq(params.members.iter())
        || proof.mask_pks.len() != BEACON_DEALER_MASK_COUNT
        || proof.masked_higher_degrees.len() != BEACON_DEALER_MASK_COUNT * (t - 1)
        || pad_bytes.len() != (count + 1) * BEACON_BIND_BYTES
        || proof.pad_polynomials.len() != t * BEACON_BIND_BYTES
        || proof.chunk_proofs.len() != num_chunks
    {
        return Err("INVALID_BEACON_DEALER_PROOF_SHAPE".into());
    }

    // 1. Verify recipient's pre-challenge share hash commitment.
    let expected_share_hash = member_share_hash(
        params.batch_id,
        recipient_id,
        real_share_bytes,
        mask_share_bytes,
        pad_bytes,
    );
    if !ct_eq_bytes(
        &expected_share_hash,
        proof.member_share_hashes[&recipient_id].as_ref(),
    ) {
        return Err("BEACON_DEALER_SHARE_HASH_MISMATCH".into());
    }

    // 2. Derive Stage 1 `\alpha` and verify every `BeaconShortnessAir` chunk STARK proof,
    //    accumulating `(S^*_c(0), E^*_c(0)) = \sum_{ch} W^*_{ch, c} mod Q`.
    let chunk_coms: Vec<[u8; 32]> = proof
        .chunk_proofs
        .iter()
        .map(|cp| *cp.const_commitment)
        .collect();
    let (stage1_seed, alphas) = derive_dealer_stage1_alphas(
        chain_id,
        params,
        pk_contributions,
        &proof.member_share_hashes,
        &proof.mask_pks,
        &chunk_coms,
    )?;

    verify_dealer_pads(
        &stage1_seed,
        recipient_id,
        pad_bytes,
        &proof.pad_polynomials,
        t,
    )?;
    let q = BEACON_PKE_Q as i64;
    let mut s_star_0 = [[Poly::ZERO; BEACON_PKE_K]; BEACON_DEALER_MASK_COUNT];
    let mut e_star_0 = [[Poly::ZERO; BEACON_PKE_K]; BEACON_DEALER_MASK_COUNT];
    for (ch, cp) in proof.chunk_proofs.iter().enumerate() {
        if cp.chunk_masked_consts.len() != BEACON_DEALER_MASK_COUNT {
            return Err("INVALID_BEACON_CHUNK_MASKED_CONSTS_LEN".into());
        }
        let start = ch * BEACON_DEALER_CHUNK_ROUNDS;
        let chunk_rounds = (count - start).min(BEACON_DEALER_CHUNK_ROUNDS);
        let mut chunk_alphas = [[0u32; BEACON_DEALER_CHUNK_ROUNDS]; BEACON_DEALER_MASK_COUNT];
        for r_off in 0..chunk_rounds {
            for c in 0..BEACON_DEALER_MASK_COUNT {
                chunk_alphas[c][r_off] = alphas[start + r_off][c];
            }
        }
        let mut flat_evals =
            Box::new([[0u32; rta_zk::BEACON_AIR_COORDS]; BEACON_DEALER_MASK_COUNT]);
        for c in 0..BEACON_DEALER_MASK_COUNT {
            let (s_part, e_part) = unpack_pair_23(&cp.chunk_masked_consts[c])?;
            for k in 0..BEACON_PKE_K {
                for m in 0..BEACON_PKE_N {
                    flat_evals[c][k * BEACON_PKE_N + m] = s_part[k].0[m] as u32;
                    flat_evals[c][(BEACON_PKE_K + k) * BEACON_PKE_N + m] = e_part[k].0[m] as u32;
                    s_star_0[c][k].0[m] =
                        ((s_star_0[c][k].0[m] as i64 + s_part[k].0[m] as i64) % q) as i32;
                    e_star_0[c][k].0[m] =
                        ((e_star_0[c][k].0[m] as i64 + e_part[k].0[m] as i64) % q) as i32;
                }
            }
        }
        let rlc_betas =
            derive_dealer_stage2_rlc_betas(&stage1_seed, ch as u32, &cp.chunk_masked_consts);
        let stmt = rta_zk::BeaconShortnessStatement {
            batch_id: params.batch_id,
            chunk_idx: ch as u32,
            chunk_rounds,
            const_commitment: *cp.const_commitment,
            alphas: chunk_alphas,
            rlc_betas,
            masked_const_evals: &flat_evals,
        };
        rta_zk::verify_beacon_shortness_chunk(&stmt, &cp.stark_proof)?;
    }

    // 3. Verify `A * S^*_c(0) + E^*_c(0) == mask_pks[c] + \sum_r \alpha_{c,r} pk_{r,j} (mod Q)`.
    let a_hat = expand_beacon_a_ntt(chain_id, params.batch_id);
    let mut unpacked_pks = Vec::with_capacity(count);
    for raw_pk in pk_contributions {
        unpacked_pks.push(unpack_vec_23(raw_pk)?);
    }
    for c in 0..BEACON_DEALER_MASK_COUNT {
        let lhs_pk = mat_mul_a_plus_e(&a_hat, &s_star_0[c], &e_star_0[c]);
        let mut rhs_pk = unpack_vec_23(&proof.mask_pks[c])?;
        for r in 0..count {
            let alpha = alphas[r][c] as i64;
            for k in 0..BEACON_PKE_K {
                for m in 0..BEACON_PKE_N {
                    rhs_pk[k].0[m] = ((rhs_pk[k].0[m] as i64
                        + alpha * (unpacked_pks[r][k].0[m] as i64))
                        % q) as i32;
                }
            }
        }
        if lhs_pk != rhs_pk {
            return Err("BEACON_DEALER_PK_OPENING_MISMATCH".into());
        }
    }

    // 4. Verify individual degree-`< t` Shamir evaluations for BOTH `S_r(x_i)` AND `E_r(x_i)`.
    let mut lhs_s = [[Poly::ZERO; BEACON_PKE_K]; BEACON_DEALER_MASK_COUNT];
    let mut lhs_e = [[Poly::ZERO; BEACON_PKE_K]; BEACON_DEALER_MASK_COUNT];
    for c in 0..BEACON_DEALER_MASK_COUNT {
        let (mut u_i, mut v_i) = unpack_pair_23(&mask_share_bytes[c * pair_len..(c + 1) * pair_len])?;
        lhs_s[c] = u_i;
        lhs_e[c] = v_i;
        for p in u_i.iter_mut().chain(v_i.iter_mut()) {
            p.zeroize();
        }
    }
    for r in 0..count {
        let (mut s_i, mut e_i) = unpack_pair_23(&real_share_bytes[r * pair_len..(r + 1) * pair_len])?;
        for c in 0..BEACON_DEALER_MASK_COUNT {
            let alpha = alphas[r][c] as i64;
            for k in 0..BEACON_PKE_K {
                for m in 0..BEACON_PKE_N {
                    lhs_s[c][k].0[m] =
                        ((lhs_s[c][k].0[m] as i64 + alpha * (s_i[k].0[m] as i64)) % q) as i32;
                    lhs_e[c][k].0[m] =
                        ((lhs_e[c][k].0[m] as i64 + alpha * (e_i[k].0[m] as i64)) % q) as i32;
                }
            }
        }
        for p in s_i.iter_mut().chain(e_i.iter_mut()) {
            p.zeroize();
        }
    }

    let x_i = mod_q(recipient_id as i64) as i64;
    for c in 0..BEACON_DEALER_MASK_COUNT {
        let mut rhs_s = s_star_0[c];
        let mut rhs_e = e_star_0[c];
        let mut x_pow = x_i;
        for d in 1..t {
            let (s_cd, e_cd) =
                unpack_pair_23(&proof.masked_higher_degrees[c * (t - 1) + (d - 1)])?;
            for k in 0..BEACON_PKE_K {
                for m in 0..BEACON_PKE_N {
                    rhs_s[k].0[m] =
                        ((rhs_s[k].0[m] as i64 + x_pow * (s_cd[k].0[m] as i64)) % q) as i32;
                    rhs_e[k].0[m] =
                        ((rhs_e[k].0[m] as i64 + x_pow * (e_cd[k].0[m] as i64)) % q) as i32;
                }
            }
            x_pow = (x_pow * x_i) % q;
        }
        if lhs_s[c] != rhs_s || lhs_e[c] != rhs_e {
            for arr in lhs_s.iter_mut().chain(lhs_e.iter_mut()) {
                for p in arr.iter_mut() {
                    p.zeroize();
                }
            }
            return Err("BEACON_DEALER_SHAMIR_DEGREE_VERIFICATION_FAILED".into());
        }
    }
    for arr in lhs_s.iter_mut().chain(lhs_e.iter_mut()) {
        for p in arr.iter_mut() {
            p.zeroize();
        }
    }
    Ok(())
}

/// One dealer's contribution to a batch: the public `pk_{r,j} = A s_{r,j} + e_{r,j}` of every
/// round, a [`BeaconDealerProof`] proving exact constant-term shortness and individual Shamir
/// degree `< t` across all rounds, and for every member the packed real Shamir shares (`shares`:
/// `count * 8,832 B`) plus the `7` sacrificial masking shares (`mask_shares`: `7 * 8,832 B`).
pub struct BeaconDealing {
    pub pk_contributions: Vec<ByteBuf>,
    pub dealer_proof: BeaconDealerProof,
    pub shares: BTreeMap<NodeId, zeroize::Zeroizing<Vec<u8>>>,
    pub mask_shares: BTreeMap<NodeId, zeroize::Zeroizing<Vec<u8>>>,
    pub pad_shares: BTreeMap<NodeId, zeroize::Zeroizing<Vec<u8>>>,
}

/// Runs ONE dealer of a batch with the dealer's own private `rng`: draws short
/// `(s_{r,j}, e_{r,j}) <- CBD_4^6` per round, Shamir-shares them at degree `threshold - 1` over
/// `F_{Q_MLDSA}`, and generates the zero-knowledge [`BeaconDealerProof`] (`P1-3`).
pub fn beacon_deal_batch<R: rand::Rng>(
    chain_id: &str,
    params: &BeaconBatchParams,
    rng: &mut R,
) -> Result<BeaconDealing, String> {
    beacon_deal_batch_inner(chain_id, params, rng, true)
}

pub(super) fn beacon_deal_batch_inner<R: rand::Rng>(
    chain_id: &str,
    params: &BeaconBatchParams,
    rng: &mut R,
    prove_dealer: bool,
) -> Result<BeaconDealing, String> {
    params.validate()?;
    let a_hat = expand_beacon_a_ntt(chain_id, params.batch_id);
    let q = BEACON_PKE_Q as i64;
    let t = params.threshold as usize;
    let n = params.members.len();
    let count = params.count as usize;
    let pair_len = 2 * BEACON_PKE_VEC_PACKED_BYTES;
    let xs: Vec<i64> = params
        .members
        .iter()
        .map(|&id| mod_q(id as i64) as i64)
        .collect();
    let mut shares: BTreeMap<NodeId, zeroize::Zeroizing<Vec<u8>>> = params
        .members
        .iter()
        .map(|&id| (id, zeroize::Zeroizing::new(Vec::with_capacity(count * (pair_len + BEACON_BIND_BYTES)))))
        .collect();
    let mut mask_shares: BTreeMap<NodeId, zeroize::Zeroizing<Vec<u8>>> = params
        .members
        .iter()
        .map(|&id| {
            let cap = if prove_dealer {
                BEACON_DEALER_MASK_COUNT * pair_len
            } else {
                0
            };
            (id, zeroize::Zeroizing::new(Vec::with_capacity(cap)))
        })
        .collect();

    let mut pk_contributions = Vec::with_capacity(count);
    let mut short_consts = zeroize::Zeroizing::new(vec![
        [0i8; rta_zk::BEACON_AIR_COORDS];
        if prove_dealer { count } else { 0 }
    ]);
    let mut real_s_deg = zeroize::Zeroizing::new(vec![
        [Poly::ZERO; BEACON_PKE_K];
        if prove_dealer { count * (t - 1) } else { 0 }
    ]);
    let mut real_e_deg = zeroize::Zeroizing::new(vec![
        [Poly::ZERO; BEACON_PKE_K];
        if prove_dealer { count * (t - 1) } else { 0 }
    ]);

    let mut s_deg = vec![[Poly::ZERO; BEACON_PKE_K]; t - 1];
    let mut e_deg = vec![[Poly::ZERO; BEACON_PKE_K]; t - 1];
    let mut s_sh = vec![[Poly::ZERO; BEACON_PKE_K]; n];
    let mut e_sh = vec![[Poly::ZERO; BEACON_PKE_K]; n];
    for r in 0..count {
        let mut dealer_seed = [0u8; 32];
        rng.fill(&mut dealer_seed);
        let mut h = Shake256::default();
        shake::Update::update(&mut h, b"QTN-BEACON-DEALER-CBD4-V1|");
        shake::Update::update(&mut h, &dealer_seed);
        dealer_seed.zeroize();
        let mut xof = h.finalize_xof();
        let mut s_j: [Poly; BEACON_PKE_K] = core::array::from_fn(|_| sample_cbd4_poly(&mut xof));
        let mut e_j: [Poly; BEACON_PKE_K] = core::array::from_fn(|_| sample_cbd4_poly(&mut xof));
        if prove_dealer {
            for k in 0..BEACON_PKE_K {
                for m in 0..BEACON_PKE_N {
                    short_consts[r][k * BEACON_PKE_N + m] = center_mod(s_j[k].0[m]) as i8;
                    short_consts[r][(BEACON_PKE_K + k) * BEACON_PKE_N + m] =
                        center_mod(e_j[k].0[m]) as i8;
                }
            }
        }
        let pk_j = mat_mul_a_plus_e(&a_hat, &s_j, &e_j);
        pk_contributions.push(ByteBuf::from(pack_vec_23(&pk_j)));
        for (secret, deg_polys, out) in [
            (&s_j, &mut s_deg, &mut s_sh),
            (&e_j, &mut e_deg, &mut e_sh),
        ] {
            for k in 0..BEACON_PKE_K {
                for m in 0..BEACON_PKE_N {
                    for d_poly in deg_polys.iter_mut() {
                        d_poly[k].0[m] = rng.random_range(0..BEACON_PKE_Q) as i32;
                    }
                    let c0 = mod_q(secret[k].0[m] as i64) as i64;
                    for (idx, &x) in xs.iter().enumerate() {
                        let mut v = 0i64;
                        for d in (1..t).rev() {
                            v = (v * x + deg_polys[d - 1][k].0[m] as i64) % q;
                        }
                        v = (v * x + c0) % q;
                        out[idx][k].0[m] = v as i32;
                    }
                }
            }
        }
        if prove_dealer {
            for d in 0..(t - 1) {
                real_s_deg[r * (t - 1) + d] = s_deg[d];
                real_e_deg[r * (t - 1) + d] = e_deg[d];
            }
        }
        for (idx, id) in params.members.iter().enumerate() {
            let buf = shares.get_mut(id).ok_or("BEACON_MEMBER_NOT_IN_BATCH")?;
            for v in [&s_sh[idx], &e_sh[idx]] {
                let mut packed = pack_vec_23(v);
                buf.extend_from_slice(&packed);
                packed.zeroize();
            }
        }
        for p in s_j.iter_mut().chain(e_j.iter_mut()) {
            p.zeroize();
        }
        for v in s_deg.iter_mut().chain(e_deg.iter_mut()) {
            for p in v.iter_mut() {
                p.zeroize();
            }
        }
    }
    for v in s_sh.iter_mut().chain(e_sh.iter_mut()) {
        for p in v.iter_mut() {
            p.zeroize();
        }
    }

    if !prove_dealer {
        return Ok(BeaconDealing {
            pk_contributions,
            dealer_proof: BeaconDealerProof::default(),
            shares,
            mask_shares,
            pad_shares: BTreeMap::new(),
        });
    }

    // Sample `7` uniform sacrificial degree-`< t` masking polynomials `(U_c(x), V_c(x))`.
    let mut u_const = zeroize::Zeroizing::new([[Poly::ZERO; BEACON_PKE_K]; BEACON_DEALER_MASK_COUNT]);
    let mut v_const = zeroize::Zeroizing::new([[Poly::ZERO; BEACON_PKE_K]; BEACON_DEALER_MASK_COUNT]);
    let mut u_deg =
        zeroize::Zeroizing::new(vec![[Poly::ZERO; BEACON_PKE_K]; BEACON_DEALER_MASK_COUNT * (t - 1)]);
    let mut v_deg =
        zeroize::Zeroizing::new(vec![[Poly::ZERO; BEACON_PKE_K]; BEACON_DEALER_MASK_COUNT * (t - 1)]);
    let mut mask_pks = Vec::with_capacity(BEACON_DEALER_MASK_COUNT);
    for c in 0..BEACON_DEALER_MASK_COUNT {
        for k in 0..BEACON_PKE_K {
            for m in 0..BEACON_PKE_N {
                u_const[c][k].0[m] = rng.random_range(0..BEACON_PKE_Q) as i32;
                v_const[c][k].0[m] = rng.random_range(0..BEACON_PKE_Q) as i32;
                for d in 0..(t - 1) {
                    u_deg[c * (t - 1) + d][k].0[m] = rng.random_range(0..BEACON_PKE_Q) as i32;
                    v_deg[c * (t - 1) + d][k].0[m] = rng.random_range(0..BEACON_PKE_Q) as i32;
                }
            }
        }
        let mpk = mat_mul_a_plus_e(&a_hat, &u_const[c], &v_const[c]);
        mask_pks.push(ByteBuf::from(pack_vec_23(&mpk)));
        for (idx, &x) in xs.iter().enumerate() {
            let mut u_i = [Poly::ZERO; BEACON_PKE_K];
            let mut v_i = [Poly::ZERO; BEACON_PKE_K];
            for k in 0..BEACON_PKE_K {
                for m in 0..BEACON_PKE_N {
                    let mut acc_u = 0i64;
                    let mut acc_v = 0i64;
                    for d in (0..(t - 1)).rev() {
                        acc_u = (acc_u * x + u_deg[c * (t - 1) + d][k].0[m] as i64) % q;
                        acc_v = (acc_v * x + v_deg[c * (t - 1) + d][k].0[m] as i64) % q;
                    }
                    acc_u = (acc_u * x + u_const[c][k].0[m] as i64) % q;
                    acc_v = (acc_v * x + v_const[c][k].0[m] as i64) % q;
                    u_i[k].0[m] = acc_u as i32;
                    v_i[k].0[m] = acc_v as i32;
                }
            }
            let id = params.members[idx];
            let mbuf = mask_shares.get_mut(&id).ok_or("BEACON_MEMBER_NOT_IN_BATCH")?;
            let mut packed = pack_pair_23(&u_i, &v_i);
            mbuf.extend_from_slice(&packed);
            packed.zeroize();
            for p in u_i.iter_mut().chain(v_i.iter_mut()) {
                p.zeroize();
            }
        }
    }

    // Additively split `(U_c(0), V_c(0))` into `num_chunks` independent uniform masks mod `Q`
    // and commit each chunk via `Poseidon2` BEFORE drawing Fiat-Shamir `\alpha`.
    let num_chunks = count.div_ceil(BEACON_DEALER_CHUNK_ROUNDS);
    let mut chunk_masks: Vec<Box<[[u32; rta_zk::BEACON_AIR_COORDS]; BEACON_DEALER_MASK_COUNT]>> =
        (0..num_chunks)
            .map(|_| Box::new([[0u32; rta_zk::BEACON_AIR_COORDS]; BEACON_DEALER_MASK_COUNT]))
            .collect();
    for c in 0..BEACON_DEALER_MASK_COUNT {
        for k in 0..BEACON_PKE_K {
            for m in 0..BEACON_PKE_N {
                let u_idx = k * BEACON_PKE_N + m;
                let v_idx = (BEACON_PKE_K + k) * BEACON_PKE_N + m;
                let mut sum_u = 0i64;
                let mut sum_v = 0i64;
                for ch_mask in chunk_masks.iter_mut().take(num_chunks - 1) {
                    let ru = rng.random_range(0..BEACON_PKE_Q) as u32;
                    let rv = rng.random_range(0..BEACON_PKE_Q) as u32;
                    ch_mask[c][u_idx] = ru;
                    ch_mask[c][v_idx] = rv;
                    sum_u = (sum_u + ru as i64) % q;
                    sum_v = (sum_v + rv as i64) % q;
                }
                chunk_masks[num_chunks - 1][c][u_idx] =
                    (u_const[c][k].0[m] as i64 - sum_u).rem_euclid(q) as u32;
                chunk_masks[num_chunks - 1][c][v_idx] =
                    (v_const[c][k].0[m] as i64 - sum_v).rem_euclid(q) as u32;
            }
        }
    }

    let mut chunk_salts = zeroize::Zeroizing::new(vec![[0u8; 32]; num_chunks]);
    let mut chunk_coms = Vec::with_capacity(num_chunks);
    for ch in 0..num_chunks {
        rng.fill(&mut chunk_salts[ch]);
        let start = ch * BEACON_DEALER_CHUNK_ROUNDS;
        let end = (start + BEACON_DEALER_CHUNK_ROUNDS).min(count);
        let com = rta_zk::compute_beacon_shortness_commitment(
            params.batch_id,
            ch as u32,
            &short_consts[start..end],
            &chunk_masks[ch],
            &chunk_salts[ch],
        )?;
        chunk_coms.push(com);
    }

    // Commit both the real pads and fresh sacrificial masks before deriving weights.
    let pad_coeffs = zeroize::Zeroizing::new(
        (0..(count + 1) * 7 * t)
            .map(|_| rng.random_range(0..BEACON_PKE_Q))
            .collect::<Vec<_>>(),
    );
    let pad_shares: BTreeMap<_, _> = params
        .members
        .iter()
        .map(|&id| {
            let mut buf =
                zeroize::Zeroizing::new(Vec::with_capacity((count + 1) * BEACON_BIND_BYTES));
            for p in pad_coeffs.chunks_exact(t) {
                buf.extend_from_slice(&eval_pad(p, id).to_be_bytes());
            }
            (id, buf)
        })
        .collect();
    let member_share_hashes: BTreeMap<NodeId, ByteArray<32>> = params
        .members
        .iter()
        .map(|&id| {
            let digest = member_share_hash(
                params.batch_id,
                id,
                shares[&id].as_slice(),
                mask_shares[&id].as_slice(),
                &pad_shares[&id],
            );
            (id, ByteArray::new(digest))
        })
        .collect();

    let (stage1_seed, alphas) = derive_dealer_stage1_alphas(
        chain_id,
        params,
        &pk_contributions,
        &member_share_hashes,
        &mask_pks,
        &chunk_coms,
    )?;

    let pad_polynomials = project_dealer_pads(&stage1_seed, &pad_coeffs, t);
    let pad_polynomials = ByteBuf::from(
        pad_polynomials
            .iter()
            .flat_map(|c| c.to_be_bytes())
            .collect::<Vec<_>>(),
    );
    let mut chunk_proofs = Vec::with_capacity(num_chunks);
    for ch in 0..num_chunks {
        let start = ch * BEACON_DEALER_CHUNK_ROUNDS;
        let end = (start + BEACON_DEALER_CHUNK_ROUNDS).min(count);
        let chunk_rounds = end - start;
        let mut chunk_alphas = [[0u32; BEACON_DEALER_CHUNK_ROUNDS]; BEACON_DEALER_MASK_COUNT];
        for r_off in 0..chunk_rounds {
            for c in 0..BEACON_DEALER_MASK_COUNT {
                chunk_alphas[c][r_off] = alphas[start + r_off][c];
            }
        }
        let mut flat_evals =
            Box::new([[0u32; rta_zk::BEACON_AIR_COORDS]; BEACON_DEALER_MASK_COUNT]);
        let mut chunk_masked_consts = Vec::with_capacity(BEACON_DEALER_MASK_COUNT);
        for c in 0..BEACON_DEALER_MASK_COUNT {
            let mut s_part = [Poly::ZERO; BEACON_PKE_K];
            let mut e_part = [Poly::ZERO; BEACON_PKE_K];
            for k in 0..BEACON_PKE_K {
                for m in 0..BEACON_PKE_N {
                    let u_idx = k * BEACON_PKE_N + m;
                    let v_idx = (BEACON_PKE_K + k) * BEACON_PKE_N + m;
                    let mut acc_s = chunk_masks[ch][c][u_idx] as i64;
                    let mut acc_e = chunk_masks[ch][c][v_idx] as i64;
                    for r_off in 0..chunk_rounds {
                        let a = chunk_alphas[c][r_off] as i64;
                        acc_s += a * (short_consts[start + r_off][u_idx] as i64);
                        acc_e += a * (short_consts[start + r_off][v_idx] as i64);
                    }
                    let ws = acc_s.rem_euclid(q) as u32;
                    let we = acc_e.rem_euclid(q) as u32;
                    flat_evals[c][u_idx] = ws;
                    flat_evals[c][v_idx] = we;
                    s_part[k].0[m] = ws as i32;
                    e_part[k].0[m] = we as i32;
                }
            }
            chunk_masked_consts.push(ByteBuf::from(pack_pair_23(&s_part, &e_part)));
        }
        let rlc_betas =
            derive_dealer_stage2_rlc_betas(&stage1_seed, ch as u32, &chunk_masked_consts);
        let stmt = rta_zk::BeaconShortnessStatement {
            batch_id: params.batch_id,
            chunk_idx: ch as u32,
            chunk_rounds,
            const_commitment: chunk_coms[ch],
            alphas: chunk_alphas,
            rlc_betas,
            masked_const_evals: &flat_evals,
        };
        let stark_proof = rta_zk::prove_beacon_shortness_chunk(
            &stmt,
            &short_consts[start..end],
            &chunk_masks[ch],
            &chunk_salts[ch],
        )?;
        for row in chunk_masks[ch].iter_mut() {
            row.zeroize();
        }
        chunk_proofs.push(BeaconShortnessChunkProof {
            const_commitment: ByteArray::new(chunk_coms[ch]),
            chunk_masked_consts,
            stark_proof: ByteBuf::from(stark_proof),
        });
    }

    let mut masked_higher_degrees = Vec::with_capacity(BEACON_DEALER_MASK_COUNT * (t - 1));
    for c in 0..BEACON_DEALER_MASK_COUNT {
        for d in 0..(t - 1) {
            let mut acc_s = u_deg[c * (t - 1) + d];
            let mut acc_e = v_deg[c * (t - 1) + d];
            for r in 0..count {
                let alpha = alphas[r][c] as i64;
                let rs = &real_s_deg[r * (t - 1) + d];
                let re = &real_e_deg[r * (t - 1) + d];
                for k in 0..BEACON_PKE_K {
                    for m in 0..BEACON_PKE_N {
                        acc_s[k].0[m] =
                            ((acc_s[k].0[m] as i64 + alpha * (rs[k].0[m] as i64)) % q) as i32;
                        acc_e[k].0[m] =
                            ((acc_e[k].0[m] as i64 + alpha * (re[k].0[m] as i64)) % q) as i32;
                    }
                }
            }
            masked_higher_degrees.push(ByteBuf::from(pack_pair_23(&acc_s, &acc_e)));
        }
    }

    Ok(BeaconDealing {
        pk_contributions,
        dealer_proof: BeaconDealerProof {
            member_share_hashes,
            mask_pks,
            masked_higher_degrees,
            chunk_proofs,
            pad_polynomials,
        },
        shares,
        mask_shares,
        pad_shares,
    })
}

/// Sums every dealer's public contributions into the batch's round keys
/// (`pk_r = sum_j pk_{r,j}`) and returns them with `batch_pk_root` and their inclusion proofs.
pub fn assemble_beacon_round_pks(
    params: &BeaconBatchParams,
    contributions: &BTreeMap<NodeId, Vec<ByteBuf>>,
) -> Result<(Vec<BeaconRoundPublicKey>, [u8; 32], Vec<BeaconMerkleProof>), String> {
    params.validate()?;
    if !contributions.keys().eq(params.members.iter()) {
        return Err("BEACON_CONTRIBUTIONS_INCOMPLETE".into());
    }
    let count = params.count as usize;
    if contributions.values().any(|c| c.len() != count) {
        return Err("INVALID_BEACON_CONTRIBUTION_LEN".into());
    }
    let mut pks = Vec::with_capacity(count);
    let mut leaves = Vec::with_capacity(count);
    for off in 0..count {
        let round = params.start_round + off as u64;
        let mut sum = [Poly::ZERO; BEACON_PKE_K];
        for c in contributions.values() {
            let v = unpack_vec_23(&c[off])?;
            for k in 0..BEACON_PKE_K {
                sum[k] = sum[k].add(&v[k]);
            }
        }
        let pk = BeaconRoundPublicKey {
            batch_id: params.batch_id,
            round,
            pk_packed: ByteBuf::from(pack_vec_23(&sum)),
        };
        leaves.push(merkle_leaf_hash(PK_TREE_DOMAIN, round, &pk.digest()));
        pks.push(pk);
    }
    let (root, proofs) = build_merkle_tree(PK_TREE_DOMAIN, &leaves);
    Ok((pks, root, proofs))
}
