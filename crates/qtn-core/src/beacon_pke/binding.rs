use super::*;

/// Seven independent field elements per round. The dealer samples an
/// independent polynomial (including its constant) for each lane. Only each
/// recipient's evaluations travel inside that recipient's encrypted envelope.
pub const BEACON_BIND_BYTES: usize = 7 * 4;
pub(super) const PAIR_BYTES: usize = BEACON_PKE_VEC_PACKED_BYTES * 2;

pub fn deal_beacon_binding_pads<R: rand::Rng>(
    params: &BeaconBatchParams,
    rng: &mut R,
) -> Result<BTreeMap<NodeId, zeroize::Zeroizing<Vec<u8>>>, String> {
    params.validate()?;
    let mut pads: BTreeMap<_, _> = params
        .members
        .iter()
        .map(|&id| (id, zeroize::Zeroizing::new(Vec::with_capacity(params.count as usize * BEACON_BIND_BYTES))))
        .collect();
    let mut coeffs = zeroize::Zeroizing::new(vec![0i32; params.threshold as usize]);
    for _ in 0..params.count * 7 {
        for c in coeffs.iter_mut() {
            *c = rng.random_range(0..BEACON_PKE_Q);
        }
        for (&id, dst) in &mut pads {
            let x = coeffs.iter().rev().fold(0i32, |v, &c| mod_q(i64::from(v)*i64::from(id)+i64::from(c)));
            dst.extend_from_slice(&x.to_be_bytes());
        }
    }
    Ok(pads)
}

pub(super) fn eval_pad(coefficients: &[i32], id: NodeId) -> i32 {
    coefficients.iter().rev().fold(0, |v, &c| mod_q(i64::from(v) * i64::from(id) + i64::from(c)))
}

// The last seven polynomials are one-time random masks, including their constants.
// The same map is applied to coefficients by the dealer and evaluations by each recipient.
pub(super) fn project_dealer_pads(
    seed: &[u8; 32],
    data: &[i32],
    width: usize,
) -> zeroize::Zeroizing<Vec<i32>> {
    let (pads, masks) = data.split_at(data.len() - 7 * width);
    let mut out = zeroize::Zeroizing::new(masks.to_vec());
    let mut h = Shake256::default();
    shake::Update::update(&mut h, b"QTN-BEACON-DEALER-PADS-V1|");
    shake::Update::update(&mut h, seed);
    let mut xof = h.finalize_xof();
    for lane in out.chunks_exact_mut(width) {
        for poly in pads.chunks_exact(width) {
            let weight = loop {
                let mut raw = [0u8; 4];
                shake::XofReader::read(&mut xof, &mut raw);
                let n = u32::from_le_bytes(raw) & 0x7f_ffff;
                if n < BEACON_PKE_Q as u32 {
                    break i64::from(n);
                }
            };
            for (v, &c) in lane.iter_mut().zip(poly) {
                *v = mod_q(i64::from(*v) + weight * i64::from(c));
            }
        }
    }
    out
}

pub(super) fn verify_dealer_pads(
    seed: &[u8; 32],
    id: NodeId,
    pads: &[u8],
    proof: &[u8],
    t: usize,
) -> Result<(), String> {
    let mut values = zeroize::Zeroizing::new(Vec::with_capacity(pads.len() / 4));
    for word in pads.chunks_exact(4) {
        values.push(binding_word(word)?);
    }
    let expected = project_dealer_pads(seed, &values, 1);
    for (&value, raw) in expected.iter().zip(proof.chunks_exact(t * 4)) {
        let poly = raw
            .chunks_exact(4)
            .map(binding_word)
            .collect::<Result<Vec<_>, _>>()?;
        if value != eval_pad(&poly, id) {
            return Err("INVALID_BEACON_DEALER_PAD_POLYNOMIAL".into());
        }
    }
    Ok(())
}

pub(super) fn binding_word(raw: &[u8]) -> Result<i32, String> {
    let x = i32::from_be_bytes(raw.try_into().map_err(|_| "wrong binding length")?);
    if !(0..BEACON_PKE_Q).contains(&x) {
        return Err("invalid beacon binding scalar".into());
    }
    Ok(x)
}

/// The challenge is fixed by all signed acceptance roots before any response.
pub fn beacon_binding_challenge(
    chain: &str,
    manifest: &BeaconPkBatchManifest,
) -> Result<[u8; 32], String> {
    let mut base = manifest.clone();
    base.member_checks.clear();
    let mut h = Sha3_256::new();
    h.update(b"QTN-BEACON-MASKED-CHECK-V1|");
    h.update(base.signing_digest(chain)?);
    Ok(h.finalize().into())
}

pub(super) fn project_member(
    challenge: &[u8; 32],
    round: u64,
    s: &[Poly; BEACON_PKE_K],
    e: &[Poly; BEACON_PKE_K],
    pad: &[u8],
) -> Result<[u8; BEACON_BIND_BYTES], String> {
    if pad.len() != BEACON_BIND_BYTES {
        return Err("missing private beacon check pad".into());
    }
    let mut h = Shake256::default();
    shake::Update::update(&mut h, challenge);
    shake::Update::update(&mut h, &round.to_be_bytes());
    let mut xof = h.finalize_xof();
    let mut out = [0; BEACON_BIND_BYTES];
    for (lane, word) in out.chunks_exact_mut(4).zip(pad.chunks_exact(4)) {
        let mut acc = i64::from(binding_word(word)?);
        for p in s.iter().chain(e) {
            let weights = sample_uniform_poly_q(&mut xof);
            for (&x, w) in p.0.iter().zip(weights.0) {
                acc += i64::from(x) * i64::from(w);
            }
        }
        lane.copy_from_slice(&mod_q(acc).to_be_bytes());
    }
    Ok(out)
}

pub fn beacon_member_check(
    challenge: &[u8; 32],
    round: u64,
    raw: &[u8],
) -> Result<[u8; BEACON_BIND_BYTES], String> {
    if raw.len() != PAIR_BYTES + BEACON_BIND_BYTES {
        return Err("missing beacon binding pad".into());
    }
    let (mut s, mut e) = unpack_pair_23(&raw[..PAIR_BYTES])?;
    let check = project_member(challenge, round, &s, &e, &raw[PAIR_BYTES..]);
    s.zeroize();
    e.zeroize();
    check
}

/// Check the complete response polynomial without opening its masked constant.
pub fn verify_beacon_member_checks(m: &BeaconPkBatchManifest) -> Result<(), String> {
    let len = m.round_count()? as usize * BEACON_BIND_BYTES;
    if !m.member_checks.keys().eq(m.member_share_roots.keys())
        || m.member_checks.values().any(|row| row.len() != len)
    {
        return Err("BEACON_BATCH_INCOMPLETE_MEMBER_CHECKS".into());
    }
    let ids: Vec<_> = m.member_checks.keys().copied().collect();
    lagrange_mldsa_q_at_zero(&ids)?;
    let t = m.threshold as usize;
    let rows: Vec<Vec<i32>> = m.member_checks.values().map(|r|
        r.chunks_exact(4).map(binding_word).collect::<Result<_,_>>()).collect::<Result<_,_>>()?;
    for (off, &x) in ids[t..].iter().enumerate() {
        let mut predicted = vec![0i64; len / 4];
        for (i, &a) in ids[..t].iter().enumerate() {
            let mut w = 1i64;
            for &b in ids[..t].iter().filter(|&&b| b != a) {
                let inv = inv_mod_q(mod_q(i64::from(a) - i64::from(b)))?;
                w = i64::from(mod_q(w * (i64::from(x) - i64::from(b))));
                w = i64::from(mod_q(w * i64::from(inv)));
            }
            for (acc, &value) in predicted.iter_mut().zip(&rows[i]) {
                *acc += w * i64::from(value);
            }
        }
        if predicted
            .into_iter()
            .map(mod_q)
            .ne(rows[t + off].iter().copied())
        {
            return Err("INCONSISTENT_BEACON_MEMBER_CHECKS".into());
        }
    }
    Ok(())
}

pub fn image_digest(raw: &[u8]) -> ByteArray<32> {
    let mut h = Sha3_256::new();
    h.update(b"QTN-BEACON-SHARE-IMAGE-V1|");
    h.update(raw);
    ByteArray::new(h.finalize().into())
}

/// Public A*S(x_i)+E(x_i) of a packed, already authenticated round share.
pub fn beacon_member_image(chain: &str, batch: u64, packed: &[u8]) -> Result<ByteBuf, String> {
    let packed = if packed.len() == PAIR_BYTES + BEACON_BIND_BYTES {
        &packed[..PAIR_BYTES]
    } else {
        packed
    };
    let (mut s, mut e) = unpack_pair_23(packed)?;
    let image = mat_mul_a_plus_e(&expand_beacon_a_ntt(chain, batch), &s, &e);
    s.zeroize();
    e.zeroize();
    Ok(pack_vec_23(&image).into())
}

/// Validate all degree-(t-1) public evaluations against the accepted constant term.
/// Hash commitments to the full private pairs remain mandatory as well.
pub fn verify_beacon_member_images(
    params: &BeaconBatchParams,
    images: &BTreeMap<NodeId, Vec<ByteBuf>>,
    pk_root: &[u8; 32],
) -> Result<BTreeMap<NodeId, Vec<ByteArray<32>>>, String> {
    params.validate()?;
    if !images.keys().eq(params.members.iter())
        || images
            .values()
            .any(|row| row.len() != params.count as usize)
    {
        return Err("incomplete beacon share images".into());
    }
    lagrange_mldsa_q_at_zero(&params.members)?;
    let t = params.threshold as usize;
    let basis = &params.members[..t];
    let checks = std::iter::once(0)
        .chain(params.members[t..].iter().copied())
        .map(|x| {
            let mut weights = Vec::with_capacity(t);
            for &a in basis {
                let mut w = 1i64;
                for &b in basis.iter().filter(|&&b| b != a) {
                    let inv = inv_mod_q(mod_q(a as i64 - b as i64))?;
                    w = mod_q(w * mod_q(x as i64 - b as i64) as i64) as i64;
                    w = mod_q(w * inv as i64) as i64;
                }
                weights.push(w);
            }
            Ok((x, weights))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let mut leaves = Vec::new();
    for off in 0..params.count as usize {
        let values = basis
            .iter()
            .map(|id| unpack_vec_23(&images[id][off]))
            .collect::<Result<Vec<_>, _>>()?;
        for (id, weights) in &checks {
            let mut eval = [Poly::ZERO; BEACON_PKE_K];
            for (k, poly) in eval.iter_mut().enumerate() {
                for (m, v) in poly.0.iter_mut().enumerate() {
                    *v = mod_q(
                        weights
                            .iter()
                            .zip(&values)
                            .map(|(&w, row)| w * row[k].0[m] as i64)
                            .sum(),
                    );
                }
            }
            let raw = pack_vec_23(&eval);
            if *id == 0 {
                let round = params.start_round + off as u64;
                leaves.push(merkle_leaf_hash(
                    PK_TREE_DOMAIN,
                    round,
                    &round_pk_digest(params.batch_id, round, &raw),
                ));
            } else if images[id][off].as_slice() != raw {
                return Err("inconsistent beacon share images".into());
            }
        }
    }
    if build_merkle_tree(PK_TREE_DOMAIN, &leaves).0 != *pk_root {
        return Err("beacon share images differ from accepted public keys".into());
    }
    Ok(images
        .iter()
        .map(|(&id, row)| (id, row.iter().map(|raw| image_digest(raw)).collect()))
        .collect())
}
