use super::*;

// ============================================================================
// Single-Node Channel Engine (Drives Any `TrapdoorMpcChannel` Symmetrically!)
// ============================================================================

/// Opens degree-`deg` Shamir shares across all `n >= deg + 1` members with full Reed-Solomon
/// consistency verification on every redundant point `deg + 1 .. n`.
pub(super) fn channel_open_degree_checked<C: TrapdoorMpcChannel>(
    ch: &mut C,
    phase: u8,
    deg: usize,
    my_shares: &[u32],
) -> Result<Vec<u32>, String> {
    let ids = ch.member_ids().to_vec();
    if ids.len() <= deg {
        return Err(format!(
            "INSUFFICIENT_MEMBERS_FOR_OPENING: n={} <= deg={deg}",
            ids.len()
        ));
    }
    let basis = &ids[..=deg];
    let w_zero = lagrange_weights_at_mp12(basis, 0)?;
    let mut w_checks = Vec::with_capacity(ids.len() - (deg + 1));
    for &chk_id in &ids[deg + 1..] {
        w_checks.push(lagrange_weights_at_mp12(basis, eval_point_mp12(chk_id)?)?);
    }

    let mut opened = Vec::with_capacity(my_shares.len());
    for chunk in my_shares.chunks(MAX_U32_PER_PACKET) {
        let enc = encode_u32_slice(chunk);
        let rows_raw = ch.broadcast_public(phase, &enc)?;
        let mut rows = Vec::with_capacity(ids.len());
        for raw in &rows_raw {
            rows.push(decode_u32_slice(raw, chunk.len())?);
        }
        for idx in 0..chunk.len() {
            for (chk_offset, w_chk) in w_checks.iter().enumerate() {
                let mut interp = 0u32;
                for b in 0..=deg {
                    interp = add_mp12_fast(interp, mul_fast_mp12(w_chk[b], rows[b][idx]));
                }
                let actual = rows[deg + 1 + chk_offset][idx];
                if interp != actual {
                    return Err(format!(
                        "INCONSISTENT_DEGREE_{deg}_SHAMIR_OPENING_AT_MEMBER_{}",
                        ids[deg + 1 + chk_offset]
                    ));
                }
            }
            let mut val0 = 0u32;
            for b in 0..=deg {
                val0 = add_mp12_fast(val0, mul_fast_mp12(w_zero[b], rows[b][idx]));
            }
            opened.push(val0);
        }
    }
    Ok(opened)
}

/// 2-round commit-and-reveal public coin toss over `TrapdoorMpcChannel`, binding the synchronized
/// session transcript digest, round counter, and sorted roster into both commitments and output.
pub(super) fn channel_coin_toss<C: TrapdoorMpcChannel>(ch: &mut C, label: &[u8]) -> Result<[u8; 32], String> {
    let ids = ch.member_ids().to_vec();
    let my_id = ch.local_id();
    let (pre_transcript, pre_round) = ch.transcript_binding();
    let mut my_seed = Zeroizing::new([0u8; 32]);
    ch.rng_mut().fill(&mut *my_seed);

    let commit_of = |peer: NodeId, s: &[u8]| -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"QTN-VETKD-MP12-COIN-COM-V4|");
        h.update(pre_transcript);
        h.update(pre_round.to_be_bytes());
        h.update((ids.len() as u32).to_be_bytes());
        for &member in &ids {
            h.update(member.to_be_bytes());
        }
        h.update((label.len() as u64).to_be_bytes());
        h.update(label);
        h.update(peer.to_be_bytes());
        h.update(s);
        h.finalize().into()
    };
    let my_com = commit_of(my_id, &*my_seed);
    let coms = ch.broadcast_public(1, &my_com)?;
    let revs = ch.broadcast_public(2, &*my_seed)?;
    my_seed.zeroize();
    if coms.len() != ids.len() || revs.len() != ids.len() {
        return Err("INCOMPLETE_VETKD_COIN_ROSTER".into());
    }

    let (post_transcript, post_round) = ch.transcript_binding();
    let mut h_out = Sha3_256::new();
    h_out.update(b"QTN-VETKD-MP12-COIN-OUT-V4|");
    h_out.update(pre_transcript);
    h_out.update(pre_round.to_be_bytes());
    h_out.update(post_transcript);
    h_out.update(post_round.to_be_bytes());
    h_out.update((ids.len() as u32).to_be_bytes());
    for &member in &ids {
        h_out.update(member.to_be_bytes());
    }
    h_out.update((label.len() as u64).to_be_bytes());
    h_out.update(label);
    for ((&peer, com), rev) in ids.iter().zip(&coms).zip(&revs) {
        if com.len() != 32 || rev.len() != 32 {
            return Err("INVALID_COIN_COMMIT_OR_REVEAL_LEN".into());
        }
        if commit_of(peer, rev).as_slice() != com.as_slice() {
            return Err(format!("INVALID_COIN_OPENING_FROM_PEER_{peer}"));
        }
        h_out.update(peer.to_be_bytes());
        h_out.update(rev);
    }
    Ok(h_out.finalize().into())
}

/// Dealerless joint Shamir sharing of `count` uniformly random `F_{Q_MP12}` elements of degree `deg`
/// (sum of `f_priv + 1` independent dealers so no coalition of `<= f_priv` peers knows any secret).
pub(super) fn channel_random_shares<C: TrapdoorMpcChannel>(
    ch: &mut C,
    phase: u8,
    deg: usize,
    f_priv: usize,
    count: usize,
) -> Result<Zeroizing<Vec<u32>>, String> {
    let ids = ch.member_ids().to_vec();
    let xs: Vec<u32> = ids
        .iter()
        .map(|&id| eval_point_mp12(id))
        .collect::<Result<_, _>>()?;
    let my_pos = ids
        .iter()
        .position(|&id| id == ch.local_id())
        .ok_or("LOCAL_ID_NOT_IN_ROSTER")?;
    let num_dealers = (f_priv + 1).min(ids.len());
    let mut acc = Zeroizing::new(vec![0u32; count]);
    let mut higher = Zeroizing::new(vec![0u32; deg]);

    for chunk_start in (0..count).step_by(MAX_U32_PER_PACKET) {
        let chunk_len = (count - chunk_start).min(MAX_U32_PER_PACKET);
        let mut out_vecs: Vec<Zeroizing<Vec<u32>>> =
            (0..ids.len()).map(|_| Zeroizing::new(Vec::new())).collect();
        if my_pos < num_dealers {
            for v in &mut out_vecs {
                v.reserve(chunk_len);
            }
            for _ in 0..chunk_len {
                let s0 = ch.rng_mut().random_range(0..Q_MP12);
                for c in higher.iter_mut() {
                    *c = ch.rng_mut().random_range(0..Q_MP12);
                }
                for (r_idx, &x) in xs.iter().enumerate() {
                    out_vecs[r_idx].push(eval_poly_mp12(s0, &higher, x));
                }
            }
        }
        let wire_out: Vec<Zeroizing<Vec<u8>>> = out_vecs
            .iter()
            .map(|v| {
                if v.is_empty() {
                    Zeroizing::new(Vec::new())
                } else {
                    encode_u32_slice(v)
                }
            })
            .collect();
        let incoming = ch.exchange_private(phase, wire_out)?;
        for row_raw in incoming.iter().take(num_dealers) {
            let row = decode_u32_slice(row_raw, chunk_len)?;
            for j in 0..chunk_len {
                acc[chunk_start + j] = add_mp12_fast(acc[chunk_start + j], row[j]);
            }
        }
    }
    Ok(acc)
}

/// Dealerless joint Shamir sharing of `count` zero-at-0 random polynomials of degree `deg` (`P(0) == 0`)
/// used to mask active-security verification openings with zero secret leakage (`V08`).
pub(super) fn channel_zero_shares<C: TrapdoorMpcChannel>(
    ch: &mut C,
    phase: u8,
    deg: usize,
    f_priv: usize,
    count: usize,
) -> Result<Zeroizing<Vec<u32>>, String> {
    let ids = ch.member_ids().to_vec();
    let xs: Vec<u32> = ids
        .iter()
        .map(|&id| eval_point_mp12(id))
        .collect::<Result<_, _>>()?;
    let my_pos = ids
        .iter()
        .position(|&id| id == ch.local_id())
        .ok_or("LOCAL_ID_NOT_IN_ROSTER")?;
    let num_dealers = (f_priv + 1).min(ids.len());
    let mut acc = Zeroizing::new(vec![0u32; count]);
    let mut higher = Zeroizing::new(vec![0u32; deg]);

    for chunk_start in (0..count).step_by(MAX_U32_PER_PACKET) {
        let chunk_len = (count - chunk_start).min(MAX_U32_PER_PACKET);
        let mut out_vecs: Vec<Zeroizing<Vec<u32>>> =
            (0..ids.len()).map(|_| Zeroizing::new(Vec::new())).collect();
        if my_pos < num_dealers {
            for v in &mut out_vecs {
                v.reserve(chunk_len);
            }
            for _ in 0..chunk_len {
                for c in higher.iter_mut() {
                    *c = ch.rng_mut().random_range(0..Q_MP12);
                }
                for (r_idx, &x) in xs.iter().enumerate() {
                    out_vecs[r_idx].push(eval_poly_mp12(0, &higher, x));
                }
            }
        }
        let wire_out: Vec<Zeroizing<Vec<u8>>> = out_vecs
            .iter()
            .map(|v| {
                if v.is_empty() {
                    Zeroizing::new(Vec::new())
                } else {
                    encode_u32_slice(v)
                }
            })
            .collect();
        let incoming = ch.exchange_private(phase, wire_out)?;
        for row_raw in incoming.iter().take(num_dealers) {
            let row = decode_u32_slice(row_raw, chunk_len)?;
            for j in 0..chunk_len {
                acc[chunk_start + j] = add_mp12_fast(acc[chunk_start + j], row[j]);
            }
        }
    }
    Ok(acc)
}

/// Active-secure 6-lane Beaver triple verification (`V08`, `< 2^{-179}` soundness error, 0 leakage):
/// verifies `deg(a_low) <= f_low`, `deg(b_low) <= f_low`, `deg(c_deg) <= deg`, AND
/// `a_low[i](0) * b_low[i](0) == c_deg[i](0)` for all `i in 0..m`.
fn verify_beaver_triples_active<C: TrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_low: usize,
    a_low: &[u32],
    b_low: &[u32],
    c_deg: &[u32],
) -> Result<(), String> {
    const LANES: usize = 6;
    let m = a_low.len();
    let d_check = (2 * f_low).max(deg);
    if d_check >= ch.member_ids().len() {
        return Err("ROSTER_TOO_SMALL_FOR_ACTIVE_BEAVER_CHECK".into());
    }
    let m_ab = channel_random_shares(ch, 30, f_low, f_low, LANES)?;
    let m_c = channel_random_shares(ch, 31, deg, f_low, LANES)?;
    let z_zero = channel_zero_shares(ch, 32, d_check, f_low, LANES)?;

    let coin = channel_coin_toss(ch, b"BEAVER-ACTIVE-CHECK-V5")?;
    let mut ch_rng = ChaCha20Rng::from_seed(coin);

    let mut deg_ab = vec![0u32; LANES];
    let mut deg_c = vec![0u32; LANES];
    let mut w_zero = vec![0u32; LANES];
    for lane in 0..LANES {
        let mut ab_acc = m_ab[lane];
        let mut c_acc = m_c[lane];
        let mut w_acc = z_zero[lane];
        for i in 0..m {
            let r1 = ch_rng.random_range(1..Q_MP12);
            let r2 = ch_rng.random_range(1..Q_MP12);
            let r3 = ch_rng.random_range(1..Q_MP12);
            let rho = ch_rng.random_range(1..Q_MP12);
            ab_acc = add_mp12_fast(ab_acc, mul_fast_mp12(r1, a_low[i]));
            ab_acc = add_mp12_fast(ab_acc, mul_fast_mp12(r2, b_low[i]));
            c_acc = add_mp12_fast(c_acc, mul_fast_mp12(r3, c_deg[i]));
            let diff = sub_mp12_fast(mul_fast_mp12(a_low[i], b_low[i]), c_deg[i]);
            w_acc = add_mp12_fast(w_acc, mul_fast_mp12(rho, diff));
        }
        deg_ab[lane] = ab_acc;
        deg_c[lane] = c_acc;
        w_zero[lane] = w_acc;
    }

    let _ = channel_open_degree_checked(ch, 33, f_low, &deg_ab)?;
    let _ = channel_open_degree_checked(ch, 34, deg, &deg_c)?;
    let w_opened = channel_open_degree_checked(ch, 35, d_check, &w_zero)?;
    if w_opened.iter().any(|&v| v != 0) {
        return Err("ACTIVE_BEAVER_TRIPLE_PRODUCT_CHECK_FAILED".into());
    }
    Ok(())
}

/// Six independent random combinations of a committed batch. The extra zero
/// sharings are sampled before the joint coin and mask the polynomial coefficients.
pub(super) fn check_zero_batch<C: TrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_priv: usize,
    values: &[u32],
    domain: &[u8],
) -> Result<(), String> {
    let mut checks = channel_zero_shares(ch, 47, deg, f_priv, 6)?;
    let mut rng = ChaCha20Rng::from_seed(channel_coin_toss(ch, domain)?);
    for check in checks.iter_mut() {
        for &v in values {
            *check = add_mp12_fast(*check, mul_fast_mp12(rng.random_range(1..Q_MP12), v));
        }
    }
    if channel_open_degree_checked(ch, 48, deg, &checks)?
        .iter()
        .any(|&v| v != 0)
    {
        return Err("MP12_NONZERO_BATCH_CHECK".into());
    }
    Ok(())
}

/// Dealerless degree-`deg` scalar multiplication `[z]_deg = [x]_deg * [y]_deg mod Q_MP12`
/// via on-the-fly degree-`f_low` (`2 * f_low < n`) Damgård-Nielsen Beaver triples reshared to degree `deg`.
pub(super) fn channel_mul_scalars_deg<C: TrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_priv: usize,
    xs_share: &[u32],
    ys_share: &[u32],
) -> Result<Zeroizing<Vec<u32>>, String> {
    if xs_share.len() != ys_share.len() {
        return Err("MUL_SCALARS_LEN_MISMATCH".into());
    }
    let m = xs_share.len();
    if m == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let ids = ch.member_ids().to_vec();
    let f_low = f_priv;
    if f_low == 0 || deg >= ids.len() || 2 * f_low >= ids.len() {
        return Err("ROSTER_TOO_SMALL_FOR_BEAVER_TRIPLE_GENERATION".into());
    }

    let a_low = channel_random_shares(ch, 10, f_low, f_low, m)?;
    let b_low = channel_random_shares(ch, 11, f_low, f_low, m)?;

    let basis_len = 2 * f_low + 1;
    let basis_ids = &ids[..basis_len];
    let lam_basis = lagrange_weights_at_mp12(basis_ids, 0)?;
    let eval_xs: Vec<u32> = ids
        .iter()
        .map(|&id| eval_point_mp12(id))
        .collect::<Result<_, _>>()?;
    let my_pos = ids.iter().position(|&id| id == ch.local_id()).unwrap();

    let mut c_deg = Zeroizing::new(vec![0u32; m]);
    let mut higher = Zeroizing::new(vec![0u32; deg]);
    for chunk_start in (0..m).step_by(MAX_U32_PER_PACKET) {
        let chunk_len = (m - chunk_start).min(MAX_U32_PER_PACKET);
        let mut out_vecs: Vec<Zeroizing<Vec<u32>>> =
            (0..ids.len()).map(|_| Zeroizing::new(Vec::new())).collect();
        if my_pos < basis_len {
            for v in &mut out_vecs {
                v.reserve(chunk_len);
            }
            for j in 0..chunk_len {
                let prod = mul_fast_mp12(a_low[chunk_start + j], b_low[chunk_start + j]);
                for c in higher.iter_mut() {
                    *c = ch.rng_mut().random_range(0..Q_MP12);
                }
                for (r_idx, &x) in eval_xs.iter().enumerate() {
                    out_vecs[r_idx].push(eval_poly_mp12(prod, &higher, x));
                }
            }
        }
        let wire_out: Vec<Zeroizing<Vec<u8>>> = out_vecs
            .iter()
            .map(|v| {
                if v.is_empty() {
                    Zeroizing::new(Vec::new())
                } else {
                    encode_u32_slice(v)
                }
            })
            .collect();
        let incoming = ch.exchange_private(13, wire_out)?;
        for (b_idx, &w) in lam_basis.iter().enumerate() {
            let row = decode_u32_slice(&incoming[b_idx], chunk_len)?;
            for j in 0..chunk_len {
                c_deg[chunk_start + j] =
                    add_mp12_fast(c_deg[chunk_start + j], mul_fast_mp12(w, row[j]));
            }
        }
    }

    // `V08`: Active-secure 6-lane Beaver triple verification BEFORE opening `(x - a, y - b)`!
    verify_beaver_triples_active(ch, deg, f_low, &a_low, &b_low, &c_deg)?;

    // Refresh both public differences independently at the input degree.
    // Validate the zero constants before using the refresh shares.
    let mut de_shares = if deg > f_low {
        let masks = channel_zero_shares(ch, 46, deg, f_low, 2 * m)?;
        check_zero_batch(ch, deg, f_low, &masks, b"MP12-MUL-REFRESH-V1")?;
        masks
    } else {
        Zeroizing::new(vec![0; 2 * m])
    };
    for i in 0..m {
        de_shares[i] = add_mp12_fast(de_shares[i], sub_mp12_fast(xs_share[i], a_low[i]));
        de_shares[m + i] = add_mp12_fast(de_shares[m + i], sub_mp12_fast(ys_share[i], b_low[i]));
    }
    let de_open = channel_open_degree_checked(ch, 14, deg, &de_shares)?;
    let (d_pub, e_pub) = de_open.split_at(m);

    let mut out = Zeroizing::new(Vec::with_capacity(m));
    for i in 0..m {
        let t1 = add_mp12_fast(c_deg[i], mul_fast_mp12(d_pub[i], b_low[i]));
        let t2 = add_mp12_fast(
            mul_fast_mp12(e_pub[i], a_low[i]),
            mul_fast_mp12(d_pub[i], e_pub[i]),
        );
        out.push(add_mp12_fast(t1, t2));
    }
    Ok(out)
}

/// Dealerless random-square shared bit generator (`[b]_deg ∈ {0, 1}` in `F_{Q_MP12}`).
fn channel_random_bits<C: TrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_priv: usize,
    count: usize,
) -> Result<Zeroizing<Vec<u32>>, String> {
    let inv2 = (Q_MP12 + 1) / 2;
    let mut bits = Zeroizing::new(Vec::with_capacity(count));
    for _attempt in 0..8 {
        let need = count - bits.len();
        if need == 0 {
            break;
        }
        let batch = need + (need / 32) + 16;
        let r = channel_random_shares(ch, 15, deg, f_priv, batch)?;
        let sq = channel_mul_scalars_deg(ch, deg, f_priv, &r, &r)?;
        let opened_sq = channel_open_degree_checked(ch, 16, deg, &sq)?;
        for (&r_sh, &a_pub) in r.iter().zip(opened_sq.iter()) {
            if a_pub == 0 || bits.len() == count {
                continue;
            }
            let root = sqrt_mod_mp12(a_pub)
                .ok_or_else(|| "OPENED_SQUARE_NOT_QUADRATIC_RESIDUE".to_string())?;
            let inv_root = inv_mp12(root);
            let pm1 = mul_fast_mp12(r_sh, inv_root);
            bits.push(mul_fast_mp12(add_mp12_fast(pm1, 1), inv2));
        }
    }
    if bits.len() != count {
        return Err("RANDOM_SQUARE_BIT_BUDGET_EXHAUSTED".into());
    }
    Ok(bits)
}

/// Dealerless exact uniform `U[-2, 2]` (`mod 5`) sampler in `F_{Q_MP12}` (`2` Beaver gates per candidate,
/// `62.5%` acceptance rate, zero dealer knows any accepted sample!).
pub(super) fn channel_sample_uniform_eta2<C: TrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_priv: usize,
    count: usize,
) -> Result<Zeroizing<Vec<u32>>, String> {
    let mut out = Zeroizing::new(Vec::with_capacity(count));
    for _round in 0..10 {
        let rem = count - out.len();
        if rem == 0 {
            break;
        }
        let cand = (rem * 7) / 4 + 64;
        let bits = channel_random_bits(ch, deg, f_priv, 3 * cand)?;
        let mut b0 = Zeroizing::new(Vec::with_capacity(cand));
        let mut b1 = Zeroizing::new(Vec::with_capacity(cand));
        let mut b2 = Zeroizing::new(Vec::with_capacity(cand));
        for tri in bits.chunks_exact(3) {
            b0.push(tri[0]);
            b1.push(tri[1]);
            b2.push(tri[2]);
        }
        let b0_and_b1 = channel_mul_scalars_deg(ch, deg, f_priv, &b0, &b1)?;
        let mut or_01 = Zeroizing::new(Vec::with_capacity(cand));
        for i in 0..cand {
            or_01.push(sub_mp12_fast(add_mp12_fast(b0[i], b1[i]), b0_and_b1[i]));
        }
        let invalid = channel_mul_scalars_deg(ch, deg, f_priv, &b2, &or_01)?;
        let flags = channel_open_degree_checked(ch, 17, deg, &invalid)?;
        for i in 0..cand {
            if flags[i] > 1 {
                return Err("INVALID_U_ETA2_REJECTION_FLAG".into());
            }
            if flags[i] == 0 && out.len() < count {
                let v = add_mp12_fast(
                    b0[i],
                    add_mp12_fast(mul_fast_mp12(2, b1[i]), mul_fast_mp12(4, b2[i])),
                );
                out.push(sub_mp12_fast(v, 2));
            }
        }
    }
    if out.len() != count {
        return Err("U_ETA2_SAMPLING_BUDGET_EXHAUSTED".into());
    }
    Ok(out)
}

/// Zero-leakage full-field masked fixed-point truncation `[round(x / 2^shift_k)]_deg` for signed
/// shared integers `|x| < 2^27` in `F_{Q_MP12}` (`C = (x + 2^27 + R_full) mod Q_MP12`).
pub(super) fn channel_trunc_signed_zero_leakage<C: TrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_priv: usize,
    xs_signed_mod_q: &[u32],
    shift_k: u32,
) -> Result<Zeroizing<Vec<u32>>, String> {
    let m = xs_signed_mod_q.len();
    if m == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let mut accepted_bits: Vec<[u32; 30]> = Vec::with_capacity(m);
    for _attempt in 0..4 {
        let need = m - accepted_bits.len();
        if need == 0 {
            break;
        }
        let cand = need + (need / 256) + 16;
        let raw_bits = channel_random_bits(ch, deg, f_priv, 30 * cand)?;
        let mut cur: Vec<Vec<u32>> = (0..12)
            .map(|b| (0..cand).map(|i| raw_bits[30 * i + 18 + b]).collect())
            .collect();
        while cur.len() > 1 {
            let pairs = cur.len() / 2;
            let mut lhs = Vec::with_capacity(pairs * cand);
            let mut rhs = Vec::with_capacity(pairs * cand);
            for p in 0..pairs {
                lhs.extend_from_slice(&cur[2 * p]);
                rhs.extend_from_slice(&cur[2 * p + 1]);
            }
            let prod = channel_mul_scalars_deg(ch, deg, f_priv, &lhs, &rhs)?;
            let mut next: Vec<Vec<u32>> = prod.chunks_exact(cand).map(|s| s.to_vec()).collect();
            if cur.len() % 2 == 1 {
                next.push(cur.pop().unwrap());
            }
            cur = next;
        }
        let top12_flags = channel_open_degree_checked(ch, 18, deg, &cur[0])?;
        for (i, &flag) in top12_flags.iter().enumerate() {
            if flag > 1 {
                return Err("INVALID_TOP12_MASK_FLAG".into());
            }
            if flag == 0 && accepted_bits.len() < m {
                let arr: [u32; 30] = raw_bits[30 * i..30 * (i + 1)].try_into().unwrap();
                accepted_bits.push(arr);
            }
        }
    }
    if accepted_bits.len() != m {
        return Err("TRUNC_MASK_SAMPLING_EXHAUSTED".into());
    }

    let bias: u32 = 1u32 << 28;
    let bias_shifted: u32 = 1u32 << (28 - shift_k);
    let mut r_hi_vec = Zeroizing::new(Vec::with_capacity(m));
    let mut masked_vec = Zeroizing::new(Vec::with_capacity(m));
    for b in &accepted_bits {
        let mut r_full = 0u32;
        let mut r_hi = 0u32;
        for (bit_idx, &bit_sh) in b.iter().enumerate() {
            let p2 = 1u32 << bit_idx;
            r_full = add_mp12_fast(r_full, mul_fast_mp12(p2, bit_sh));
            if bit_idx >= shift_k as usize {
                let p2_hi = 1u32 << (bit_idx - shift_k as usize);
                r_hi = add_mp12_fast(r_hi, mul_fast_mp12(p2_hi, bit_sh));
            }
        }
        r_hi_vec.push(r_hi);
        masked_vec.push(r_full);
    }
    for i in 0..m {
        let xb = add_mp12_fast(xs_signed_mod_q[i], bias);
        masked_vec[i] = add_mp12_fast(xb, masked_vec[i]);
    }
    let c_pub = channel_open_degree_checked(ch, 19, deg, &masked_vec)?;

    // Log-depth suffix-equality product tree for `[w_i] = [C_i < R_full_i]`:
    let mut suf: Vec<Vec<u32>> = (0..30)
        .map(|j| {
            (0..m)
                .map(|i| {
                    if j == 29 {
                        1u32
                    } else {
                        let cj = (c_pub[i] >> (j + 1)) & 1;
                        let bj = accepted_bits[i][j + 1];
                        if cj == 1 {
                            bj
                        } else {
                            sub_mp12_fast(1, bj)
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
            let prods = channel_mul_scalars_deg(ch, deg, f_priv, &lhs, &rhs)?;
            for (t_idx, &j) in targets.iter().enumerate() {
                suf[j].copy_from_slice(&prods[t_idx * m..(t_idx + 1) * m]);
            }
        }
        stride <<= 1;
    }

    let mut lt_lhs = Vec::new();
    let mut lt_rhs = Vec::new();
    let mut lt_owner = Vec::new();
    for i in 0..m {
        for (j, suf_j) in suf.iter().enumerate() {
            if ((c_pub[i] >> j) & 1) == 0 {
                lt_lhs.push(accepted_bits[i][j]);
                lt_rhs.push(suf_j[i]);
                lt_owner.push(i);
            }
        }
    }
    let lt_terms = channel_mul_scalars_deg(ch, deg, f_priv, &lt_lhs, &lt_rhs)?;
    let mut w_bits = Zeroizing::new(vec![0u32; m]);
    for (&owner, &term) in lt_owner.iter().zip(lt_terms.iter()) {
        w_bits[owner] = add_mp12_fast(w_bits[owner], term);
    }
    for arr in accepted_bits.iter_mut() {
        arr.zeroize();
    }

    let q_hi = Q_MP12 >> shift_k;
    let mut out = Zeroizing::new(Vec::with_capacity(m));
    for i in 0..m {
        let c_hi = c_pub[i] >> shift_k;
        let pos = add_mp12_fast(c_hi, mul_fast_mp12(w_bits[i], q_hi));
        let neg = add_mp12_fast(r_hi_vec[i], bias_shifted);
        out.push(sub_mp12_fast(pos, neg));
    }
    Ok(out)
}
