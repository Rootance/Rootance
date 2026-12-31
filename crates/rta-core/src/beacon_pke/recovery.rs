use super::*;

/// Verifies a single L2 member's 1-round [`BeaconRevealShare`] (`0` STARK, two hashes).
///
/// The member signs its packed share together with its Merkle path, so if the signed
/// `(S'_i, E'_i)` does not open `manifest.member_share_roots[node_id]`, the fault is attributed
/// to that member with its own `ML-DSA-65` signature as evidence (a relayer cannot swap the path).
pub fn verify_beacon_reveal_share(
    chain_id: &str,
    manifest: &BeaconPkBatchManifest,
    share: &BeaconRevealShare,
    member_auth_pk: &[u8; crate::ring::PK_BYTES],
) -> Result<([Poly; BEACON_PKE_K], [Poly; BEACON_PKE_K]), String> {
    let count = manifest.round_count()?;
    if share.batch_id != manifest.batch_id || !manifest.contains_round(share.round) {
        return Err("BEACON_REVEAL_BATCH_OR_ROUND_MISMATCH".into());
    }
    let share_root = manifest
        .member_share_roots
        .get(&share.node_id)
        .ok_or("BEACON_REVEAL_UNKNOWN_MEMBER")?;
    let pk = crate::fast_mldsa::cached_ml_dsa_65_pk(member_auth_pk)
        .map_err(|_| "INVALID_BEACON_MEMBER_AUTH_PK".to_string())?;
    let sig: [u8; crate::ring::SIG_BYTES] = share
        .auth_sig
        .as_slice()
        .try_into()
        .map_err(|_| "INVALID_BEACON_REVEAL_SIG_LEN".to_string())?;
    let digest = share.signing_digest(chain_id);
    if !pk.verify(&digest, &sig, b"RTA-BEACON-PKE-REVEAL-SIG-V1") {
        return Err("BEACON_REVEAL_BAD_SIGNATURE".into());
    }
    if share.s_share_packed.len() != BEACON_PKE_VEC_PACKED_BYTES
        || share.e_share_packed.len() != BEACON_PKE_VEC_PACKED_BYTES
    {
        return Err(format!(
            "BEACON_REVEAL_INVALID_SHARE_ATTRIBUTED: node_id={} (wrong length)",
            share.node_id
        ));
    }
    let mut committed_e = share.e_share_packed.to_vec();
    committed_e.extend_from_slice(&share.binding_pad);
    let commitment = share_commitment(
        manifest.batch_id,
        share.round,
        share.node_id,
        &share.s_share_packed,
        &committed_e,
    );
    let idx = (share.round - manifest.start_round) as u32;
    let leaf = merkle_leaf_hash(SHARE_TREE_DOMAIN, share.round, &commitment);
    if !verify_merkle_proof(
        SHARE_TREE_DOMAIN,
        share_root,
        count,
        idx,
        &leaf,
        &share.share_pk_proof,
    ) {
        return Err(format!(
            "BEACON_REVEAL_INVALID_SHARE_ATTRIBUTED: node_id={}",
            share.node_id
        ));
    }
    // The member signed both the packed share and its Merkle inclusion path under
    // `manifest.member_share_roots[node_id]`, so any non-canonical coefficient (`>= Q`)
    // committed at keygen is provably attributable to this member.
    let s_i = unpack_vec_23(&share.s_share_packed).map_err(|e| {
        format!(
            "BEACON_REVEAL_INVALID_SHARE_ATTRIBUTED: node_id={} ({e})",
            share.node_id
        )
    })?;
    let e_i = unpack_vec_23(&share.e_share_packed).map_err(|e| {
        format!(
            "BEACON_REVEAL_INVALID_SHARE_ATTRIBUTED: node_id={} ({e})",
            share.node_id
        )
    })?;
    if !manifest.member_image_digests.is_empty() {
        let row = manifest
            .member_image_digests
            .get(&share.node_id)
            .ok_or("missing beacon image row")?;
        let a = expand_beacon_a_ntt(chain_id, manifest.batch_id);
        let image = pack_vec_23(&mat_mul_a_plus_e(&a, &s_i, &e_i));
        if row.get(idx as usize) != Some(&image_digest(&image)) {
            return Err(format!(
                "BEACON_REVEAL_INVALID_SHARE_ATTRIBUTED: node_id={} (image mismatch)",
                share.node_id
            ));
        }
    }
    if !manifest.member_checks.is_empty() || !manifest.member_image_digests.is_empty() {
        let challenge = beacon_binding_challenge(chain_id, manifest)?;
        let offset = idx as usize * BEACON_BIND_BYTES;
        let row = manifest
            .member_checks
            .get(&share.node_id)
            .and_then(|r| r.get(offset..offset + BEACON_BIND_BYTES))
            .ok_or("missing member binding")?;
        if !project_member(&challenge, share.round, &s_i, &e_i, &share.binding_pad)
            .is_ok_and(|actual| actual == row)
        {
            return Err(format!(
                "BEACON_REVEAL_INVALID_SHARE_ATTRIBUTED: node_id={} (masked check mismatch)",
                share.node_id
            ));
        }
    }
    Ok((s_i, e_i))
}

/// Reconstructs and algebraically verifies `(s_r, e_r)` from `>= threshold` verified 1-round shares.
///
/// Recovery & attribution guarantees (`P2-2`):
/// - Cryptographically invalid signed reveals (bad Merkle inclusion or non-canonical packing under
///   `manifest.member_share_roots[node_id]`) are unconditionally attributed via the member's
///   `ML-DSA-65` signature.
/// - Off-polynomial committed shares are algebraically decoded up to the unique Reed-Solomon radius
///   `(m - t) / 2` via Berlekamp-Welch; beyond `(m - t) / 2`, a 4-coefficient norm-pruned subset
///   search (`MAX_BEACON_SUBSET_TRIALS = 16,384`) recovers `(s_r, e_r)` exhaustively when
///   `C(m, t) <= 16,384` and best-effort heuristically when `C(m, t) > 16,384` (never claiming
///   arbitrary `m - t` recovery for large committees).
/// - Polynomial fault attribution is emitted **only** when the deviating set cannot be produced by
///   any `<= n - t` Byzantine collusion polynomial vanishing at `x = 0` (either `|supp| > n - 2`,
///   or `m == n`, `|bad| <= (m - t) / 2`, `C(m, t) <= 16,384`, and exhaustive verification confirms
///   no competing degree-`< t` polynomial opening `(0, sk)` intersects `bad`).
pub fn reconstruct_beacon_round_secret(
    chain_id: &str,
    manifest: &BeaconPkBatchManifest,
    pk: &BeaconRoundPublicKey,
    pk_proof: &BeaconMerkleProof,
    reveals: &[BeaconRevealShare],
    member_auth_pks: &BTreeMap<NodeId, [u8; crate::ring::PK_BYTES]>,
) -> Result<(BeaconRoundSecretKey, Vec<NodeId>), String> {
    verify_round_pk_inclusion(manifest, pk, pk_proof)?;
    let mut valid_shares = BTreeMap::<NodeId, ([Poly; BEACON_PKE_K], [Poly; BEACON_PKE_K])>::new();
    let mut bad_members = BTreeSet::new();
    for share in reveals {
        // Late responses from other rounds are neither votes nor fault evidence.
        if share.round != pk.round || share.batch_id != pk.batch_id {
            continue;
        }
        let Some(auth_pk) = member_auth_pks.get(&share.node_id) else {
            continue;
        };
        match verify_beacon_reveal_share(chain_id, manifest, share, auth_pk) {
            Ok(pair) => {
                valid_shares.entry(share.node_id).or_insert(pair);
            }
            Err(e) if e.starts_with("BEACON_REVEAL_INVALID_SHARE_ATTRIBUTED") => {
                bad_members.insert(share.node_id);
            }
            Err(_) => {}
        }
    }
    let threshold = manifest.threshold as usize;
    if valid_shares.len() < threshold {
        return Err(format!(
            "BEACON_REVEAL_INSUFFICIENT_VALID_SHARES: got {}, need {threshold}",
            valid_shares.len()
        ));
    }
    let ids: Vec<NodeId> = valid_shares.keys().copied().collect();
    let first_err = match interpolate_round_secret(
        chain_id,
        manifest,
        pk,
        pk_proof,
        &valid_shares,
        &ids[..threshold],
    ) {
        Ok(sk) => {
            if ids.len() > threshold {
                bad_members.extend(verified_unique_off_polynomial_shares(
                    chain_id,
                    manifest,
                    pk,
                    pk_proof,
                    &valid_shares,
                    &ids,
                    &ids[..threshold],
                    threshold,
                )?);
            }
            return Ok((sk, bad_members.into_iter().collect()));
        }
        Err(e) => e,
    };
    if ids.len() > threshold {
        let off = locate_inconsistent_shares(manifest.batch_id, pk.round, &valid_shares, threshold);
        if !off.is_empty() {
            let good: Vec<NodeId> = ids.iter().copied().filter(|id| !off.contains(id)).collect();
            if good.len() >= threshold {
                if let Ok(sk) = interpolate_round_secret(
                    chain_id,
                    manifest,
                    pk,
                    pk_proof,
                    &valid_shares,
                    &good[..threshold],
                ) {
                    bad_members.extend(verified_unique_off_polynomial_shares(
                        chain_id,
                        manifest,
                        pk,
                        pk_proof,
                        &valid_shares,
                        &ids,
                        &good[..threshold],
                        threshold,
                    )?);
                    return Ok((sk, bad_members.into_iter().collect()));
                }
            }
        }
        if let Some((sk, attributed)) = recover_round_secret_by_norm_filter(
            chain_id,
            manifest,
            pk,
            pk_proof,
            &valid_shares,
            &ids,
            threshold,
        )? {
            bad_members.extend(attributed);
            return Ok((sk, bad_members.into_iter().collect()));
        }
    }
    Err(first_err)
}

/// Hard cap on 4-coeff norm-pruned subset evaluations (`C(16, 8) = 12,870 < 16,384`, `< 0.4 ms`).
const MAX_BEACON_SUBSET_TRIALS: usize = 16_384;

/// Evaluates the unique degree-`< t` polynomial defined by `honest_subset` at every remaining
/// `id` in `all_ids` and returns all members whose revealed share deviates from it.
fn attribute_off_polynomial_shares(
    valid_shares: &RevealedShares,
    all_ids: &[NodeId],
    honest_subset: &[NodeId],
) -> Result<BTreeSet<NodeId>, String> {
    let q = BEACON_PKE_Q as i64;
    let t = honest_subset.len();
    let xs: Vec<i64> = honest_subset
        .iter()
        .map(|&id| mod_q(id as i64) as i64)
        .collect();
    let mut bad = BTreeSet::new();
    for &target_id in all_ids {
        if honest_subset.contains(&target_id) {
            continue;
        }
        let xt = mod_q(target_id as i64) as i64;
        let mut weights = Vec::with_capacity(t);
        for i in 0..t {
            let mut num = 1i64;
            let mut den = 1i64;
            for j in 0..t {
                if i == j {
                    continue;
                }
                num = (num * mod_q(xt - xs[j]) as i64) % q;
                den = (den * mod_q(xs[i] - xs[j]) as i64) % q;
            }
            let den_inv = pow_mod_q(den, (BEACON_PKE_Q - 2) as u64) as i64;
            weights.push((num * den_inv) % q);
        }
        let (ref target_s, ref target_e) = valid_shares[&target_id];
        let mut mismatch = false;
        'outer: for k in 0..BEACON_PKE_K {
            for m in 0..BEACON_PKE_N {
                let mut exp_s = 0i64;
                let mut exp_e = 0i64;
                for (i, &hid) in honest_subset.iter().enumerate() {
                    let w = weights[i];
                    let (ref hs, ref he) = valid_shares[&hid];
                    exp_s = (exp_s + w * (hs[k].0[m] as i64)) % q;
                    exp_e = (exp_e + w * (he[k].0[m] as i64)) % q;
                }
                if exp_s as i32 != target_s[k].0[m] || exp_e as i32 != target_e[k].0[m] {
                    mismatch = true;
                    break 'outer;
                }
            }
        }
        if mismatch {
            bad.insert(target_id);
        }
    }
    Ok(bad)
}

fn binomial_exceeds(m: usize, t: usize, cap: usize) -> bool {
    let k = t.min(m - t);
    let mut acc = 1usize;
    for i in 1..=k {
        acc = acc.saturating_mul(m - k + i) / i;
        if acc > cap {
            return true;
        }
    }
    false
}

/// Emits off-polynomial fault attribution ONLY when `candidate_subset` defines the mathematically
/// unique degree-`< t` polynomial opening `(0, sk)` under the `n - t` Byzantine collusion bound (`P2-2`):
/// 1. Unconditionally unique when `|supp| > n - 2` (since any competing polynomial `Q != P` with
///    `Q(0) = P(0) = sk` can agree on at most `t - 2` honest nodes + `n - t` Byzantine nodes = `n - 2`).
/// 2. Otherwise unique only when all `n` committee members revealed (`m == n`), `|bad| <= (m - t) / 2`,
///    `C(m, t) <= MAX_BEACON_SUBSET_TRIALS`, and exhaustive 4-coeff + full interpolation confirms no
///    `t`-subset intersecting `bad` opens `(0, sk)`.
#[allow(clippy::too_many_arguments)]
fn verified_unique_off_polynomial_shares(
    chain_id: &str,
    manifest: &BeaconPkBatchManifest,
    pk: &BeaconRoundPublicKey,
    pk_proof: &BeaconMerkleProof,
    valid_shares: &RevealedShares,
    ids: &[NodeId],
    candidate_subset: &[NodeId],
    threshold: usize,
) -> Result<BTreeSet<NodeId>, String> {
    let initial_bad = attribute_off_polynomial_shares(valid_shares, ids, candidate_subset)?;
    if initial_bad.is_empty() {
        return Ok(initial_bad);
    }
    let m = ids.len();
    let n = manifest.member_share_roots.len().max(m);
    let supp_len = m.saturating_sub(initial_bad.len());
    if supp_len > n.saturating_sub(2) {
        return Ok(initial_bad);
    }
    if m != n
        || initial_bad.len() > (m - threshold) / 2
        || binomial_exceeds(m, threshold, MAX_BEACON_SUBSET_TRIALS)
    {
        return Ok(BTreeSet::new());
    }
    let q = BEACON_PKE_Q as i64;
    let xs: Vec<i64> = ids.iter().map(|&id| mod_q(id as i64) as i64).collect();
    let neg_xs: Vec<i64> = xs.iter().map(|&x| mod_q(-x) as i64).collect();
    let mut inv_diff = vec![0i64; m * m];
    for i in 0..m {
        for j in 0..m {
            if i != j {
                let d = mod_q(xs[i] - xs[j]) as i64;
                inv_diff[i * m + j] = pow_mod_q(d, (BEACON_PKE_Q - 2) as u64) as i64;
            }
        }
    }
    let is_bad: Vec<bool> = ids.iter().map(|id| initial_bad.contains(id)).collect();
    let samples: Vec<[i64; 4]> = ids
        .iter()
        .map(|id| {
            let (ref s, ref e) = valid_shares[id];
            [
                s[0].0[0] as i64,
                s[0].0[1] as i64,
                e[0].0[0] as i64,
                e[0].0[1] as i64,
            ]
        })
        .collect();
    let mut lambdas = vec![0i64; threshold];
    let mut subset_ids = vec![0 as NodeId; threshold];
    let mut comb: Vec<usize> = (0..threshold).collect();
    loop {
        if comb.iter().any(|&idx| is_bad[idx]) {
            for a in 0..threshold {
                let ia = comb[a];
                let mut w = 1i64;
                for (b, &ib) in comb.iter().enumerate() {
                    if a != b {
                        let term = (neg_xs[ib] * inv_diff[ia * m + ib]) % q;
                        w = (w * term) % q;
                    }
                }
                lambdas[a] = w;
            }
            let mut short = true;
            for coeff_idx in 0..4 {
                let mut acc = 0i64;
                for a in 0..threshold {
                    acc = (acc + lambdas[a] * samples[comb[a]][coeff_idx]) % q;
                }
                if center_mod(acc as i32).abs() > BEACON_PKE_MAX_NORM {
                    short = false;
                    break;
                }
            }
            if short {
                for (dst, &idx) in subset_ids.iter_mut().zip(comb.iter()) {
                    *dst = ids[idx];
                }
                if interpolate_round_secret(
                    chain_id,
                    manifest,
                    pk,
                    pk_proof,
                    valid_shares,
                    &subset_ids,
                )
                .is_ok()
                {
                    // A competing degree-`< t` polynomial opening `sk` intersects `initial_bad`,
                    // so polynomial attribution is ambiguous (`P2-2`) and must be suppressed.
                    return Ok(BTreeSet::new());
                }
            }
        }
        let Some(pos) = (0..threshold).rev().find(|&i| comb[i] < m - threshold + i) else {
            break;
        };
        comb[pos] += 1;
        for next in (pos + 1)..threshold {
            comb[next] = comb[next - 1] + 1;
        }
    }
    Ok(initial_bad)
}

/// Recovers `(s_r, e_r)` from revealed shares using a bounded 4-coefficient short-norm filter with
/// precomputed pairwise inverse differences (`0` modular inversions per subset, `< 10^{-18}` false
/// positives; exhaustive when `C(m, t) <= 16,384`, deterministic Fiat-Shamir `16,384`-subset search
/// for larger committees). Polynomial fault attribution is emitted strictly when proven unambiguous
/// by [`verified_unique_off_polynomial_shares`] (`P2-2`).
fn recover_round_secret_by_norm_filter(
    chain_id: &str,
    manifest: &BeaconPkBatchManifest,
    pk: &BeaconRoundPublicKey,
    pk_proof: &BeaconMerkleProof,
    valid_shares: &RevealedShares,
    ids: &[NodeId],
    threshold: usize,
) -> Result<Option<(BeaconRoundSecretKey, BTreeSet<NodeId>)>, String> {
    let m = ids.len();
    if m <= threshold || threshold == 0 {
        return Ok(None);
    }
    let q = BEACON_PKE_Q as i64;
    let xs: Vec<i64> = ids.iter().map(|&id| mod_q(id as i64) as i64).collect();
    let neg_xs: Vec<i64> = xs.iter().map(|&x| mod_q(-x) as i64).collect();
    let mut inv_diff = vec![0i64; m * m];
    for i in 0..m {
        for j in 0..m {
            if i != j {
                let d = mod_q(xs[i] - xs[j]) as i64;
                if d == 0 {
                    return Err("BEACON_DUPLICATE_MEMBER_COORDINATE".into());
                }
                inv_diff[i * m + j] = pow_mod_q(d, (BEACON_PKE_Q - 2) as u64) as i64;
            }
        }
    }
    let samples: Vec<[i64; 4]> = ids
        .iter()
        .map(|id| {
            let (ref s, ref e) = valid_shares[id];
            [
                s[0].0[0] as i64,
                s[0].0[1] as i64,
                e[0].0[0] as i64,
                e[0].0[1] as i64,
            ]
        })
        .collect();

    let mut lambdas = vec![0i64; threshold];
    let mut subset_ids = vec![0 as NodeId; threshold];
    let mut test_subset = |comb: &[usize]| -> Option<(BeaconRoundSecretKey, Vec<NodeId>)> {
        for a in 0..threshold {
            let ia = comb[a];
            let mut w = 1i64;
            for (b, &ib) in comb.iter().enumerate() {
                if a != b {
                    let term = (neg_xs[ib] * inv_diff[ia * m + ib]) % q;
                    w = (w * term) % q;
                }
            }
            lambdas[a] = w;
        }
        for coeff_idx in 0..4 {
            let mut acc = 0i64;
            for a in 0..threshold {
                acc = (acc + lambdas[a] * samples[comb[a]][coeff_idx]) % q;
            }
            if center_mod(acc as i32).abs() > BEACON_PKE_MAX_NORM {
                return None;
            }
        }
        for (dst, &idx) in subset_ids.iter_mut().zip(comb.iter()) {
            *dst = ids[idx];
        }
        interpolate_round_secret(chain_id, manifest, pk, pk_proof, valid_shares, &subset_ids)
            .ok()
            .map(|sk| (sk, subset_ids.clone()))
    };

    if !binomial_exceeds(m, threshold, MAX_BEACON_SUBSET_TRIALS) {
        let mut comb: Vec<usize> = (0..threshold).collect();
        let mut is_first = true;
        loop {
            if !is_first {
                if let Some((sk, subset)) = test_subset(&comb) {
                    let bad = verified_unique_off_polynomial_shares(
                        chain_id,
                        manifest,
                        pk,
                        pk_proof,
                        valid_shares,
                        ids,
                        &subset,
                        threshold,
                    )?;
                    return Ok(Some((sk, bad)));
                }
            }
            is_first = false;
            let Some(pos) = (0..threshold).rev().find(|&i| comb[i] < m - threshold + i) else {
                break;
            };
            comb[pos] += 1;
            for next in (pos + 1)..threshold {
                comb[next] = comb[next - 1] + 1;
            }
        }
    } else {
        // Deterministic Fiat-Shamir bounded subset search (`MAX_BEACON_SUBSET_TRIALS = 16,384`)
        // when `C(m, t) > 16,384`.
        let mut h = Shake256::default();
        shake::Update::update(&mut h, b"RTA-BEACON-SUBSET-SAMPLE-V1|");
        shake::Update::update(&mut h, &manifest.batch_id.to_be_bytes());
        shake::Update::update(&mut h, &pk.round.to_be_bytes());
        for &id in ids {
            shake::Update::update(&mut h, &id.to_be_bytes());
        }
        let mut xof = h.finalize_xof();
        let mut perm: Vec<usize> = (0..m).collect();
        let mut comb = vec![0usize; threshold];
        let mut buf = [0u8; 4];
        for _ in 0..MAX_BEACON_SUBSET_TRIALS {
            for i in 0..threshold {
                shake::XofReader::read(&mut xof, &mut buf);
                let j = i + (u32::from_le_bytes(buf) as usize % (m - i));
                perm.swap(i, j);
            }
            comb.copy_from_slice(&perm[..threshold]);
            comb.sort_unstable();
            if let Some((sk, subset)) = test_subset(&comb) {
                let bad = verified_unique_off_polynomial_shares(
                    chain_id,
                    manifest,
                    pk,
                    pk_proof,
                    valid_shares,
                    ids,
                    &subset,
                    threshold,
                )?;
                return Ok(Some((sk, bad)));
            }
        }
    }
    Ok(None)
}

type RevealedShares = BTreeMap<NodeId, ([Poly; BEACON_PKE_K], [Poly; BEACON_PKE_K])>;

fn interpolate_round_secret(
    chain_id: &str,
    manifest: &BeaconPkBatchManifest,
    pk: &BeaconRoundPublicKey,
    pk_proof: &BeaconMerkleProof,
    valid_shares: &RevealedShares,
    chosen_ids: &[NodeId],
) -> Result<BeaconRoundSecretKey, String> {
    let lambdas = lagrange_mldsa_q_at_zero(chosen_ids)?;
    let q = BEACON_PKE_Q as i64;
    let mut s_signed = [[0i8; BEACON_PKE_N]; BEACON_PKE_K];
    let mut e_signed = [[0i8; BEACON_PKE_N]; BEACON_PKE_K];
    for k in 0..BEACON_PKE_K {
        for m in 0..BEACON_PKE_N {
            let mut acc_s = 0i64;
            let mut acc_e = 0i64;
            for id in chosen_ids {
                let lam = lambdas[id] as i64;
                let (ref s_i, ref e_i) = valid_shares[id];
                acc_s = (acc_s + lam * (s_i[k].0[m] as i64)) % q;
                acc_e = (acc_e + lam * (e_i[k].0[m] as i64)) % q;
            }
            let cs = center_mod(mod_q(acc_s));
            let ce = center_mod(mod_q(acc_e));
            if cs.abs() > BEACON_PKE_MAX_NORM || ce.abs() > BEACON_PKE_MAX_NORM {
                return Err("BEACON_RECONSTRUCTED_KEY_NORM_EXCEEDED".into());
            }
            s_signed[k][m] = cs as i8;
            e_signed[k][m] = ce as i8;
        }
    }
    let sk = BeaconRoundSecretKey {
        batch_id: manifest.batch_id,
        round: pk.round,
        s_signed,
        e_signed,
    };
    verify_opened_beacon_round_secret(
        chain_id,
        manifest,
        pk,
        pk_proof,
        &sk.pack_s(),
        &sk.pack_e(),
    )?;
    Ok(sk)
}

/// Members whose revealed share is off the polynomial interpolating the others: Berlekamp-Welch
/// on one Fiat-Shamir random linear combination of every share coefficient (a nonzero share error
/// survives the combination except with probability `<= 3,072 / Q`).
fn locate_inconsistent_shares(
    batch_id: u64,
    round: u64,
    shares: &RevealedShares,
    threshold: usize,
) -> BTreeSet<NodeId> {
    let q = BEACON_PKE_Q as i64;
    let mut h = Sha3_256::new();
    h.update(b"RTA-BEACON-RS-AUDIT-V1|");
    h.update(batch_id.to_be_bytes());
    h.update(round.to_be_bytes());
    for (id, (s, e)) in shares {
        h.update(id.to_be_bytes());
        h.update(pack_vec_23(s));
        h.update(pack_vec_23(e));
    }
    let digest: [u8; 32] = h.finalize().into();
    let rho = (u64::from_be_bytes(digest[..8].try_into().unwrap_or([0; 8])) % (q as u64 - 1)) as i64 + 1;
    let ids: Vec<NodeId> = shares.keys().copied().collect();
    let xs: Vec<i64> = ids.iter().map(|&id| mod_q(id as i64) as i64).collect();
    let ys: Vec<i64> = shares
        .values()
        .map(|(s, e)| {
            s.iter()
                .chain(e.iter())
                .flat_map(|p| p.0.iter())
                .fold(0i64, |acc, &c| (acc * rho + c as i64) % q)
        })
        .collect();
    berlekamp_welch_errors(&xs, &ys, threshold)
        .map(|pos| pos.into_iter().map(|i| ids[i]).collect())
        .unwrap_or_default()
}

/// Berlekamp-Welch over `F_Q`: positions of the points off the unique polynomial of degree
/// `< t` that agrees with all but at most `(m - t) / 2` of them, or `None` if none exists.
fn berlekamp_welch_errors(xs: &[i64], ys: &[i64], t: usize) -> Option<Vec<usize>> {
    let q = BEACON_PKE_Q as i64;
    let m = xs.len();
    if m < t || t == 0 || ys.len() != m {
        return None;
    }
    let e = (m - t) / 2;
    // Unknowns: E_0..E_{e-1} (E monic of degree e), then Q_0..Q_{e+t-1}.
    let n = 2 * e + t;
    let mut rows = vec![vec![0i64; n + 1]; m];
    for (row, (&x, &y)) in rows.iter_mut().zip(xs.iter().zip(ys)) {
        let mut pw = 1i64;
        for k in 0..e + t {
            if k < e {
                row[k] = (q - y * pw % q) % q;
            }
            row[e + k] = pw;
            pw = pw * x % q;
        }
        // `pw` skipped past x^e when e + t > e; recompute the right-hand side `y * x^e`.
        row[n] = y * (pow_mod_q(x, e as u64) as i64) % q;
    }
    let sol = solve_mod_q(rows, n)?;
    let mut e_poly: Vec<i64> = sol[..e].to_vec();
    e_poly.push(1);
    let mut rem: Vec<i64> = sol[e..].to_vec();
    let mut p_poly = vec![0i64; t];
    for d in (e..e + t).rev() {
        let coef = rem[d];
        p_poly[d - e] = coef;
        if coef != 0 {
            for (k, &ek) in e_poly.iter().enumerate() {
                let idx = d - e + k;
                rem[idx] = ((rem[idx] - coef * ek) % q + q) % q;
            }
        }
    }
    if rem[..e].iter().any(|&c| c != 0) {
        return None;
    }
    let errors: Vec<usize> = (0..m)
        .filter(|&i| {
            let v = p_poly.iter().rev().fold(0i64, |acc, &c| (acc * xs[i] + c) % q);
            v != ys[i]
        })
        .collect();
    (errors.len() <= e).then_some(errors)
}

/// Gauss-Jordan elimination of an `m x (n + 1)` augmented system over `F_Q` (free variables = 0).
fn solve_mod_q(mut a: Vec<Vec<i64>>, n: usize) -> Option<Vec<i64>> {
    let q = BEACON_PKE_Q as i64;
    let rows = a.len();
    let mut pivot_row = vec![usize::MAX; n];
    let mut r = 0;
    for c in 0..n {
        if r == rows {
            break;
        }
        let Some(p) = (r..rows).find(|&i| a[i][c] != 0) else {
            continue;
        };
        a.swap(r, p);
        let inv = inv_mod_q(a[r][c] as i32).ok()? as i64;
        for j in c..=n {
            a[r][j] = a[r][j] * inv % q;
        }
        for i in 0..rows {
            if i != r && a[i][c] != 0 {
                let f = a[i][c];
                for j in c..=n {
                    a[i][j] = ((a[i][j] - f * a[r][j]) % q + q) % q;
                }
            }
        }
        pivot_row[c] = r;
        r += 1;
    }
    if a[r..].iter().any(|row| row[n] != 0) {
        return None;
    }
    Some(
        (0..n)
            .map(|c| if pivot_row[c] == usize::MAX { 0 } else { a[pivot_row[c]][n] })
            .collect(),
    )
}

/// On-chain L1 deterministic verifier for a settled ephemeral `StrongBeacon` round (`< 50 us`, 0 STARK!).
///
/// Checks:
/// 1. `(round, pk)` Merkle inclusion in `manifest.batch_pk_root`.
/// 2. `||s_r||_inf <= 124` and `||e_r||_inf <= 124`.
/// 3. `A * s_r + e_r == pk_r (mod Q_MLDSA)`.
pub fn verify_opened_beacon_round_secret(
    chain_id: &str,
    manifest: &BeaconPkBatchManifest,
    pk: &BeaconRoundPublicKey,
    pk_proof: &BeaconMerkleProof,
    sk_s_packed: &[u8],
    sk_e_packed: &[u8],
) -> Result<BeaconRoundSecretKey, String> {
    verify_round_pk_inclusion(manifest, pk, pk_proof)?;
    let s_signed = unpack_short_vec(sk_s_packed)?;
    let e_signed = unpack_short_vec(sk_e_packed)?;
    let s_polys: [Poly; BEACON_PKE_K] = core::array::from_fn(|k| {
        Poly(core::array::from_fn(|m| mod_q(s_signed[k][m] as i64)))
    });
    let e_polys: [Poly; BEACON_PKE_K] = core::array::from_fn(|k| {
        Poly(core::array::from_fn(|m| mod_q(e_signed[k][m] as i64)))
    });
    let a_hat = expand_beacon_a_ntt(chain_id, manifest.batch_id);
    let computed_pk = mat_mul_a_plus_e(&a_hat, &s_polys, &e_polys);
    let expected_pk = unpack_vec_23(&pk.pk_packed)?;
    if computed_pk != expected_pk {
        return Err("BEACON_OPENED_SK_PK_EQUATION_MISMATCH".into());
    }
    Ok(BeaconRoundSecretKey {
        batch_id: manifest.batch_id,
        round: pk.round,
        s_signed,
        e_signed,
    })
}
