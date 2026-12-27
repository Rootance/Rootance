use super::*;

/// Computes exact Lagrange interpolation weights `\lambda_i^S(0) \in F_{Q_MP12}^*` for ANY subset
/// of distinct positive `NodeId`s (`1..=u32::MAX`, including `NodeId > 20`).
pub fn lagrange_mp12_at_zero(signer_set: &[NodeId]) -> Result<BTreeMap<NodeId, u32>, String> {
    if signer_set.is_empty() || signer_set.len() > 31 {
        return Err(format!(
            "INVALID_TKD_SIGNER_SET_LEN: {}",
            signer_set.len()
        ));
    }
    let mut xs = BTreeMap::new();
    let mut seen_x = BTreeSet::new();
    for &id in signer_set {
        if id == 0 {
            return Err("INVALID_TKD_NODE_ID_ZERO".into());
        }
        let x = ((id as u64) % (Q_MP12 as u64)) as u32;
        if x == 0 || !seen_x.insert(x) {
            return Err(format!("COLLIDING_OR_ZERO_MP12_EVAL_POINT: node_id={id}"));
        }
        xs.insert(id, x);
    }

    let mut out = BTreeMap::new();
    for (&id_i, &x_i) in &xs {
        let mut num = 1u32;
        let mut den = 1u32;
        for (&id_j, &x_j) in &xs {
            if id_i == id_j {
                continue;
            }
            num = mul_fast_mp12(num, sub_mp12(0, x_j));
            den = mul_fast_mp12(den, sub_mp12(x_i, x_j));
        }
        let lam = mul_fast_mp12(num, inv_mp12(den));
        if lam == 0 {
            return Err("ZERO_LAGRANGE_WEIGHT".into());
        }
        out.insert(id_i, lam);
    }
    Ok(out)
}

pub(super) fn eval_shamir_poly_mp12(secret: u32, higher: &[u32], x: u32) -> u32 {
    let mut acc = 0u32;
    for &c in higher.iter().rev() {
        acc = add_mp12(mul_fast_mp12(acc, x), c);
    }
    add_mp12(mul_fast_mp12(acc, x), secret)
}

fn share_poly_array_mp12<R: Rng, const K: usize>(
    secret_polys: &[[u32; MP12_N]; K],
    threshold: usize,
    member_ids: &[NodeId],
    rng: &mut R,
) -> BTreeMap<NodeId, Box<[[u32; MP12_N]; K]>> {
    let deg = threshold - 1;
    let mut shares: BTreeMap<NodeId, Box<[[u32; MP12_N]; K]>> = member_ids
        .iter()
        .map(|&id| (id, box_array([0u32; MP12_N])))
        .collect();
    let mut higher = vec![0u32; deg];
    for p_idx in 0..K {
        for m in 0..MP12_N {
            for c in higher.iter_mut() {
                *c = rng.random_range(0..Q_MP12);
            }
            let s0 = secret_polys[p_idx][m];
            for &id in member_ids {
                let x = ((id as u64) % (Q_MP12 as u64)) as u32;
                shares.get_mut(&id).unwrap()[p_idx][m] = eval_shamir_poly_mp12(s0, &higher, x);
            }
        }
    }
    higher.zeroize();
    shares
}

fn sample_ternary_poly_rng<R: Rng>(rng: &mut R) -> [i8; MP12_N] {
    core::array::from_fn(|_| (rng.random_range(0..3u8) as i8) - 1)
}

fn ensure_complete_prf_books<R: Rng>(
    member_ids: &[NodeId],
    prf_books: &BTreeMap<NodeId, PairwisePrfBook>,
    rng: &mut R,
) -> BTreeMap<NodeId, PairwisePrfBook> {
    let mut out: BTreeMap<NodeId, PairwisePrfBook> = member_ids
        .iter()
        .map(|&id| {
            (
                id,
                prf_books.get(&id).cloned().unwrap_or_else(|| PairwisePrfBook {
                    peer_seeds: BTreeMap::new(),
                }),
            )
        })
        .collect();
    for (idx, &a) in member_ids.iter().enumerate() {
        for &b in &member_ids[idx + 1..] {
            let existing = out
                .get(&a)
                .and_then(|bk| bk.peer_seeds.get(&b).copied())
                .or_else(|| out.get(&b).and_then(|bk| bk.peer_seeds.get(&a).copied()));
            let seed = existing.unwrap_or_else(|| {
                let mut s = [0u8; 32];
                rng.fill(&mut s);
                s
            });
            out.get_mut(&a).unwrap().peer_seeds.insert(b, seed);
            out.get_mut(&b).unwrap().peer_seeds.insert(a, seed);
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub(super) fn generate_masked_perturbation_slot_for_members<R: Rng>(
    epoch: u64,
    slot_id: u64,
    threshold: usize,
    member_ids: &[NodeId],
    cached: &CachedMpkNtt,
    r_signed: &[[[i32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12],
    r_ntt: &[[NttPolyMp12; TKD_M1_MP12]; TKD_M0_MP12],
    lr_q20: &[[[i64; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12],
    rng: &mut R,
) -> Result<(BTreeMap<NodeId, Mp12ReplicaPerturbationSlot>, Vec<u8>), String> {
    // `R2-VK-01`: Single oblivious `SampleG` draw (`sample_g_draws = 1`, `TKD_SIGMA_G = 150`,
    // `> 148`-bit rounding smoothing via `BQ_MATRIX`), eliminating per-signer additive `z_j` leakage.
    let sample_g_draws = 1usize;
    let f_priv = threshold.saturating_sub(1) / 2;
    let mut seed_p = [0u8; 32];
    rng.fill(&mut seed_p);
    let _ = r_signed;
    let (mut p0_s, mut p1_s) = sample_schur_perturbation_signed_with_r_ntt_for_draws(
        r_ntt,
        lr_q20,
        &seed_p,
        sample_g_draws,
    );
    seed_p.zeroize();

    let mut p_unmasked: Box<[[u32; MP12_N]; TKD_MP12_PERTURB_POLYS]> = box_array([0u32; MP12_N]);
    for l in 0..TKD_M0_MP12 {
        for m in 0..MP12_N {
            p_unmasked[l][m] = signed_to_mp12(p0_s[l][m] as i64);
        }
        p0_s[l].zeroize();
    }
    for n in 0..TKD_M1_MP12 {
        for m in 0..MP12_N {
            p_unmasked[TKD_M0_MP12 + n][m] = signed_to_mp12(p1_s[n][m] as i64);
        }
        p1_s[n].zeroize();
    }

    // Compute exact secret `v_off = [A_0 | B] * p_unmasked mod Q_MP12` to share at degree `f_priv`:
    let mut p_un_centered: Box<[[i32; MP12_N]; TKD_MP12_PERTURB_POLYS]> =
        box_array([0i32; MP12_N]);
    for idx in 0..TKD_MP12_PERTURB_POLYS {
        let ntt = PolyMp12(p_unmasked[idx]).ntt().0;
        center_u32_to_i32_mp12(&ntt, &mut p_un_centered[idx]);
    }
    let mut v_off_true: Box<[[u32; MP12_N]; TKD_K_MP12]> = box_array([0u32; MP12_N]);
    for row in 0..TKD_K_MP12 {
        let mut acc = mul_ab_ntt_row(cached, row, &p_un_centered);
        inv_ntt256_in_place(&mut acc);
        v_off_true[row] = acc;
    }
    for p in p_un_centered.iter_mut() {
        p.zeroize();
    }

    // Sample uniform one-time mask `b_slot <- U(R_Q^{30})` and compute `\tilde{p} = (p_0 + R b_slot, p_1 + b_slot) mod Q`:
    let mut b_slot: Box<[[u32; MP12_N]; TKD_M1_MP12]> =
        box_array_from_fn(|_| core::array::from_fn(|_| rng.random_range(0..Q_MP12)));
    let mut b_ntt: Box<[NttPolyMp12; TKD_M1_MP12]> =
        box_array_from_fn(|n| PolyMp12(b_slot[n]).ntt());
    let mut p_masked: Box<[[u32; MP12_N]; TKD_MP12_PERTURB_POLYS]> = box_array([0u32; MP12_N]);
    let mut p_masked_centered: Box<[[i32; MP12_N]; TKD_MP12_PERTURB_POLYS]> =
        box_array([0i32; MP12_N]);

    for l in 0..TKD_M0_MP12 {
        let mut rb_ntt = NttPolyMp12::ZERO;
        for n in 0..TKD_M1_MP12 {
            rb_ntt.add_assign(&r_ntt[l][n].pointwise_mul(&b_ntt[n]));
        }
        let rb = rb_ntt.inv_ntt();
        for m in 0..MP12_N {
            p_masked[l][m] = add_mp12(p_unmasked[l][m], rb.0[m]);
        }
        let ntt = PolyMp12(p_masked[l]).ntt().0;
        center_u32_to_i32_mp12(&ntt, &mut p_masked_centered[l]);
    }
    for n in 0..TKD_M1_MP12 {
        for m in 0..MP12_N {
            p_masked[TKD_M0_MP12 + n][m] = add_mp12(p_unmasked[TKD_M0_MP12 + n][m], b_slot[n][m]);
        }
        let ntt = PolyMp12(p_masked[TKD_M0_MP12 + n]).ntt().0;
        center_u32_to_i32_mp12(&ntt, &mut p_masked_centered[TKD_M0_MP12 + n]);
    }
    b_ntt.zeroize();

    // Public `\tilde{v}_{off} = [A_0 | B] * \tilde{p} = v_off + G * b_slot mod Q` (uniform over `R_Q^6`!):
    let mut v_tilde_polys = [PolyMp12::ZERO; TKD_K_MP12];
    for row in 0..TKD_K_MP12 {
        let mut acc = mul_ab_ntt_row(cached, row, &p_masked_centered);
        inv_ntt256_in_place(&mut acc);
        v_tilde_polys[row] = PolyMp12(acc);
    }
    let v_tilde_packed = pack_poly_slice_mp12_30(&v_tilde_polys);
    for p in p_masked_centered.iter_mut() {
        p.zeroize();
    }

    // Share `\tilde{p}` at degree `threshold - 1` (full threshold secrecy for linear share derivation)
    // and `(v_off, b_slot)` at degree `f_priv = (threshold - 1) / 2` for oblivious active-secure `SampleG` (`R2-VK-01`):
    let mut p_tilde_shares =
        share_poly_array_mp12::<_, TKD_MP12_PERTURB_POLYS>(&p_masked, threshold, member_ids, rng);
    let mut v_off_shares =
        share_poly_array_mp12::<_, TKD_K_MP12>(&v_off_true, f_priv + 1, member_ids, rng);
    let mut b_shares =
        share_poly_array_mp12::<_, TKD_M1_MP12>(&b_slot, f_priv + 1, member_ids, rng);

    p_unmasked.zeroize();
    v_off_true.zeroize();
    p_masked.zeroize();
    b_slot.zeroize();

    let mut per_member = BTreeMap::new();
    for &id in member_ids {
        let p_tilde_i = p_tilde_shares.remove(&id).unwrap();
        let mut v_off_i = v_off_shares.remove(&id).unwrap();
        let b_i = b_shares.remove(&id).unwrap();

        let v_off_i_polys: [PolyMp12; TKD_K_MP12] = core::array::from_fn(|r| PolyMp12(v_off_i[r]));
        let v_off_share_packed = pack_poly_slice_mp12_30(&v_off_i_polys);
        v_off_i.zeroize();

        let mut salt_perturb = [0u8; 32];
        rng.fill(&mut salt_perturb);
        let mut flat = Vec::with_capacity(TKD_MP12_PERTURB_POLYS * MP12_N);
        for poly in p_tilde_i.iter() {
            flat.extend_from_slice(poly);
        }
        let com = compute_mp12_perturbation_commitment(epoch, slot_id, id, &flat, &salt_perturb)?;
        flat.zeroize();
        let mut centered: Box<[[i32; MP12_N]; TKD_MP12_PERTURB_POLYS]> = box_array([0; MP12_N]);
        for (dst, poly) in centered.iter_mut().zip(p_tilde_i.iter()) {
            center_u32_to_i32_mp12(&PolyMp12(*poly).ntt().0, dst);
        }
        let image: [PolyMp12; TKD_K_MP12] = core::array::from_fn(|row| {
            let mut value = mul_ab_ntt_row(cached, row, &centered);
            inv_ntt256_in_place(&mut value);
            PolyMp12(value)
        });
        centered.zeroize();
        let mut public_pair = v_tilde_packed.clone();
        public_pair.extend(pack_poly_slice_mp12_30(&image));
        per_member.insert(
            id,
            Mp12ReplicaPerturbationSlot {
                slot_id,
                perturb_polys: p_tilde_i,
                b_mask_polys: b_i,
                v_off_share_packed,
                salt_perturb,
                perturbation_commitment: com,
                v_off_packed: public_pair,
            },
        );
    }
    Ok((per_member, v_tilde_packed))
}

/// Multi-core Rayon data-parallel offline perturbation pool generator (`RFC-005` §9.1).
///
/// Derives independent domain-separated `ChaCha20Rng` sub-seeds per `slot_id` in
/// `[start_slot_id, start_slot_id + num_slots)` from `master_seed`, pre-warms CDT tables and
/// `r_ntt` / `CachedMpkNtt` once, generates all `num_slots` masked perturbation slots + Poseidon2
/// commitments in parallel across Rayon worker threads, and zeroizes `master_seed`, `r_ntt`, and
/// every per-slot sub-seed before returning. Output is bit-for-bit deterministic across thread counts.
#[allow(clippy::too_many_arguments)]
pub fn generate_masked_perturbation_pool_parallel(
    epoch: u64,
    start_slot_id: u64,
    num_slots: usize,
    threshold: usize,
    member_ids: &[NodeId],
    mpk: &TkdIbeMasterPublicKeyV3,
    r_signed: &[[[i32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12],
    lr_q20: &[[[i64; MP12_N]; TKD_M0_MP12]; TKD_M0_MP12],
    mut master_seed: [u8; 32],
) -> Result<BTreeMap<NodeId, BTreeMap<u64, Mp12ReplicaPerturbationSlot>>, String> {
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use rayon::prelude::*;

    if num_slots == 0 {
        master_seed.zeroize();
        return Err("EMPTY_PERTURBATION_POOL_BATCH".into());
    }
    if threshold < 2 || threshold > MAX_TKD_THRESHOLD || threshold > member_ids.len() {
        master_seed.zeroize();
        return Err("INVALID_TKD_PERTURBATION_POOL_PARAMS".into());
    }
    let _ = start_slot_id
        .checked_add(num_slots as u64)
        .ok_or("PERTURBATION_SLOT_ID_OVERFLOW")?;
    let _ = lagrange_mp12_at_zero(member_ids)?;

    warm_sample_g_cdt_tables();
    let cached = get_cached_mpk_ntt(mpk)?;
    let mut r_ntt: Box<[[NttPolyMp12; TKD_M1_MP12]; TKD_M0_MP12]> = box_array_from_fn(|l| {
        core::array::from_fn(|n| {
            PolyMp12(core::array::from_fn(|m| signed_to_mp12(r_signed[l][n][m] as i64))).ntt()
        })
    });
    let seed_copy = master_seed;
    master_seed.zeroize();

    let slot_results: Result<Vec<(u64, BTreeMap<NodeId, Mp12ReplicaPerturbationSlot>)>, String> =
        (0..num_slots)
            .into_par_iter()
            .map(|offset| {
                let slot_id = start_slot_id + offset as u64;
                let mut h = Sha3Hasher::new();
                h.update(b"QTN-TKD-PAR-PERTURB-SLOT-V1|");
                h.update(seed_copy);
                h.update(epoch.to_be_bytes());
                h.update(slot_id.to_be_bytes());
                let mut sub_seed = h.finalize();
                let mut slot_rng = ChaCha20Rng::from_seed(sub_seed);
                sub_seed.zeroize();
                let (per_member, _) = generate_masked_perturbation_slot_for_members(
                    epoch,
                    slot_id,
                    threshold,
                    member_ids,
                    &cached,
                    r_signed,
                    &r_ntt,
                    lr_q20,
                    &mut slot_rng,
                )?;
                Ok((slot_id, per_member))
            })
            .collect();

    r_ntt.zeroize();
    let generated = slot_results?;
    let mut per_member_pool: BTreeMap<NodeId, BTreeMap<u64, Mp12ReplicaPerturbationSlot>> =
        member_ids.iter().map(|&id| (id, BTreeMap::new())).collect();
    for (slot_id, mut slot_map) in generated {
        for &id in member_ids {
            per_member_pool
                .get_mut(&id)
                .unwrap()
                .insert(slot_id, slot_map.remove(&id).unwrap());
        }
    }
    Ok(per_member_pool)
}

pub(super) fn build_epoch_anchors_and_pool<R: Rng>(
    epoch: u64,
    threshold: usize,
    member_ids: &[NodeId],
    pool_slots: usize,
    mpk: &TkdIbeMasterPublicKeyV3,
    r_signed: &[[[i32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12],
    r_shares: BTreeMap<NodeId, Box<[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]>>,
    prf_books: &BTreeMap<NodeId, PairwisePrfBook>,
    rng: &mut R,
) -> Result<BTreeMap<NodeId, ReplicaTkdShare>, String> {
    let cached = get_cached_mpk_ntt(mpk)?;
    let complete_prf = ensure_complete_prf_books(member_ids, prf_books, rng);
    let lr_q20 = SecretMatrix(compute_schur_factor_lr_q20_for_draws(r_signed, 1));
    let mut r_ntt: Box<[[NttPolyMp12; TKD_M1_MP12]; TKD_M0_MP12]> = box_array_from_fn(|l| {
        core::array::from_fn(|n| {
            PolyMp12(core::array::from_fn(|m| signed_to_mp12(r_signed[l][n][m] as i64))).ntt()
        })
    });

    // Pre-compute NTTs of `A_bind` and `A_pad` once for this epoch ceremony:
    let pub_mats = expand_mp12_public_matrices(&cached.rho_a);
    let a_bind_ntt: Box<[[NttPolyMp12; TKD_M0_MP12]; TKD_BIND_ROWS_MP12]> =
        box_array_from_fn(|r| {
            core::array::from_fn(|c| PolyMp12(pub_mats.a_bind[r][c]).ntt())
        });
    let a_pad_ntt: Box<[[NttPolyMp12; TKD_M1_MP12]; TKD_K_TPK]> = box_array_from_fn(|r| {
        core::array::from_fn(|c| PolyMp12(pub_mats.a_pad[r][c]).ntt())
    });

    let num_slots = pool_slots.max(1);
    let mut per_member_pool: BTreeMap<NodeId, BTreeMap<u64, Mp12ReplicaPerturbationSlot>> =
        member_ids.iter().map(|&id| (id, BTreeMap::new())).collect();

    for slot_idx in 0..num_slots {
        let slot_id = slot_idx as u64;
        let (mut slot_map, _) = generate_masked_perturbation_slot_for_members(
            epoch,
            slot_id,
            threshold,
            member_ids,
            &cached,
            r_signed,
            &r_ntt,
            &lr_q20,
            rng,
        )?;
        for &id in member_ids {
            per_member_pool
                .get_mut(&id)
                .unwrap()
                .insert(slot_id, slot_map.remove(&id).unwrap());
        }
    }
    r_ntt.zeroize();

    // Refill uses Q2 coefficients. Round the Q20 factor before Shamir
    // sharing: rounding individual shares would not preserve the secret.
    const LR_POLYS: usize = TKD_M0_MP12 * TKD_M0_MP12;
    let mut lr_shares = {
        let flat = SecretMatrix(box_array_from_fn(|i| {
            let poly = &lr_q20[i / TKD_M0_MP12][i % TKD_M0_MP12];
            core::array::from_fn(|j| signed_to_mp12((poly[j] + (1i64 << 17)) >> 18))
        }));
        share_poly_array_mp12::<_, LR_POLYS>(&flat, threshold, member_ids, rng)
            .into_iter()
            .map(|(id, share)| (id, SecretMatrix(share)))
            .collect::<BTreeMap<_, _>>()
    };
    drop(lr_q20);

    // Build per-member `(Y_R^{(i)}, Z_R^{(i)}, C_pad_i^{(e)})` and `ReplicaTkdShare`:
    let mut out = BTreeMap::new();
    for (id, r_i) in r_shares {
        let r_i_ntt: Box<[[NttPolyMp12; TKD_M1_MP12]; TKD_M0_MP12]> =
            box_array_from_fn(|l| core::array::from_fn(|n| PolyMp12(r_i[l][n]).ntt()));

        let mut yr_vec = Vec::with_capacity(TKD_K_MP12 * TKD_M1_MP12);
        for row in 0..TKD_K_MP12 {
            for col in 0..TKD_M1_MP12 {
                let mut acc = NttPolyMp12::ZERO;
                for l in 0..TKD_M0_MP12 {
                    acc.add_assign(&pub_mats.a0_ntt[row][l].pointwise_mul(&r_i_ntt[l][col]));
                }
                yr_vec.push(acc.inv_ntt());
            }
        }

        let s_pad: Box<[[[i8; MP12_N]; TKD_K_TPK]; TKD_BIND_ROWS_MP12]> =
            box_array_from_fn(|_| core::array::from_fn(|_| sample_ternary_poly_rng(rng)));
        let e_pad: Box<[[[i8; MP12_N]; TKD_M1_MP12]; TKD_BIND_ROWS_MP12]> =
            box_array_from_fn(|_| core::array::from_fn(|_| sample_ternary_poly_rng(rng)));
        let mut salt_pad = [0u8; 32];
        rng.fill(&mut salt_pad);

        let s_pad_ntt: [[NttPolyMp12; TKD_K_TPK]; TKD_BIND_ROWS_MP12] =
            core::array::from_fn(|r| {
                core::array::from_fn(|p| {
                    PolyMp12(core::array::from_fn(|m| signed_to_mp12(s_pad[r][p][m] as i64))).ntt()
                })
            });

        let mut zr_vec = Vec::with_capacity(TKD_BIND_ROWS_MP12 * TKD_M1_MP12);
        for row in 0..TKD_BIND_ROWS_MP12 {
            for col in 0..TKD_M1_MP12 {
                let mut acc = NttPolyMp12::ZERO;
                for l in 0..TKD_M0_MP12 {
                    acc.add_assign(&a_bind_ntt[row][l].pointwise_mul(&r_i_ntt[l][col]));
                }
                for p in 0..TKD_K_TPK {
                    acc.add_assign(&s_pad_ntt[row][p].pointwise_mul(&a_pad_ntt[p][col]));
                }
                let e_poly =
                    PolyMp12(core::array::from_fn(|m| signed_to_mp12(e_pad[row][col][m] as i64)));
                zr_vec.push(acc.inv_ntt().add(&e_poly));
            }
        }

        let mut pad_trits = pack_pad_trit_polys_canonical(&s_pad, &e_pad);
        let epoch_pad_com =
            compute_mp12_ternary_pad_commitment(epoch, id, &pad_trits, &salt_pad)?;
        for p in pad_trits.iter_mut() {
            p.zeroize();
        }

        let pool = per_member_pool.remove(&id).unwrap();
        let perturb_commitments: BTreeMap<u64, ByteArray<32>> = pool
            .iter()
            .map(|(&sid, slot)| (sid, ByteArray::new(slot.perturbation_commitment)))
            .collect();

        let public_anchor = TkdMemberPublicAnchorV3 {
            yr_packed: ByteBuf::from(pack_poly_slice_mp12_30(&yr_vec)),
            zr_packed: ByteBuf::from(pack_poly_slice_mp12_30(&zr_vec)),
            epoch_pad_commitment: ByteArray::new(epoch_pad_com),
            perturb_commitments,
            pool_v_off_packed: pool
                .iter()
                .map(|(&id, slot)| (id, ByteBuf::from(slot.v_off_packed.clone())))
                .collect(),
        };

        let lr = lr_shares.remove(&id).ok_or("missing Schur share")?;
        let lr_q2_share = SecretMatrix(box_array_from_fn(|row| {
            core::array::from_fn(|col| lr[row * TKD_M0_MP12 + col])
        }));
        out.insert(
            id,
            ReplicaTkdShare {
                node_id: id,
                epoch,
                mpk: mpk.clone(),
                r_trap_share: r_i,
                lr_q2_share: Some(lr_q2_share),
                r_trap_ntt: Default::default(),
                s_pad,
                e_pad,
                salt_pad,
                public_anchor,
                perturbation_pool: pool,
                prf_book: complete_prf.get(&id).cloned().unwrap(),
                runtime_slots: std::sync::Mutex::new(ReplicaSlotRuntime::default()),
            },
        );
    }
    Ok(out)
}

/// Runs Module-MP12 `PQ-TKD` DKG for arbitrary dynamic `t-of-n` committees and arbitrary
/// sorted `NodeId`s (`1..=u32::MAX`, including `NodeId > 20`).
pub fn run_pq_tkd_dkg_with_ids<R: Rng>(
    epoch: u64,
    threshold: usize,
    member_ids: &[NodeId],
    pool_slots: usize,
    prf_books: &BTreeMap<NodeId, PairwisePrfBook>,
    rng: &mut R,
) -> Result<
    (
        TkdIbeMasterPublicKeyV3,
        BTreeMap<NodeId, ReplicaTkdShare>,
    ),
    String,
> {
    let mut rho_a = [0u8; 32];
    rng.fill(&mut rho_a);
    run_pq_tkd_dkg_with_rho(
        epoch, threshold, member_ids, pool_slots, prf_books, rho_a, rng,
    )
}

/// Local simulation only. Independent draws of R under an authenticated,
/// common public matrix. The distributed protocol lives in rta-mpc.
pub fn run_pq_tkd_dkg_with_rho<R: Rng>(
    epoch: u64,
    threshold: usize,
    member_ids: &[NodeId],
    pool_slots: usize,
    prf_books: &BTreeMap<NodeId, PairwisePrfBook>,
    rho_a: [u8; 32],
    rng: &mut R,
) -> Result<(TkdIbeMasterPublicKeyV3, BTreeMap<NodeId, ReplicaTkdShare>), String> {
    if threshold < 2
        || threshold > MAX_TKD_THRESHOLD
        || threshold > member_ids.len()
        || member_ids.len() > 31
    {
        return Err(format!(
            "INVALID_TKD_DKG_PARAMS: threshold={threshold} (max {MAX_TKD_THRESHOLD}), n={}",
            member_ids.len()
        ));
    }
    if member_ids.windows(2).any(|w| w[0] >= w[1]) || member_ids[0] == 0 {
        return Err("TKD_MEMBER_IDS_MUST_BE_STRICTLY_SORTED_POSITIVE".into());
    }
    let _ = lagrange_mp12_at_zero(member_ids)?;

    let pub_mats = expand_mp12_public_matrices(&rho_a);

    // Mod-5 multi-dealer uniform `U[-2, 2]` trapdoor `R ∈ R^{12 x 30}` (`>= f + 1` independent dealers):
    let dealer_count = member_ids.len() - threshold + 1;
    let mut r_mod5: Box<[[[u8; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]> =
        box_array([[0u8; MP12_N]; TKD_M1_MP12]);
    for _ in 0..dealer_count {
        for l in 0..TKD_M0_MP12 {
            for n in 0..TKD_M1_MP12 {
                for m in 0..MP12_N {
                    r_mod5[l][n][m] = (r_mod5[l][n][m] + rng.random_range(0..5u8)) % 5;
                }
            }
        }
    }
    let mut r_signed: Box<[[[i32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]> =
        box_array([[0i32; MP12_N]; TKD_M1_MP12]);
    let mut r_flat: Box<[[u32; MP12_N]; TKD_M0_MP12 * TKD_M1_MP12]> =
        box_array([0u32; MP12_N]);
    let mut r_ntt: Box<[[NttPolyMp12; TKD_M1_MP12]; TKD_M0_MP12]> =
        box_array([NttPolyMp12::ZERO; TKD_M1_MP12]);
    for l in 0..TKD_M0_MP12 {
        for n in 0..TKD_M1_MP12 {
            for m in 0..MP12_N {
                let s = (r_mod5[l][n][m] as i32) - 2;
                r_signed[l][n][m] = s;
                r_flat[l * TKD_M1_MP12 + n][m] = signed_to_mp12(s as i64);
            }
            r_ntt[l][n] = PolyMp12(r_flat[l * TKD_M1_MP12 + n]).ntt();
            r_mod5[l][n].zeroize();
        }
    }

    // Compute `B = G - A_0 * R mod Q_MP12`:
    let mut b_polys = Vec::with_capacity(TKD_K_MP12 * TKD_M1_MP12);
    for row in 0..TKD_K_MP12 {
        for col in 0..TKD_M1_MP12 {
            let mut ar_ntt = NttPolyMp12::ZERO;
            for l in 0..TKD_M0_MP12 {
                ar_ntt.add_assign(&pub_mats.a0_ntt[row][l].pointwise_mul(&r_ntt[l][col]));
            }
            let ar = ar_ntt.inv_ntt();
            let mut g_poly = PolyMp12::ZERO;
            if col / TKD_GADGET_DIGITS == row {
                let d = col % TKD_GADGET_DIGITS;
                g_poly.0[0] = 1u32 << (6 * d); // 64^d
            }
            b_polys.push(g_poly.sub(&ar));
        }
    }
    let b_packed = pack_poly_slice_mp12_30(&b_polys);
    let mpk_digest = compute_mpk_digest(&rho_a, &b_packed);
    let mpk = TkdIbeMasterPublicKeyV3 {
        version: 3,
        rho_a: ByteArray::new(rho_a),
        b_packed: Arc::new(ByteBuf::from(b_packed)),
        mpk_digest: ByteArray::new(mpk_digest),
        threshold,
        num_parties: member_ids.len(),
        dealer_count,
    };

    let mut flat_shares = share_poly_array_mp12::<_, { TKD_M0_MP12 * TKD_M1_MP12 }>(
        &r_flat,
        threshold,
        member_ids,
        rng,
    );
    for p in r_flat.iter_mut() {
        p.zeroize();
    }
    for row in r_ntt.iter_mut() {
        for p in row.iter_mut() {
            p.zeroize();
        }
    }

    let mut r_shares = BTreeMap::new();
    for &id in member_ids {
        let mut fl = flat_shares.remove(&id).unwrap();
        let mut mat: Box<[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]> =
            box_array([[0u32; MP12_N]; TKD_M1_MP12]);
        for l in 0..TKD_M0_MP12 {
            for n in 0..TKD_M1_MP12 {
                mat[l][n] = fl[l * TKD_M1_MP12 + n];
                fl[l * TKD_M1_MP12 + n].zeroize();
            }
        }
        r_shares.insert(id, mat);
    }

    let replicas = build_epoch_anchors_and_pool(
        epoch,
        threshold,
        member_ids,
        pool_slots,
        &mpk,
        &r_signed,
        r_shares,
        prf_books,
        rng,
    )?;

    for row in r_signed.iter_mut() {
        for p in row.iter_mut() {
            p.zeroize();
        }
    }
    Ok((mpk, replicas))
}

/// Convenience genesis DKG wrapper over contiguous `NodeId` `1..=num_parties`.
pub fn run_pq_tkd_dkg<R: Rng>(
    threshold: usize,
    num_parties: usize,
    prf_books: &BTreeMap<NodeId, PairwisePrfBook>,
    rng: &mut R,
) -> (TkdIbeMasterPublicKeyV3, BTreeMap<NodeId, ReplicaTkdShare>) {
    let ids: Vec<NodeId> = (1..=(num_parties as u32)).collect();
    run_pq_tkd_dkg_with_ids(
        1,
        threshold,
        &ids,
        DEFAULT_PERTURBATION_POOL_SLOTS,
        prf_books,
        rng,
    )
    .expect("valid PQ-TKD DKG parameters")
}

/// Single-host dev/test cross-epoch linear trapdoor resharing helper (`VK-05`: strictly gated behind
/// `#[cfg(any(test, feature = "dev-single-host"))]` so multi-host production binaries never compile
/// in-RAM trapdoor reconstruction!).
#[cfg(any(test, feature = "dev-single-host"))]
pub fn reshare_pq_tkd_committee_with_ids<R: Rng>(
    old_quorum: &BTreeMap<NodeId, ReplicaTkdShare>,
    target_epoch: u64,
    new_threshold: usize,
    new_member_ids: &[NodeId],
    pool_slots: usize,
    new_prf_books: &BTreeMap<NodeId, PairwisePrfBook>,
    rng: &mut R,
) -> Result<(TkdIbeMasterPublicKeyV3, BTreeMap<NodeId, ReplicaTkdShare>), String> {
    let Some((_, first_rep)) = old_quorum.iter().next() else {
        return Err("EMPTY_OLD_TKD_QUORUM".into());
    };
    let mut mpk = first_rep.mpk.clone();
    if old_quorum.len() < mpk.threshold {
        return Err(format!(
            "INSUFFICIENT_OLD_TKD_QUORUM: got {}, need {}",
            old_quorum.len(),
            mpk.threshold
        ));
    }
    if new_threshold < 2
        || new_threshold > MAX_TKD_THRESHOLD
        || new_threshold > new_member_ids.len()
        || new_member_ids.len() > 31
    {
        return Err("INVALID_TARGET_TKD_COMMITTEE".into());
    }
    if new_member_ids.windows(2).any(|w| w[0] >= w[1]) || new_member_ids[0] == 0 {
        return Err("TKD_TARGET_IDS_MUST_BE_STRICTLY_SORTED_POSITIVE".into());
    }
    let _ = lagrange_mp12_at_zero(new_member_ids)?;

    let old_ids: Vec<NodeId> = old_quorum.keys().copied().collect();
    let old_lams = lagrange_mp12_at_zero(&old_ids)?;

    // Each qualified old dealer deals a fresh degree-`(new_threshold - 1)` Shamir polynomial
    // over `F_{Q_MP12}` with constant term `\lambda_i^{old} * R^{(i)} mod Q_MP12`:
    let mut new_r_shares: BTreeMap<NodeId, Box<[[[u32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]>> =
        new_member_ids
            .iter()
            .map(|&id| (id, box_array([[0u32; MP12_N]; TKD_M1_MP12])))
            .collect();
    let mut higher = vec![0u32; new_threshold - 1];

    for (&old_id, old_rep) in old_quorum {
        if old_rep.mpk.mpk_digest != mpk.mpk_digest {
            return Err("OLD_QUORUM_MPK_MISMATCH".into());
        }
        let lam_old = old_lams[&old_id];
        for l in 0..TKD_M0_MP12 {
            for n in 0..TKD_M1_MP12 {
                for m in 0..MP12_N {
                    let weighted = mul_fast_mp12(lam_old, old_rep.r_trap_share[l][n][m]);
                    for c in higher.iter_mut() {
                        *c = rng.random_range(0..Q_MP12);
                    }
                    for &new_id in new_member_ids {
                        let x = ((new_id as u64) % (Q_MP12 as u64)) as u32;
                        let sub = eval_shamir_poly_mp12(weighted, &higher, x);
                        let dst = &mut new_r_shares.get_mut(&new_id).unwrap()[l][n][m];
                        *dst = add_mp12(*dst, sub);
                    }
                }
            }
        }
    }
    higher.zeroize();

    // Evaluate underlying short signed `R` (zero norm growth: still `||R||_∞ <= 2`!) for pool simulation:
    let check_ids = &new_member_ids[..new_threshold];
    let check_lams = lagrange_mp12_at_zero(check_ids)?;
    let mut r_signed: Box<[[[i32; MP12_N]; TKD_M1_MP12]; TKD_M0_MP12]> =
        box_array([[0i32; MP12_N]; TKD_M1_MP12]);
    for l in 0..TKD_M0_MP12 {
        for n in 0..TKD_M1_MP12 {
            for m in 0..MP12_N {
                let mut sum = 0u32;
                for &cid in check_ids {
                    sum = add_mp12(
                        sum,
                        mul_fast_mp12(check_lams[&cid], new_r_shares[&cid][l][n][m]),
                    );
                }
                let centered = center_mp12(sum);
                if centered.abs() > TKD_SHORT_ETA {
                    return Err("RESHARE_TRAPDOOR_NORM_CORRUPTED".into());
                }
                r_signed[l][n][m] = centered;
            }
        }
    }

    mpk.threshold = new_threshold;
    mpk.num_parties = new_member_ids.len();
    mpk.dealer_count = old_quorum.len();

    let replicas = build_epoch_anchors_and_pool(
        target_epoch,
        new_threshold,
        new_member_ids,
        pool_slots,
        &mpk,
        &r_signed,
        new_r_shares,
        new_prf_books,
        rng,
    )?;

    for row in r_signed.iter_mut() {
        for p in row.iter_mut() {
            p.zeroize();
        }
    }
    // Note: `mpk` (`rho_a, b_packed, mpk_digest`) is returned bit-for-bit untouched!
    Ok((mpk, replicas))
}

/// Convenience single-host dev/test resharing wrapper (`VK-05`).
#[cfg(any(test, feature = "dev-single-host"))]
pub fn reshare_pq_tkd_committee<R: Rng>(
    old_mpk: &TkdIbeMasterPublicKeyV3,
    old_holders: &BTreeMap<NodeId, ReplicaTkdShare>,
    qualified_dealers: &[NodeId],
    new_threshold: usize,
    new_num_parties: usize,
    rng: &mut R,
) -> Result<(TkdIbeMasterPublicKeyV3, BTreeMap<NodeId, ReplicaTkdShare>), String> {
    if qualified_dealers.len() < old_mpk.threshold {
        return Err(format!(
            "INSUFFICIENT_QUALIFIED_DEALERS: got {}, need >= {}",
            qualified_dealers.len(),
            old_mpk.threshold
        ));
    }
    let mut old_quorum = BTreeMap::new();
    let mut max_old_epoch = 1u64;
    for &id in qualified_dealers {
        let rep = old_holders
            .get(&id)
            .ok_or_else(|| format!("UNKNOWN_QUALIFIED_DEALER: {id}"))?;
        if rep.mpk.mpk_digest != old_mpk.mpk_digest {
            return Err("DEALER_MPK_DIGEST_MISMATCH".into());
        }
        max_old_epoch = max_old_epoch.max(rep.epoch);
        if old_quorum.insert(id, rep.clone()).is_some() {
            return Err(format!("DUPLICATE_QUALIFIED_DEALER: {id}"));
        }
    }
    let new_ids: Vec<NodeId> = (1..=(new_num_parties as u32)).collect();
    let new_prf = crate::shamir::setup_pairwise_prf_network(new_num_parties, rng);
    reshare_pq_tkd_committee_with_ids(
        &old_quorum,
        max_old_epoch + 1,
        new_threshold,
        &new_ids,
        DEFAULT_PERTURBATION_POOL_SLOTS,
        &new_prf,
        rng,
    )
}

// ============================================================================
// V3 Module-MP12 Verifiable On-Chain Resharing (`Plonky3ReshareProofVerifier`, `V04`)
// ============================================================================

/// Reserved internal perturbation `slot_id` (`2^62`) used exclusively for Phase 3
/// `TkdExtractShareAir` short-pad & anchor-opening STARK verification during on-chain
/// resharing, leaving all sequential user extraction slots `0..pool_slots` untouched (`V01`/`V04`).
pub const TKD_RESHARE_SELFTEST_SLOT_ID: u64 = 1u64 << 62;

/// Packed byte length of a V3 Module-MP12 trapdoor sub-share `F_i(x_j) ∈ R_Q^{12 x 30}`
/// (`360 * 960 = 345,600 B`) plus `rho_a (32 B)` and `salt (32 B)` = `345,664 B`.
pub const TKD_MP12_SUBSHARE_PLAINTEXT_BYTES: usize =
    TKD_M0_MP12 * TKD_M1_MP12 * POLY_MP12_PACKED_BYTES + 64;

/// Maximum serialized byte length for a V3 Module-MP12 reshare deal/accumulate proof (`6 MiB`,
/// accommodating up to `MAX_TKD_THRESHOLD = 21` `172.8 KB` `Y_{K,d}` basis matrices).
pub const MAX_TKD_MP12_RESHARE_PROOF_BYTES: usize = 6 * 1024 * 1024;
