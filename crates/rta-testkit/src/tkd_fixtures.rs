//! Single-host Module-MP12 `PQ-TKD` cross-epoch trapdoor resharing and perturbation pool
//! replenishment fixtures (`VK-05`: physically isolated in `rta-testkit` so production binaries
//! never compile in-RAM trapdoor reconstruction).

use rand::{Rng, RngExt};
use rta_core::pq_tkd::{
    add_mp12, center_mp12, compute_schur_factor_lr_q20_for_draws, expand_mp12_public_matrices,
    generate_masked_perturbation_pool_parallel, lagrange_mp12_at_zero, mul_fast_mp12,
    pack_poly_slice_mp12_30, signed_to_mp12, Mp12ReplicaPerturbationSlot, NttPolyMp12, PolyMp12,
    ReplicaSlotRuntime, ReplicaTkdShare, SecretMatrix, TkdIbeMasterPublicKeyV3,
    TkdMemberPublicAnchorV3, DEFAULT_PERTURBATION_POOL_SLOTS, MAX_TKD_THRESHOLD, MP12_N, Q_MP12,
    TKD_BIND_ROWS_MP12, TKD_K_MP12, TKD_K_TPK, TKD_M0_MP12, TKD_M1_MP12,
    TKD_RESHARE_SELFTEST_SLOT_ID, TKD_SHORT_ETA,
};
use rta_core::shamir::{setup_pairwise_prf_network, NodeId, PairwisePrfBook};
use rta_zk::{compute_mp12_ternary_pad_commitment, pack_pad_trit_polys_canonical};
use serde_bytes::{ByteArray, ByteBuf};
use std::collections::BTreeMap;
use zeroize::Zeroize;

#[inline]
fn box_array<T: Clone, const N: usize>(val: T) -> Box<[T; N]> {
    vec![val; N]
        .into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| unreachable!())
}

#[inline]
fn box_array_from_fn<T, const N: usize>(mut f: impl FnMut(usize) -> T) -> Box<[T; N]> {
    let mut v = Vec::with_capacity(N);
    for i in 0..N {
        v.push(f(i));
    }
    v.into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| unreachable!())
}

#[inline]
fn eval_shamir_poly_mp12(secret: u32, higher: &[u32], x: u32) -> u32 {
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
fn build_epoch_anchors_and_pool_testkit<R: Rng>(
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
    let complete_prf = ensure_complete_prf_books(member_ids, prf_books, rng);
    let lr_q20 = SecretMatrix(compute_schur_factor_lr_q20_for_draws(r_signed, 1));

    let pub_mats = expand_mp12_public_matrices(&mpk.rho_a);
    let a_bind_ntt: Box<[[NttPolyMp12; TKD_M0_MP12]; TKD_BIND_ROWS_MP12]> =
        box_array_from_fn(|r| core::array::from_fn(|c| PolyMp12(pub_mats.a_bind[r][c]).ntt()));
    let a_pad_ntt: Box<[[NttPolyMp12; TKD_M1_MP12]; TKD_K_TPK]> =
        box_array_from_fn(|r| core::array::from_fn(|c| PolyMp12(pub_mats.a_pad[r][c]).ntt()));

    let num_slots = pool_slots.max(1);
    let mut pool_seed = [0u8; 32];
    rng.fill(&mut pool_seed);
    let mut per_member_pool: BTreeMap<NodeId, BTreeMap<u64, Mp12ReplicaPerturbationSlot>> =
        generate_masked_perturbation_pool_parallel(
            epoch,
            0,
            num_slots,
            threshold,
            member_ids,
            mpk,
            r_signed,
            &lr_q20,
            pool_seed,
        )?;
    pool_seed.zeroize();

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

        let s_pad_ntt: [[NttPolyMp12; TKD_K_TPK]; TKD_BIND_ROWS_MP12] = core::array::from_fn(|r| {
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
        let epoch_pad_com = compute_mp12_ternary_pad_commitment(epoch, id, &pad_trits, &salt_pad)?;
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

/// Appends `add_slots` fresh masked perturbation slots to an existing committee's replicas (`VK-03`),
/// automatically spilling excess slots to disk if a spill directory is attached.
pub fn replenish_tkd_perturbation_pool_dev<R: Rng>(
    reps: &mut BTreeMap<NodeId, ReplicaTkdShare>,
    add_slots: usize,
    rng: &mut R,
) -> Result<Vec<u64>, String> {
    if add_slots == 0 {
        return Ok(Vec::new());
    }
    let Some((_, first)) = reps.iter().next() else {
        return Err("EMPTY_TKD_REPLICA_MAP".into());
    };
    let mpk = first.mpk.clone();
    let epoch = first.epoch;
    let threshold = mpk.threshold;
    let member_ids: Vec<NodeId> = reps.keys().copied().collect();
    if member_ids.len() < threshold {
        return Err("INSUFFICIENT_REPLICAS_FOR_POOL_REPLENISH".into());
    }
    let next_slot_id = first
        .public_anchor
        .perturb_commitments
        .keys()
        .copied()
        .filter(|&sid| sid != TKD_RESHARE_SELFTEST_SLOT_ID)
        .max()
        .map_or(0, |m| m + 1);

    let check_ids = &member_ids[..threshold];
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
                        mul_fast_mp12(check_lams[&cid], reps[&cid].r_trap_share[l][n][m]),
                    );
                }
                r_signed[l][n][m] = center_mp12(sum);
            }
        }
    }
    let lr_q20 = SecretMatrix(compute_schur_factor_lr_q20_for_draws(&r_signed, 1));
    let mut master_seed = [0u8; 32];
    rng.fill(&mut master_seed);
    let mut per_member = generate_masked_perturbation_pool_parallel(
        epoch,
        next_slot_id,
        add_slots,
        threshold,
        &member_ids,
        &mpk,
        &r_signed,
        &lr_q20,
        master_seed,
    )?;
    master_seed.zeroize();
    r_signed.zeroize();
    drop(lr_q20);

    let added_ids: Vec<u64> = (0..add_slots as u64).map(|o| next_slot_id + o).collect();
    for (&id, rep) in reps.iter_mut() {
        let mut member_slots = per_member.remove(&id).unwrap();
        for &slot_id in &added_ids {
            let sl = member_slots.remove(&slot_id).unwrap();
            rep.public_anchor
                .perturb_commitments
                .insert(slot_id, ByteArray::new(sl.perturbation_commitment));
            rep.public_anchor
                .pool_v_off_packed
                .insert(slot_id, ByteBuf::from(sl.v_off_packed.clone()));
            rep.perturbation_pool.insert(slot_id, sl);
        }
    }
    for rep in reps.values_mut() {
        let _ = rep.spill_excess_perturbation_slots()?;
    }
    Ok(added_ids)
}

/// Single-host dev/test cross-epoch linear trapdoor resharing fixture (`VK-05`).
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

    let replicas = build_epoch_anchors_and_pool_testkit(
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
    Ok((mpk, replicas))
}

/// Convenience single-host dev/test resharing wrapper (`VK-05`).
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
    let new_prf = setup_pairwise_prf_network(new_num_parties, rng);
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
