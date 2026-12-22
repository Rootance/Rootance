use super::*;
use crate::pq_vetkd::{
    aggregate_encrypted_vetkd_shares, client_recover_and_verify_identity_key,
    generate_transport_keypair, pq_vetkd_encrypt,
    replica_derive_encrypted_vetkd_share_with_delta,
    replica_prove_standalone_vetkd_share_with_delta, run_pq_vetkd_dkg_with_ids,
    verify_replica_vetkd_share_proof_with_delta, vetkd_ibe_decrypt, VetKdIdentityScope,
    VetKdRatchetSession,
};
use crate::shamir::setup_pairwise_prf_network;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

#[test]
fn digit_boundaries_and_rounding_match_integer_arithmetic() {
    // A single interpolation point evaluates the same circuit in the clear.
    let mut ctx = Mp12ActiveMpcContext::new(
        1,
        1,
        1,
        0,
        vec![1],
        0,
        BTreeMap::new(),
        ChaCha20Rng::seed_from_u64(1),
        |_, b, p| Ok((vec![(1, b)], p, [0; 32])),
    )
    .unwrap();
    let words = [
        0,
        1,
        63,
        64,
        4095,
        4096,
        262143,
        262144,
        Q_MP12 - 2,
        Q_MP12 - 1,
    ];
    let masks: Vec<_> = words.iter().copied().cycle().take(100).collect();
    let clear: Vec<_> = words
        .iter()
        .copied()
        .flat_map(|v| std::iter::repeat_n(v, 10))
        .collect();
    let masked: Vec<_> = clear
        .iter()
        .zip(&masks)
        .map(|(&a, &b)| add_mp12(a, b))
        .collect();
    let as_bits = |words: &[u32]| {
        (0..30)
            .flat_map(|k| words.iter().map(move |&v| (v >> k) & 1))
            .collect::<Vec<u32>>()
    };
    let bits = as_bits(&masks);
    let digits = ctx.masked_digits(&masked, &bits).unwrap();
    for i in 0..100 {
        for j in 0..5 {
            assert_eq!(digits[j * 100 + i], (clear[i] >> (6 * j)) & 63);
        }
    }
    let high = masks.iter().map(|v| v >> 12).collect::<Vec<_>>();
    let rounded = ctx
        .rounded_y(&masked[..70], &as_bits(&masks[..70]), &high[..70])
        .unwrap();
    for i in 0..70 {
        assert_eq!(rounded[i], sub_mp12(clear[i] >> 12, 32));
    }
    let edge = [0, Q_MP12 - 2, Q_MP12 - 1, Q_MP12, (1 << 30) - 1];
    assert_eq!(
        &*ctx.invalid_masks(&as_bits(&edge), 5).unwrap(),
        &[0, 0, 0, 1, 1]
    );
}

#[test]
fn active_checks_reject_wrong_degree_and_fold_before_delta() {
    let mut ctx = Mp12ActiveMpcContext::new(
        1,
        1,
        1,
        0,
        vec![1, 2, 3],
        1,
        BTreeMap::new(),
        ChaCha20Rng::seed_from_u64(2),
        |_, _, _| {
            Ok((
                vec![
                    (1, pack_u32_vec(&[0])),
                    (2, pack_u32_vec(&[0])),
                    (3, pack_u32_vec(&[1])),
                ],
                BTreeMap::new(),
                [0; 32],
            ))
        },
    )
    .unwrap();
    assert!(ctx
        .open_degree_f(&[0])
        .unwrap_err()
        .contains("RS_CHECK_FAILED"));

    let mut ctx = Mp12ActiveMpcContext::new(
        1,
        1,
        1,
        0,
        vec![1],
        0,
        BTreeMap::new(),
        ChaCha20Rng::seed_from_u64(3),
        |_, mut b, p| {
            let fold0_bytes =
                4 * (2 * MP12_ACTIVE_CHECK_LANES + MP12_ACTIVE_CHECK_LANES * FOLD_EVALS) + 32;
            if b.len() == fold0_bytes {
                // Corrupt `H_0(0)` right after the `2 * MP12_ACTIVE_CHECK_LANES` prefix scalars.
                b[8 * MP12_ACTIVE_CHECK_LANES] ^= 1;
            }
            Ok((vec![(1, b)], p, [0; 32]))
        },
    )
    .unwrap();
    ctx.mul_batch(&[4], &[5], true).unwrap();
    assert!(ctx
        .verify_mul_tape_active()
        .unwrap_err()
        .contains("SUM_CHECK_FAILED"));
}

#[test]
fn subset_independent_batch_preparation_serves_distinct_online_subsets() {
    use crate::pq_vetkd::*;
    use crate::shamir::setup_pairwise_prf_network_for_ids;

    let mut rng = ChaCha20Rng::seed_from_u64(0x5EED_BA7C);
    let full_members = [1u32, 3, 5, 7, 9];
    let threshold = 3usize;
    let batch_size = 2usize;
    let books = setup_pairwise_prf_network_for_ids(&full_members, &mut rng);
    let (master, reps) =
        run_pq_vetkd_dkg_with_ids(1, threshold, &full_members, 2, &books, &mut rng).unwrap();

    // Run ONE committee-wide `(n = 5, f = 1)` vectorized batch preparation of `B = 2` slots:
    let fresh = setup_pairwise_prf_network_for_ids(&full_members, &mut rng);
    let mut channels = BTreeMap::new();
    let mut inputs = BTreeMap::new();
    for &id in &full_members {
        let mut tx = BTreeMap::new();
        for &dest in &full_members {
            let (send, recv) = std::sync::mpsc::sync_channel(1);
            tx.insert(dest, send);
            inputs
                .entry(dest)
                .or_insert_with(BTreeMap::new)
                .insert(id, recv);
        }
        channels.insert(id, tx);
    }
    let mut batches = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for (id, tx) in channels {
            let rx = inputs.remove(&id).unwrap();
            let seeds = fresh[&id].peer_seeds.clone();
            handles.push(scope.spawn(move || {
                let batch = prepare_batch_on_links(
                    id,
                    1,
                    &full_members,
                    threshold,
                    batch_size,
                    seeds,
                    [0x42; 32],
                    |r, tr, packets| {
                        for (dest, bytes) in packets {
                            tx[&dest].send((r, tr, bytes)).unwrap();
                        }
                        Ok(rx
                            .iter()
                            .map(|(&sender, ch)| {
                                let (rr, prev, bytes) = ch.recv().unwrap();
                                assert_eq!((r, tr), (rr, prev));
                                (sender, bytes)
                            })
                            .collect())
                    },
                )
                .unwrap();
                (id, batch)
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<BTreeMap<_, _>>()
    });

    // Consume slot 0 on subset A `[1, 5, 9]` and slot 1 on DIFFERENT subset B `[3, 5, 7]`!
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    for (idx, subset) in [[1u32, 5, 9], [3u32, 5, 7]].into_iter().enumerate() {
        let ct = pq_vetkd_encrypt(&master, "batch-test", &format!("id-{idx}"), b"subset-ok", &mut rng);
        let (mut states, mut msgs): (Vec<_>, Vec<_>) = subset
            .iter()
            .map(|id| {
                let prep = batches.get_mut(id).unwrap().remove(0);
                InteractiveObliviousSampleG::start_prepared(
                    &reps[id],
                    &subset,
                    (idx as u64) + 10,
                    idx as u64,
                    "batch-test",
                    &format!("id-{idx}"),
                    None,
                    None,
                    Some(prep),
                )
                .unwrap()
            })
            .unzip();
        // Ensure non-participating members also advance past slot 0 for the second iteration:
        for &id in &full_members {
            if !subset.contains(&id) {
                batches.get_mut(&id).unwrap().remove(0);
            }
        }
        let mut rounds = 0usize;
        let mut deltas = Vec::new();
        while !msgs.is_empty() {
            rounds += 1;
            let mut next = Vec::new();
            for st in &states {
                st.in_tx
                    .as_ref()
                    .unwrap()
                    .send(msgs.iter().map(|m| m.for_recipient(st.node_id)).collect())
                    .unwrap();
            }
            for st in &mut states {
                match st.out_rx.recv().unwrap().unwrap() {
                    ObliviousSampleGStepOut::NextRound(m) => next.push(m),
                    ObliviousSampleGStepOut::Done { delta_z_packed, .. } => deltas.push(delta_z_packed),
                }
            }
            msgs = next;
        }
        // Verify online round count dropped below 21 (`20` rounds vs former `25` rounds)!
        assert!(rounds <= 20, "expected <= 20 online rounds, got {rounds}");
        let shares: Vec<_> = subset
            .iter()
            .zip(&deltas)
            .map(|(id, delta)| {
                replica_derive_encrypted_vetkd_share_with_delta(
                    &reps[id],
                    &subset,
                    (idx as u64) + 10,
                    idx as u64,
                    "batch-test",
                    &format!("id-{idx}"),
                    Some(&ct),
                    &tpk,
                    delta,
                )
                .unwrap()
            })
            .collect();
        let agg = aggregate_encrypted_vetkd_shares(&shares, threshold).unwrap();
        let sk = client_recover_and_verify_identity_key(
            &master,
            &tsk,
            "batch-test",
            &format!("id-{idx}"),
            &agg,
        )
        .unwrap();
        assert_eq!(vetkd_ibe_decrypt(&master, &sk, &ct).unwrap(), b"subset-ok");
    }
}

#[test]
fn direct_mul_rejects_an_extra_non_basis_evaluation() {
    let mut ctx = Mp12ActiveMpcContext::new(
        31,
        1,
        1,
        0,
        vec![1, 2, 3, 31],
        1,
        BTreeMap::new(),
        ChaCha20Rng::seed_from_u64(30),
        |_, payload, private| {
            assert!(payload.is_empty() && private.is_empty());
            let rows = [1, 2, 3, 31].map(|id| (id, pack_u32_vec(&[1])));
            Ok((rows.into(), BTreeMap::new(), [0; 32]))
        },
    )
    .unwrap();
    ctx.direct = true;
    ctx.preallocated_double_random = (Zeroizing::new(vec![0]), Zeroizing::new(vec![0]));
    assert_eq!(
        ctx.mul_batch(&[1], &[1], true).unwrap_err(),
        "unexpected DN07 non-basis evaluation"
    );
    assert!(ctx.mul_tape_z.is_empty());
}

#[test]
fn round_counter_is_injective_and_fails_closed() {
    let mut ctx = Mp12ActiveMpcContext::new(
        1,
        1,
        1,
        0,
        (1..=21).collect(),
        10,
        BTreeMap::new(),
        ChaCha20Rng::seed_from_u64(234),
        |_, _, _| unreachable!(),
    )
    .unwrap();
    let mut nonces = std::collections::BTreeSet::new();
    for i in 0..512 {
        let round = ctx.next_round().unwrap();
        assert_eq!(round, i);
        let (key, nonce, aad) = derive_round_aead_key(&[11; 32], 1, 1, 0, round, 1, 21);
        assert!(nonces.insert((key, nonce)));
        assert_eq!(&aad[7..9], &i.to_be_bytes());
    }
    assert_ne!(
        derive_prg_scalars(&[1; 32], b"DN07-RF", 1, 1, 0, 0, 1, 2, 4),
        derive_prg_scalars(&[1; 32], b"DN07-RF", 1, 1, 0, 256, 1, 2, 4)
    );
    ctx.round = u16::MAX;
    assert_eq!(ctx.next_round().unwrap_err(), "VETKD_MPC_ROUND_OVERFLOW");
    assert_eq!(ctx.round, u16::MAX);
}

#[test]
fn interactive_sample_g_aborts_on_corrupt_ciphertext() {
    let mut rng = ChaCha20Rng::seed_from_u64(234);
    let prf = setup_pairwise_prf_network(4, &mut rng);
    let (_, reps) =
        crate::pq_vetkd::run_pq_vetkd_dkg_with_ids(1, 3, &[1, 2, 3, 4], 1, &prf, &mut rng)
            .unwrap();
    let (mut handles, mut msgs): (Vec<_>, Vec<_>) = (1..=3)
        .map(|i| {
            InteractiveObliviousSampleG::start(
                &reps[&i],
                &[1, 2, 3],
                77,
                0,
                "test",
                "acct",
                None,
                None,
            )
            .unwrap()
        })
        .unzip();
    msgs[0].private_envelopes.get_mut(&3).unwrap().ciphertext[0] ^= 1;
    assert!(handles[2]
        .step(msgs)
        .unwrap_err()
        .contains("AEAD_AUTH_FAILED"));
}

#[test]
fn test_r2_vk_01_oblivious_sample_g_t2_and_t3_exact_and_active_tamper_aborts() {
    // 1. Test `t = 3, n = 5` (`f = 1` honest majority, full oblivious active-secure MPC):
    let mut rng = ChaCha20Rng::seed_from_u64(0x2026_1215_0001);
    let prf = setup_pairwise_prf_network(5, &mut rng);
    let (mpk, reps) =
        run_pq_vetkd_dkg_with_ids(1, 3, &[1, 2, 3, 4, 5], 4, &prf, &mut rng).unwrap();
    let scope = "chain:qtn-devnet-v1|self:alice";
    let identity = "oblivious-v5";

    let ct = pq_vetkd_encrypt(&mpk, scope, identity, b"zero-leakage-sampleg", &mut rng);
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let quorum = [1u32, 3, 5];

    // Cross the former byte boundary in a complete encrypted run.
    let (delta_z, _digest) =
        run_quorum_from_round(&reps, &quorum, 42, 0, scope, identity, &mut rng, 254)
            .expect("t=3 oblivious SampleG must succeed");

    // R2-VK-04: wrong quorum size must fail!
    assert!(
        run_quorum_oblivious_sample_g(&reps, &[1, 3], 43, 1, scope, identity, &mut rng)
            .is_err()
    );

    let mut shares = Vec::new();
    for &id in &quorum {
        let sh = replica_derive_encrypted_vetkd_share_with_delta(
            &reps[&id],
            &quorum,
            42,
            0,
            scope,
            identity,
            Some(&ct),
            &tpk,
            &delta_z,
        )
        .expect("optimistic share derive");
        shares.push(sh);
    }
    let mut agg = aggregate_encrypted_vetkd_shares(&shares, 3).unwrap();
    let sk_id = client_recover_and_verify_identity_key(&mpk, &tsk, scope, identity, &agg)
        .expect("recovered sk_id must satisfy [A_0|B] sk_id == H_id and short norm");
    let pt = vetkd_ibe_decrypt(&mpk, &sk_id, &ct).unwrap();
    assert_eq!(pt, b"zero-leakage-sampleg");

    // R2-VK-04: share_count != mpk.threshold rejected by client_recover_and_verify_identity_key!
    agg.share_count = 2;
    assert!(client_recover_and_verify_identity_key(&mpk, &tsk, scope, identity, &agg).is_err());

    // V01 + R2-ZK-01: Deterministic dispute STARK retry produces identical commitments & passes 58-query verify!
    let mut rng_a = ChaCha20Rng::seed_from_u64(0xAAAA);
    let mut rng_b = ChaCha20Rng::seed_from_u64(0xBBBB);
    let disp_a = replica_prove_standalone_vetkd_share_with_delta(
        &reps[&1],
        &quorum,
        42,
        0,
        scope,
        identity,
        Some(&ct),
        &tpk,
        &delta_z,
        &mut rng_a,
    )
    .expect("dispute STARK A");
    let disp_b = replica_prove_standalone_vetkd_share_with_delta(
        &reps[&1],
        &quorum,
        42,
        0,
        scope,
        identity,
        Some(&ct),
        &tpk,
        &delta_z,
        &mut rng_b,
    )
    .expect("dispute STARK B");
    assert_eq!(disp_a.session_aux_commitment, disp_b.session_aux_commitment);
    assert_eq!(disp_a.quotient_commitment, disp_b.quotient_commitment);
    assert_eq!(disp_a.u_packed, disp_b.u_packed);
    assert_eq!(disp_a.v_packed, disp_b.v_packed);
    let anchor_com = reps[&1]
        .public_anchor
        .anchor_commitment(reps[&1].epoch, 1)
        .unwrap();
    verify_replica_vetkd_share_proof_with_delta(
        &mpk,
        reps[&1].epoch,
        &anchor_com,
        &quorum,
        42,
        0,
        scope,
        identity,
        &tpk,
        &delta_z,
        &disp_a,
    )
    .expect("58-query Proven Johnson-Bound VetKdExtractShareAir proof must verify");

    // V12: Atomic VetKdRatchetSession::open_next must NOT advance on corrupted packet!
    let mut tx_r = VetKdRatchetSession::from_derived_identity_key(&sk_id, b"ctx");
    let mut rx_r = VetKdRatchetSession::from_derived_identity_key(&sk_id, b"ctx");
    let (step0, mut ct0) = tx_r.seal_next(b"aad", b"hello-v12").unwrap();
    ct0[0] ^= 0xFF;
    assert!(rx_r.open_next(step0, b"aad", &ct0).is_err());
    assert_eq!(
        rx_r.current_step(),
        0,
        "failed open_next must not advance ratchet step"
    );
    ct0[0] ^= 0xFF;
    assert_eq!(rx_r.open_next(step0, b"aad", &ct0).unwrap(), b"hello-v12");
    assert_eq!(rx_r.current_step(), 1);

    // V11: normalize_vetkd_sub_identity normalizes empty TimeLockUnixSec to "public":
    assert_eq!(
        crate::pq_vetkd::normalize_vetkd_sub_identity(
            &VetKdIdentityScope::TimeLockUnixSec {
                unlock_unix_secs: 1_800_000_000
            },
            ""
        ),
        crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY
    );

    // Active tamper test: corrupting one replica's `v_off_share_packed` MUST abort via RS check!
    let mut bad_reps = reps.clone();
    bad_reps
        .get_mut(&5)
        .unwrap()
        .perturbation_pool
        .get_mut(&1)
        .unwrap()
        .v_off_share_packed[0] ^= 0x01;
    assert!(run_quorum_oblivious_sample_g(
        &bad_reps, &quorum, 99, 1, scope, identity, &mut rng
    )
    .is_err());

    // 2. Test `t = 2, n = 3` (`f = 0` compatibility for legacy small test fixtures):
    let prf2 = setup_pairwise_prf_network(3, &mut rng);
    let (mpk2, reps2) =
        run_pq_vetkd_dkg_with_ids(1, 2, &[1, 2, 3], 2, &prf2, &mut rng).unwrap();
    let (dz2, _) =
        run_quorum_oblivious_sample_g(&reps2, &[1, 2], 7, 0, scope, identity, &mut rng)
            .expect("t=2 oblivious SampleG must succeed");
    let sh1 = replica_derive_encrypted_vetkd_share_with_delta(
        &reps2[&1],
        &[1, 2],
        7,
        0,
        scope,
        identity,
        None,
        &tpk,
        &dz2,
    )
    .unwrap();
    let sh2 = replica_derive_encrypted_vetkd_share_with_delta(
        &reps2[&2],
        &[1, 2],
        7,
        0,
        scope,
        identity,
        None,
        &tpk,
        &dz2,
    )
    .unwrap();
    let agg2 = aggregate_encrypted_vetkd_shares(&[sh1, sh2], 2).unwrap();
    assert!(
        client_recover_and_verify_identity_key(&mpk2, &tsk, scope, identity, &agg2).is_ok()
    );
}
