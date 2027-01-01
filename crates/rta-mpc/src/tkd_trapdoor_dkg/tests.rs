use super::*;
use rta_core::pq_tkd::{
    aggregate_encrypted_tkd_shares, center_mp12, client_decrypt_with_tkd_share,
    derive_quorum_encrypted_tkd_shares, generate_transport_keypair,
    replica_prove_standalone_tkd_share_with_delta, verify_replica_tkd_share_proof_with_delta,
    tkd_ibe_encrypt,
};

fn make_peer_identities<R: Rng>(
    ids: &[NodeId],
    rng: &mut R,
) -> BTreeMap<NodeId, MpcPeerPrivateIdentity> {
    let mut out = BTreeMap::new();
    for &id in ids {
        let mut dsa_seed = [0u8; 32];
        let mut kem_seed = [0u8; 64];
        rng.fill(&mut dsa_seed);
        rng.fill(&mut kem_seed);
        out.insert(
            id,
            MpcPeerPrivateIdentity::from_seeds(id, &dsa_seed, &kem_seed),
        );
    }
    out
}

#[test]
fn full_field_mask_rejection_accepts_all_canonical_words() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x4d41534b);
    let nodes = make_peer_identities(&[1, 2, 3], &mut rng);
    let endpoints = build_scoped_aead_endpoints("mask-test", 1, [1; 32], &nodes, &mut rng).unwrap();
    let words = [0, Q_MP12 - 2, Q_MP12 - 1, Q_MP12, (1 << 30) - 1];
    let bits: Vec<_> = words
        .iter()
        .flat_map(|&word| (0..30).map(move |b| (word >> b) & 1))
        .collect();
    std::thread::scope(|scope| {
        for (_, mut ch) in endpoints {
            let bits = &bits;
            scope.spawn(move || {
                let flags = channel::channel_invalid_mask_shares(&mut ch, 1, 1, bits).unwrap();
                assert_eq!(
                    channel_open_degree_checked(&mut ch, 18, 1, &flags).unwrap(),
                    [0, 0, 0, 1, 1]
                );
            });
        }
    });
}

#[test]
fn gaussian_limb_checks_bound_integer_norm_without_wrap() {
    for (count, sigma) in [
        (7680, 26940i128),
        (3072, 3),
        (7680, 67082),
        (3072, 7),
        (7680, 106066),
        (3072, 11),
    ] {
        let band = GaussianBand::new(count, sigma << 20).unwrap();
        let mut values = vec![sigma as i64; count];
        values[..4].copy_from_slice(&[-i64::from(band.bound), i64::from(band.bound), 0, -1]);
        let mut witness = band.witness(&values).unwrap();
        for (&v, bits) in values.iter().zip(witness.chunks_exact(band.width)) {
            assert_eq!(band.value(bits), signed_to_mp12(v));
        }
        assert_eq!(band.residuals(&witness), [0; 2 * NORM_DIGITS]);
        for at in [
            count * band.width,
            count * band.width + NORM_AUX,
            witness.len() - 1,
        ] {
            witness[at] ^= 1;
            assert_ne!(band.residuals(&witness), [0; 2 * NORM_DIGITS]);
            witness[at] ^= 1;
        }
        for invalid in [i64::from(band.bound) + 1, -i64::from(band.bound) - 1] {
            values[1] = invalid;
            assert!(band.witness(&values).is_err());
        }
        assert!(band.witness(&vec![0; count]).is_err());
        assert!(band.witness(&vec![i64::from(band.bound); count]).is_err());
        assert_eq!(band.value(&vec![1; band.width]), band.bound);
        assert_eq!(band.value(&vec![0; band.width]), Q_MP12 - band.bound);
    }
    assert_eq!(mp12_offline_privacy(13, 9), Ok(4));
    assert_eq!(mp12_offline_privacy(31, 21), Ok(10));
    assert!(mp12_offline_privacy(10, 9).is_err());
}

#[test]
fn retained_refill_leaves_reopen_at_both_positions() {
    let make = |ids: &[u64]| TkdMemberPublicAnchorV3 {
        yr_packed: ByteBuf::new(),
        zr_packed: ByteBuf::new(),
        epoch_pad_commitment: [0; 32].into(),
        perturb_commitments: ids.iter().map(|&i| (i, [i as u8; 32].into())).collect(),
        pool_v_off_packed: ids.iter().map(|&i|
            (i, ByteBuf::from(vec![i as u8; rta_core::pq_tkd::TKD_SLOT_PUBLIC_BYTES]))).collect(),
    };
    let old = make(&[0, 1, 2]).compact_for_exchange().unwrap();
    let expected = old.anchor_commitment(1, 2).unwrap();
    let mut next = make(&[2, 3, 4]);
    let compact = next.compact_for_exchange().unwrap();
    assert_eq!(retained_slots(&old, &compact, 1, 2, &expected, 2, &(3..5)).unwrap(),
        [(2, 2, 0)]);
    let opening = &next.pool_v_off_packed[&2];
    old.verify_public_leaf(2, 2, opening).unwrap();
    compact.verify_public_leaf(0, 2, opening).unwrap();
    assert!(retained_slots(&old, &compact, 1, 2, &expected, 1, &(3..5)).is_err());
    next.perturb_commitments.insert(2, [7; 32].into());
    assert!(retained_slots(&old, &next, 1, 2, &expected, 2, &(3..5)).is_err());
    // Compact leaf metadata by itself is untrusted. The old root must
    // authenticate the exact bytes, including the perturbation commitment.
    let mut mislabeled = old.clone();
    mislabeled.perturb_commitments.insert(2, [7; 32].into());
    assert_eq!(mislabeled.anchor_commitment(1, 2).unwrap(), expected);
    assert!(mislabeled.verify_public_leaf(2, 2, opening).is_err());
}

#[test]
fn full_threshold_rejected_and_masked_multiplication_preserves_products() {
    let mut rng = ChaCha20Rng::seed_from_u64(75);
    let nodes = make_peer_identities(&[1, 2, 3, 4, 5], &mut rng);
    assert!(matches!(run_distributed_mp12_trapdoor_dkg_aead(
        "bounds", 1, 5, 1, [1; 32], &nodes, &BTreeMap::new(), &mut rng,
    ), Err(e) if e.starts_with("INVALID_TKD_DKG_THRESHOLD")));
    let endpoints =
        build_scoped_aead_endpoints("bounds", 1, [2; 32], &nodes, &mut rng).unwrap();
    std::thread::scope(|scope| {
        for (id, mut ch) in endpoints {
            scope.spawn(move || {
                let x = eval_point_mp12(id).unwrap();
                let a = [eval_poly_mp12(3, &[1, 2, 3], x)];
                let b = [eval_poly_mp12(5, &[2, 4, 7], x)];
                let product = channel_mul_scalars_deg(&mut ch, 3, 1, &a, &b).unwrap();
                assert_eq!(
                    channel_open_degree_checked(&mut ch, 60, 3, &product).unwrap(),
                    [15]
                );
            });
        }
    });
}

#[test]
fn pinned_plan_three_of_five_agrees_and_recovers() {
    use rta_core::pq_tkd::{run_pq_tkd_dkg_with_ids, ValidatedTkdMpk};
    let mut rng = ChaCha20Rng::seed_from_u64(0x51544e);
    let ids = [1, 2, 3, 4, 5];
    let (original, _) =
        run_pq_tkd_dkg_with_ids(1, 3, &ids, 1, &BTreeMap::new(), &mut rng).unwrap();
    let genesis = ValidatedTkdMpk::try_new(original).unwrap();
    let nodes = make_peer_identities(&ids, &mut rng);
    for disagree in [true, false] {
        let endpoints =
            build_scoped_aead_endpoints("plan", 1, [20 + u8::from(disagree); 32], &nodes, &mut rng)
                .unwrap();
        let results = std::thread::scope(|scope| {
            let handles: Vec<_> = endpoints
                .into_iter()
                .map(|(id, mut channel)| {
                    let plan = [11 + u8::from(disagree && id == 3); 32];
                    let master = &genesis;
                    scope.spawn(move || {
                        run_participant_mp12_trapdoor_dkg_for_plan(
                            &mut channel,
                            1,
                            3,
                            1,
                            PairwisePrfBook {
                                peer_seeds: BTreeMap::new(),
                            },
                            plan,
                            master,
                        )
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        if disagree {
            assert!(results
                .iter()
                .all(|r| matches!(r,Err(e) if e=="TKD_DKG_PLAN_MISMATCH")));
            continue;
        }
        let outputs = results.into_iter().collect::<Result<Vec<_>, _>>().unwrap();
        let mpk = outputs[0].mpk.clone();
        assert_eq!(mpk.rho_a, genesis.raw_mpk().rho_a);
        assert_ne!(mpk.master_key_id().unwrap(), genesis.master_key_id());
        assert!(
            outputs
                .iter()
                .all(|v| v.mpk == mpk
                    && v.all_member_commitments == outputs[0].all_member_commitments)
        );
        let reps = outputs
            .into_iter()
            .map(|v| (v.replica_share.node_id, v.replica_share))
            .collect();
        let ct = tkd_ibe_encrypt(&mpk, "test", "identity", b"new plan", &mut rng);
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let (shares, _) = derive_quorum_encrypted_tkd_shares(
            &reps,
            &[1, 3, 5],
            1,
            0,
            "test",
            "identity",
            None,
            &tpk,
            &mut rng,
        )
        .unwrap();
        let agg = aggregate_encrypted_tkd_shares(&shares, 3).unwrap();
        assert_eq!(
            client_decrypt_with_tkd_share(&mpk, &tsk, &ct, &agg).unwrap(),
            b"new plan"
        );
    }
}

#[test]
fn dealerless_aead_mp12_dkg_and_zero_norm_growth_reshare_with_node_id_gt_20_and_stark() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x2026_3A20);

    // 1. Epoch 1: Dealerless AEAD Trapdoor DKG (`3-of-5` with `NodeId > 20`: `[3, 9, 14, 23, 31]`)!
    let epoch1_ids = [3u32, 9, 14, 23, 31];
    let priv1 = make_peer_identities(&epoch1_ids, &mut rng);
    let (mpk1, reps1) = run_distributed_mp12_trapdoor_dkg_aead(
        "rta-v3-tkd-aead",
        1,
        3,
        2,
        [0xA1u8; 32],
        &priv1,
        &BTreeMap::new(),
        &mut rng,
    )
    .expect("dealerless AEAD Module-MP12 trapdoor DKG");

    // Verify underlying shared trapdoor `R` satisfies `||R||_∞ <= 2` (`U[-2, 2]`)!
    let basis1 = [3u32, 14, 31];
    let lam1 = lagrange_mp12_at_zero(&basis1).unwrap();
    let mut max_r_norm = 0i32;
    for l in 0..TKD_M0_MP12 {
        for c in 0..TKD_M1_MP12 {
            for m in 0..MP12_N {
                let mut sum = 0u32;
                for &id in &basis1 {
                    sum = add_mp12_fast(sum, mul_fast_mp12(lam1[&id], reps1[&id].r_trap_share[l][c][m]));
                }
                max_r_norm = max_r_norm.max(center_mp12(sum).abs());
            }
        }
    }
    assert_eq!(max_r_norm, 2, "dealerless trapdoor R must lie strictly in [-2, 2]");

    // Encrypt ciphertext offline under `mpk1` BEFORE Epoch-2 rotation!
    let scope = "self:mp12_aead_dkg";
    let identity = "cross-epoch-sealed-doc";
    let ct_epoch1 = tkd_ibe_encrypt(
        &mpk1,
        scope,
        identity,
        b"dealerless-mp12-reshare-payload",
        &mut rng,
    );

    // 2. Rotate `3-of-5` -> `4-of-6` (`[5, 14, 21, 27, 34, 42]`, multiple `NodeId > 20`!)
    //    from quorum `{3, 14, 31}` via `ML-KEM-768` + `ML-DSA-65` + `ChaCha20-Poly1305`:
    let old_quorum: BTreeMap<NodeId, ReplicaTkdShare> = basis1
        .into_iter()
        .map(|id| (id, reps1[&id].clone()))
        .collect();
    let epoch2_ids = [5u32, 14, 21, 27, 34, 42];
    let priv2 = make_peer_identities(&epoch2_ids, &mut rng);
    let pins = |reps: &BTreeMap<NodeId, ReplicaTkdShare>| reps.iter()
        .map(|(&id,rep)| (id, ByteArray::new(rep.public_anchor.anchor_commitment(rep.epoch,id).unwrap())))
        .collect::<BTreeMap<_,_>>();
    assert!(matches!(run_distributed_mp12_trapdoor_reshare_aead(
        "rta-v3-tkd-aead", &old_quorum, &BTreeMap::new(), &priv1, 2, 4, 2,
        [0xB1;32], &priv2, &BTreeMap::new(), &mut rng),
        Err(e) if e == "UNPINNED_RESHARE_DEALER_ANCHOR"));
    let (mpk2, reps2) = run_distributed_mp12_trapdoor_reshare_aead(
        "rta-v3-tkd-aead",
        &old_quorum,
        &pins(&reps1),
        &priv1,
        2,
        4,
        2,
        [0xB2u8; 32],
        &priv2,
        &BTreeMap::new(),
        &mut rng,
    )
    .expect("zero-norm-growth cross-epoch trapdoor reshare");

    // Cryptographic `MPK` (`rho_a, b_packed, mpk_digest, master_key_id`) MUST be 100% invariant,
    // while active committee metadata `(threshold, num_parties)` updates to `(4, 6)` (`V05`)!
    assert_eq!(mpk1.rho_a, mpk2.rho_a);
    assert_eq!(mpk1.b_packed, mpk2.b_packed);
    assert_eq!(mpk1.mpk_digest, mpk2.mpk_digest);
    assert_eq!(mpk1.master_key_id().unwrap(), mpk2.master_key_id().unwrap());
    assert_eq!((mpk2.threshold, mpk2.num_parties, mpk2.dealer_count), (4, 6, 3));

    let mut inconsistent = reps2.clone();
    let entry = &mut inconsistent.get_mut(&5).unwrap().r_trap_share[0][0][0];
    *entry = add_mp12_fast(*entry, 1);
    assert!(verify_joint_reshare_constant(&reps1, &lam1, &inconsistent, 4).is_err());
    drop(inconsistent);

    // Verify zero norm growth on `R` in Epoch 2 (`||R_epoch2||_∞ == 2`)!
    let quorum2 = [5u32, 21, 27, 42];
    let lam2 = lagrange_mp12_at_zero(&quorum2).unwrap();
    for l in 0..TKD_M0_MP12 {
        for c in 0..TKD_M1_MP12 {
            for m in 0..MP12_N {
                let mut sum2 = 0u32;
                for &id in &quorum2 {
                    sum2 = add_mp12_fast(
                        sum2,
                        mul_fast_mp12(lam2[&id], reps2[&id].r_trap_share[l][c][m]),
                    );
                }
                assert!(center_mp12(sum2).abs() <= 2);
            }
        }
    }

    // 3. Extract `sk_id` in Epoch 2 from `{5, 21, 27, 42}` via 3-step Distributed Secret `SampleG`,
    //    verify a full `TkdExtractShareAir` dispute STARK proof on `NodeId = 42 > 20`, and decrypt!
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let (shares2, delta_z2) = derive_quorum_encrypted_tkd_shares(
        &reps2,
        &quorum2,
        1,
        0,
        scope,
        identity,
        Some(&ct_epoch1),
        &tpk,
        &mut rng,
    )
    .unwrap();
    let anchor_com42 = reps2[&42].public_anchor.anchor_commitment(2, 42).unwrap();
    let dispute_share42 = replica_prove_standalone_tkd_share_with_delta(
        &reps2[&42],
        &quorum2,
        1,
        0,
        scope,
        identity,
        Some(&ct_epoch1),
        &tpk,
        &delta_z2,
        &mut rng,
    )
    .unwrap();
    verify_replica_tkd_share_proof_with_delta(
        &mpk2,
        2,
        &anchor_com42,
        &quorum2,
        1,
        0,
        scope,
        identity,
        &tpk,
        &delta_z2,
        &dispute_share42,
    )
    .unwrap();
    let agg2 = aggregate_encrypted_tkd_shares(&shares2, 4).unwrap();
    let pt = client_decrypt_with_tkd_share(&mpk2, &tsk, &ct_epoch1, &agg2).unwrap();
    assert_eq!(pt, b"dealerless-mp12-reshare-payload");

    // 4. Epoch 3 (`4-of-6` -> `3-of-4` `[7, 19, 28, 45]`): verify under-quorum (3 < 4) is
    //    rejected (`V05`! Full 3-epoch committee resizing is also verified in
    //    `three_epoch_9_of_13_to_11_of_16_to_8_of_12_reshare_updates_quorum_and_preserves_mpk`).
    let under_quorum2: BTreeMap<NodeId, ReplicaTkdShare> = [5u32, 21, 27]
        .into_iter()
        .map(|id| (id, reps2[&id].clone()))
        .collect();
    let epoch3_ids = [7u32, 19, 28, 45];
    let priv3 = make_peer_identities(&epoch3_ids, &mut rng);
    assert!(run_distributed_mp12_trapdoor_reshare_aead(
        "rta-v3-tkd-aead",
        &under_quorum2,
        &pins(&reps2),
        &priv2,
        3,
        3,
        1,
        [0xC3u8; 32],
        &priv3,
        &BTreeMap::new(),
        &mut rng,
    )
    .is_err());
}

#[test]
fn trapdoor_dkg_uses_entropy_supplied_after_the_handshake() {
    use crate::protocol_core::{ProtocolAction, SansIoParty, StepInput, TrapdoorDkgStateMachine};

    // Stop at the first private deal. The preceding commitment and reveal use a single seed.
    let first_deal = |reveal_entropy| {
        let ids = vec![1, 2, 3, 4];
        let mut rng = ChaCha20Rng::seed_from_u64(147);
        let keys = make_peer_identities(&ids, &mut rng);
        let pubs: BTreeMap<_, _> = keys
            .iter()
            .map(|(&id, k)| (id, k.public_identity()))
            .collect();
        let mut parties = BTreeMap::new();
        let mut wave = Vec::new();
        for (id, key) in keys {
            let mut party = TrapdoorDkgStateMachine::new_dkg(
                "entropy",
                1,
                1,
                3,
                [1; 32],
                ids.clone(),
                key,
                pubs.clone(),
                true,
            )
            .unwrap();
            wave.push((id, party.step(StepInput::start([2; 32])).unwrap()));
            parties.insert(id, party);
        }
        for entropy in [3, 4, reveal_entropy] {
            let mut next = Vec::new();
            for (from, effects) in wave {
                for action in effects.release_immediate().unwrap() {
                    let ProtocolAction::SendDirect { to, payload, .. } = action else {
                        panic!("expected a direct frame");
                    };
                    let input = StepInput::inbound(from, &payload, Some([entropy; 32]));
                    next.push((to, parties.get_mut(&to).unwrap().step(input).unwrap()));
                }
            }
            wave = next;
        }
        for (from, effects) in wave {
            if from == 1 {
                for action in effects.release_immediate().unwrap() {
                    if let ProtocolAction::SendDirect { to: 2, payload, .. } = action {
                        return payload;
                    }
                }
            }
        }
        panic!("missing first private deal");
    };
    let first = first_deal(5);
    assert_eq!(first, first_deal(5));
    assert_ne!(first, first_deal(6));
}

#[test]
fn interactive_reshare_only_requires_shares_from_selected_dealers() {
    use crate::protocol_core::{ProtocolAction, SansIoParty, StepInput, TrapdoorDkgStateMachine};
    use rta_core::pq_tkd::run_pq_tkd_dkg_with_ids;

    let mut rng = ChaCha20Rng::seed_from_u64(0x5253_4852);
    let ids = vec![1, 2, 3, 4];
    let (mpk, old) = run_pq_tkd_dkg_with_ids(1, 3, &ids, 1, &BTreeMap::new(), &mut rng).unwrap();
    let anchors: BTreeMap<_, _> = old
        .iter()
        .map(|(&id, r)| (id, r.public_anchor.anchor_commitment(1, id).unwrap().into()))
        .collect();
    let keys = make_peer_identities(&ids, &mut rng);
    let pubs: BTreeMap<_, _> = keys
        .iter()
        .map(|(&id, k)| (id, k.public_identity()))
        .collect();
    let without_share = |id| {
        TrapdoorDkgStateMachine::new_reshare(
            "dealer-selection",
            2,
            2,
            3,
            mpk.clone(),
            ids.clone(),
            ids.clone(),
            None,
            anchors.clone(),
            keys[&id].duplicate(),
            pubs.clone(),
            true,
        )
    };

    // Only the first three of the four candidates will deal.
    assert_eq!(
        without_share(3).err().as_deref(),
        Some("MISSING_OLD_TRAPDOOR_SHARE_FOR_DEALER")
    );
    assert!(without_share(4).is_ok());

    // Trailing candidates beyond `expected_mpk.threshold` need not belong to `roster`:
    assert!(TrapdoorDkgStateMachine::new_reshare(
        "dealer-selection",
        2,
        2,
        3,
        mpk.clone(),
        ids.clone(),
        vec![1, 2, 3, 99],
        Some(Box::new(old[&1].clone())),
        anchors.clone(),
        keys[&1].duplicate(),
        pubs.clone(),
        true,
    )
    .is_ok());

    // Missing or tampered `finalized_anchors` fail upfront before any handshake:
    assert_eq!(
        TrapdoorDkgStateMachine::new_reshare(
            "dealer-selection",
            2,
            2,
            3,
            mpk.clone(),
            ids.clone(),
            ids.clone(),
            Some(Box::new(old[&1].clone())),
            BTreeMap::new(),
            keys[&1].duplicate(),
            pubs.clone(),
            true,
        )
        .err()
        .as_deref(),
        Some("MISSING_FINALIZED_ANCHOR_FOR_RESHARE_DEALER")
    );
    let mut bad_anchors = anchors.clone();
    bad_anchors.insert(1, [0xEEu8; 32].into());
    assert_eq!(
        TrapdoorDkgStateMachine::new_reshare(
            "dealer-selection",
            2,
            2,
            3,
            mpk.clone(),
            ids.clone(),
            ids.clone(),
            Some(Box::new(old[&1].clone())),
            bad_anchors,
            keys[&1].duplicate(),
            pubs.clone(),
            true,
        )
        .err()
        .as_deref(),
        Some("UNPINNED_RESHARE_DEALER_ANCHOR")
    );

    // Mismatched `(new_threshold, roster, old_quorum)` are bound into `session_id` and abort at Round-0 handshake:
    let mut peer_handshakes_to_2 = Vec::new();
    for &peer in &[1u32, 3, 4] {
        let mut sm_peer = TrapdoorDkgStateMachine::new_reshare(
            "dealer-selection",
            2,
            2,
            3,
            mpk.clone(),
            ids.clone(),
            vec![1, 2, 3],
            (peer <= 3).then(|| Box::new(old[&peer].clone())),
            anchors.clone(),
            keys[&peer].duplicate(),
            pubs.clone(),
            false,
        )
        .unwrap();
        let payload = sm_peer
            .step(StepInput::start([0x30 + peer as u8; 32]))
            .unwrap()
            .release_immediate()
            .unwrap()
            .into_iter()
            .find_map(|act| match act {
                ProtocolAction::SendDirect { to: 2, payload, .. } => Some(payload),
                _ => None,
            })
            .unwrap();
        peer_handshakes_to_2.push((peer, payload));
    }
    let mut sm_b = TrapdoorDkgStateMachine::new_reshare(
        "dealer-selection",
        2,
        2,
        3,
        mpk,
        ids,
        vec![1, 2, 4],
        Some(Box::new(old[&2].clone())),
        anchors,
        keys[&2].duplicate(),
        pubs,
        false,
    )
    .unwrap();
    let _ = sm_b.step(StepInput::start([0x32; 32])).unwrap();
    assert!(sm_b
        .step(StepInput::inbound(
            peer_handshakes_to_2[0].0,
            &peer_handshakes_to_2[0].1,
            Some([0x33; 32]),
        ))
        .is_ok());
    assert!(sm_b
        .step(StepInput::inbound(
            peer_handshakes_to_2[1].0,
            &peer_handshakes_to_2[1].1,
            Some([0x34; 32]),
        ))
        .is_ok());
    assert_eq!(
        sm_b.step(StepInput::inbound(
            peer_handshakes_to_2[2].0,
            &peer_handshakes_to_2[2].1,
            Some([0x35; 32]),
        ))
        .err()
        .as_deref(),
        Some("HANDSHAKE_ENVELOPE_MISMATCH")
    );
}

#[test]
fn interactive_reshare_receiver_rejects_forged_dealer_trapdoor_unpinned_to_anchor() {
    use rta_core::pq_tkd::run_pq_tkd_dkg_with_ids;
    use rta_testkit::reshare_pq_tkd_committee_with_ids;

    let mut rng = ChaCha20Rng::seed_from_u64(0x5253_F09E);
    let ids = vec![1u32, 2, 3];
    let (mpk, e1) = run_pq_tkd_dkg_with_ids(1, 2, &ids, 1, &BTreeMap::new(), &mut rng).unwrap();
    let (_, true_e2) =
        reshare_pq_tkd_committee_with_ids(&e1, 2, 2, &ids, 1, &BTreeMap::new(), &mut rng).unwrap();
    let (_, forged_e2) =
        reshare_pq_tkd_committee_with_ids(&e1, 2, 2, &ids, 1, &BTreeMap::new(), &mut rng).unwrap();
    let true_anchors_e2: BTreeMap<_, _> = true_e2
        .iter()
        .map(|(&id, r)| (id, r.public_anchor.anchor_commitment(2, id).unwrap().into()))
        .collect();
    let keys = make_peer_identities(&ids, &mut rng);
    let pubs: BTreeMap<_, _> = keys
        .iter()
        .map(|(&id, k)| (id, k.public_identity()))
        .collect();

    // Compromised dealer 1 deals into Epoch 3 from a self-consistent forged Epoch-2 share
    // `(R'_1, Y'_1 = A_0 R'_1)` (valid for `mpk` and `node_id = 1`, signed with its genuine ML-DSA-65 key,
    // but NOT matching the consensus-finalized `true_anchors_e2[&1]`):
    let forged_rep_1 = forged_e2[&1].clone();
    let forged_anchor_1 = forged_rep_1
        .public_anchor
        .anchor_commitment(2, 1)
        .unwrap()
        .into();
    let mut dealer_local_anchors = true_anchors_e2.clone();
    dealer_local_anchors.insert(1, forged_anchor_1);

    let session_id = [0x5Au8; 32];
    let (pkgs, _) = seal_reshare_dealer_packages(
        "forged-dealer-test",
        session_id,
        &mpk,
        1,
        &forged_rep_1,
        &dealer_local_anchors,
        &keys[&1],
        3,
        2,
        &ids,
        &pubs,
        &mut rng,
    )
    .unwrap();

    // Receiver 2 verifies against the consensus-pinned Epoch 2 `true_anchors_e2` and MUST reject!
    let err = verify_and_decrypt_reshare_package(
        "forged-dealer-test",
        &session_id,
        &mpk,
        3,
        2,
        1,
        &pubs[&1],
        2,
        &keys[&2],
        &true_anchors_e2,
        &pkgs[&2],
    )
    .unwrap_err();
    assert_eq!(err, "UNPINNED_RESHARE_DEALER_ANCHOR_FROM_1");
}

/// Lowering the threshold still needs all `old threshold` dealers to rebuild the same trapdoor.
/// This is also the state-machine run that verifies the anchor opening proofs.
#[test]
fn interactive_reshare_to_a_smaller_threshold_keeps_every_old_dealer() {
    use crate::protocol_core::TrapdoorDkgStateMachine;
    use rta_core::pq_tkd::run_pq_tkd_dkg_with_ids;
    use rta_core::shamir::setup_pairwise_prf_network_for_ids;
    let mut rng = ChaCha20Rng::seed_from_u64(0x5348_524b);
    let old_ids = [1u32, 2, 3, 4, 5];
    let prf = setup_pairwise_prf_network_for_ids(&old_ids, &mut rng);
    let (mpk, old) = run_pq_tkd_dkg_with_ids(1, 4, &old_ids, 1, &prf, &mut rng).unwrap();
    let anchors: BTreeMap<_, _> = old
        .iter()
        .map(|(&id, r)| (id, r.public_anchor.anchor_commitment(1, id).unwrap().into()))
        .collect();
    let roster = [1u32, 2, 3, 4];
    let mut keys = make_peer_identities(&roster, &mut rng);
    let pubs: BTreeMap<NodeId, MpcPeerPublicIdentity> =
        keys.iter().map(|(&id, k)| (id, k.public_identity())).collect();
    let parties: BTreeMap<_, _> = roster
        .iter()
        .map(|&id| {
            let sm = TrapdoorDkgStateMachine::new_reshare(
                "shrink-test",
                2,
                2,
                3,
                mpk.clone(),
                roster.to_vec(),
                roster.to_vec(),
                Some(Box::new(old[&id].clone())),
                anchors.clone(),
                keys.remove(&id).unwrap(),
                pubs.clone(),
                true,
            )
            .unwrap();
            (id, sm)
        })
        .collect();
    let out = drive_trapdoor_sans_io_ceremony(parties, &mut rng).unwrap();
    let new: BTreeMap<_, _> = out.into_iter().map(|(id, o)| (id, o.replica_share)).collect();
    let old_weights = lagrange_mp12_at_zero(&roster).unwrap();
    verify_joint_reshare_constant(&old, &old_weights, &new, 3).unwrap();
}

#[test]
fn cached_epoch_factor_refills_after_vault_reload() {
    use rta_core::pq_tkd::{
        replica_tkd_share_from_vault_bytes, replica_tkd_share_to_vault_bytes,
        run_pq_tkd_dkg_with_ids, SecretMatrix,
    };
    use rta_core::shamir::setup_pairwise_prf_network_for_ids;
    let mut rng = ChaCha20Rng::seed_from_u64(876);
    let ids = [3, 9, 14, 23, 31];
    let keys = make_peer_identities(&ids, &mut rng);
    let prf = setup_pairwise_prf_network_for_ids(&ids, &mut rng);
    let (master, reps) = run_pq_tkd_dkg_with_ids(1, 3, &ids, 1, &prf, &mut rng).unwrap();
    let committed: BTreeMap<_, _> = reps
        .iter()
        .map(|(&id, r)| (id, r.public_anchor.anchor_commitment(r.epoch, id).unwrap()))
        .collect();
    verify_joint_mp12_material(&reps, &committed).unwrap();
    let mut changed = reps.clone();
    let row = changed.get_mut(&31).unwrap();
    let material = row.perturbation_pool.values_mut().next().unwrap();
    material.b_mask_polys[0][0] = add_mp12_fast(material.b_mask_polys[0][0], 1);
    assert!(verify_joint_mp12_material(&changed, &committed).is_err());
    drop(changed);
    let mut reloaded = BTreeMap::new();
    for (&id, rep) in &reps {
        let raw = replica_tkd_share_to_vault_bytes(rep);
        let decoded =
            replica_tkd_share_from_vault_bytes(id, 1, &master, &raw, rep.prf_book.clone())
                .unwrap();
        assert!(rep.lr_q2_share.as_deref() == decoded.lr_q2_share.as_deref());
        reloaded.insert(id, decoded);
    }
    let mut timings = Vec::new();
    for cached in [false, true] {
        let eps = build_scoped_aead_endpoints(
            "refill",
            1,
            [92 + u8::from(cached); 32],
            &keys,
            &mut rng,
        )
        .unwrap();
        let start = std::time::Instant::now();
        let outputs = std::thread::scope(|scope| {
            let mut handles = vec![];
            for (id, mut ep) in eps {
                let r = &reloaded[&id];
                let mpk = &master;
                handles.push(scope.spawn(move || {
                    let fresh;
                    let lr = if cached {
                        r.lr_q2_share.as_deref().unwrap()
                    } else {
                        fresh = SecretMatrix(
                            run_schur_factor_lr_mpc(&mut ep, 2, mp12_offline_privacy(5, 3).unwrap(), &r.r_trap_share).unwrap(),
                        );
                        &*fresh
                    };
                    let (slots, public) = run_offline_perturbation_pool_replenish_mpc(
                        &mut ep,
                        1,
                        3,
                        1,
                        1,
                        mpk,
                        &r.r_trap_share,
                        lr,
                    )
                    .unwrap();
                    assert_eq!(slots[&1].v_off_packed, public[&1].as_slice());
                    public
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        timings.push(start.elapsed());
        let len = rta_core::pq_tkd::TKD_SLOT_PUBLIC_BYTES / 2;
        assert!(outputs
            .windows(2)
            .all(|w| w[0][&1][..len] == w[1][&1][..len]));
    }
    eprintln!(
        "3-of-5 one slot cold={:?} cached={:?} speedup={:.2}x",
        timings[0],
        timings[1],
        timings[0].as_secs_f64() / timings[1].as_secs_f64()
    );
}

#[test]
fn three_epoch_9_of_13_to_11_of_16_to_8_of_12_reshare_updates_quorum_and_preserves_mpk() {
    use rta_core::pq_tkd::run_pq_tkd_dkg_with_ids;
    use rta_core::shamir::setup_pairwise_prf_network_for_ids;
    use rta_testkit::reshare_pq_tkd_committee_with_ids;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    let mut rng = ChaCha20Rng::seed_from_u64(0x9131_1168);
    let ids1: Vec<NodeId> = (1..=13).collect();
    let prf1 = setup_pairwise_prf_network_for_ids(&ids1, &mut rng);
    let (mpk1, reps1) = run_pq_tkd_dkg_with_ids(1, 9, &ids1, 1, &prf1, &mut rng).unwrap();
    let ct = tkd_ibe_encrypt(&mpk1, "chain:rta|s", "alice", b"three-epoch-9-11-8", &mut rng);

    // Epoch 1 -> Epoch 2 (`9/13 -> 11/16`, with NodeIds > 20):
    let q1: BTreeMap<NodeId, ReplicaTkdShare> = (1..=9u32)
        .map(|id| (id, reps1[&id].clone()))
        .collect();
    let ids2: Vec<NodeId> = vec![1, 2, 3, 5, 7, 9, 11, 13, 15, 18, 21, 24, 27, 30, 33, 36];
    let prf2 = setup_pairwise_prf_network_for_ids(&ids2, &mut rng);
    let (mpk2, reps2) =
        reshare_pq_tkd_committee_with_ids(&q1, 2, 11, &ids2, 1, &prf2, &mut rng).unwrap();
    assert_eq!(mpk1.master_key_id().unwrap(), mpk2.master_key_id().unwrap());
    assert_eq!((mpk2.threshold, mpk2.num_parties), (11, 16));

    // Epoch 2 -> Epoch 3 (`11/16 -> 8/12`): 9 dealers MUST fail (`9 < 11`), 11 dealers MUST succeed!
    let under_q2: BTreeMap<NodeId, ReplicaTkdShare> = ids2[..9]
        .iter()
        .map(|&id| (id, reps2[&id].clone()))
        .collect();
    let ids3: Vec<NodeId> = vec![2, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44];
    let prf3 = setup_pairwise_prf_network_for_ids(&ids3, &mut rng);
    assert!(reshare_pq_tkd_committee_with_ids(&under_q2, 3, 8, &ids3, 1, &prf3, &mut rng).is_err());

    let q2: BTreeMap<NodeId, ReplicaTkdShare> = ids2[..11]
        .iter()
        .map(|&id| (id, reps2[&id].clone()))
        .collect();
    let (mpk3, reps3) =
        reshare_pq_tkd_committee_with_ids(&q2, 3, 8, &ids3, 1, &prf3, &mut rng).unwrap();
    assert_eq!(mpk1.master_key_id().unwrap(), mpk3.master_key_id().unwrap());
    assert_eq!((mpk3.threshold, mpk3.num_parties), (8, 12));

    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let signers3 = &ids3[..8];
    let (enc_shares, _) = derive_quorum_encrypted_tkd_shares(
        &reps3,
        signers3,
        1,
        0,
        "chain:rta|s",
        "alice",
        Some(&ct),
        &tpk,
        &mut rng,
    )
    .unwrap();
    let agg = aggregate_encrypted_tkd_shares(&enc_shares, 8).unwrap();
    assert_eq!(
        client_decrypt_with_tkd_share(&mpk3, &tsk, &ct, &agg).unwrap(),
        b"three-epoch-9-11-8"
    );
}
