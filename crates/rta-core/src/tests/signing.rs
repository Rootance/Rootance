use super::*;

#[test]
fn test_online_signing_dispute_sign_dispute_air_pairwise_forgery_and_l1_equivocation_replay() {
    use crate::clock::{unix_now_ms, ChainClock, SLOT_MS};
    use crate::committee::{
        compute_mldsa_share_commitment, derive_simplex_namespace, encode_commonware_varint_u64,
        mldsa_share_to_u64, rta_simplex_vote_payload, CommitteeEpochState, SigningFraudEvidence,
        ThresholdKeySlot, RTA_COMMONWARE_MLDSA65_CTX, SIGNING_DISPUTE_WINDOW_BLOCKS,
    };
    use crate::p2p_node::{WirePairwiseMaskOpening, WireSigShareBundle};
    use crate::ring::{compute_c_tilde, compute_mu, mod_q, sample_in_ball, Poly, L};
    use crate::shamir::{compute_pairwise_seed_commitment, inv_mod_q, lagrange_coefficients};
    use crate::signer::{replica_create_single_slot_share, ThresholdSigShareBundle};
    use crate::stable_codec::{from_compact_slice, to_canonical_compact_vec};
    use crate::stash::{NonceSamplingMode, PqPreSignatureStash};
    use fips204::traits::Signer as FipsSigner;
    use rta_zk::{
        compute_nonce_commitment, ml_kem_768_keygen_from_seed, prove_sign_dispute,
        SignDisputeStatement, SignDisputeWitness,
    };
    use serde_bytes::{ByteArray, ByteBuf};

    let mut rng = ChaCha20Rng::seed_from_u64(0x3030_D15B);
    let (mut chain, _) = boot_headless_test_chain();
    let val_acct = AccountId::GATEWAY_PROPOSER;

    // Register 3 L2 signers + 1 L1-only validator (not registered as L2 signer).
    let mut signers = Vec::new();
    for idx in 1..=3u32 {
        let cred_id = format!("m3-signer-{idx}");
        let (acct, sk) = open_test_staker(&mut chain, &mut rng, &cred_id, 0);
        chain
            .faucet_credit_devnet(acct, None, 0, 500 * MICRO_RTA, 500)
            .unwrap();
        let pk_bytes: [u8; 1952] = chain.accounts[&acct].credentials[&cred_id]
            .public_key_bytes
            .as_ref()
            .try_into()
            .unwrap();
        let (ek, _dk) =
            ml_kem_768_keygen_from_seed([0x80 + idx as u8; 32], [0x90 + idx as u8; 32]);
        let bond_tx = sign_passkey_tx(
            acct,
            &cred_id,
            1,
            SystemPrimitivePayload::BondL2SignerStake {
                amount_urta: 500 * MICRO_RTA,
            },
            Some(&sk),
            None,
        );
        let reg_tx = sign_passkey_tx(
            acct,
            &cred_id,
            2,
            SystemPrimitivePayload::RegisterL2Signer {
                auth_pk: ByteArray::new(pk_bytes),
                kem_ek: ByteBuf::from(ek.to_vec()),
                endpoint_hint: format!("signer-{idx}.rta.test:1930{idx}"),
                liveness_sig: None,
            },
            Some(&sk),
            None,
        );
        chain
            .produce_and_finalize_block(val_acct, vec![bond_tx, reg_tx])
            .unwrap();
        signers.push((acct, cred_id, pk_bytes, sk, 3u64));
    }
    let (l1_val_acct, l1_sk) =
        open_test_staker(&mut chain, &mut rng, "l1-only-val", 600 * MICRO_RTA);

    let (tr, reps) = run_distributed_keygen("online-dispute-m3", 2, 3, &mut rng);
    let share_salts: BTreeMap<NodeId, [u8; 32]> =
        (1..=3u32).map(|id| (id, [0xA0 + id as u8; 32])).collect();
    let share_comms: BTreeMap<NodeId, ByteArray<32>> = (1..=3u32)
        .map(|id| {
            let c = compute_mldsa_share_commitment(
                ThresholdKeySlot::Ica,
                1,
                id,
                &reps[&id].s1_share,
                &share_salts[&id],
            )
            .unwrap();
            (id, ByteArray::new(c))
        })
        .collect();
    let mut pair_comms = BTreeMap::new();
    for i in 1..=3u32 {
        for j in (i + 1)..=3u32 {
            let seed = reps[&i].prf_book.peer_seed(j).unwrap();
            let com = compute_pairwise_seed_commitment(
                ThresholdKeySlot::Ica.tag_byte(),
                1,
                i,
                j,
                seed,
            );
            pair_comms.insert((i, j), ByteArray::new(com));
        }
    }
    chain
        .bootstrap_committee_epoch(CommitteeEpochState {
            transport_keys: BTreeMap::new(),
            key_slot: ThresholdKeySlot::Ica,
            epoch: 1,
            threshold: 2,
            public_key_bytes: ByteBuf::from(tr.pk_bytes.to_vec()),
            members: [(1, signers[0].0), (2, signers[1].0), (3, signers[2].0)].into(),
            share_commitments: share_comms.clone(),
            pending_reshare: None,
            pair_versions: pair_comms.keys().map(|&k| (k, 1)).collect(),
            pairwise_seed_commitments: pair_comms,
            active_signing_disputes: BTreeMap::new(),
        })
        .unwrap();

    let snap_before = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
    let mut replay_blocks = Vec::new();

    // Build a 2-of-3 signing bundle on signer_set = [1, 2].
    let bundle_id = 42u64;
    let qset = [1u32, 2];
    let tbs = b"tbs-online-dispute-m3";
    let (pub_b, nonces) = PqPreSignatureStash::generate_bundle_with_id(
        bundle_id,
        &tr,
        2,
        NonceSamplingMode::UniformFipsBaseline,
        &mut rng,
    );
    let nonce_salts: BTreeMap<NodeId, [u8; 32]> =
        qset.iter().map(|&id| (id, [0xB0 + id as u8; 32])).collect();
    let nonce_comms: BTreeMap<NodeId, ByteArray<32>> = qset
        .iter()
        .map(|&id| {
            let y_u64 = mldsa_share_to_u64(&nonces[&id].y_shares[0]);
            let c = compute_nonce_commitment(
                ThresholdKeySlot::Ica.tag_byte(),
                bundle_id,
                id,
                0,
                &y_u64,
                &nonce_salts[&id],
            )
            .unwrap();
            (id, ByteArray::new(c))
        })
        .collect();

    let honest_sh: Vec<ThresholdSigShareBundle> = qset
        .iter()
        .map(|&id| {
            let s0 = replica_create_single_slot_share(&tr, &reps[&id], &pub_b, &nonces[&id], &qset, 0, tbs, b"").unwrap();
            let s1 = replica_create_single_slot_share(&tr, &reps[&id], &pub_b, &nonces[&id], &qset, 1, tbs, b"").unwrap();
            ThresholdSigShareBundle {
                node_id: id,
                bundle_id,
                masked_z_shares: vec![s0.masked_z, s1.masked_z],
            }
        })
        .collect();
    let slot0_manifest = crate::p2p_node::slot_nonce_manifest_digest(
        bundle_id,
        0,
        &pub_b.slots_w1_encoded[0],
        &nonce_comms,
    );
    let honest_wire: Vec<WireSigShareBundle> = honest_sh
        .iter()
        .enumerate()
        .map(|(i, sh)| {
            let sk_bytes = signers[i].3.clone().into_bytes();
            WireSigShareBundle::from_signed(
                sh,
                &qset,
                tbs,
                &pub_b.slots_w1_encoded,
                &[*nonce_comms[&sh.node_id]],
                &[slot0_manifest],
                &sk_bytes,
            )
            .unwrap()
        })
        .collect();

    // (1) Honest signing bundle MUST be rejected by OpenSigningDispute.
    let false_open = sign_passkey_tx(
        signers[0].0,
        &signers[0].1,
        signers[0].4,
        SystemPrimitivePayload::OpenSigningDispute {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id,
            slot_idx: 0,
            signer_set: qset.to_vec(),
            tbs_der: ByteBuf::from(tbs.to_vec()),
            w1_encoded: ByteBuf::from(pub_b.slots_w1_encoded[0].to_vec()),
            nonce_commitments: nonce_comms.clone(),
            signed_bundles: honest_wire.clone(),
        },
        Some(&signers[0].3),
        None,
    );
    let err = chain
        .produce_and_finalize_block(val_acct, vec![false_open])
        .unwrap_err();
    assert!(
        err.contains("SIGNING_DISPUTE_REJECTED"),
        "honest shares must never open a signing dispute, got: {err}"
    );

    // (1b) Honest signed bundles replayed against a DIFFERENT `w1` (another slot's commitment)
    //      must not open a dispute either: the opener cannot pick the challenge.
    let framed_open = sign_passkey_tx(
        signers[0].0,
        &signers[0].1,
        signers[0].4,
        SystemPrimitivePayload::OpenSigningDispute {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id,
            slot_idx: 0,
            signer_set: qset.to_vec(),
            tbs_der: ByteBuf::from(tbs.to_vec()),
            w1_encoded: ByteBuf::from(pub_b.slots_w1_encoded[1].to_vec()),
            nonce_commitments: nonce_comms.clone(),
            signed_bundles: honest_wire.clone(),
        },
        Some(&signers[0].3),
        None,
    );
    let err = chain
        .produce_and_finalize_block(val_acct, vec![framed_open])
        .unwrap_err();
    assert!(
        err.contains("SIGNING_DISPUTE_REJECTED"),
        "a forged w1 must not frame honest signers, got: {err}"
    );

    // (2) Replica #2 tampers with its signed share response on slot 0.
    let mut tampered_sh = honest_sh.clone();
    let mut delta = [Poly::ZERO; L];
    delta[0].0[7] = 1;
    for j in 0..L {
        tampered_sh[1].masked_z_shares[0][j] =
            tampered_sh[1].masked_z_shares[0][j].add(&delta[j]);
    }
    let tampered_wire: Vec<WireSigShareBundle> = tampered_sh
        .iter()
        .enumerate()
        .map(|(i, sh)| {
            let sk_bytes = signers[i].3.clone().into_bytes();
            WireSigShareBundle::from_signed(
                sh,
                &qset,
                tbs,
                &pub_b.slots_w1_encoded,
                &[*nonce_comms[&sh.node_id]],
                &[slot0_manifest],
                &sk_bytes,
            )
            .unwrap()
        })
        .collect();

    // (1c) A real tampering dispute still cannot swap in a nonce commitment the honest
    //      replica never signed (which would make its SignDisputeAir proof impossible).
    let mut forged_nonce_comms = nonce_comms.clone();
    forged_nonce_comms.insert(1, ByteArray::new([0x77; 32]));
    let forged_nonce_open = sign_passkey_tx(
        signers[0].0,
        &signers[0].1,
        signers[0].4,
        SystemPrimitivePayload::OpenSigningDispute {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id,
            slot_idx: 0,
            signer_set: qset.to_vec(),
            tbs_der: ByteBuf::from(tbs.to_vec()),
            w1_encoded: ByteBuf::from(pub_b.slots_w1_encoded[0].to_vec()),
            nonce_commitments: forged_nonce_comms,
            signed_bundles: tampered_wire.clone(),
        },
        Some(&signers[0].3),
        None,
    );
    let err = chain
        .produce_and_finalize_block(val_acct, vec![forged_nonce_open])
        .unwrap_err();
    assert!(
        err.contains("SIGNING_DISPUTE_REJECTED"),
        "an unsigned nonce commitment must not be accepted, got: {err}"
    );

    // (1d) A malicious signer (#2) that cheats online (`z_2' = y_2 + c's_2 + delta`) CANNOT
    //      forge `Y_2* = Poseidon2(y_2 + delta)` online into its own `WireSigShareBundle` to
    //      self-exonerate: honest signers (#1) signed the offline manifest containing `Y_2`,
    //      so substituting `Y_2*` fails the quorum manifest check in `OpenSigningDispute`.
    {
        let mut forged_y2_comms = nonce_comms.clone();
        forged_y2_comms.insert(2, ByteArray::new([0x99; 32]));
        let forged_manifest = crate::p2p_node::slot_nonce_manifest_digest(
            bundle_id,
            0,
            &pub_b.slots_w1_encoded[0],
            &forged_y2_comms,
        );
        let mut malicious_self_exonerate_wire = tampered_wire.clone();
        let sk2_bytes = signers[1].3.clone().into_bytes();
        malicious_self_exonerate_wire[1] = WireSigShareBundle::from_signed(
            &tampered_sh[1],
            &qset,
            tbs,
            &pub_b.slots_w1_encoded,
            &[[0x99; 32]],
            &[forged_manifest],
            &sk2_bytes,
        )
        .unwrap();
        let self_exonerate_open = sign_passkey_tx(
            signers[0].0,
            &signers[0].1,
            signers[0].4,
            SystemPrimitivePayload::OpenSigningDispute {
                key_slot: ThresholdKeySlot::Ica,
                bundle_id,
                slot_idx: 0,
                signer_set: qset.to_vec(),
                tbs_der: ByteBuf::from(tbs.to_vec()),
                w1_encoded: ByteBuf::from(pub_b.slots_w1_encoded[0].to_vec()),
                nonce_commitments: forged_y2_comms,
                signed_bundles: malicious_self_exonerate_wire,
            },
            Some(&signers[0].3),
            None,
        );
        let err = chain
            .produce_and_finalize_block(val_acct, vec![self_exonerate_open])
            .unwrap_err();
        assert!(
            err.contains("SIGNING_DISPUTE_REJECTED"),
            "online Y_2* substitution must fail quorum offline-manifest check, got: {err}"
        );
    }

    // Open on-chain signing dispute (verified via pk_bytes-only HighBits check!).
    let open_tx = sign_passkey_tx(
        signers[0].0,
        &signers[0].1,
        signers[0].4,
        SystemPrimitivePayload::OpenSigningDispute {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id,
            slot_idx: 0,
            signer_set: qset.to_vec(),
            tbs_der: ByteBuf::from(tbs.to_vec()),
            w1_encoded: ByteBuf::from(pub_b.slots_w1_encoded[0].to_vec()),
            nonce_commitments: nonce_comms.clone(),
            signed_bundles: tampered_wire,
        },
        Some(&signers[0].3),
        None,
    );
    signers[0].4 += 1;
    replay_blocks.push(
        chain
            .produce_and_finalize_block(val_acct, vec![open_tx])
            .unwrap(),
    );
    assert!(chain.committee_epochs[&ThresholdKeySlot::Ica]
        .active_signing_disputes
        .contains_key(&(bundle_id, 0)));

    // (3) Honest replica #1 responds with signed WirePairwiseMaskOpening + Plonky3 SignDisputeAir.
    let p1_map: BTreeMap<NodeId, [Poly; L]> = [(
        2u32,
        reps[&1]
            .prf_book
            .derive_single_pair_slot_mask::<L>(1, 2, &qset, b"online-z-resp", bundle_id, 0)
            .unwrap(),
    )]
    .into();
    let sk1_bytes = signers[0].3.clone().into_bytes();
    let opening1 =
        WirePairwiseMaskOpening::from_signed(1, bundle_id, 0, &qset, &p1_map, &sk1_bytes)
            .unwrap();
    let mask_z1 = opening1.sum_mask_z().unwrap();
    let lams = lagrange_coefficients(&qset);
    let inv_lam1 = inv_mod_q(lams[&1]);
    let v_pub_1: [Poly; L] = core::array::from_fn(|j| {
        tampered_sh[0].masked_z_shares[0][j]
            .sub(&mask_z1[j])
            .scale(inv_lam1)
    });
    let mu = compute_mu(&tr.tr, tbs, b"");
    let c_tilde = compute_c_tilde(&mu, &pub_b.slots_w1_encoded[0]);
    let c_poly = sample_in_ball(&c_tilde);
    let c_u64: [u64; 256] = core::array::from_fn(|k| mod_q(c_poly.0[k] as i64) as u64);
    let s1_u64 = mldsa_share_to_u64(&reps[&1].s1_share);
    let y1_u64 = mldsa_share_to_u64(&nonces[&1].y_shares[0]);
    let v1_u64 = mldsa_share_to_u64(&v_pub_1);
    let proof1 = prove_sign_dispute(
        &SignDisputeStatement {
            key_slot_tag: ThresholdKeySlot::Ica.tag_byte(),
            epoch: 1,
            bundle_id,
            node_id: 1,
            slot_idx: 0,
            c_prime: &c_u64,
            v_pub: &v1_u64,
            share_commitment: &share_comms[&1],
            nonce_commitment: &nonce_comms[&1],
        },
        &SignDisputeWitness {
            share_coeffs: &s1_u64,
            share_salt: &share_salts[&1],
            nonce_coeffs: &y1_u64,
            nonce_salt: &nonce_salts[&1],
            quot_salt: &[0xC1u8; 32],
        },
    )
    .unwrap();
    let resp1_tx = sign_passkey_tx(
        signers[0].0,
        &signers[0].1,
        signers[0].4,
        SystemPrimitivePayload::RespondSigningDispute {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id,
            slot_idx: 0,
            node_id: 1,
            pairwise_opening: opening1,
            sign_dispute_proof: ByteBuf::from(proof1),
        },
        Some(&signers[0].3),
        None,
    );
    signers[0].4 += 1;
    replay_blocks.push(
        chain
            .produce_and_finalize_block(val_acct, vec![resp1_tx])
            .unwrap(),
    );
    assert!(
        chain.committee_epochs[&ThresholdKeySlot::Ica].active_signing_disputes[&(bundle_id, 0)]
            .exonerated
            .contains(&1)
    );

    // Replay phase 1 (open + SignDisputeAir response) before synthetic wall-clock jump.
    let (mut follower1, _) = boot_headless_test_chain();
    follower1.tkd_mpk = chain.tkd_mpk.clone();
    follower1
        .restore_ledger_snapshot(from_compact_slice(&snap_before).unwrap())
        .unwrap();
    for blk in &replay_blocks {
        follower1
            .replay_block(blk, &chain.fast_consensus.pk)
            .unwrap();
    }
    assert_eq!(follower1.aux_root(), chain.aux_root());

    // (4) Malicious replica #2 cannot produce SignDisputeAir; jump wall clock past deadline ->
    //     FinalizeSigningDispute cannot distinguish silence from a partition.
    let bond1_before = chain.accounts[&signers[0].0].signer_bond();
    let bond2_before = chain.accounts[&signers[1].0].signer_bond();
    // Signer 1 missed another duty after responding. Closing this older dispute
    // must not count that response a second time.
    chain
        .accounts
        .get_mut(&signers[0].0)
        .unwrap()
        .stake
        .as_mut()
        .unwrap()
        .l2_missed_duties = 1;
    let fin_height = chain.height + SIGNING_DISPUTE_WINDOW_BLOCKS + 1;
    chain.clock = ChainClock::WallClock {
        genesis_unix_ms: unix_now_ms() - (fin_height + 5) * SLOT_MS,
    };
    let snap_after_jump = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
    let mut replay_blocks_2 = Vec::new();
    let fin_tx = sign_passkey_tx(
        signers[0].0,
        &signers[0].1,
        signers[0].4,
        SystemPrimitivePayload::FinalizeSigningDispute {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id,
            slot_idx: 0,
        },
        Some(&signers[0].3),
        None,
    );
    signers[0].4 += 1;
    replay_blocks_2.push(
        chain
            .produce_and_finalize_block(val_acct, vec![fin_tx])
            .unwrap(),
    );
    assert_eq!(chain.accounts[&signers[0].0].signer_bond(), bond1_before);
    assert_eq!(chain.accounts[&signers[0].0].l2_missed_duties(), 1);
    assert_eq!(chain.accounts[&signers[1].0].l2_missed_duties(), 1);
    assert_eq!(
        chain.accounts[&signers[1].0].signer_bond(), bond2_before,
        "a timeout is insufficient evidence"
    );
    assert!(chain.l2_signers[&signers[1].0].active);

    // (5) PairwiseMaskForgery: suppose #3 falsifies its pairwise mask with #1 on bundle 99 ->
    //     honest #1 reveals committed pair_seed_{1,3} and immediately slashes #3 by 50%!
    let mut forged_p3_map: BTreeMap<NodeId, [Poly; L]> = [(
        1u32,
        reps[&3]
            .prf_book
            .derive_single_pair_slot_mask::<L>(3, 1, &[1, 3], b"online-z-resp", 99, 0)
            .unwrap(),
    )]
    .into();
    forged_p3_map.get_mut(&1).unwrap()[0].0[0] =
        mod_q(forged_p3_map[&1][0].0[0] as i64 + 1);
    let sk3_bytes = signers[2].3.clone().into_bytes();
    let forged_open3 =
        WirePairwiseMaskOpening::from_signed(3, 99, 0, &[1, 3], &forged_p3_map, &sk3_bytes)
            .unwrap();
    let seed_1_3 = *reps[&1].prf_book.peer_seed(3).unwrap();
    let mask_ev = SigningFraudEvidence::PairwiseMaskForgery {
        epoch: 1,
        culprit_id: 3,
        peer_id: 1,
        signer_set: vec![1, 3],
        culprit_opening: forged_open3,
        pair_seed: ByteArray::new(seed_1_3),
    };
    let bond3_before = chain.accounts[&signers[2].0].signer_bond();
    let slash3_tx = sign_passkey_tx(
        signers[0].0,
        &signers[0].1,
        signers[0].4,
        SystemPrimitivePayload::SubmitSigningFraudProof {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id: 99,
            slot_idx: 0,
            culprit_account: signers[2].0,
            evidence: ByteBuf::from(cbor2::to_canonical_vec(&mask_ev).unwrap()),
        },
        Some(&signers[0].3),
        None,
    );
    signers[0].4 += 1;
    replay_blocks_2.push(
        chain
            .produce_and_finalize_block(val_acct, vec![slash3_tx])
            .unwrap(),
    );
    assert_eq!(
        chain.accounts[&signers[2].0].signer_bond(),
        bond3_before / 2,
        "PairwiseMaskForgery must slash signer #3 by 50%"
    );

    // (6) L1ConsensusEquivocation: L1-only validator signs conflicting Notarize proposals in
    //     the same Commonware Simplex (epoch=1, view=7) -> slashed 50% on-chain, while a
    //     cross-chain NullifyFinalize replay from another chain_id is strictly rejected!
    let l1_pk_bytes: [u8; PK_BYTES] = chain.accounts[&l1_val_acct].credentials["l1-only-val"]
        .public_key_bytes
        .as_slice()
        .try_into()
        .unwrap();
    let l1_val_set_digest =
        crate::light_client::compute_simplex_validator_set_digest(&[l1_pk_bytes]);
    let mut msg_a = Vec::new();
    encode_commonware_varint_u64(1, &mut msg_a);
    encode_commonware_varint_u64(7, &mut msg_a);
    msg_a.extend_from_slice(&[0xAA; 32]);
    let mut msg_b = Vec::new();
    encode_commonware_varint_u64(1, &mut msg_b);
    encode_commonware_varint_u64(7, &mut msg_b);
    msg_b.extend_from_slice(&[0xBB; 32]);

    // (6a) Cross-chain Nullify(epoch=1, view=7) signed on "rta-other-testnet" + Finalize on
    //      local chain MUST be rejected and NEVER slash the honest validator!
    let mut nullify_msg = Vec::new();
    encode_commonware_varint_u64(1, &mut nullify_msg);
    encode_commonware_varint_u64(7, &mut nullify_msg);
    let foreign_nullify_ns = [
        derive_simplex_namespace("rta-other-testnet", &l1_val_set_digest, None).as_slice(),
        b"_NULLIFY",
    ]
    .concat();
    let local_finalize_ns = [
        derive_simplex_namespace(&chain.chain_id, &l1_val_set_digest, None).as_slice(),
        b"_FINALIZE",
    ]
    .concat();
    let foreign_nullify_sig = l1_sk
        .try_sign_with_seed(
            &[0u8; 32],
            &rta_simplex_vote_payload(&foreign_nullify_ns, 0, &nullify_msg),
            RTA_COMMONWARE_MLDSA65_CTX,
        )
        .unwrap();
    let local_finalize_sig = l1_sk
        .try_sign_with_seed(
            &[0u8; 32],
            &rta_simplex_vote_payload(&local_finalize_ns, 0, &msg_b),
            RTA_COMMONWARE_MLDSA65_CTX,
        )
        .unwrap();
    let local_cid = chain.chain_id.clone();
    for claimed_chain in ["rta-other-testnet", local_cid.as_str()] {
        let cross_chain_ev = SigningFraudEvidence::L1ConsensusEquivocation {
            epoch: 1,
            view: 7,
            kind: 3,
            msg_a: ByteBuf::from(nullify_msg.clone()),
            sig_a: ByteArray::new(foreign_nullify_sig),
            msg_b: ByteBuf::from(msg_b.clone()),
            sig_b: ByteArray::new(local_finalize_sig),
            chain_id: claimed_chain.to_string(),
            validator_set_digest: ByteArray::new(l1_val_set_digest),
            turn_digest: None,
            signer_index: 0,
        };
        let bad_tx = sign_passkey_tx(
            signers[0].0,
            &signers[0].1,
            signers[0].4,
            SystemPrimitivePayload::SubmitSigningFraudProof {
                key_slot: ThresholdKeySlot::Root,
                bundle_id: 7,
                slot_idx: 1,
                culprit_account: l1_val_acct,
                evidence: ByteBuf::from(cbor2::to_canonical_vec(&cross_chain_ev).unwrap()),
            },
            Some(&signers[0].3),
            None,
        );
        assert!(
            chain
                .produce_and_finalize_block(val_acct, vec![bad_tx])
                .is_err(),
            "cross-chain NullifyFinalize replay under claimed_chain='{claimed_chain}' must fail closed"
        );
    }

    let base_ns = derive_simplex_namespace(&chain.chain_id, &l1_val_set_digest, None);
    let ns = [base_ns.as_slice(), b"_NOTARIZE"].concat();
    let sig_a = l1_sk
        .try_sign_with_seed(
            &[0u8; 32],
            &rta_simplex_vote_payload(&ns, 0, &msg_a),
            RTA_COMMONWARE_MLDSA65_CTX,
        )
        .unwrap();
    let sig_b = l1_sk
        .try_sign_with_seed(
            &[0u8; 32],
            &rta_simplex_vote_payload(&ns, 0, &msg_b),
            RTA_COMMONWARE_MLDSA65_CTX,
        )
        .unwrap();
    let l1_ev = SigningFraudEvidence::L1ConsensusEquivocation {
        epoch: 1,
        view: 7,
        kind: 1,
        msg_a: ByteBuf::from(msg_a),
        sig_a: ByteArray::new(sig_a),
        msg_b: ByteBuf::from(msg_b),
        sig_b: ByteArray::new(sig_b),
        chain_id: chain.chain_id.clone(),
        validator_set_digest: ByteArray::new(l1_val_set_digest),
        turn_digest: None,
        signer_index: 0,
    };
    let l1_bond_before = chain.accounts[&l1_val_acct].validator_bond();
    let l1_slash_tx = sign_passkey_tx(
        signers[0].0,
        &signers[0].1,
        signers[0].4,
        SystemPrimitivePayload::SubmitSigningFraudProof {
            key_slot: ThresholdKeySlot::Root,
            bundle_id: 7,
            slot_idx: 1,
            culprit_account: l1_val_acct,
            evidence: ByteBuf::from(cbor2::to_canonical_vec(&l1_ev).unwrap()),
        },
        Some(&signers[0].3),
        None,
    );
    replay_blocks_2.push(
        chain
            .produce_and_finalize_block(val_acct, vec![l1_slash_tx])
            .unwrap(),
    );
    assert_eq!(
        chain.accounts[&l1_val_acct].validator_bond(),
        l1_bond_before / 2,
        "L1ConsensusEquivocation must slash L1 validator by 50%"
    );

    // (6b) The same evidence relabelled with another key_slot / bundle_id / slot_idx (fields it
    //      does not bind) is still the same offense and must not slash again.
    let l1_replay_tx = sign_passkey_tx(
        signers[0].0,
        &signers[0].1,
        signers[0].4 + 1,
        SystemPrimitivePayload::SubmitSigningFraudProof {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id: 8,
            slot_idx: 2,
            culprit_account: l1_val_acct,
            evidence: ByteBuf::from(cbor2::to_canonical_vec(&l1_ev).unwrap()),
        },
        Some(&signers[0].3),
        None,
    );
    let err = chain
        .produce_and_finalize_block(val_acct, vec![l1_replay_tx])
        .unwrap_err();
    assert!(err.contains("DUPLICATE_FRAUD_PROOF"), "{err}");
    assert_eq!(
        chain.accounts[&l1_val_acct].validator_bond(),
        l1_bond_before / 2
    );

    // (7) Full deterministic block replay reproduces every single block state root!
    let (mut follower, _) = boot_headless_test_chain();
    follower.tkd_mpk = chain.tkd_mpk.clone();
    follower
        .restore_ledger_snapshot(from_compact_slice(&snap_after_jump).unwrap())
        .unwrap();
    for blk in &replay_blocks_2 {
        follower
            .replay_block(blk, &chain.fast_consensus.pk)
            .unwrap();
    }
    assert_eq!(follower.height, chain.height);
    assert_eq!(
        follower.last_block_header_hash,
        chain.last_block_header_hash
    );
    assert_eq!(
        follower.accounts[&signers[1].0].signer_bond(),
        chain.accounts[&signers[1].0].signer_bond()
    );
    assert_eq!(
        follower.accounts[&signers[2].0].signer_bond(),
        chain.accounts[&signers[2].0].signer_bond()
    );
    assert_eq!(
        follower.accounts[&l1_val_acct].validator_bond(),
        chain.accounts[&l1_val_acct].validator_bond()
    );
}
