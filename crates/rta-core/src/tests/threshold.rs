use super::*;

#[test]
fn test_9_of_13_threshold_mldsa65_poseidon_binding_and_fips204() {
    let mut rng = ChaCha20Rng::seed_from_u64(20261206);
    let (transcript, replicas) =
        run_distributed_keygen("ica-apac-mldsa65-v3", 9, 13, &mut rng);
    assert_eq!(transcript.pk_bytes.len(), PK_BYTES);
    assert_eq!(transcript.dealer_count, 5);
    assert_eq!(transcript.s1_poseidon_commitments.len(), 13);

    let (root_tr, _) = run_distributed_keygen("root-ca-v3", 11, 16, &mut rng);
    assert_eq!(root_tr.dealer_count, 6);

    let fips_pk = ml_dsa_65::PublicKey::try_from_bytes(transcript.pk_bytes).unwrap();
    let mut stash = PqPreSignatureStash::new(13);
    let all_nodes: Vec<NodeId> = (1..=13).collect();

    for cert_serial in 0..4u64 {
        stash.replenish_bundle(
            &transcript,
            &replicas,
            PRESIG_BUNDLE_SLOTS_V3,
            NonceSamplingMode::MpcUniformDealerSum { num_dealers: 5 },
            &mut rng,
        );
        let (pub_bundle, nonce_shares) = stash.consume_bundle().unwrap();

        let mut signer_set = all_nodes.clone();
        signer_set.shuffle(&mut rng);
        signer_set.truncate(9);
        signer_set.sort_unstable();

        let tbs_cert = format!("X509v3-TBS|serial={}|CN=api.dmsg.net", cert_serial);
        let ctx = b"rta-pki/x509-tbs-v3";

        let mut accepted = None;
        for slot in 0..pub_bundle.bundle_width {
            let slot_shares: Vec<_> = signer_set
                .iter()
                .map(|&id| {
                    replica_create_single_slot_share(
                        &transcript,
                        &replicas[&id],
                        &pub_bundle,
                        &nonce_shares[&id],
                        &signer_set,
                        slot,
                        tbs_cert.as_bytes(),
                        ctx,
                    )
                    .unwrap()
                })
                .collect();
            if let Some(done) = evaluate_single_slot_shares(
                &transcript,
                &pub_bundle,
                &signer_set,
                slot,
                &slot_shares,
                None,
                Some(&replicas),
                Some(&nonce_shares),
                tbs_cert.as_bytes(),
                ctx,
            )
            .unwrap()
            {
                accepted = Some(done);
                break;
            }
        }
        let res = accepted.expect("pre-filtered 16-slot bundle must accept");
        assert_eq!(res.signature.len(), SIG_BYTES);
        assert!(fips_pk.verify(tbs_cert.as_bytes(), &res.signature, ctx));
    }
}

#[test]
fn test_proactive_share_refresh_preserves_public_key() {
    let mut rng = ChaCha20Rng::seed_from_u64(424242);
    let (mut transcript, mut replicas) =
        run_distributed_keygen("root-ca-mldsa65", 9, 13, &mut rng);
    let original_pk = transcript.pk_bytes;
    let old_share_node1 = replicas[&1].s1_share;
    let old_salt_node1 = replicas[&1].s1_salt;
    let old_comm_node1 = transcript.s1_poseidon_commitments[&1];

    proactive_refresh_shares(&mut transcript, &mut replicas, &mut rng);
    assert_eq!(transcript.pk_bytes, original_pk);
    assert_ne!(replicas[&1].s1_share, old_share_node1);
    assert_ne!(replicas[&1].s1_salt, old_salt_node1);
    assert_ne!(transcript.s1_poseidon_commitments[&1], old_comm_node1);
}

#[test]
fn test_committee_reshare_preserves_public_key_and_new_quorum_signs() {
    let mut rng = ChaCha20Rng::seed_from_u64(20261207);
    let (transcript, old_replicas) =
        run_distributed_keygen("ica-reshare-mldsa65", 9, 13, &mut rng);
    let original_pk = transcript.pk_bytes;
    let original_t_full = transcript.t_full;
    let original_t0 = transcript.t0;
    let old_share_node1 = old_replicas[&1].s1_share;

    let old_quorum: Vec<NodeId> = (1..=9).collect();
    let (new_transcript, new_replicas) = reshare_to_new_committee(
        &transcript,
        &old_replicas,
        &old_quorum,
        7,
        10,
        &mut rng,
    )
    .expect("reshare to 7-of-10");

    assert_eq!(new_transcript.pk_bytes, original_pk);
    assert_eq!(new_transcript.t_full, original_t_full);
    assert_eq!(new_transcript.t0, original_t0);
    assert_eq!(new_transcript.threshold, 7);
    assert_eq!(new_transcript.num_parties, 10);
    assert_eq!(new_transcript.generation, transcript.generation + 1);
    assert_eq!(new_transcript.s1_poseidon_commitments.len(), 10);
    assert_ne!(new_replicas[&1].s1_share, old_share_node1);

    let fips_pk = ml_dsa_65::PublicKey::try_from_bytes(original_pk).unwrap();
    let signer_set: Vec<NodeId> = (1..=7).collect();
    let mut stash = PqPreSignatureStash::new(10);
    let mut accepted = false;
    for _ in 0..4 {
        stash.replenish_bundle(
            &new_transcript,
            &new_replicas,
            PRESIG_BUNDLE_SLOTS_V3,
            NonceSamplingMode::MpcUniformDealerSum {
                num_dealers: (10 - 7) + 1,
            },
            &mut rng,
        );
        let (pub_bundle, nonce_shares) = stash.consume_bundle().unwrap();
        let msg = b"X509v3-TBS|reshared-committee";
        let ctx = b"rta-pki/x509-tbs-v3";
        for slot in 0..pub_bundle.bundle_width {
            let shares: Vec<_> = signer_set
                .iter()
                .map(|&id| {
                    replica_create_single_slot_share(
                        &new_transcript,
                        &new_replicas[&id],
                        &pub_bundle,
                        &nonce_shares[&id],
                        &signer_set,
                        slot,
                        msg,
                        ctx,
                    )
                    .unwrap()
                })
                .collect();
            if let Some(done) = evaluate_single_slot_shares(
                &new_transcript,
                &pub_bundle,
                &signer_set,
                slot,
                &shares,
                None,
                Some(&new_replicas),
                Some(&nonce_shares),
                msg,
                ctx,
            )
            .unwrap()
            {
                assert!(fips_pk.verify(msg, &done.signature, ctx));
                accepted = true;
                break;
            }
        }
        if accepted {
            break;
        }
    }
    assert!(accepted, "no accepted slot after four 7-of-10 bundles");
}

#[test]
fn test_byzantine_share_corruption_identified_via_ephemeral_slot_masks() {
    let mut rng = ChaCha20Rng::seed_from_u64(99999);
    let (transcript, replicas) =
        run_distributed_keygen("ica-byzantine-test", 9, 13, &mut rng);
    let mut stash = PqPreSignatureStash::new(13);
    stash.replenish_bundle(
        &transcript,
        &replicas,
        4,
        NonceSamplingMode::MpcUniformDealerSum { num_dealers: 5 },
        &mut rng,
    );
    let (pub_bundle, nonce_shares) = stash.consume_bundle().unwrap();
    let signer_set: Vec<NodeId> = (1..=9).collect();
    let msg = b"CSR-under-byzantine-attack";

    let mut shares: Vec<_> = signer_set
        .iter()
        .map(|&id| {
            replica_create_single_slot_share(
                &transcript,
                &replicas[&id],
                &pub_bundle,
                &nonce_shares[&id],
                &signer_set,
                0,
                msg,
                b"",
            )
            .unwrap()
        })
        .collect();

    shares[3].masked_z[0].0[17] =
        (shares[3].masked_z[0].0[17] + 12345) % crate::ring::Q;
    shares[7].masked_z[2].0[200] =
        (shares[7].masked_z[2].0[200] + 777) % crate::ring::Q;

    let openings: BTreeMap<NodeId, SlotMaskOpening> = signer_set
        .iter()
        .map(|&id| {
            let mask_z =
                replicas[&id].open_disputed_slot_mask(&signer_set, pub_bundle.bundle_id, 0);
            (
                id,
                SlotMaskOpening {
                    node_id: id,
                    bundle_id: pub_bundle.bundle_id,
                    slot_idx: 0,
                    mask_z,
                },
            )
        })
        .collect();

    let err = evaluate_single_slot_shares(
        &transcript,
        &pub_bundle,
        &signer_set,
        0,
        &shares,
        Some(&openings),
        Some(&replicas),
        Some(&nonce_shares),
        msg,
        b"",
    )
    .unwrap_err();

    assert_eq!(
        err,
        ThresholdSignError::MaliciousShareDetected {
            disputed_slot: 0,
            culprits: vec![4, 8]
        }
    );
}
