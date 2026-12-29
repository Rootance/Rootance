use super::*;

#[test]
fn test_committee_dispute_timeout_and_equivocation_slashing_with_replay() {
    use crate::chain_kernel::ChainLedgerSnapshot;
    use crate::clock::{unix_now_ms, ChainClock, SLOT_MS};
    use crate::committee::{
        compute_mldsa_share_commitment, mldsa_share_from_u64, mldsa_share_to_u64,
        CommitteeEpochPhase, CommitteeEpochState, SigningFraudEvidence, ThresholdKeySlot,
        RESHARE_SELFTEST_SIG_CTX,
    };
    use crate::p2p_node::WireSigShareBundle;
    use crate::ring::{Poly, L, Q};
    use crate::shamir::{lagrange_coefficients, setup_pairwise_prf_network, share_poly_vec};
    use crate::signer::ThresholdSigShareBundle;
    use crate::stable_codec::{from_compact_slice, to_canonical_compact_vec};
    use rta_zk::{
        compute_subshare_commitment, decrypt_and_verify_subshare,
        encrypt_subshare_deterministic, ml_kem_768_keygen_from_seed, prove_reshare_accumulate,
        prove_reshare_deal, ReshareAccStatement, ReshareAccWitness, ReshareDealStatement,
        ReshareDealWitness, ShareProfile,
    };
    use serde_bytes::{ByteArray, ByteBuf};

    let assert_supply_conserved = |c: &Chain| {
        let sum: u64 = c
            .accounts
            .values()
            .fold(0u64, |acc, a| acc + a.own_total_urta().unwrap());
        assert_eq!(sum, c.total_liquid_and_locked_supply_urta, "RTA supply conservation");
    };

    let mut rng = ChaCha20Rng::seed_from_u64(0x51A5_4001);
    let (mut chain, _) = boot_headless_test_chain();
    let proposer = AccountId::GATEWAY_PROPOSER;

    // Open and register 7 L2 signers with 200 RTA bond each and real ML-KEM-768 keypairs.
    struct SignerRec {
        acct: AccountId,
        cid: String,
        passkey_sk: ml_dsa_65::PrivateKey,
        auth_pk: [u8; 1952],
        auth_sk: [u8; 4032],
        kem_ek: Vec<u8>,
        kem_dk: Vec<u8>,
        nonce: u64,
    }
    let mut signers = Vec::new();
    for idx in 1..=7u8 {
        let cid = format!("l2-{idx}");
        let (acct, passkey_sk) = open_test_l2_staker(&mut chain, &mut rng, &cid, 200 * MICRO_RTA);
        chain.faucet_credit_devnet(acct, None, 0, 0, 500).unwrap();
        let (auth_pk, auth_sk) = keygen_ml_dsa_65(&mut rng);
        let (ek, dk) = ml_kem_768_keygen_from_seed([idx; 32], [idx.wrapping_add(0x70); 32]);
        signers.push(SignerRec {
            acct,
            cid,
            passkey_sk,
            auth_pk: auth_pk.into_bytes(),
            auth_sk: auth_sk.into_bytes(),
            kem_ek: ek.to_vec(),
            kem_dk: dk.to_vec(),
            nonce: 1,
        });
    }
    let mut reg_txs = Vec::new();
    for (i, s) in signers.iter_mut().enumerate() {
        reg_txs.push(sign_passkey_tx(
            s.acct,
            &s.cid,
            s.nonce,
            SystemPrimitivePayload::RegisterL2Signer {
                auth_pk: ByteArray::new(s.auth_pk),
                kem_ek: ByteBuf::from(s.kem_ek.clone()),
                endpoint_hint: format!("10.1.0.{}:9200", i + 1),
                liveness_sig: None,
            },
            Some(&s.passkey_sk),
            None,
        ));
        s.nonce += 1;
    }
    let _ = chain.produce_and_finalize_block(proposer, reg_txs).unwrap();

    // Bootstrap Root (2-of-3 on {s1, s2, s3}) and Ica (2-of-3 on {s1, s3, s6}) with real shares.
    let (tr_root, reps_root) = run_distributed_keygen("root-slash-test", 2, 3, &mut rng);
    let root_salts: BTreeMap<NodeId, [u8; 32]> =
        (1..=3u32).map(|id| (id, [0x20 + id as u8; 32])).collect();
    let root_comms: BTreeMap<NodeId, ByteArray<32>> = (1..=3u32)
        .map(|id| {
            let c = compute_mldsa_share_commitment(
                ThresholdKeySlot::Root,
                1,
                id,
                &reps_root[&id].s1_share,
                &root_salts[&id],
            )
            .unwrap();
            (id, ByteArray::new(c))
        })
        .collect();
    chain
        .bootstrap_committee_epoch(CommitteeEpochState {
            transport_keys: BTreeMap::new(),
            key_slot: ThresholdKeySlot::Root,
            epoch: 1,
            threshold: 2,
            public_key_bytes: ByteBuf::from(tr_root.pk_bytes.to_vec()),
            members: [
                (1, signers[0].acct),
                (2, signers[1].acct),
                (3, signers[2].acct),
            ]
            .into(),
            share_commitments: root_comms.clone(),
            pending_reshare: None,
            pair_versions: BTreeMap::new(),
            pairwise_seed_commitments: BTreeMap::new(),
            active_signing_disputes: BTreeMap::new(),
        })
        .unwrap();

    let (tr_ica, reps_ica) = run_distributed_keygen("ica-timeout-test", 2, 3, &mut rng);
    let ica_salts: BTreeMap<NodeId, [u8; 32]> =
        (1..=3u32).map(|id| (id, [0x40 + id as u8; 32])).collect();
    let ica_comms: BTreeMap<NodeId, ByteArray<32>> = (1..=3u32)
        .map(|id| {
            let c = compute_mldsa_share_commitment(
                ThresholdKeySlot::Ica,
                1,
                id,
                &reps_ica[&id].s1_share,
                &ica_salts[&id],
            )
            .unwrap();
            (id, ByteArray::new(c))
        })
        .collect();
    chain
        .bootstrap_committee_epoch(CommitteeEpochState {
            transport_keys: BTreeMap::new(),
            key_slot: ThresholdKeySlot::Ica,
            epoch: 1,
            threshold: 2,
            public_key_bytes: ByteBuf::from(tr_ica.pk_bytes.to_vec()),
            members: [
                (1, signers[0].acct),
                (2, signers[2].acct),
                (3, signers[5].acct),
            ]
            .into(),
            share_commitments: ica_comms.clone(),
            pending_reshare: None,
            pair_versions: BTreeMap::new(),
            pairwise_seed_commitments: BTreeMap::new(),
            active_signing_disputes: BTreeMap::new(),
        })
        .unwrap();

    // Helper building a real Plonky3 dealing + FIPS 203 ML-KEM-768 ciphertexts for one dealer.
    #[allow(clippy::too_many_arguments)]
    let build_real_dealing = |rotation_id: ByteArray<32>,
                              slot: ThresholdKeySlot,
                              dealer_id: NodeId,
                              old_sh: &[Poly; L],
                              old_salt: &[u8; 32],
                              old_comm: &[u8; 32],
                              target_threshold: usize,
                              target_eks: &[(NodeId, Vec<u8>)],
                              corrupt_ct_for: Option<NodeId>,
                              seed_tag: u8,
                              rng: &mut ChaCha20Rng|
     -> (
        BTreeMap<NodeId, ByteArray<32>>,
        BTreeMap<NodeId, ByteArray<32>>,
        Vec<u8>,
        BTreeMap<NodeId, ([u8; 32], Vec<u8>)>,
    ) {
        let old_u64 = mldsa_share_to_u64(old_sh);
        let poly_s1 = share_poly_vec(old_sh, target_threshold, target_eks.len(), rng);
        let mut sub_wit = BTreeMap::new();
        let mut sub_raw = BTreeMap::new();
        let mut sub_ba = BTreeMap::new();
        let mut ct_digs = BTreeMap::new();
        let mut ct_data = BTreeMap::new();
        for (recv_id, ek) in target_eks {
            let u = mldsa_share_to_u64(&poly_s1[recv_id]);
            let salt = [seed_tag.wrapping_add(*recv_id as u8); 32];
            let d = compute_subshare_commitment(
                slot.tag_byte(),
                ShareProfile::MlDsa65,
                2,
                dealer_id,
                *recv_id,
                &u,
                &salt,
            )
            .unwrap();
            let m = [seed_tag.wrapping_mul(3).wrapping_add(*recv_id as u8); 32];
            // Optionally encrypt a CORRUPTED sub-share (valid KEM + AEAD, wrong opening for D_{i,j})!
            let mut enc_u = u.clone();
            if corrupt_ct_for == Some(*recv_id) {
                enc_u[0] = (enc_u[0] + 1) % (Q as u64);
            }
            let (ct, dig) = encrypt_subshare_deterministic(
                &rotation_id,
                slot.tag_byte(),
                ShareProfile::MlDsa65,
                2,
                dealer_id,
                *recv_id,
                &d,
                ek,
                &m,
                &enc_u,
                &salt,
            )
            .unwrap();
            sub_wit.insert(*recv_id, (u, salt));
            sub_raw.insert(*recv_id, d);
            sub_ba.insert(*recv_id, ByteArray::new(d));
            ct_digs.insert(*recv_id, ByteArray::new(dig));
            ct_data.insert(*recv_id, (m, ct));
        }
        let stmt = ReshareDealStatement {
            rotation_id: *rotation_id,
            key_slot_tag: slot.tag_byte(),
            profile: ShareProfile::MlDsa65,
            old_epoch: 1,
            target_epoch: 2,
            dealer_id,
            target_threshold,
            old_commitment: old_comm,
            subshare_commitments: &sub_raw,
        };
        let wit = ReshareDealWitness {
            old_share: &old_u64,
            old_salt,
            subshares: &sub_wit,
        };
        let proof = prove_reshare_deal(&stmt, &wit).unwrap();
        (sub_ba, ct_digs, proof, ct_data)
    };

    let snap_before_slashes = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
    let mut blocks = Vec::new();

    // A. False complaint: honest dealer 1 sends valid ML-KEM-768 ciphertext to receiver 3 (s4);
    //    malicious s4 files false complaint; on-chain FIPS 203 Encaps_internal + AEAD + Poseidon2
    //    replay returns Ok(true) -> slashes complainant s4 by 25% (50 RTA) and aborts round!
    let target_a_eks = vec![
        (1u32, signers[0].kem_ek.clone()),
        (2, signers[1].kem_ek.clone()),
        (3, signers[3].kem_ek.clone()),
    ];
    let t_a: BTreeMap<NodeId, AccountId> = [
        (1, signers[0].acct),
        (2, signers[1].acct),
        (3, signers[3].acct),
    ]
    .into();
    let rotation_id = chain.committee_epochs[&ThresholdKeySlot::Root]
        .simulation_rotation_id(&chain.chain_id, 1, &t_a, 2)
        .unwrap();
    let (d1_sub, d1_dig, d1_proof, d1_cts) = build_real_dealing(
        rotation_id,
        ThresholdKeySlot::Root,
        1,
        &reps_root[&1].s1_share,
        &root_salts[&1],
        &root_comms[&1],
        2,
        &target_a_eks,
        None,
        0x11,
        &mut rng,
    );
    let (d2_sub, d2_dig, d2_proof, _) = build_real_dealing(
        rotation_id,
        ThresholdKeySlot::Root,
        2,
        &reps_root[&2].s1_share,
        &root_salts[&2],
        &root_comms[&2],
        2,
        &target_a_eks,
        None,
        0x22,
        &mut rng,
    );
    let mut txs_a = vec![sign_passkey_tx(
        signers[0].acct,
        &signers[0].cid,
        signers[0].nonce,
        SystemPrimitivePayload::ProposeCommitteeRotation {
            consent: None,
            key_slot: ThresholdKeySlot::Root,
            target_members: t_a,
            new_threshold: 2,
        },
        Some(&signers[0].passkey_sk),
        None,
    )];
    signers[0].nonce += 1;
    for (idx, d_id, sub, dig, prf) in [
        (0usize, 1u32, d1_sub, d1_dig, d1_proof),
        (1usize, 2u32, d2_sub, d2_dig, d2_proof),
    ] {
        let s = &mut signers[idx];
        txs_a.push(sign_passkey_tx(
            s.acct,
            &s.cid,
            s.nonce,
            SystemPrimitivePayload::SubmitReshareDealing {
                rotation_id,
                key_slot: ThresholdKeySlot::Root,
                target_epoch: 2,
                dealer_id: d_id,
                subshare_commitments: sub,
                ciphertext_digests: dig,
                deal_proof: ByteBuf::from(prf),
            },
            Some(&s.passkey_sk),
            None,
        ));
        s.nonce += 1;
    }
    txs_a.push(sign_passkey_tx(
        signers[3].acct,
        &signers[3].cid,
        signers[3].nonce,
        SystemPrimitivePayload::FileReshareComplaint {
            rotation_id,
            key_slot: ThresholdKeySlot::Root,
            target_epoch: 2,
            dealer_id: 1,
            receiver_id: 3,
        },
        Some(&signers[3].passkey_sk),
        None,
    ));
    signers[3].nonce += 1;
    let (m_valid, ct_valid) = &d1_cts[&3];
    txs_a.push(sign_passkey_tx(
        signers[0].acct,
        &signers[0].cid,
        signers[0].nonce,
        SystemPrimitivePayload::RespondReshareComplaint {
            rotation_id,
            key_slot: ThresholdKeySlot::Root,
            target_epoch: 2,
            receiver_id: 3,
            kem_seed_m: ByteArray::new(*m_valid),
            ciphertext_bytes: ByteBuf::from(ct_valid.clone()),
        },
        Some(&signers[0].passkey_sk),
        None,
    ));
    signers[0].nonce += 1;
    let ba = chain.produce_and_finalize_block(proposer, txs_a).unwrap();
    verify_finalized_block(&ba, None, &chain.fast_consensus.pk).unwrap();
    blocks.push(ba.clone());
    assert_eq!(
        chain.accounts[&signers[3].acct].signer_bond(),
        200 * MICRO_RTA
    );
    assert!(chain.l2_signers[&signers[3].acct].active);
    assert!(
        chain.accounts[&signers[3].acct].signer_bond() > 0,
        "28d L2 signer bond stays locked"
    );
    assert!(chain.committee_epochs[&ThresholdKeySlot::Root]
        .pending_reshare
        .is_none());
    assert_supply_conserved(&chain);

    // B. Bad ciphertext dealer fraud: dealer 2 proves valid ReshareDealAir, but encrypts a
    //    corrupted sub-share to receiver 3 (s5)! Receiver decrypts & fails commitment check,
    //    files complaint; on-chain FIPS 203 Encaps_internal replay detects wrong Poseidon2
    //    opening -> slashes dealer 2 (s2) by 25% (50 RTA) and aborts round!
    let target_b_eks = vec![
        (1u32, signers[0].kem_ek.clone()),
        (2, signers[2].kem_ek.clone()),
        (3, signers[4].kem_ek.clone()),
    ];
    let t_b: BTreeMap<NodeId, AccountId> = [
        (1, signers[0].acct),
        (2, signers[2].acct),
        (3, signers[4].acct),
    ]
    .into();
    let rotation_id = chain.committee_epochs[&ThresholdKeySlot::Root]
        .simulation_rotation_id(&chain.chain_id, 2, &t_b, 2)
        .unwrap();
    let (b_d1_sub, b_d1_dig, b_d1_proof, _) = build_real_dealing(
        rotation_id,
        ThresholdKeySlot::Root,
        1,
        &reps_root[&1].s1_share,
        &root_salts[&1],
        &root_comms[&1],
        2,
        &target_b_eks,
        None,
        0x33,
        &mut rng,
    );
    let (b_d2_sub, b_d2_dig, b_d2_proof, b_d2_cts) = build_real_dealing(
        rotation_id,
        ThresholdKeySlot::Root,
        2,
        &reps_root[&2].s1_share,
        &root_salts[&2],
        &root_comms[&2],
        2,
        &target_b_eks,
        Some(3), // corrupt encrypted sub-share for receiver 3!
        0x44,
        &mut rng,
    );
    // Verify receiver 3 genuinely detects the corruption upon ML-KEM-768 decryption.
    assert!(decrypt_and_verify_subshare(
        &rotation_id,
        ThresholdKeySlot::Root.tag_byte(),
        ShareProfile::MlDsa65,
        2,
        2,
        3,
        &b_d2_sub[&3],
        &b_d2_dig[&3],
        &signers[4].kem_dk,
        &b_d2_cts[&3].1,
    )
    .unwrap_err()
    .contains("SUBSHARE_COMMITMENT_MISMATCH"));

    let mut txs_b = vec![sign_passkey_tx(
        signers[0].acct,
        &signers[0].cid,
        signers[0].nonce,
        SystemPrimitivePayload::ProposeCommitteeRotation {
            consent: None,
            key_slot: ThresholdKeySlot::Root,
            target_members: t_b,
            new_threshold: 2,
        },
        Some(&signers[0].passkey_sk),
        None,
    )];
    signers[0].nonce += 1;
    for (idx, d_id, sub, dig, prf) in [
        (0usize, 1u32, b_d1_sub, b_d1_dig, b_d1_proof),
        (1usize, 2u32, b_d2_sub, b_d2_dig, b_d2_proof),
    ] {
        let s = &mut signers[idx];
        txs_b.push(sign_passkey_tx(
            s.acct,
            &s.cid,
            s.nonce,
            SystemPrimitivePayload::SubmitReshareDealing {
                rotation_id,
                key_slot: ThresholdKeySlot::Root,
                target_epoch: 2,
                dealer_id: d_id,
                subshare_commitments: sub,
                ciphertext_digests: dig,
                deal_proof: ByteBuf::from(prf),
            },
            Some(&s.passkey_sk),
            None,
        ));
        s.nonce += 1;
    }
    txs_b.push(sign_passkey_tx(
        signers[4].acct,
        &signers[4].cid,
        signers[4].nonce,
        SystemPrimitivePayload::FileReshareComplaint {
            rotation_id,
            key_slot: ThresholdKeySlot::Root,
            target_epoch: 2,
            dealer_id: 2,
            receiver_id: 3,
        },
        Some(&signers[4].passkey_sk),
        None,
    ));
    signers[4].nonce += 1;
    let (bad_m, bad_ct) = &b_d2_cts[&3];
    txs_b.push(sign_passkey_tx(
        signers[1].acct,
        &signers[1].cid,
        signers[1].nonce,
        SystemPrimitivePayload::RespondReshareComplaint {
            rotation_id,
            key_slot: ThresholdKeySlot::Root,
            target_epoch: 2,
            receiver_id: 3,
            kem_seed_m: ByteArray::new(*bad_m),
            ciphertext_bytes: ByteBuf::from(bad_ct.clone()),
        },
        Some(&signers[1].passkey_sk),
        None,
    ));
    signers[1].nonce += 1;
    let bb = chain.produce_and_finalize_block(proposer, txs_b).unwrap();
    verify_finalized_block(&bb, Some(&ba), &chain.fast_consensus.pk).unwrap();
    blocks.push(bb.clone());
    assert_eq!(
        chain.accounts[&signers[1].acct].signer_bond(),
        150 * MICRO_RTA
    );
    assert!(!chain.l2_signers[&signers[1].acct].active);
    // Slashed signer cannot self-reactivate via RegisterL2Signer.
    let rej_tx = sign_passkey_tx(
        signers[1].acct,
        &signers[1].cid,
        signers[1].nonce,
        SystemPrimitivePayload::RegisterL2Signer {
            auth_pk: ByteArray::new(signers[1].auth_pk),
            kem_ek: ByteBuf::from(signers[1].kem_ek.clone()),
            endpoint_hint: "10.1.0.4:9200".into(),
            liveness_sig: None,
        },
        Some(&signers[1].passkey_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(proposer, vec![rej_tx])
        .unwrap_err()
        .contains("L2_SIGNER_JAILED_AFTER_SLASH"));

    assert_supply_conserved(&chain);

    // B2. Multi-round convergence (<= f + 1 rounds): with malicious s4 and s2 ejected, honest
    //     old dealers {1 (s1), 3 (s3)} restart Root rotation onto honest {s3, s5, s7} (2-of-3),
    //     complete Phases 1-4 with real Plonky3 proofs + ML-KEM-768 + fips204 self-test!
    let conv_target_indices = [(1u32, 2usize), (2, 4), (3, 6)];
    let conv_target_members: BTreeMap<NodeId, AccountId> = conv_target_indices
        .iter()
        .map(|&(id, si)| (id, signers[si].acct))
        .collect();
    let conv_eks: Vec<(NodeId, Vec<u8>)> = conv_target_indices
        .iter()
        .map(|&(id, si)| (id, signers[si].kem_ek.clone()))
        .collect();
    let rotation_id = chain.committee_epochs[&ThresholdKeySlot::Root]
        .simulation_rotation_id(&chain.chain_id, 3, &conv_target_members, 2)
        .unwrap();
    let mut conv_cts: BTreeMap<(NodeId, NodeId), Vec<u8>> = BTreeMap::new();
    let mut txs_conv1 = vec![sign_passkey_tx(
        signers[0].acct,
        &signers[0].cid,
        signers[0].nonce,
        SystemPrimitivePayload::ProposeCommitteeRotation {
            consent: None,
            key_slot: ThresholdKeySlot::Root,
            target_members: conv_target_members.clone(),
            new_threshold: 2,
        },
        Some(&signers[0].passkey_sk),
        None,
    )];
    signers[0].nonce += 1;
    for (idx, d_id, tag) in [(0usize, 1u32, 0x61u8), (2usize, 3u32, 0x71u8)] {
        let (sub, dig, prf, cts) = build_real_dealing(
            rotation_id,
            ThresholdKeySlot::Root,
            d_id,
            &reps_root[&d_id].s1_share,
            &root_salts[&d_id],
            &root_comms[&d_id],
            2,
            &conv_eks,
            None,
            tag,
            &mut rng,
        );
        for (rid, (_, ct)) in cts {
            conv_cts.insert((d_id, rid), ct);
        }
        let s = &mut signers[idx];
        txs_conv1.push(sign_passkey_tx(
            s.acct,
            &s.cid,
            s.nonce,
            SystemPrimitivePayload::SubmitReshareDealing {
                rotation_id,
                key_slot: ThresholdKeySlot::Root,
                target_epoch: 2,
                dealer_id: d_id,
                subshare_commitments: sub,
                ciphertext_digests: dig,
                deal_proof: ByteBuf::from(prf),
            },
            Some(&s.passkey_sk),
            None,
        ));
        s.nonce += 1;
    }
    let b_conv1 = chain.produce_and_finalize_block(proposer, txs_conv1).unwrap();
    verify_finalized_block(&b_conv1, Some(&bb), &chain.fast_consensus.pk).unwrap();
    blocks.push(b_conv1.clone());

    // C. Cryptographic COSE_Sign1 bundle equivocation slashes s1 by 50% (100 RTA).
    let sh = ThresholdSigShareBundle {
        node_id: 1,
        bundle_id: 999,
        masked_z_shares: vec![[Poly::ZERO; L]],
    };
    let b_ev1 = WireSigShareBundle::from_signed(
        &sh,
        &[1, 2, 3],
        b"tbs-one",
        &[],
        &[],
        &[],
        &signers[0].auth_sk,
    )
    .unwrap();
    let b_ev2 = WireSigShareBundle::from_signed(
        &sh,
        &[1, 2, 3],
        b"tbs-two",
        &[],
        &[],
        &[],
        &signers[0].auth_sk,
    )
    .unwrap();
    let ev_cbor = cbor2::to_canonical_vec(&SigningFraudEvidence::BundleEquivocation {
        node_id: 1,
        bundle_a: b_ev1,
        signer_set_a: vec![1, 2, 3],
        tbs_a: ByteBuf::from(b"tbs-one".to_vec()),
        bundle_b: b_ev2,
        signer_set_b: vec![1, 2, 3],
        tbs_b: ByteBuf::from(b"tbs-two".to_vec()),
    })
    .unwrap();
    let fraud_tx = sign_passkey_tx(
        signers[4].acct,
        &signers[4].cid,
        signers[4].nonce,
        SystemPrimitivePayload::SubmitSigningFraudProof {
            key_slot: ThresholdKeySlot::Root,
            bundle_id: 999,
            slot_idx: 0,
            culprit_account: signers[0].acct,
            evidence: ByteBuf::from(ev_cbor.clone()),
        },
        Some(&signers[4].passkey_sk),
        None,
    );
    signers[4].nonce += 1;
    let bc = chain.produce_and_finalize_block(proposer, vec![fraud_tx]).unwrap();
    verify_finalized_block(&bc, Some(&b_conv1), &chain.fast_consensus.pk).unwrap();
    blocks.push(bc.clone());
    assert_eq!(chain.accounts[&signers[0].acct].signer_bond(), 100 * MICRO_RTA);
    assert!(!chain.l2_signers[&signers[0].acct].active);
    assert_supply_conserved(&chain);

    // Duplicate fraud proof is rejected.
    let dup_fraud = sign_passkey_tx(
        signers[4].acct,
        &signers[4].cid,
        signers[4].nonce,
        SystemPrimitivePayload::SubmitSigningFraudProof {
            key_slot: ThresholdKeySlot::Root,
            bundle_id: 999,
            slot_idx: 0,
            culprit_account: signers[0].acct,
            evidence: ByteBuf::from(ev_cbor),
        },
        Some(&signers[4].passkey_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(proposer, vec![dup_fraud])
        .unwrap_err()
        .contains("DUPLICATE_FRAUD_PROOF"));

    // Replay blocks A, B, B2, C from pre-slashing snapshot and assert identical state roots.
    let (mut replayer, _) = boot_headless_test_chain();
    replayer.tkd_mpk = chain.tkd_mpk.clone();
    let snap_pre: ChainLedgerSnapshot = from_compact_slice(&snap_before_slashes).unwrap();
    replayer.restore_ledger_snapshot(snap_pre).unwrap();
    for blk in &blocks {
        replayer
            .replay_block(blk, &chain.fast_consensus.pk)
            .unwrap();
    }
    assert_eq!(replayer.aux_root(), chain.aux_root());
    assert_eq!(
        replayer.cumulative_slashed_urta,
        chain.cumulative_slashed_urta
    );
    assert_eq!(
        replayer.total_liquid_and_locked_supply_urta,
        chain.total_liquid_and_locked_supply_urta
    );

    // Finish Root convergence after ComplaintWindow closes -> epoch 2 promoted with real fips204!
    let conv_cw = match chain.committee_epochs[&ThresholdKeySlot::Root]
        .pending_reshare
        .as_ref()
        .unwrap()
        .phase
    {
        CommitteeEpochPhase::ComplaintWindow { deadline_height } => deadline_height,
        ref other => panic!("expected ComplaintWindow, got {other:?}"),
    };
    chain.clock = ChainClock::WallClock {
        genesis_unix_ms: unix_now_ms() - (conv_cw + 5) * SLOT_MS,
    };
    let adv_conv = sign_passkey_tx(
        signers[4].acct,
        &signers[4].cid,
        signers[4].nonce,
        SystemPrimitivePayload::AdvanceResharePhase {
            rotation_id,
            key_slot: ThresholdKeySlot::Root,
        },
        Some(&signers[4].passkey_sk),
        None,
    );
    signers[4].nonce += 1;
    let _ = chain.produce_and_finalize_block(proposer, vec![adv_conv]).unwrap();

    let conv_qual = chain.committee_epochs[&ThresholdKeySlot::Root]
        .pending_reshare
        .as_ref()
        .unwrap()
        .qualified_dealers
        .clone();
    let conv_dealings = chain.committee_epochs[&ThresholdKeySlot::Root]
        .pending_reshare
        .as_ref()
        .unwrap()
        .dealings
        .clone();
    let conv_lams = lagrange_coefficients(&conv_qual);
    let mut conv_new_s1 = BTreeMap::new();
    let mut conv_commit_txs = Vec::new();
    for &(rid, si) in &conv_target_indices {
        let mut q_comms = BTreeMap::new();
        let mut q_wits = BTreeMap::new();
        let mut acc = vec![0u64; rta_zk::MLDSA_COEFFS];
        for &did in &conv_qual {
            let d_com = *conv_dealings[&did].subshare_commitments[&rid];
            let ct_dig = *conv_dealings[&did].ciphertext_digests[&rid];
            let (u, slt) = decrypt_and_verify_subshare(
                &rotation_id,
                ThresholdKeySlot::Root.tag_byte(),
                ShareProfile::MlDsa65,
                2,
                did,
                rid,
                &d_com,
                &ct_dig,
                &signers[si].kem_dk,
                &conv_cts[&(did, rid)],
            )
            .unwrap();
            let lam = conv_lams[&did] as u64;
            for k in 0..rta_zk::MLDSA_COEFFS {
                acc[k] = ((acc[k] as u128 + (lam as u128) * (u[k] as u128)) % (Q as u128)) as u64;
            }
            q_comms.insert(did, d_com);
            q_wits.insert(did, (u, slt));
        }
        let nsalt = [0x90 + rid as u8; 32];
        let s1_poly = mldsa_share_from_u64(&acc).unwrap();
        let ncom = compute_mldsa_share_commitment(
            ThresholdKeySlot::Root,
            2,
            rid,
            &s1_poly,
            &nsalt,
        )
        .unwrap();
        conv_new_s1.insert(rid, s1_poly);
        let acc_prf = prove_reshare_accumulate(
            &ReshareAccStatement {
                rotation_id: *rotation_id,
                key_slot_tag: ThresholdKeySlot::Root.tag_byte(),
                profile: ShareProfile::MlDsa65,
                target_epoch: 2,
                receiver_id: rid,
                qualified_subshare_commitments: &q_comms,
                new_share_commitment: &ncom,
            },
            &ReshareAccWitness {
                qualified_subshares: &q_wits,
                new_share: &acc,
                new_salt: &nsalt,
            },
        )
        .unwrap();
        let s = &mut signers[si];
        conv_commit_txs.push(sign_passkey_tx(
            s.acct,
            &s.cid,
            s.nonce,
            SystemPrimitivePayload::CommitResharedEpoch {
                rotation_id,
                key_slot: ThresholdKeySlot::Root,
                target_epoch: 2,
                receiver_id: rid,
                new_share_commitment: ByteArray::new(ncom),
                acc_proof: ByteBuf::from(acc_prf),
            },
            Some(&s.passkey_sk),
            None,
        ));
        s.nonce += 1;
    }
    let _ = chain
        .produce_and_finalize_block(proposer, conv_commit_txs)
        .unwrap();
    let root_st_digest = *chain.committee_epochs[&ThresholdKeySlot::Root]
        .pending_reshare
        .as_ref()
        .unwrap()
        .test_message_digest;
    let mut prf2 = setup_pairwise_prf_network(3, &mut rng);
    let mut root_reps2 = BTreeMap::new();
    let mut root_sc2 = BTreeMap::new();
    for &(rid, _) in &conv_target_indices {
        let s1 = conv_new_s1[&rid];
        let s1_salt = [rid as u8; 32];
        let comm = crate::dkg::compute_replica_poseidon_commitment(
            tr_root.key_slot_tag,
            2,
            rid,
            &s1,
            &s1_salt,
        )
        .unwrap();
        root_sc2.insert(rid, comm);
        root_reps2.insert(
            rid,
            crate::dkg::ReplicaState {
                node_id: rid,
                s1_share: s1,
                s1_salt,
                prf_book: prf2.remove(&rid).unwrap(),
            },
        );
    }
    let mut tr_root2 = tr_root.clone();
    tr_root2.generation = 2;
    tr_root2.s1_poseidon_commitments = root_sc2;
    let mut st_stash = PqPreSignatureStash::new(3);
    let mut root_sig = None;
    for _ in 0..8 {
        st_stash.replenish_bundle(
            &tr_root2,
            &root_reps2,
            PRESIG_BUNDLE_SLOTS_V3,
            NonceSamplingMode::MpcUniformDealerSum { num_dealers: 2 },
            &mut rng,
        );
        let (pb, nonces) = st_stash.consume_bundle().unwrap();
        let qset = [2u32, 3u32];
        for slot in 0..pb.bundle_width {
            let shs: Vec<_> = qset
                .iter()
                .map(|&id| {
                    replica_create_single_slot_share(
                        &tr_root2,
                        &root_reps2[&id],
                        &pb,
                        &nonces[&id],
                        &qset,
                        slot,
                        &root_st_digest,
                        RESHARE_SELFTEST_SIG_CTX,
                    )
                    .unwrap()
                })
                .collect();
            if let Ok(Some(done)) = evaluate_single_slot_shares(
                &tr_root2,
                &pb,
                &qset,
                slot,
                &shs,
                None,
                None,
                None,
                &root_st_digest,
                RESHARE_SELFTEST_SIG_CTX,
            ) {
                root_sig = Some(done.signature);
                break;
            }
        }
        if root_sig.is_some() {
            break;
        }
    }
    let act_root = sign_passkey_tx(
        signers[4].acct,
        &signers[4].cid,
        signers[4].nonce,
        SystemPrimitivePayload::ActivateResharedEpoch {
            rotation_id,
            key_slot: ThresholdKeySlot::Root,
            target_epoch: 2,
            test_msg_sig: ByteBuf::from(root_sig.unwrap().to_vec()),
        },
        Some(&signers[4].passkey_sk),
        None,
    );
    signers[4].nonce += 1;
    let _ = chain
        .produce_and_finalize_block(proposer, vec![act_root])
        .unwrap();
    assert_eq!(chain.committee_epochs[&ThresholdKeySlot::Root].epoch, 2);

    // D. Unanswered complaint aborts without slashing or ejecting the dealer.
    let target_d_eks = vec![
        (1u32, signers[2].kem_ek.clone()),
        (2, signers[4].kem_ek.clone()),
        (3, signers[5].kem_ek.clone()),
    ];
    let t_d: BTreeMap<NodeId, AccountId> = [
        (1, signers[2].acct),
        (2, signers[4].acct),
        (3, signers[5].acct),
    ]
    .into();
    let rotation_id = chain.committee_epochs[&ThresholdKeySlot::Ica]
        .simulation_rotation_id(&chain.chain_id, 1, &t_d, 2)
        .unwrap();
    let (d_s2_sub, d_s2_dig, d_s2_prf, _) = build_real_dealing(
        rotation_id,
        ThresholdKeySlot::Ica,
        2,
        &reps_ica[&2].s1_share,
        &ica_salts[&2],
        &ica_comms[&2],
        2,
        &target_d_eks,
        Some(2),
        0x81,
        &mut rng,
    );
    let (d_s3_sub, d_s3_dig, d_s3_prf, _) = build_real_dealing(
        rotation_id,
        ThresholdKeySlot::Ica,
        3,
        &reps_ica[&3].s1_share,
        &ica_salts[&3],
        &ica_comms[&3],
        2,
        &target_d_eks,
        None,
        0x82,
        &mut rng,
    );
    let mut txs_d = vec![sign_passkey_tx(
        signers[2].acct,
        &signers[2].cid,
        signers[2].nonce,
        SystemPrimitivePayload::ProposeCommitteeRotation {
            consent: None,
            key_slot: ThresholdKeySlot::Ica,
            target_members: t_d,
            new_threshold: 2,
        },
        Some(&signers[2].passkey_sk),
        None,
    )];
    signers[2].nonce += 1;
    for (idx, d_id, sub, dig, prf) in [
        (2usize, 2u32, d_s2_sub, d_s2_dig, d_s2_prf),
        (5usize, 3u32, d_s3_sub, d_s3_dig, d_s3_prf),
    ] {
        let s = &mut signers[idx];
        txs_d.push(sign_passkey_tx(
            s.acct,
            &s.cid,
            s.nonce,
            SystemPrimitivePayload::SubmitReshareDealing {
                rotation_id,
                key_slot: ThresholdKeySlot::Ica,
                target_epoch: 2,
                dealer_id: d_id,
                subshare_commitments: sub,
                ciphertext_digests: dig,
                deal_proof: ByteBuf::from(prf),
            },
            Some(&s.passkey_sk),
            None,
        ));
        s.nonce += 1;
    }
    txs_d.push(sign_passkey_tx(
        signers[4].acct,
        &signers[4].cid,
        signers[4].nonce,
        SystemPrimitivePayload::FileReshareComplaint {
            rotation_id,
            key_slot: ThresholdKeySlot::Ica,
            target_epoch: 2,
            dealer_id: 2,
            receiver_id: 2,
        },
        Some(&signers[4].passkey_sk),
        None,
    ));
    signers[4].nonce += 1;
    let bd1 = chain.produce_and_finalize_block(proposer, txs_d).unwrap();
    let resp_deadline = chain.committee_epochs[&ThresholdKeySlot::Ica]
        .pending_reshare
        .as_ref()
        .unwrap()
        .complaints[0]
        .response_deadline_height;
    assert!(matches!(
        chain.committee_epochs[&ThresholdKeySlot::Ica]
            .pending_reshare
            .as_ref()
            .unwrap()
            .phase,
        CommitteeEpochPhase::ComplaintWindow { .. }
    ));
    chain.clock = ChainClock::WallClock {
        genesis_unix_ms: unix_now_ms() - (resp_deadline + 5) * SLOT_MS,
    };
    let pre_timeout_snap = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
    let adv_timeout = sign_passkey_tx(
        signers[4].acct,
        &signers[4].cid,
        signers[4].nonce,
        SystemPrimitivePayload::AdvanceResharePhase {
            rotation_id,
            key_slot: ThresholdKeySlot::Ica,
        },
        Some(&signers[4].passkey_sk),
        None,
    );
    let bd2 = chain
        .produce_and_finalize_block(proposer, vec![adv_timeout])
        .unwrap();
    verify_finalized_block(&bd2, Some(&bd1), &chain.fast_consensus.pk).unwrap();
    assert_eq!(
        chain.accounts[&signers[2].acct].signer_bond(),
        200 * MICRO_RTA
    );
    assert!(chain.l2_signers[&signers[2].acct].active);
    assert!(chain.committee_epochs[&ThresholdKeySlot::Ica]
        .pending_reshare
        .is_none());
    assert_supply_conserved(&chain);
    assert_reward_pools_solvent(&chain);

    let (mut replayer_t, _) = boot_headless_test_chain();
    replayer_t.tkd_mpk = chain.tkd_mpk.clone();
    let snap_t: ChainLedgerSnapshot = from_compact_slice(&pre_timeout_snap).unwrap();
    replayer_t.restore_ledger_snapshot(snap_t).unwrap();
    replayer_t
        .replay_block(&bd2, &chain.fast_consensus.pk)
        .unwrap();
    assert_eq!(replayer_t.aux_root(), chain.aux_root());
}
