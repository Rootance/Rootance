use super::*;

#[test]
fn test_vetkd_dual_modulus_plonky3_resharing_and_sign_dispute_air() {
    use crate::clock::{unix_now_ms, ChainClock, SLOT_MS};
    use crate::committee::{
        compute_mldsa_share_commitment, mldsa_share_to_u64, verify_sign_dispute_proof,
        CommitteeEpochPhase, CommitteeEpochState, ThresholdKeySlot, VetKdSelfTestAttestation,
    };
    use crate::pq_vetkd::{
        aggregate_encrypted_vetkd_shares, client_decrypt_with_vetkd_share,
        generate_transport_keypair, pq_vetkd_encrypt, run_pq_vetkd_dkg_with_ids,
    };
    use crate::ring::{compute_c_tilde, compute_mu, mod_q, sample_in_ball, Poly, L};
    use crate::shamir::{inv_mod_q, lagrange_coefficients, setup_pairwise_prf_network};
    use crate::signer::ThresholdSignError;
    use rta_zk::{
        compute_nonce_commitment, ml_kem_768_keygen_from_seed, prove_sign_dispute,
        SignDisputeStatement, SignDisputeWitness,
    };
    use serde_bytes::{ByteArray, ByteBuf};

    let mut rng = ChaCha20Rng::seed_from_u64(0x7E7D_2026);
    let (mut chain, _) = boot_headless_test_chain();
    let proposer = AccountId::GATEWAY_PROPOSER;

    // ---------------------------------------------------------------------
    // PART 1: Full PQ-vetKD (52-bit Q_C) On-Chain Plonky3 Resharing (2-of-4 -> 3-of-4)
    // ---------------------------------------------------------------------
    let mut signers = Vec::new();
    for idx in 1..=5u8 {
        let cid = format!("vk-{idx}");
        let (acct, psk) = open_test_staker(&mut chain, &mut rng, &cid, 200 * MICRO_QTN);
        chain.faucet_credit_devnet(acct, None, 0, 0, 500).unwrap();
        let (apk, ask) = keygen_ml_dsa_65(&mut rng);
        let (ek, dk) = ml_kem_768_keygen_from_seed([0xB0 + idx; 32], [0xC0 + idx; 32]);
        signers.push((
            acct,
            cid,
            psk,
            apk.into_bytes(),
            ask.into_bytes(),
            ek.to_vec(),
            dk.to_vec(),
            1u64,
        ));
    }
    let mut reg_txs = Vec::new();
    for (i, s) in signers.iter_mut().enumerate() {
        reg_txs.push(sign_passkey_tx(
            s.0,
            &s.1,
            s.7,
            SystemPrimitivePayload::RegisterL2Signer {
                auth_pk: ByteArray::new(s.3),
                kem_ek: ByteBuf::from(s.5.clone()),
                endpoint_hint: format!("10.2.0.{}:9300", i + 1),
            },
            Some(&s.2),
            None,
        ));
        s.7 += 1;
    }
    let _ = chain.produce_and_finalize_block(proposer, reg_txs).unwrap();

    // Boot epoch 1 (3-of-4) PQ-vetKD DKG and encrypt a secret BEFORE resharing!
    let prf1 = setup_pairwise_prf_network(4, &mut rng);
    let (mpk1, reps1) =
        run_pq_vetkd_dkg_with_ids(1, 3, &[1, 2, 3, 4], 4, &prf1, &mut rng).unwrap();
    let secret_msg = b"QNT-M2-VetKD-Post-Reshare-Continuity-Secret!";
    let scope = "qtn-m2-test-scope";
    let identity = "alice:vault";
    let ct_before_reshare = pq_vetkd_encrypt(&mpk1, scope, identity, secret_msg, &mut rng);
    let mpk_cbor = cbor2::to_canonical_vec(&mpk1).unwrap();

    let vk_comms1: BTreeMap<NodeId, ByteArray<32>> = (1..=4u32)
        .map(|id| {
            let c = reps1[&id]
                .public_anchor
                .anchor_commitment(1, id)
                .unwrap();
            (id, ByteArray::new(c))
        })
        .collect();
    chain
        .bootstrap_committee_epoch(CommitteeEpochState {
            transport_keys: BTreeMap::new(),
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 1,
            threshold: 3,
            public_key_bytes: ByteBuf::from(mpk_cbor.clone()),
            members: (1..=4u32).map(|id| (id, signers[id as usize - 1].0)).collect(),
            share_commitments: vk_comms1.clone(),
            pending_reshare: None,
            pair_versions: BTreeMap::new(),
            pairwise_seed_commitments: BTreeMap::new(),
            active_signing_disputes: BTreeMap::new(),
        })
        .unwrap();

    // Propose 2-of-4 -> 3-of-4 VetKd rotation onto {s1, s2, s4, s5} (including non-contiguous NodeId = 25 > 20!).
    let target_idx = [(1u32, 0usize), (2, 1), (4, 3), (25, 4)];
    let target_members: BTreeMap<NodeId, AccountId> = target_idx
        .iter()
        .map(|&(id, si)| (id, signers[si].0))
        .collect();
    let target_kem_eks: BTreeMap<NodeId, Vec<u8>> = target_idx
        .iter()
        .map(|&(id, si)| (id, signers[si].5.clone()))
        .collect();
    let prop = sign_passkey_tx(
        signers[0].0,
        &signers[0].1,
        signers[0].7,
        SystemPrimitivePayload::ProposeCommitteeRotation {
            consent: None,
            key_slot: ThresholdKeySlot::VetKd,
            target_members: target_members.clone(),
            new_threshold: 3,
        },
        Some(&signers[0].2),
        None,
    );
    signers[0].7 += 1;
    let _ = chain
        .produce_and_finalize_block(proposer, vec![prop])
        .unwrap();
    let rotation_id = chain.committee_epochs[&ThresholdKeySlot::VetKd]
        .pending_reshare
        .as_ref()
        .unwrap()
        .rotation_id
        .unwrap();

    // Dealers 1, 2 & 3 deal fresh degree-2 Module-MP12 trapdoor polynomials from their REAL `reps1`
    // vaults (`V04`), encrypt 345.6 KB sub-shares via FIPS 203 ML-KEM-768, and verify on-chain!
    let mut vk_cts: BTreeMap<(NodeId, NodeId), Vec<u8>> = BTreeMap::new();
    let mut deal_txs = Vec::new();
    for (si, did) in [(0usize, 1u32), (1usize, 2u32), (2usize, 3u32)] {
        let dealt = crate::pq_vetkd::deal_mp12_reshare_subshares(
            &rotation_id,
            &reps1[&did],
            2,
            3,
            &target_kem_eks,
            &mut rng,
        )
        .unwrap();
        // Verify on-chain deterministic complaint replay accepts valid ciphertext and rejects tampered seed:
        let first_rid = target_idx[0].0;
        let first_ek = &target_kem_eks[&first_rid];
        assert!(crate::pq_vetkd::replay_mp12_subshare_complaint(
            &rotation_id,
            2,
            did,
            first_rid,
            &dealt.subshare_commitments[&first_rid],
            &dealt.ciphertext_digests[&first_rid],
            first_ek,
            &dealt.kem_seeds[&first_rid],
            &dealt.ciphertexts[&first_rid],
        )
        .unwrap());
        let mut bad_seed = dealt.kem_seeds[&first_rid];
        bad_seed[0] ^= 0xFF;
        assert!(!crate::pq_vetkd::replay_mp12_subshare_complaint(
            &rotation_id,
            2,
            did,
            first_rid,
            &dealt.subshare_commitments[&first_rid],
            &dealt.ciphertext_digests[&first_rid],
            first_ek,
            &bad_seed,
            &dealt.ciphertexts[&first_rid],
        )
        .unwrap());

        for (&rid, ct) in &dealt.ciphertexts {
            vk_cts.insert((did, rid), ct.clone());
        }
        let s = &mut signers[si];
        deal_txs.push(sign_passkey_tx(
            s.0,
            &s.1,
            s.7,
            SystemPrimitivePayload::SubmitReshareDealing {
                rotation_id,
                key_slot: ThresholdKeySlot::VetKd,
                target_epoch: 2,
                dealer_id: did,
                subshare_commitments: dealt.subshare_commitments.clone(),
                ciphertext_digests: dealt.ciphertext_digests.clone(),
                deal_proof: ByteBuf::from(dealt.deal_proof_bytes.clone()),
            },
            Some(&s.2),
            None,
        ));
        s.7 += 1;
    }
    let _ = chain.produce_and_finalize_block(proposer, deal_txs).unwrap();

    let cw_dl = match chain.committee_epochs[&ThresholdKeySlot::VetKd]
        .pending_reshare
        .as_ref()
        .unwrap()
        .phase
    {
        CommitteeEpochPhase::ComplaintWindow { deadline_height } => deadline_height,
        ref other => panic!("expected ComplaintWindow, got {other:?}"),
    };
    chain.clock = ChainClock::WallClock {
        genesis_unix_ms: unix_now_ms() - (cw_dl + 5) * SLOT_MS,
    };
    let adv = sign_passkey_tx(
        signers[0].0,
        &signers[0].1,
        signers[0].7,
        SystemPrimitivePayload::AdvanceResharePhase {
            rotation_id,
            key_slot: ThresholdKeySlot::VetKd,
        },
        Some(&signers[0].2),
        None,
    );
    signers[0].7 += 1;
    let _ = chain.produce_and_finalize_block(proposer, vec![adv]).unwrap();

    // Phase 3: all 4 new members decrypt via ML-KEM-768, accumulate Lagrange sum mod Q_MP12
    // into their REAL new Module-MP12 vaults, round-trip through format-v23 vault bytes, prove
    // `112 x 4,096` `VetKdExtractShareAir` accumulation proofs, and commit `C_j^(2)`!
    let q_dealers = chain.committee_epochs[&ThresholdKeySlot::VetKd]
        .pending_reshare
        .as_ref()
        .unwrap()
        .qualified_dealers
        .clone();
    let d_snap = chain.committee_epochs[&ThresholdKeySlot::VetKd]
        .pending_reshare
        .as_ref()
        .unwrap()
        .dealings
        .clone();
    let lams_mp12 = crate::pq_vetkd::lagrange_mp12_at_zero(&q_dealers).unwrap();

    let mut accumulated_r_shares = BTreeMap::new();
    let mut per_recv_yr: BTreeMap<NodeId, BTreeMap<NodeId, Vec<u8>>> = BTreeMap::new();
    let mut per_recv_trap_com: BTreeMap<NodeId, BTreeMap<NodeId, [u8; 32]>> = BTreeMap::new();

    for &(rid, r_si) in &target_idx {
        let mut acc_r = Box::new([[[0u32; 256]; 30]; 12]);
        let mut q_yrs = BTreeMap::new();
        let mut q_traps = BTreeMap::new();
        for &did in &q_dealers {
            let d_com = *d_snap[&did].subshare_commitments[&rid];
            let ct_dig = *d_snap[&did].ciphertext_digests[&rid];
            let (r_sub, yr_sub, trap_com) = crate::pq_vetkd::decrypt_mp12_reshare_subshare(
                &rotation_id,
                2,
                did,
                rid,
                &mpk1.rho_a,
                &d_com,
                &ct_dig,
                &signers[r_si].6,
                &vk_cts[&(did, rid)],
            )
            .unwrap();
            let lam = lams_mp12[&did];
            for l in 0..12 {
                for n in 0..30 {
                    for m in 0..256 {
                        acc_r[l][n][m] = rta_zk::add_mp12(
                            acc_r[l][n][m],
                            rta_zk::mul_mp12(lam, r_sub[l][n][m]),
                        );
                    }
                }
            }
            q_yrs.insert(did, yr_sub);
            q_traps.insert(did, trap_com);
        }
        accumulated_r_shares.insert(rid, acc_r);
        per_recv_yr.insert(rid, q_yrs);
        per_recv_trap_com.insert(rid, q_traps);
    }

    let target_ids_vec: Vec<NodeId> = target_idx.iter().map(|&(id, _)| id).collect();
    let prf2 = crate::shamir::setup_pairwise_prf_network_for_ids(&target_ids_vec, &mut rng);
    let (mpk2, mut vk_reps2) =
        crate::pq_vetkd::finalize_mp12_reshared_epoch_from_accumulated_trapdoors(
            &mpk1,
            q_dealers.len(),
            2,
            3,
            accumulated_r_shares,
            4,
            &prf2,
            &mut rng,
        )
        .unwrap();
    assert_eq!(mpk1.rho_a, mpk2.rho_a);
    assert_eq!(mpk1.b_packed, mpk2.b_packed);
    assert_eq!(mpk1.mpk_digest, mpk2.mpk_digest);
    assert_eq!(mpk2.threshold, 3);
    assert_eq!(mpk2.num_parties, 4);

    let target_auth_pks: BTreeMap<NodeId, [u8; crate::ring::PK_BYTES]> = target_idx
        .iter()
        .map(|&(id, si)| (id, signers[si].3))
        .collect();
    let mut prepared_coms = BTreeMap::new();
    for &(rid, _) in &target_idx {
        let new_rep = vk_reps2.get_mut(&rid).unwrap();
        let com = crate::pq_vetkd::prepare_mp12_reshare_selftest_slot(
            &rotation_id,
            new_rep,
            &mut rng,
        )
        .unwrap();
        prepared_coms.insert(rid, com);
    }

    let mut acc_txs = Vec::new();
    for &(rid, r_si) in &target_idx {
        let new_rep = vk_reps2.get_mut(&rid).unwrap();
        let expected_com = prepared_coms[&rid];
        let mut attestations = BTreeMap::new();
        for &(att_id, att_si) in &target_idx[..3] {
            attestations.insert(
                att_id,
                crate::pq_vetkd::sign_mp12_reshare_anchor_attestation(
                    &rotation_id,
                    2,
                    &mpk1.mpk_digest,
                    rid,
                    &expected_com,
                    &signers[att_si].4,
                )
                .unwrap(),
            );
        }
        let (ncom, acc_prf) = crate::pq_vetkd::prove_mp12_reshare_accumulate(
            &rotation_id,
            new_rep,
            per_recv_yr.remove(&rid).unwrap(),
            per_recv_trap_com.remove(&rid).unwrap(),
            attestations.clone(),
            &mut rng,
        )
        .unwrap();
        assert_eq!(ncom, expected_com);
        if rid == target_idx[0].0 {
            let qualified = q_dealers.iter()
                .map(|&id| (id, *d_snap[&id].subshare_commitments[&rid]))
                .collect();
            let mut other = mpk1.clone();
            other.mpk_digest[0] ^= 1;
            assert_eq!(
                crate::pq_vetkd::verify_mp12_reshare_accumulate(
                    &other,
                    &rotation_id,
                    2,
                    3,
                    &target_auth_pks,
                    rid,
                    &qualified,
                    &ncom,
                    &acc_prf,
                ).unwrap_err(),
                "MP12_ACC_COMMITTEE_MPK_MISMATCH"
            );
            // P0 #2 regression: under-threshold roster anchor attestations must be rejected
            // so a unilateral receiver cannot commit a `ker(A_0)`-shifted `Z_R`.
            let mut under_att: crate::pq_vetkd::VetKdMp12ReshareAccProofV3 =
                cbor2::from_slice(&acc_prf).unwrap();
            under_att.roster_anchor_attestations.pop_last();
            let under_bytes = cbor2::to_canonical_vec(&under_att).unwrap();
            assert_eq!(
                crate::pq_vetkd::verify_mp12_reshare_accumulate(
                    &mpk1,
                    &rotation_id,
                    2,
                    3,
                    &target_auth_pks,
                    rid,
                    &qualified,
                    &ncom,
                    &under_bytes,
                ).unwrap_err(),
                "MP12_ACC_INSUFFICIENT_ANCHOR_ATTESTATIONS"
            );
            // P0 #1 regression: mutating `zr_packed` without re-proving MUST fail Fiat-Shamir
            // even after recomputing `new_share_commitment` and re-signing attestations.
            let mut forged: crate::pq_vetkd::VetKdMp12ReshareAccProofV3 =
                cbor2::from_slice(&acc_prf).unwrap();
            forged.new_public_anchor.zr_packed[0] ^= 1;
            let forged_com = forged.new_public_anchor.anchor_commitment(2, rid).unwrap();
            forged.roster_anchor_attestations.clear();
            for &(att_id, att_si) in &target_idx[..3] {
                forged.roster_anchor_attestations.insert(
                    att_id,
                    crate::pq_vetkd::sign_mp12_reshare_anchor_attestation(
                        &rotation_id,
                        2,
                        &mpk1.mpk_digest,
                        rid,
                        &forged_com,
                        &signers[att_si].4,
                    )
                    .unwrap(),
                );
            }
            let forged_bytes = cbor2::to_canonical_vec(&forged).unwrap();
            assert!(
                crate::pq_vetkd::verify_mp12_reshare_accumulate(
                    &mpk1,
                    &rotation_id,
                    2,
                    3,
                    &target_auth_pks,
                    rid,
                    &qualified,
                    &forged_com,
                    &forged_bytes,
                ).is_err()
            );
        }
        // Round-trip through v23 vault binary format and verify every secret opening (`V14`/`Z07`):
        let vault_bytes = crate::committee::vetkd_share_to_vault_bytes(new_rep);
        let verified_com =
            crate::committee::compute_vetkd_vault_bytes_share_commitment(2, rid, &vault_bytes)
                .unwrap();
        assert_eq!(verified_com, ncom);
        let reloaded = crate::committee::vetkd_share_from_vault_bytes(
            rid,
            2,
            &mpk2,
            &vault_bytes,
            prf2[&rid].clone(),
        )
        .unwrap();
        *new_rep = reloaded;

        let s = &mut signers[r_si];
        acc_txs.push(sign_passkey_tx(
            s.0,
            &s.1,
            s.7,
            SystemPrimitivePayload::CommitResharedEpoch {
                rotation_id,
                key_slot: ThresholdKeySlot::VetKd,
                target_epoch: 2,
                receiver_id: rid,
                new_share_commitment: ByteArray::new(ncom),
                acc_proof: ByteBuf::from(acc_prf),
            },
            Some(&s.2),
            None,
        ));
        s.7 += 1;
    }
    let _ = chain.produce_and_finalize_block(proposer, acc_txs).unwrap();

    // Phase 4: Verify new 3-of-4 committee (with NodeId = 25 > 20!) decrypts the PRE-RESHARING
    // ciphertext using unconsumed physical slot 0 from their REAL accumulated vaults!
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let new_quorum = [1u32, 4u32, 25u32];
    let (delta_z_packed, _) = crate::pq_vetkd::run_quorum_distributed_sample_g(
        &vk_reps2,
        &new_quorum,
        1,
        0,
        scope,
        identity,
        &mut rng,
    )
    .unwrap();
    let enc_shares: Vec<_> = new_quorum
        .iter()
        .map(|&id| {
            let sh = crate::pq_vetkd::replica_prove_standalone_vetkd_share_with_delta(
                &vk_reps2[&id],
                &new_quorum,
                1,
                0,
                scope,
                identity,
                Some(&ct_before_reshare),
                &tpk,
                &delta_z_packed,
                &mut rng,
            )
            .unwrap();
            let exp_com = *chain.committee_epochs[&ThresholdKeySlot::VetKd]
                .pending_reshare
                .as_ref()
                .unwrap()
                .new_share_commitments[&id];
            crate::pq_vetkd::verify_replica_vetkd_share_proof_with_delta(
                &mpk2,
                2,
                &exp_com,
                &new_quorum,
                1,
                0,
                scope,
                identity,
                &tpk,
                &delta_z_packed,
                &sh,
            )
            .unwrap();
            sh
        })
        .collect();
    let agg = aggregate_encrypted_vetkd_shares(&enc_shares, 3).unwrap();
    let recovered = client_decrypt_with_vetkd_share(&mpk2, &tsk, &ct_before_reshare, &agg)
        .expect("new reshared 3-of-4 PQ-vetKD committee must decrypt epoch-1 ciphertext");
    assert_eq!(recovered, secret_msg);

    // Activate epoch 2 via VetKdSelfTestAttestation (reject under-threshold < 3, accept 3 valid).
    let vk_digest = *chain.committee_epochs[&ThresholdKeySlot::VetKd]
        .pending_reshare
        .as_ref()
        .unwrap()
        .test_message_digest;
    let mut cosigs = BTreeMap::new();
    for &(rid, r_si) in &[(1u32, 0usize), (4u32, 3usize)] {
        cosigs.insert(
            rid,
            VetKdSelfTestAttestation::sign_member(2, &vk_digest, &mpk_cbor, &signers[r_si].4)
                .unwrap(),
        );
    }
    let short_att = cbor2::to_canonical_vec(&VetKdSelfTestAttestation {
        cosignatures: cosigs.clone(),
    })
    .unwrap();
    let bad_act = sign_passkey_tx(
        signers[0].0,
        &signers[0].1,
        signers[0].7,
        SystemPrimitivePayload::ActivateResharedEpoch {
            rotation_id,
            key_slot: ThresholdKeySlot::VetKd,
            target_epoch: 2,
            test_msg_sig: ByteBuf::from(short_att),
        },
        Some(&signers[0].2),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(proposer, vec![bad_act])
        .unwrap_err()
        .contains("SELFTEST_SIG_REJECTED"));

    cosigs.insert(
        25,
        VetKdSelfTestAttestation::sign_member(2, &vk_digest, &mpk_cbor, &signers[4].4).unwrap(),
    );
    let ok_att = cbor2::to_canonical_vec(&VetKdSelfTestAttestation {
        cosignatures: cosigs,
    })
    .unwrap();
    let ok_act = sign_passkey_tx(
        signers[0].0,
        &signers[0].1,
        signers[0].7,
        SystemPrimitivePayload::ActivateResharedEpoch {
            rotation_id,
            key_slot: ThresholdKeySlot::VetKd,
            target_epoch: 2,
            test_msg_sig: ByteBuf::from(ok_att),
        },
        Some(&signers[0].2),
        None,
    );
    let _ = chain.produce_and_finalize_block(proposer, vec![ok_act]).unwrap();
    assert_eq!(chain.committee_epochs[&ThresholdKeySlot::VetKd].epoch, 2);

    // ---------------------------------------------------------------------
    // PART 2: On-Demand `SignDisputeAir` Closes Share-Tampering Attribution!
    // ---------------------------------------------------------------------
    let (tr, reps) = run_distributed_keygen("sign-dispute-test", 2, 3, &mut rng);
    let mut stash = PqPreSignatureStash::new(3);
    stash.replenish_bundle(
        &tr,
        &reps,
        4,
        NonceSamplingMode::MpcUniformDealerSum { num_dealers: 2 },
        &mut rng,
    );
    let (pub_b, nonces) = stash.consume_bundle().unwrap();
    let qset = [1u32, 2u32];
    let msg = b"tbs-cert-under-share-tamper";
    let mut shares: Vec<_> = qset
        .iter()
        .map(|&id| {
            replica_create_single_slot_share(&tr, &reps[&id], &pub_b, &nonces[&id], &qset, 0, msg, b"").unwrap()
        })
        .collect();

    // Replica 2 injects a response perturbation `delta` on slot 0.
    let mut delta = [Poly::ZERO; L];
    delta[0].0[0] = 777;
    shares[1].masked_z[0] = shares[1].masked_z[0].add(&delta[0]);

    // 1. Deterministic carry envelope detector immediately catches tampering!
    let err = evaluate_single_slot_shares(&tr, &pub_b, &qset, 0, &shares, None, None, None, msg, b"")
        .unwrap_err();
    assert!(
        matches!(err, ThresholdSignError::MaliciousShareDetected { disputed_slot: 0, .. }),
        "expected MaliciousShareDetected, got {err:?}"
    );

    // 2. Compute public challenge `c` for slot 0 and Lagrange weights.
    let mu = compute_mu(&tr.tr, msg, b"");
    let c_tilde = compute_c_tilde(&mu, &pub_b.slots_w1_encoded[0]);
    let c_poly = sample_in_ball(&c_tilde);
    let c_u64: [u64; 256] =
        core::array::from_fn(|k| mod_q(c_poly.0[k] as i64) as u64);
    let lams = lagrange_coefficients(&qset);

    // 3. Honest replica 1 opens its pairwise slot mask and produces a VALID SignDisputeAir proof!
    let mask_z1 = reps[&1].open_disputed_slot_mask(&qset, pub_b.bundle_id, 0);
    let inv_lam1 = inv_mod_q(lams[&1]);
    let v_pub_1: [Poly; L] = core::array::from_fn(|l| {
        shares[0].masked_z[l]
            .sub(&mask_z1[l])
            .scale(inv_lam1)
    });
    let s1_salt = [0x11u8; 32];
    let y1_salt = [0x22u8; 32];
    let q1_salt = [0x33u8; 32];
    let s1_comm =
        compute_mldsa_share_commitment(ThresholdKeySlot::Ica, 1, 1, &reps[&1].s1_share, &s1_salt)
            .unwrap();
    let y1_u64 = mldsa_share_to_u64(&nonces[&1].y_shares[0]);
    let y1_comm = compute_nonce_commitment(
        ThresholdKeySlot::Ica.tag_byte(),
        pub_b.bundle_id,
        1,
        0,
        &y1_u64,
        &y1_salt,
    )
    .unwrap();
    let s1_u64 = mldsa_share_to_u64(&reps[&1].s1_share);
    let v1_u64 = mldsa_share_to_u64(&v_pub_1);
    let proof1 = prove_sign_dispute(
        &SignDisputeStatement {
            key_slot_tag: ThresholdKeySlot::Ica.tag_byte(),
            epoch: 1,
            bundle_id: pub_b.bundle_id,
            node_id: 1,
            slot_idx: 0,
            c_prime: &c_u64,
            v_pub: &v1_u64,
            share_commitment: &s1_comm,
            nonce_commitment: &y1_comm,
        },
        &SignDisputeWitness {
            share_coeffs: &s1_u64,
            share_salt: &s1_salt,
            nonce_coeffs: &y1_u64,
            nonce_salt: &y1_salt,
            quot_salt: &q1_salt,
        },
    )
    .unwrap();
    verify_sign_dispute_proof(
        ThresholdKeySlot::Ica,
        1,
        pub_b.bundle_id,
        1,
        0,
        &c_poly,
        &v_pub_1,
        &s1_comm,
        &y1_comm,
        &proof1,
    )
    .expect("honest replica 1 must clear itself via SignDisputeAir");

    // 4. Cheating replica 2 CANNOT produce a SignDisputeAir proof for its tampered share!
    let mask_z2 = reps[&2].open_disputed_slot_mask(&qset, pub_b.bundle_id, 0);
    let inv_lam2 = inv_mod_q(lams[&2]);
    let v_pub_2: [Poly; L] = core::array::from_fn(|l| {
        shares[1].masked_z[l]
            .sub(&mask_z2[l])
            .scale(inv_lam2)
    });
    let s2_salt = [0x44u8; 32];
    let y2_salt = [0x55u8; 32];
    let q2_salt = [0x66u8; 32];
    let s2_comm =
        compute_mldsa_share_commitment(ThresholdKeySlot::Ica, 1, 2, &reps[&2].s1_share, &s2_salt)
            .unwrap();
    let y2_u64 = mldsa_share_to_u64(&nonces[&2].y_shares[0]);
    let y2_comm = compute_nonce_commitment(
        ThresholdKeySlot::Ica.tag_byte(),
        pub_b.bundle_id,
        2,
        0,
        &y2_u64,
        &y2_salt,
    )
    .unwrap();
    let s2_u64 = mldsa_share_to_u64(&reps[&2].s1_share);
    let v2_u64 = mldsa_share_to_u64(&v_pub_2);
    assert!(
        prove_sign_dispute(
            &SignDisputeStatement {
                key_slot_tag: ThresholdKeySlot::Ica.tag_byte(),
                epoch: 1,
                bundle_id: pub_b.bundle_id,
                node_id: 2,
                slot_idx: 0,
                c_prime: &c_u64,
                v_pub: &v2_u64,
                share_commitment: &s2_comm,
                nonce_commitment: &y2_comm,
            },
            &SignDisputeWitness {
                share_coeffs: &s2_u64,
                share_salt: &s2_salt,
                nonce_coeffs: &y2_u64,
                nonce_salt: &y2_salt,
                quot_salt: &q2_salt,
            },
        )
        .is_err(),
        "compensated-tampering culprit 2 must NOT be able to prove SignDisputeAir"
    );
}
