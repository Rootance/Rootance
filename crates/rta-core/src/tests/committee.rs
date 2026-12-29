use super::*;

#[test]
fn test_committee_epoch_lifecycle_reshare_selftest_and_replay() {
    use crate::chain_kernel::ChainLedgerSnapshot;
    use crate::clock::{unix_now_ms, ChainClock, SLOT_MS};
    use crate::committee::{
        compute_mldsa_share_commitment, mldsa_share_from_u64, mldsa_share_to_u64,
        CommitteeEpochPhase, CommitteeEpochState, ThresholdKeySlot, RESHARE_SELFTEST_SIG_CTX,
    };
    use crate::ring::{mod_q, Poly, L, Q};
    use crate::shamir::{lagrange_coefficients, setup_pairwise_prf_network, share_poly_vec};
    use crate::stable_codec::{from_compact_slice, to_canonical_compact_vec};
    use rta_zk::{
        compute_subshare_commitment, decrypt_and_verify_subshare,
        encrypt_subshare_deterministic, ml_kem_768_keygen_from_seed, prove_reshare_accumulate,
        prove_reshare_deal, ReshareAccStatement, ReshareAccWitness, ReshareDealStatement,
        ReshareDealWitness, ShareProfile,
    };
    use serde_bytes::{ByteArray, ByteBuf};

    let mut rng = ChaCha20Rng::seed_from_u64(0xC0AA_177E);
    let (mut chain, _) = boot_headless_test_chain();
    let proposer = AccountId::GATEWAY_PROPOSER;

    // Open 5 accounts with 150 RTA locked bond (>= 100 RTA L2 minimum) + 1 under-bonded account.
    struct TestL2Signer {
        acct: AccountId,
        cid: String,
        passkey_sk: ml_dsa_65::PrivateKey,
        auth_pk: [u8; 1952],
        kem_ek: Vec<u8>,
        kem_dk: Vec<u8>,
        nonce: u64,
    }
    let mut signers = Vec::new();
    for idx in 1..=5u8 {
        let cid = format!("s{idx}");
        let (acct, passkey_sk) = open_test_l2_staker(&mut chain, &mut rng, &cid, 150 * MICRO_RTA);
        chain.faucet_credit_devnet(acct, None, 0, 0, 500).unwrap();
        let (auth_pk, _auth_sk) = keygen_ml_dsa_65(&mut rng);
        let (ek, dk) = ml_kem_768_keygen_from_seed([idx; 32], [idx.wrapping_add(0x40); 32]);
        signers.push(TestL2Signer {
            acct,
            cid,
            passkey_sk,
            auth_pk: auth_pk.into_bytes(),
            kem_ek: ek.to_vec(),
            kem_dk: dk.to_vec(),
            nonce: 1,
        });
    }
    let (low_bond, low_sk) = open_test_l2_staker(&mut chain, &mut rng, "low", 50 * MICRO_RTA);
    chain.faucet_credit_devnet(low_bond, None, 0, 0, 500).unwrap();

    // Reject under-bonded L2 signer registration and malformed ML-KEM-768 EK (coeff >= 3329).
    let low_tx = sign_passkey_tx(
        low_bond,
        "low",
        1,
        SystemPrimitivePayload::RegisterL2Signer {
            auth_pk: ByteArray::new(signers[0].auth_pk),
            kem_ek: ByteBuf::from(signers[0].kem_ek.clone()),
            endpoint_hint: "10.0.0.1:9000".into(),
            liveness_sig: None,
        },
        Some(&low_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(proposer, vec![low_tx])
        .unwrap_err()
        .contains("L2_SIGNER_BOND_REQUIRED"));

    let mut bad_ek = signers[0].kem_ek.clone();
    bad_ek[1] |= 0xF0;
    bad_ek[2] = 0xFF;
    let bad_ek_tx = sign_passkey_tx(
        signers[0].acct,
        &signers[0].cid,
        1,
        SystemPrimitivePayload::RegisterL2Signer {
            auth_pk: ByteArray::new(signers[0].auth_pk),
            kem_ek: ByteBuf::from(bad_ek),
            endpoint_hint: "10.0.0.1:9000".into(),
            liveness_sig: None,
        },
        Some(&signers[0].passkey_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(proposer, vec![bad_ek_tx])
        .unwrap_err()
        .contains("INVALID_ML_KEM_768_EK"));

    // Register all 5 L2 signers in one block.
    let mut reg_txs = Vec::new();
    for (i, s) in signers.iter_mut().enumerate() {
        reg_txs.push(sign_passkey_tx(
            s.acct,
            &s.cid,
            s.nonce,
            SystemPrimitivePayload::RegisterL2Signer {
                auth_pk: ByteArray::new(s.auth_pk),
                kem_ek: ByteBuf::from(s.kem_ek.clone()),
                endpoint_hint: format!("10.0.0.{}:9100", i + 1),
                liveness_sig: None,
            },
            Some(&s.passkey_sk),
            None,
        ));
        s.nonce += 1;
    }
    let b_reg = chain.produce_and_finalize_block(proposer, reg_txs).unwrap();
    verify_finalized_block(&b_reg, None, &chain.fast_consensus.pk).unwrap();
    assert_eq!(chain.l2_signers.len(), 5);
    assert!(signers
        .iter()
        .all(|s| chain.accounts[&s.acct].signer_bond() == 150 * MICRO_RTA));

    // Bootstrap epoch 1 (2-of-3 on {s1, s2, s3}) backed by a real ML-DSA-65 threshold key and
    // real Goldilocks Poseidon2 commitments C_i^(1).
    let (tr1, reps1) = run_distributed_keygen("ica-epoch-1", 2, 3, &mut rng);
    let init_members: BTreeMap<NodeId, AccountId> = [
        (1, signers[0].acct),
        (2, signers[1].acct),
        (3, signers[2].acct),
    ]
    .into();
    let old_salts: BTreeMap<NodeId, [u8; 32]> =
        (1..=3u32).map(|id| (id, [0xA0 + id as u8; 32])).collect();
    let init_comms: BTreeMap<NodeId, ByteArray<32>> = (1..=3u32)
        .map(|id| {
            let c = compute_mldsa_share_commitment(
                ThresholdKeySlot::Ica,
                1,
                id,
                &reps1[&id].s1_share,
                &old_salts[&id],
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
            public_key_bytes: ByteBuf::from(tr1.pk_bytes.to_vec()),
            members: init_members,
            share_commitments: init_comms.clone(),
            pending_reshare: None,
            pair_versions: BTreeMap::new(),
            pairwise_seed_commitments: BTreeMap::new(),
            active_signing_disputes: BTreeMap::new(),
        })
        .unwrap();

    let pre_rot_snap = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
    let mut phase12_blocks = Vec::new();

    // Phase 1: propose 2-of-3 -> 3-of-4 rotation onto {s1, s2, s4, s5}.
    let target_signer_indices = [(1u32, 0usize), (2, 1), (3, 3), (4, 4)];
    let target_members: BTreeMap<NodeId, AccountId> = target_signer_indices
        .iter()
        .map(|&(id, si)| (id, signers[si].acct))
        .collect();
    let prop_tx = sign_passkey_tx(
        signers[0].acct,
        &signers[0].cid,
        signers[0].nonce,
        SystemPrimitivePayload::ProposeCommitteeRotation {
            consent: None,
            key_slot: ThresholdKeySlot::Ica,
            target_members: target_members.clone(),
            new_threshold: 3,
        },
        Some(&signers[0].passkey_sk),
        None,
    );
    signers[0].nonce += 1;
    let b1 = chain
        .produce_and_finalize_block(proposer, vec![prop_tx])
        .unwrap();
    let rotation_id = chain.committee_epochs[&ThresholdKeySlot::Ica]
        .pending_reshare
        .as_ref()
        .unwrap()
        .rotation_id
        .unwrap();
    verify_finalized_block(&b1, Some(&b_reg), &chain.fast_consensus.pk).unwrap();
    phase12_blocks.push(b1.clone());

    // An incoming member (s5) cannot swap its ML-KEM-768 key mid-reshare: dealers encrypt to
    // the registered key and complaint replay re-encapsulates to it.
    let swap_ek_tx = sign_passkey_tx(
        signers[4].acct,
        &signers[4].cid,
        signers[4].nonce,
        SystemPrimitivePayload::RegisterL2Signer {
            auth_pk: ByteArray::new(signers[4].auth_pk),
            kem_ek: ByteBuf::from(signers[3].kem_ek.clone()),
            endpoint_hint: "10.0.0.5:9100".into(),
            liveness_sig: None,
        },
        Some(&signers[4].passkey_sk),
        None,
    );
    let err = chain
        .produce_and_finalize_block(proposer, vec![swap_ek_tx])
        .unwrap_err();
    assert!(err.contains("L2_SIGNER_KEYS_LOCKED"), "{err}");

    // Adversarial dealing checks: forged g_i(0), oversized degree, and bogus proof are rejected!
    {
        let old_sh_u64 = mldsa_share_to_u64(&reps1[&1].s1_share);
        let mut forged_sh = reps1[&1].s1_share;
        forged_sh[0].0[0] = mod_q(forged_sh[0].0[0] as i64 + 1);
        let forged_poly = share_poly_vec(&forged_sh, 3, 4, &mut rng);
        let mut sub_map = BTreeMap::new();
        let mut sub_comms_raw = BTreeMap::new();
        let mut sub_comms_ba = BTreeMap::new();
        let mut ct_digests = BTreeMap::new();
        for &(recv_id, si) in &target_signer_indices {
            let u = mldsa_share_to_u64(&forged_poly[&recv_id]);
            let salt = [0xF0 + recv_id as u8; 32];
            let d = compute_subshare_commitment(
                ThresholdKeySlot::Ica.tag_byte(),
                ShareProfile::MlDsa65,
                2,
                1,
                recv_id,
                &u,
                &salt,
            )
            .unwrap();
            let (_, ct_dig) = encrypt_subshare_deterministic(
                &rotation_id,
                ThresholdKeySlot::Ica.tag_byte(),
                ShareProfile::MlDsa65,
                2,
                1,
                recv_id,
                &d,
                &signers[si].kem_ek,
                &[0x19; 32],
                &u,
                &salt,
            )
            .unwrap();
            sub_map.insert(recv_id, (u, salt));
            sub_comms_raw.insert(recv_id, d);
            sub_comms_ba.insert(recv_id, ByteArray::new(d));
            ct_digests.insert(recv_id, ByteArray::new(ct_dig));
        }
        let forged_stmt = ReshareDealStatement {
            rotation_id: *rotation_id,
            key_slot_tag: ThresholdKeySlot::Ica.tag_byte(),
            profile: ShareProfile::MlDsa65,
            old_epoch: 1,
            target_epoch: 2,
            dealer_id: 1,
            target_threshold: 3,
            old_commitment: &init_comms[&1],
            subshare_commitments: &sub_comms_raw,
        };
        let forged_wit = ReshareDealWitness {
            old_share: &old_sh_u64,
            old_salt: &old_salts[&1],
            subshares: &sub_map,
        };
        assert!(
            prove_reshare_deal(&forged_stmt, &forged_wit).is_err(),
            "Plonky3 ReshareDealAir must refuse to prove forged g_i(0)"
        );
        // Submitting bogus proof bytes on-chain must also be rejected!
        let bogus_tx = sign_passkey_tx(
            signers[0].acct,
            &signers[0].cid,
            signers[0].nonce,
            SystemPrimitivePayload::SubmitReshareDealing {
                rotation_id,
                key_slot: ThresholdKeySlot::Ica,
                target_epoch: 2,
                dealer_id: 1,
                subshare_commitments: sub_comms_ba,
                ciphertext_digests: ct_digests,
                deal_proof: ByteBuf::from(vec![0xDE, 0xAD, 0xBE, 0xEF]),
            },
            Some(&signers[0].passkey_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(proposer, vec![bogus_tx])
            .unwrap_err()
            .contains("INVALID_DEAL_PROOF"));
    }

    // Honest dealers 1 and 2 deal real degree-2 polynomials, encrypt via FIPS 203 ML-KEM-768,
    // and prove real Plonky3 `ReshareDealAir` STARK proofs -> auto ComplaintWindow!
    let mut dealt_cts: BTreeMap<(NodeId, NodeId), Vec<u8>> = BTreeMap::new();
    let mut deal_txs = Vec::new();
    for (idx, dealer_id) in [(0usize, 1u32), (1usize, 2u32)] {
        let old_sh_u64 = mldsa_share_to_u64(&reps1[&dealer_id].s1_share);
        let poly_s1 = share_poly_vec(&reps1[&dealer_id].s1_share, 3, 4, &mut rng);

        let mut sub_wit_map = BTreeMap::new();
        let mut sub_comms_raw = BTreeMap::new();
        let mut sub_comms_ba = BTreeMap::new();
        let mut ct_digests = BTreeMap::new();
        for &(recv_id, si) in &target_signer_indices {
            let u_u64 = mldsa_share_to_u64(&poly_s1[&recv_id]);
            let salt = [(dealer_id as u8) * 16 + (recv_id as u8); 32];
            let d = compute_subshare_commitment(
                ThresholdKeySlot::Ica.tag_byte(),
                ShareProfile::MlDsa65,
                2,
                dealer_id,
                recv_id,
                &u_u64,
                &salt,
            )
            .unwrap();
            let m_seed = [(dealer_id as u8) * 32 + (recv_id as u8); 32];
            let (ct, ct_dig) = encrypt_subshare_deterministic(
                &rotation_id,
                ThresholdKeySlot::Ica.tag_byte(),
                ShareProfile::MlDsa65,
                2,
                dealer_id,
                recv_id,
                &d,
                &signers[si].kem_ek,
                &m_seed,
                &u_u64,
                &salt,
            )
            .unwrap();
            dealt_cts.insert((dealer_id, recv_id), ct);
            sub_wit_map.insert(recv_id, (u_u64, salt));
            sub_comms_raw.insert(recv_id, d);
            sub_comms_ba.insert(recv_id, ByteArray::new(d));
            ct_digests.insert(recv_id, ByteArray::new(ct_dig));
        }

        let deal_stmt = ReshareDealStatement {
            rotation_id: *rotation_id,
            key_slot_tag: ThresholdKeySlot::Ica.tag_byte(),
            profile: ShareProfile::MlDsa65,
            old_epoch: 1,
            target_epoch: 2,
            dealer_id,
            target_threshold: 3,
            old_commitment: &init_comms[&dealer_id],
            subshare_commitments: &sub_comms_raw,
        };
        let deal_wit = ReshareDealWitness {
            old_share: &old_sh_u64,
            old_salt: &old_salts[&dealer_id],
            subshares: &sub_wit_map,
        };
        let proof = prove_reshare_deal(&deal_stmt, &deal_wit).unwrap();
        let s = &mut signers[idx];
        deal_txs.push(sign_passkey_tx(
            s.acct,
            &s.cid,
            s.nonce,
            SystemPrimitivePayload::SubmitReshareDealing {
                rotation_id,
                key_slot: ThresholdKeySlot::Ica,
                target_epoch: 2,
                dealer_id,
                subshare_commitments: sub_comms_ba,
                ciphertext_digests: ct_digests,
                deal_proof: ByteBuf::from(proof),
            },
            Some(&s.passkey_sk),
            None,
        ));
        s.nonce += 1;
    }
    let b2 = chain.produce_and_finalize_block(proposer, deal_txs).unwrap();
    verify_finalized_block(&b2, Some(&b1), &chain.fast_consensus.pk).unwrap();
    phase12_blocks.push(b2.clone());

    let cw_deadline = match chain.committee_epochs[&ThresholdKeySlot::Ica]
        .pending_reshare
        .as_ref()
        .unwrap()
        .phase
    {
        CommitteeEpochPhase::ComplaintWindow { deadline_height } => deadline_height,
        ref other => panic!("expected ComplaintWindow, got {other:?}"),
    };

    // Premature AdvanceResharePhase before deadline must fail.
    let early_adv = sign_passkey_tx(
        signers[0].acct,
        &signers[0].cid,
        signers[0].nonce,
        SystemPrimitivePayload::AdvanceResharePhase {
            rotation_id,
            key_slot: ThresholdKeySlot::Ica,
        },
        Some(&signers[0].passkey_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(proposer, vec![early_adv])
        .unwrap_err()
        .contains("RESHARE_PHASE_NOT_DUE"));

    // Replay Phase 1 blocks from pre-rotation snapshot (re-verifies Plonky3 proofs!).
    let (mut replayer, _) = boot_headless_test_chain();
    replayer.tkd_mpk = chain.tkd_mpk.clone();
    let snap1: ChainLedgerSnapshot = from_compact_slice(&pre_rot_snap).unwrap();
    replayer.restore_ledger_snapshot(snap1).unwrap();
    for blk in &phase12_blocks {
        replayer
            .replay_block(blk, &chain.fast_consensus.pk)
            .unwrap();
    }
    assert_eq!(replayer.aux_root(), chain.aux_root());

    // Jump wall clock past ComplaintWindow deadline -> Accumulating.
    chain.clock = ChainClock::WallClock {
        genesis_unix_ms: unix_now_ms() - (cw_deadline + 5) * SLOT_MS,
    };
    // A continuing member with one earlier miss and no recorded reward cap: finishing this ceremony
    // clears the miss and records the governed cap (`0` means the same default, so weights hold).
    let continuing = target_members
        .values()
        .copied()
        .find(|a| chain.accounts[a].l2_reward_active())
        .unwrap();
    {
        let acct = chain.accounts.get_mut(&continuing).unwrap();
        let s = acct.stake.as_mut().unwrap();
        s.l2_missed_duties = 1;
        s.l2_reward_bond_cap_urta = 0;
    }
    let pre_phase34_snap = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
    let mut phase34_blocks = Vec::new();

    let adv_tx = sign_passkey_tx(
        signers[0].acct,
        &signers[0].cid,
        signers[0].nonce,
        SystemPrimitivePayload::AdvanceResharePhase {
            rotation_id,
            key_slot: ThresholdKeySlot::Ica,
        },
        Some(&signers[0].passkey_sk),
        None,
    );
    signers[0].nonce += 1;
    let b3 = chain.produce_and_finalize_block(proposer, vec![adv_tx]).unwrap();
    verify_finalized_block(&b3, Some(&b2), &chain.fast_consensus.pk).unwrap();
    phase34_blocks.push(b3.clone());
    assert!(matches!(
        chain.committee_epochs[&ThresholdKeySlot::Ica]
            .pending_reshare
            .as_ref()
            .unwrap()
            .phase,
        CommitteeEpochPhase::Accumulating { .. }
    ));

    // Phase 2/3: Every incoming member decrypts its ML-KEM-768 ciphertexts with its OWN dk_j,
    // accumulates s'_{1,j} = sum_{i in {1,2}} lambda_i * g_i(j) mod q, proves Plonky3
    // `ReshareAccAir`, and submits `CommitResharedEpoch`!
    let qual_dealers = chain.committee_epochs[&ThresholdKeySlot::Ica]
        .pending_reshare
        .as_ref()
        .unwrap()
        .qualified_dealers
        .clone();
    let old_lambdas = lagrange_coefficients(&qual_dealers);
    let dealings_snap = chain.committee_epochs[&ThresholdKeySlot::Ica]
        .pending_reshare
        .as_ref()
        .unwrap()
        .dealings
        .clone();

    let mut new_s1_shares: BTreeMap<NodeId, [Poly; L]> = BTreeMap::new();
    let mut commit_txs = Vec::new();
    for &(recv_id, signer_idx) in &target_signer_indices {
        let mut qual_sub_comms = BTreeMap::new();
        let mut qual_sub_wits = BTreeMap::new();
        let mut acc_coeffs = vec![0u64; rta_zk::MLDSA_COEFFS];
        for &d_id in &qual_dealers {
            let d_rec = &dealings_snap[&d_id];
            let d_comm = *d_rec.subshare_commitments[&recv_id];
            let ct_dig = *d_rec.ciphertext_digests[&recv_id];
            let (dec_u, dec_salt) = decrypt_and_verify_subshare(
                &rotation_id,
                ThresholdKeySlot::Ica.tag_byte(),
                ShareProfile::MlDsa65,
                2,
                d_id,
                recv_id,
                &d_comm,
                &ct_dig,
                &signers[signer_idx].kem_dk,
                &dealt_cts[&(d_id, recv_id)],
            )
            .unwrap();
            let lam = old_lambdas[&d_id] as u64;
            for k in 0..rta_zk::MLDSA_COEFFS {
                acc_coeffs[k] =
                    ((acc_coeffs[k] as u128 + (lam as u128) * (dec_u[k] as u128)) % (Q as u128))
                        as u64;
            }
            qual_sub_comms.insert(d_id, d_comm);
            qual_sub_wits.insert(d_id, (dec_u, dec_salt));
        }
        let new_salt = [0xE2 + recv_id as u8; 32];
        let new_s1 = mldsa_share_from_u64(&acc_coeffs).unwrap();
        let new_comm = compute_mldsa_share_commitment(
            ThresholdKeySlot::Ica,
            2,
            recv_id,
            &new_s1,
            &new_salt,
        )
        .unwrap();
        new_s1_shares.insert(recv_id, new_s1);

        let acc_stmt = ReshareAccStatement {
            rotation_id: *rotation_id,
            key_slot_tag: ThresholdKeySlot::Ica.tag_byte(),
            profile: ShareProfile::MlDsa65,
            target_epoch: 2,
            receiver_id: recv_id,
            qualified_subshare_commitments: &qual_sub_comms,
            new_share_commitment: &new_comm,
        };
        let acc_wit = ReshareAccWitness {
            qualified_subshares: &qual_sub_wits,
            new_share: &acc_coeffs,
            new_salt: &new_salt,
        };
        let acc_proof = prove_reshare_accumulate(&acc_stmt, &acc_wit).unwrap();

        // Forged C_j^(2) paired with honest proof must be rejected on-chain!
        if recv_id == 1 {
            let mut forged_comm = new_comm;
            forged_comm[0] ^= 1;
            let bad_acc_tx = sign_passkey_tx(
                signers[signer_idx].acct,
                &signers[signer_idx].cid,
                signers[signer_idx].nonce,
                SystemPrimitivePayload::CommitResharedEpoch {
                    rotation_id,
                    key_slot: ThresholdKeySlot::Ica,
                    target_epoch: 2,
                    receiver_id: recv_id,
                    new_share_commitment: ByteArray::new(forged_comm),
                    acc_proof: ByteBuf::from(acc_proof.clone()),
                },
                Some(&signers[signer_idx].passkey_sk),
                None,
            );
            assert!(chain
                .produce_and_finalize_block(proposer, vec![bad_acc_tx])
                .unwrap_err()
                .contains("INVALID_ACC_PROOF"));
        }

        let s = &mut signers[signer_idx];
        commit_txs.push(sign_passkey_tx(
            s.acct,
            &s.cid,
            s.nonce,
            SystemPrimitivePayload::CommitResharedEpoch {
                rotation_id,
                key_slot: ThresholdKeySlot::Ica,
                target_epoch: 2,
                receiver_id: recv_id,
                new_share_commitment: ByteArray::new(new_comm),
                acc_proof: ByteBuf::from(acc_proof),
            },
            Some(&s.passkey_sk),
            None,
        ));
        s.nonce += 1;
    }
    let b4 = chain.produce_and_finalize_block(proposer, commit_txs).unwrap();
    verify_finalized_block(&b4, Some(&b3), &chain.fast_consensus.pk).unwrap();
    phase34_blocks.push(b4.clone());

    let selftest_digest = *chain.committee_epochs[&ThresholdKeySlot::Ica]
        .pending_reshare
        .as_ref()
        .unwrap()
        .test_message_digest;
    assert!(matches!(
        chain.committee_epochs[&ThresholdKeySlot::Ica]
            .pending_reshare
            .as_ref()
            .unwrap()
            .phase,
        CommitteeEpochPhase::SelfTest { .. }
    ));

    // Phase 4: Build epoch-2 ReplicaStates STRICTLY from the decrypted & ZK-verified shares
    // `new_s1_shares`, negotiate fresh pairwise PRF books, and threshold-sign `selftest_digest`!
    let mut new_prf_books = setup_pairwise_prf_network(4, &mut rng);
    let mut reps2 = BTreeMap::new();
    let mut s1_poseidon_comms2 = BTreeMap::new();
    for &(recv_id, _) in &target_signer_indices {
        let s1_share = new_s1_shares[&recv_id];
        let s1_salt = [recv_id as u8; 32];
        let comm = crate::dkg::compute_replica_poseidon_commitment(
            tr1.key_slot_tag,
            2,
            recv_id,
            &s1_share,
            &s1_salt,
        )
        .unwrap();
        s1_poseidon_comms2.insert(recv_id, comm);
        reps2.insert(
            recv_id,
            crate::dkg::ReplicaState {
                node_id: recv_id,
                s1_share,
                s1_salt,
                prf_book: new_prf_books.remove(&recv_id).unwrap(),
            },
        );
    }
    let mut tr2 = tr1.clone();
    tr2.threshold = 3;
    tr2.num_parties = 4;
    tr2.generation = 2;
    tr2.s1_poseidon_commitments = s1_poseidon_comms2;

    let new_quorum = [1u32, 3, 4];
    let mut stash = PqPreSignatureStash::new(4);
    let mut selftest_sig = None;
    for _ in 0..8 {
        stash.replenish_bundle(
            &tr2,
            &reps2,
            PRESIG_BUNDLE_SLOTS_V3,
            NonceSamplingMode::MpcUniformDealerSum { num_dealers: 2 },
            &mut rng,
        );
        let (pub_b, nonces) = stash.consume_bundle().unwrap();
        for slot in 0..pub_b.bundle_width {
            let shares: Vec<_> = new_quorum
                .iter()
                .map(|&id| {
                    replica_create_single_slot_share(
                        &tr2,
                        &reps2[&id],
                        &pub_b,
                        &nonces[&id],
                        &new_quorum,
                        slot,
                        &selftest_digest,
                        RESHARE_SELFTEST_SIG_CTX,
                    )
                    .unwrap()
                })
                .collect();
            if let Ok(Some(done)) = evaluate_single_slot_shares(
                &tr2,
                &pub_b,
                &new_quorum,
                slot,
                &shares,
                None,
                None,
                None,
                &selftest_digest,
                RESHARE_SELFTEST_SIG_CTX,
            ) {
                selftest_sig = Some(done.signature);
                break;
            }
        }
        if selftest_sig.is_some() {
            break;
        }
    }
    let valid_sig = selftest_sig.expect("new 3-of-4 committee produced valid self-test sig");

    let mut bad_sig = valid_sig;
    bad_sig[0] ^= 0xFF;
    let bad_act = sign_passkey_tx(
        signers[0].acct,
        &signers[0].cid,
        signers[0].nonce,
        SystemPrimitivePayload::ActivateResharedEpoch {
            rotation_id,
            key_slot: ThresholdKeySlot::Ica,
            target_epoch: 2,
            test_msg_sig: ByteBuf::from(bad_sig.to_vec()),
        },
        Some(&signers[0].passkey_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(proposer, vec![bad_act])
        .unwrap_err()
        .contains("SELFTEST_SIG_REJECTED"));

    let ok_act = sign_passkey_tx(
        signers[0].acct,
        &signers[0].cid,
        signers[0].nonce,
        SystemPrimitivePayload::ActivateResharedEpoch {
            rotation_id,
            key_slot: ThresholdKeySlot::Ica,
            target_epoch: 2,
            test_msg_sig: ByteBuf::from(valid_sig.to_vec()),
        },
        Some(&signers[0].passkey_sk),
        None,
    );
    signers[0].nonce += 1;
    let b5 = chain.produce_and_finalize_block(proposer, vec![ok_act]).unwrap();
    verify_finalized_block(&b5, Some(&b4), &chain.fast_consensus.pk).unwrap();
    phase34_blocks.push(b5.clone());

    let promoted = &chain.committee_epochs[&ThresholdKeySlot::Ica];
    assert_eq!((promoted.epoch, promoted.threshold), (2, 3));
    assert_eq!(promoted.members, target_members);
    assert!(promoted.pending_reshare.is_none());
    let s = chain.accounts[&continuing].stake.as_ref().unwrap();
    assert_eq!(s.l2_missed_duties, 0);
    assert_eq!(
        s.l2_reward_bond_cap_urta,
        chain.effective_l2_reward_bond_cap_urta()
    );

    // Departed member `s3` (`signers[2]`) left the committee, so its `auth_pk` / `kem_ek` stay
    // locked through the 28-day L2 unbonding cooldown (preventing delayed fraud-proof evasion).
    assert!(chain.l2_signers[&signers[2].acct].key_lock_until_height > b5.height);
    let swap_after_exit = sign_passkey_tx(
        signers[2].acct,
        &signers[2].cid,
        signers[2].nonce,
        SystemPrimitivePayload::RegisterL2Signer {
            auth_pk: ByteArray::new(signers[3].auth_pk),
            kem_ek: ByteBuf::from(signers[2].kem_ek.clone()),
            endpoint_hint: "10.0.0.3:9100".into(),
            liveness_sig: None,
        },
        Some(&signers[2].passkey_sk),
        None,
    );
    let err = chain
        .produce_and_finalize_block(proposer, vec![swap_after_exit])
        .unwrap_err();
    assert!(err.contains("L2_SIGNER_KEYS_LOCKED"), "{err}");

    // Replay Phase 3 & 4 blocks (re-verifying all Plonky3 ReshareAccAir proofs + fips204!).
    let (mut replayer2, _) = boot_headless_test_chain();
    replayer2.tkd_mpk = chain.tkd_mpk.clone();
    let snap2: ChainLedgerSnapshot = from_compact_slice(&pre_phase34_snap).unwrap();
    replayer2.restore_ledger_snapshot(snap2).unwrap();
    for blk in &phase34_blocks {
        replayer2
            .replay_block(blk, &chain.fast_consensus.pk)
            .unwrap();
    }
    assert_eq!(replayer2.aux_root(), chain.aux_root());
    assert_eq!(replayer2.committee_epochs, chain.committee_epochs);
    assert_reward_pools_solvent(&chain);

    let full_cbor = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
    let decoded: ChainLedgerSnapshot = from_compact_slice(&full_cbor).unwrap();
    let (mut restored, _) = boot_headless_test_chain();
    restored.tkd_mpk = chain.tkd_mpk.clone();
    restored.restore_ledger_snapshot(decoded).unwrap();
    assert_eq!(restored.aux_root(), chain.aux_root());
    assert_eq!(restored.committee_epochs, chain.committee_epochs);
    assert_eq!(restored.l2_signers, chain.l2_signers);
}
