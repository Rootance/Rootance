use super::*;

#[test]
fn chaos_64_l1_13_l2_byzantine_faults_and_single_seed_determinism() {
    let seed = 0xC4A0_5064u64;
    let fixtures = build_chaos_fixtures(seed);
    let run_a = run_64_l1_13_l2_byzantine_chaos_with_fixtures(seed, &fixtures);
    assert_eq!(run_a.l1_validator_count, 64);
    assert_eq!(run_a.l1_quorum_size, 43);
    assert_eq!(run_a.l1_faulty_wave1_count, 21);
    assert_eq!(run_a.l1_online_honest_final_count, 48);
    assert_eq!(run_a.l2_signer_count, 13);
    assert_eq!(run_a.l2_threshold, 9);
    assert!(run_a.final_height >= 4);
    assert_eq!(run_a.equivocator_slashed_uqtn, 500 * MICRO_QTN);
    assert_eq!(run_a.pairwise_forger_slashed_uqtn, 500 * MICRO_QTN);
    assert_eq!(run_a.dispute_exonerated_count, 1);
    assert!(run_a.cold_restarted_validator_height >= run_a.final_height);
    assert!(run_a.cold_restarted_mmr_proof_verified);
    assert!(run_a.zero_forks_verified);
    assert!(run_a.honest_bonds_untouched);

    // Single-seed reproducibility: running a second independent deterministic simulation
    // with the exact same seed MUST reproduce byte-identical Auditor state, finalized header
    // hash, V7 state root, and slashing balances!
    let run_b = run_64_l1_13_l2_byzantine_chaos_with_fixtures(seed, &fixtures);
    assert_eq!(
        run_a.auditor_state_digest, run_b.auditor_state_digest,
        "single-seed deterministic Auditor digest must match byte-for-byte"
    );
    assert_eq!(run_a, run_b);
}

#[test]
fn chaos_13_l2_signers_malicious_reshare_dealing_and_compensated_sign_dispute_timeout_abort() {
    const N_L2: usize = 13;
    const T_L2: usize = 9;
    const BOND: u64 = 1_000 * MICRO_QTN;

    let seed = 0x1313_B220u64;
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let (ica_tr, reps) =
        run_distributed_keygen("qtn-chaos-l2-lifecycle", T_L2, N_L2, &mut rng);
    let ica_tr = Box::new(ica_tr);

    let mut template = QtnGenesisTemplate::deterministic(
        DEFAULT_CHAIN_ID,
        seed ^ 0x55AA,
        1_750_000_000_000,
        BTreeMap::new(),
    );
    let mut chain = template
        .instantiate_chain(&template.genesis_snapshot)
        .unwrap();
    chain.clock = ChainClock::WallClock {
        genesis_unix_ms: 1_750_000_000_000,
    };

    struct L2Node {
        id: NodeId,
        acct: AccountId,
        cid: String,
        sk: MlDsa65PrivateKey,
        fips_sk: ml_dsa_65::PrivateKey,
        kem_ek: Vec<u8>,
        kem_dk: Vec<u8>,
        nonce: u64,
    }
    let mut nodes: Vec<L2Node> = Vec::with_capacity(N_L2);
    let mut share_salts: BTreeMap<NodeId, [u8; 32]> = BTreeMap::new();
    let mut share_comms: BTreeMap<NodeId, [u8; 32]> = BTreeMap::new();
    let mut members: BTreeMap<NodeId, AccountId> = BTreeMap::new();
    for i in 0..N_L2 {
        let id = (i + 1) as NodeId;
        let sk = MlDsa65PrivateKey::from_seed_bytes(seed_bytes(b"L2-LC-SK|", seed, id as u64));
        let fips_sk = ml_dsa_65::PrivateKey::try_from_bytes(*sk.raw_sk_bytes()).unwrap();
        let pk = sk.public_key();
        let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(
            seed_bytes(b"L2-LC-KD|", seed, id as u64),
            seed_bytes(b"L2-LC-KZ|", seed, id as u64),
        );
        let ek_bytes = ek.into_bytes().to_vec();
        let dk_bytes = dk.into_bytes().to_vec();
        let cid = format!("l2-{id}");
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: acct,
                add_bond_uqtn: BOND,
                add_liquid_uqtn: 100 * MICRO_QTN,
                credential: PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: cid.clone(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: pk.as_array().to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        chain.accounts.get_mut(&acct).unwrap().minted_gas = 500;
        chain.accounts.get_mut(&acct).unwrap().is_l2_signer = true;
        chain.total_gas_supply += 500;
        chain.l2_signers.insert(
            acct,
            L2SignerRegistration {
                account: acct,
                auth_pk: ByteArray::new(*pk.as_array()),
                kem_ek: ByteBuf::from(ek_bytes.clone()),
                endpoint_hint: format!("10.30.0.{id}:27656"),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
        let salt = seed_bytes(b"L2-LC-SALT|", seed, id as u64);
        let c_u64 = mldsa_share_to_u64(&reps[&id].s1_share);
        let comm = compute_share_commitment(
            ThresholdKeySlot::Ica.tag_byte(),
            ShareProfile::MlDsa65,
            1,
            id,
            &c_u64,
            &salt,
        )
        .unwrap();
        share_salts.insert(id, salt);
        share_comms.insert(id, comm);
        members.insert(id, acct);
        nodes.push(L2Node {
            id,
            acct,
            cid,
            sk,
            fips_sk,
            kem_ek: ek_bytes,
            kem_dk: dk_bytes,
            nonce: 1,
        });
    }

    let mut pairwise_comms: BTreeMap<(NodeId, NodeId), ByteArray<32>> = BTreeMap::new();
    for a in 1..=(N_L2 as NodeId) {
        for b in (a + 1)..=(N_L2 as NodeId) {
            let s = reps[&a].prf_book.peer_seed(b).unwrap();
            pairwise_comms.insert(
                (a, b),
                ByteArray::new(compute_pairwise_seed_commitment(
                    ThresholdKeySlot::Ica.tag_byte(),
                    1,
                    a,
                    b,
                    s,
                )),
            );
        }
    }
    chain.committee_epochs.insert(
        ThresholdKeySlot::Ica,
        CommitteeEpochState {
            transport_keys: BTreeMap::new(),
            key_slot: ThresholdKeySlot::Ica,
            epoch: 1,
            threshold: T_L2,
            public_key_bytes: ByteBuf::from(ica_tr.pk_bytes.to_vec()),
            members,
            share_commitments: share_comms
                .iter()
                .map(|(&id, &c)| (id, ByteArray::new(c)))
                .collect(),
            pair_versions: pairwise_comms.keys().map(|&k| (k, 1)).collect(),
            pairwise_seed_commitments: pairwise_comms,
            pending_reshare: None,
            active_signing_disputes: BTreeMap::new(),
        },
    );
    template.set_genesis_state_from_chain(&mut chain);
    let mut replay_follower = template
        .instantiate_chain(&template.genesis_snapshot)
        .unwrap();
    let mut recorded_blocks = Vec::new();
    let proposer = AccountId::GATEWAY_PROPOSER;
    let mut cur_height = 0u64;
    let base_ts = 1_750_000_000_000u64;

    // Simplex heights are strictly contiguous (`SIMPLEX_LINKAGE`), so jumping over a
    // complaint / dispute window seals one empty block per skipped height first.
    let mut exec_block = |chain: &mut qtn_core::chain_kernel::QuantumTrustChain,
                          h: u64,
                          txs: Vec<qtn_core::chain_kernel::SignedPasskeyTx>| {
        let mut seal = |chain: &mut qtn_core::chain_kernel::QuantumTrustChain,
                        bh: u64,
                        txs: Vec<qtn_core::chain_kernel::SignedPasskeyTx>| {
            let ts = base_ts + bh * SLOT_MS;
            let ent = seed_bytes(b"L2-LC-ENT|", seed, bh);
            let blk = chain
                .execute_simplex_block(proposer, bh, ts, bh, ent, Vec::new(), txs)
                .unwrap();
            recorded_blocks.push(blk);
        };
        for gap_h in chain.height.saturating_add(1)..h {
            seal(chain, gap_h, Vec::new());
        }
        seal(chain, h, txs);
    };

    // ---------------------------------------------------------------------
    // PHASE A: Malicious ReshareDealing (dealer #13 corrupts ML-KEM-768
    //          ciphertext for victim #1) -> FileReshareComplaint ->
    //          RespondReshareComplaint replay slashes #13 by 50%!
    // ---------------------------------------------------------------------
    let target_ids_12: Vec<NodeId> = (1..=12).collect();
    let target_members_12: BTreeMap<NodeId, AccountId> = target_ids_12
        .iter()
        .map(|&id| (id, nodes[(id - 1) as usize].acct))
        .collect();
    let rotation_id = chain.committee_epochs[&ThresholdKeySlot::Ica]
        .simulation_rotation_id(&chain.chain_id, 1, &target_members_12, T_L2)
        .unwrap();
    let propose_tx = sign_passkey_tx(
        nodes[0].acct,
        &nodes[0].cid,
        nodes[0].nonce,
        SystemPrimitivePayload::ProposeCommitteeRotation {
            consent: None,
            key_slot: ThresholdKeySlot::Ica,
            target_members: target_members_12.clone(),
            new_threshold: T_L2,
        },
        Some(&nodes[0].fips_sk),
        None,
    );
    nodes[0].nonce += 1;

    let active_dealers_a: Vec<NodeId> = (1..=8).chain(std::iter::once(13)).collect();
    let mut bad_m_13 = [0u8; 32];
    let mut bad_ct_13 = Vec::new();
    let mut bad_sub_comm_13_1 = [0u8; 32];
    let mut bad_ct_dig_13_1 = [0u8; 32];
    let mut dealing_txs = vec![propose_tx];
    for &d_id in &active_dealers_a {
        let poly_s1 = share_poly_vec(&reps[&d_id].s1_share, T_L2, target_ids_12.len(), &mut rng);
        let mut sub_wit = BTreeMap::new();
        let mut sub_raw = BTreeMap::new();
        let mut sub_ba = BTreeMap::new();
        let mut ct_digs = BTreeMap::new();
        for &r_id in &target_ids_12 {
            let u = mldsa_share_to_u64(&poly_s1[&r_id]);
            let salt = seed_bytes(b"SUB-SALT-A|", seed ^ (d_id as u64), r_id as u64);
            let d_comm = compute_subshare_commitment(
                ThresholdKeySlot::Ica.tag_byte(),
                ShareProfile::MlDsa65,
                2,
                d_id,
                r_id,
                &u,
                &salt,
            )
            .unwrap();
            let m = seed_bytes(b"KEM-M-A|", seed ^ (d_id as u64), r_id as u64);
            let mut enc_u = u.clone();
            if d_id == 13 && r_id == 1 {
                enc_u[0] = (enc_u[0] + 1) % Q as u64;
            }
            let (ct, dig) = encrypt_subshare_deterministic(
                &rotation_id,
                ThresholdKeySlot::Ica.tag_byte(),
                ShareProfile::MlDsa65,
                2,
                d_id,
                r_id,
                &d_comm,
                &nodes[(r_id - 1) as usize].kem_ek,
                &m,
                &enc_u,
                &salt,
            )
            .unwrap();
            if d_id == 13 && r_id == 1 {
                bad_m_13 = m;
                bad_ct_13 = ct;
                bad_sub_comm_13_1 = d_comm;
                bad_ct_dig_13_1 = dig;
            }
            sub_wit.insert(r_id, (u, salt));
            sub_raw.insert(r_id, d_comm);
            sub_ba.insert(r_id, ByteArray::new(d_comm));
            ct_digs.insert(r_id, ByteArray::new(dig));
        }
        let old_u64 = mldsa_share_to_u64(&reps[&d_id].s1_share);
        let proof = prove_reshare_deal(
            &ReshareDealStatement {
                rotation_id: *rotation_id,
                key_slot_tag: ThresholdKeySlot::Ica.tag_byte(),
                profile: ShareProfile::MlDsa65,
                old_epoch: 1,
                target_epoch: 2,
                dealer_id: d_id,
                target_threshold: T_L2,
                old_commitment: &share_comms[&d_id],
                subshare_commitments: &sub_raw,
            },
            &ReshareDealWitness {
                old_share: &old_u64,
                old_salt: &share_salts[&d_id],
                subshares: &sub_wit,
            },
        )
        .unwrap();
        let n = &mut nodes[(d_id - 1) as usize];
        dealing_txs.push(sign_passkey_tx(
            n.acct,
            &n.cid,
            n.nonce,
            SystemPrimitivePayload::SubmitReshareDealing {
                rotation_id,
                key_slot: ThresholdKeySlot::Ica,
                target_epoch: 2,
                dealer_id: d_id,
                subshare_commitments: sub_ba,
                ciphertext_digests: ct_digs,
                deal_proof: ByteBuf::from(proof),
            },
            Some(&n.fips_sk),
            None,
        ));
        n.nonce += 1;
    }
    // Victim #1 locally decapsulates dealer #13's ciphertext and sees commitment verification fail!
    assert!(decrypt_and_verify_subshare(
        &rotation_id,
        ThresholdKeySlot::Ica.tag_byte(),
        ShareProfile::MlDsa65,
        2,
        13,
        1,
        &bad_sub_comm_13_1,
        &bad_ct_dig_13_1,
        &nodes[0].kem_dk,
        &bad_ct_13,
    )
    .is_err());

    dealing_txs.push(sign_passkey_tx(
        nodes[0].acct,
        &nodes[0].cid,
        nodes[0].nonce,
        SystemPrimitivePayload::FileReshareComplaint {
            rotation_id,
            key_slot: ThresholdKeySlot::Ica,
            target_epoch: 2,
            dealer_id: 13,
            receiver_id: 1,
        },
        Some(&nodes[0].fips_sk),
        None,
    ));
    nodes[0].nonce += 1;
    dealing_txs.push(sign_passkey_tx(
        nodes[12].acct,
        &nodes[12].cid,
        nodes[12].nonce,
        SystemPrimitivePayload::RespondReshareComplaint {
            rotation_id,
            key_slot: ThresholdKeySlot::Ica,
            target_epoch: 2,
            receiver_id: 1,
            kem_seed_m: ByteArray::new(bad_m_13),
            ciphertext_bytes: ByteBuf::from(bad_ct_13),
        },
        Some(&nodes[12].fips_sk),
        None,
    ));
    nodes[12].nonce += 1;

    cur_height += 1;
    exec_block(&mut chain, cur_height, dealing_txs);
    // SLASH_BPS_COMPLAINT_FAULT = 25% (2,500 bps) -> 750 QTN remaining.
    let expected_after_complaint = BOND - (BOND * 2_500 / 10_000);
    assert_eq!(
        chain.accounts[&nodes[12].acct].locked_bond_uqtn,
        expected_after_complaint
    );
    assert!(!chain.l2_signers[&nodes[12].acct].active);

    // ---------------------------------------------------------------------
    // PHASE B: Honest 9-of-13 -> 9-of-12 Resharing Convergence (Phases 1-4)
    //          with real Plonky3 ReshareDealAir + ReshareAccAir + SelfTest!
    // ---------------------------------------------------------------------
    let honest_dealers: Vec<NodeId> = (1..=9).collect();
    let rotation_id = chain.committee_epochs[&ThresholdKeySlot::Ica]
        .simulation_rotation_id(&chain.chain_id, 2, &target_members_12, T_L2)
        .unwrap();
    let propose2_tx = sign_passkey_tx(
        nodes[0].acct,
        &nodes[0].cid,
        nodes[0].nonce,
        SystemPrimitivePayload::ProposeCommitteeRotation {
            consent: None,
            key_slot: ThresholdKeySlot::Ica,
            target_members: target_members_12.clone(),
            new_threshold: T_L2,
        },
        Some(&nodes[0].fips_sk),
        None,
    );
    nodes[0].nonce += 1;

    let mut deal2_txs = vec![propose2_tx];
    let mut received_subwits: BTreeMap<NodeId, BTreeMap<NodeId, (Vec<u64>, [u8; 32])>> =
        BTreeMap::new();
    let mut received_subcomms: BTreeMap<NodeId, BTreeMap<NodeId, [u8; 32]>> = BTreeMap::new();
    for &d_id in &honest_dealers {
        let poly_s1 = share_poly_vec(&reps[&d_id].s1_share, T_L2, target_ids_12.len(), &mut rng);
        let mut sub_wit = BTreeMap::new();
        let mut sub_raw = BTreeMap::new();
        let mut sub_ba = BTreeMap::new();
        let mut ct_digs = BTreeMap::new();
        for &r_id in &target_ids_12 {
            let u = mldsa_share_to_u64(&poly_s1[&r_id]);
            let salt = seed_bytes(b"SUB-SALT-B|", seed ^ (d_id as u64), r_id as u64);
            let d_comm = compute_subshare_commitment(
                ThresholdKeySlot::Ica.tag_byte(),
                ShareProfile::MlDsa65,
                2,
                d_id,
                r_id,
                &u,
                &salt,
            )
            .unwrap();
            let m = seed_bytes(b"KEM-M-B|", seed ^ (d_id as u64), r_id as u64);
            let (ct, dig) = encrypt_subshare_deterministic(
                &rotation_id,
                ThresholdKeySlot::Ica.tag_byte(),
                ShareProfile::MlDsa65,
                2,
                d_id,
                r_id,
                &d_comm,
                &nodes[(r_id - 1) as usize].kem_ek,
                &m,
                &u,
                &salt,
            )
            .unwrap();
            let (dec_u, dec_salt) = decrypt_and_verify_subshare(
                &rotation_id,
                ThresholdKeySlot::Ica.tag_byte(),
                ShareProfile::MlDsa65,
                2,
                d_id,
                r_id,
                &d_comm,
                &dig,
                &nodes[(r_id - 1) as usize].kem_dk,
                &ct,
            )
            .unwrap();
            received_subwits
                .entry(r_id)
                .or_default()
                .insert(d_id, (dec_u, dec_salt));
            received_subcomms
                .entry(r_id)
                .or_default()
                .insert(d_id, d_comm);
            sub_wit.insert(r_id, (u, salt));
            sub_raw.insert(r_id, d_comm);
            sub_ba.insert(r_id, ByteArray::new(d_comm));
            ct_digs.insert(r_id, ByteArray::new(dig));
        }
        let old_u64 = mldsa_share_to_u64(&reps[&d_id].s1_share);
        let proof = prove_reshare_deal(
            &ReshareDealStatement {
                rotation_id: *rotation_id,
                key_slot_tag: ThresholdKeySlot::Ica.tag_byte(),
                profile: ShareProfile::MlDsa65,
                old_epoch: 1,
                target_epoch: 2,
                dealer_id: d_id,
                target_threshold: T_L2,
                old_commitment: &share_comms[&d_id],
                subshare_commitments: &sub_raw,
            },
            &ReshareDealWitness {
                old_share: &old_u64,
                old_salt: &share_salts[&d_id],
                subshares: &sub_wit,
            },
        )
        .unwrap();
        let n = &mut nodes[(d_id - 1) as usize];
        deal2_txs.push(sign_passkey_tx(
            n.acct,
            &n.cid,
            n.nonce,
            SystemPrimitivePayload::SubmitReshareDealing {
                rotation_id,
                key_slot: ThresholdKeySlot::Ica,
                target_epoch: 2,
                dealer_id: d_id,
                subshare_commitments: sub_ba,
                ciphertext_digests: ct_digs,
                deal_proof: ByteBuf::from(proof),
            },
            Some(&n.fips_sk),
            None,
        ));
        n.nonce += 1;
    }
    cur_height += 1;
    exec_block(&mut chain, cur_height, deal2_txs);

    cur_height += RESHARE_COMPLAINT_WINDOW_BLOCKS + 1;
    let adv_tx = sign_passkey_tx(
        nodes[0].acct,
        &nodes[0].cid,
        nodes[0].nonce,
        SystemPrimitivePayload::AdvanceResharePhase {
            rotation_id,
            key_slot: ThresholdKeySlot::Ica,
        },
        Some(&nodes[0].fips_sk),
        None,
    );
    nodes[0].nonce += 1;
    exec_block(&mut chain, cur_height, vec![adv_tx]);

    let dealer_lams = lagrange_coefficients(&honest_dealers);
    let mut new_shares_e2: BTreeMap<NodeId, [Poly; L]> = BTreeMap::new();
    let mut new_salts_e2: BTreeMap<NodeId, [u8; 32]> = BTreeMap::new();
    let mut new_comms_e2: BTreeMap<NodeId, [u8; 32]> = BTreeMap::new();
    let mut commit_txs = Vec::with_capacity(target_ids_12.len());
    for &r_id in &target_ids_12 {
        let mut acc_coeffs = vec![0u64; qtn_zk::MLDSA_COEFFS];
        for &d_id in &honest_dealers {
            let lam = dealer_lams[&d_id] as i64;
            let (sc, _) = &received_subwits[&r_id][&d_id];
            for c in 0..qtn_zk::MLDSA_COEFFS {
                acc_coeffs[c] = mod_q(acc_coeffs[c] as i64 + lam * sc[c] as i64) as u64;
            }
        }
        let new_salt = seed_bytes(b"L2-E2-SALT|", seed, r_id as u64);
        let new_comm = compute_share_commitment(
            ThresholdKeySlot::Ica.tag_byte(),
            ShareProfile::MlDsa65,
            2,
            r_id,
            &acc_coeffs,
            &new_salt,
        )
        .unwrap();
        let acc_proof = prove_reshare_accumulate(
            &ReshareAccStatement {
                rotation_id: *rotation_id,
                key_slot_tag: ThresholdKeySlot::Ica.tag_byte(),
                profile: ShareProfile::MlDsa65,
                target_epoch: 2,
                receiver_id: r_id,
                qualified_subshare_commitments: &received_subcomms[&r_id],
                new_share_commitment: &new_comm,
            },
            &ReshareAccWitness {
                qualified_subshares: &received_subwits[&r_id],
                new_share: &acc_coeffs,
                new_salt: &new_salt,
            },
        )
        .unwrap();
        new_shares_e2.insert(r_id, mldsa_share_from_u64(&acc_coeffs).unwrap());
        new_salts_e2.insert(r_id, new_salt);
        new_comms_e2.insert(r_id, new_comm);
        let n = &mut nodes[(r_id - 1) as usize];
        commit_txs.push(sign_passkey_tx(
            n.acct,
            &n.cid,
            n.nonce,
            SystemPrimitivePayload::CommitResharedEpoch {
                rotation_id,
                key_slot: ThresholdKeySlot::Ica,
                target_epoch: 2,
                receiver_id: r_id,
                new_share_commitment: ByteArray::new(new_comm),
                acc_proof: ByteBuf::from(acc_proof),
            },
            Some(&n.fips_sk),
            None,
        ));
        n.nonce += 1;
    }
    cur_height += 1;
    exec_block(&mut chain, cur_height, commit_txs);

    // Phase 4 Self-Test: sign on-chain test_message_digest with NEW epoch-2 shares!
    let test_msg = *chain.committee_epochs[&ThresholdKeySlot::Ica]
        .pending_reshare
        .as_ref()
        .unwrap()
        .test_message_digest;
    let mut new_prf_books = setup_pairwise_prf_network(target_ids_12.len(), &mut rng);
    let mut e2_reps: BTreeMap<NodeId, ReplicaState> = BTreeMap::new();
    for &r_id in &target_ids_12 {
        let s1_share = new_shares_e2[&r_id];
        e2_reps.insert(
            r_id,
            ReplicaState {
                node_id: r_id,
                s1_share,
                s1_salt: new_salts_e2[&r_id],
                prf_book: new_prf_books.remove(&r_id).unwrap(),
            },
        );
    }
    let mut tr2 = Box::new((*ica_tr).clone());
    tr2.threshold = T_L2;
    tr2.num_parties = target_ids_12.len();
    tr2.generation = 2;
    tr2.s1_poseidon_commitments = new_comms_e2.clone();

    let e2_qset: Vec<NodeId> = (1..=9).collect();
    let pre_e2 = qtn_mpc::ProfileP2NoncePreprocessor::new(ThresholdKeySlot::Ica.tag_byte());
    let mut selftest_sig = None;
    for try_bid in 1..=8u64 {
        let (st_pub, st_nonces) = pre_e2.generate_bundle(
            1900 + try_bid,
            &tr2,
            16,
            NonceSamplingMode::MpcUniformDealerSum { num_dealers: 2 },
            &mut rng,
        );
        for slot in 0..st_pub.bundle_width {
            let shares: Vec<_> = e2_qset
                .iter()
                .map(|&id| {
                    replica_create_single_slot_share(
                        &tr2,
                        &e2_reps[&id],
                        &st_pub,
                        &st_nonces[&id],
                        &e2_qset,
                        slot,
                        &test_msg,
                        RESHARE_SELFTEST_SIG_CTX,
                    )
                    .unwrap()
                })
                .collect();
            if let Ok(Some(done)) = evaluate_single_slot_shares(
                &tr2,
                &st_pub,
                &e2_qset,
                slot,
                &shares,
                None,
                None,
                None,
                &test_msg,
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
    let valid_sig = selftest_sig.expect("epoch-2 9-of-12 committee must sign self-test");
    let act_tx = sign_passkey_tx(
        nodes[0].acct,
        &nodes[0].cid,
        nodes[0].nonce,
        SystemPrimitivePayload::ActivateResharedEpoch {
            rotation_id,
            key_slot: ThresholdKeySlot::Ica,
            target_epoch: 2,
            test_msg_sig: ByteBuf::from(valid_sig.to_vec()),
        },
        Some(&nodes[0].fips_sk),
        None,
    );
    nodes[0].nonce += 1;
    cur_height += 1;
    exec_block(&mut chain, cur_height, vec![act_tx]);
    assert_eq!(chain.committee_epochs[&ThresholdKeySlot::Ica].epoch, 2);

    // ---------------------------------------------------------------------
    // PHASE C: Full 9-of-12 Epoch-2 Compensated Signing Sabotage by #9 ->
    //          OpenSigningDispute -> ALL 8 Honest Signers (#1..=#8) prove
    //          Plonky3 SignDisputeAir -> Timeout FinalizeSigningDispute
    //          closes the dispute without a penalty.
    // ---------------------------------------------------------------------
    let disp_bundle = 2002u64;
    let tbs2 = b"qtn-chaos-epoch2-9of12-dispute";
    let (pub2, nonces2) = pre_e2.generate_bundle(
        disp_bundle,
        &tr2,
        1,
        NonceSamplingMode::UniformFipsBaseline,
        &mut rng,
    );
    let mut n2_salts: BTreeMap<NodeId, [u8; 32]> = BTreeMap::new();
    let mut n2_comms: BTreeMap<NodeId, ByteArray<32>> = BTreeMap::new();
    for &id in &e2_qset {
        let ns = seed_bytes(b"E2-NSALT|", seed, id as u64);
        let y_u64 = mldsa_share_to_u64(&nonces2[&id].y_shares[0]);
        let nc = compute_nonce_commitment(
            ThresholdKeySlot::Ica.tag_byte(),
            disp_bundle,
            id,
            0,
            &y_u64,
            &ns,
        )
        .unwrap();
        n2_salts.insert(id, ns);
        n2_comms.insert(id, ByteArray::new(nc));
    }
    let mut p2_shares: Vec<ThresholdSigShareBundle> = e2_qset
        .iter()
        .map(|&id| {
            let single = replica_create_single_slot_share(
                &tr2,
                &e2_reps[&id],
                &pub2,
                &nonces2[&id],
                &e2_qset,
                0,
                tbs2,
                b"",
            )
            .unwrap();
            ThresholdSigShareBundle {
                node_id: id,
                bundle_id: pub2.bundle_id,
                masked_z_shares: vec![single.masked_z],
            }
        })
        .collect();

    let mut delta = [Poly::ZERO; L];
    delta[0].0[5] = 100_000;
    for j in 0..L {
        p2_shares[8].masked_z_shares[0][j] = p2_shares[8].masked_z_shares[0][j].add(&delta[j]);
    }
    let slot0_manifest2 = qtn_core::p2p_node::slot_nonce_manifest_digest(
        disp_bundle,
        0,
        &pub2.slots_w1_encoded[0],
        &n2_comms,
    );
    let wire2: Vec<WireSigShareBundle> = p2_shares
        .iter()
        .enumerate()
        .map(|(i, sh)| {
            WireSigShareBundle::from_signed(
                sh,
                &e2_qset,
                tbs2,
                &pub2.slots_w1_encoded,
                &[*n2_comms[&sh.node_id]],
                &[slot0_manifest2],
                nodes[i].sk.raw_sk_bytes(),
            )
            .unwrap()
        })
        .collect();

    let open2_tx = sign_passkey_tx(
        nodes[0].acct,
        &nodes[0].cid,
        nodes[0].nonce,
        SystemPrimitivePayload::OpenSigningDispute {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id: disp_bundle,
            slot_idx: 0,
            signer_set: e2_qset.clone(),
            tbs_der: ByteBuf::from(tbs2.to_vec()),
            w1_encoded: ByteBuf::from(pub2.slots_w1_encoded[0].to_vec()),
            nonce_commitments: n2_comms.clone(),
            signed_bundles: wire2,
        },
        Some(&nodes[0].fips_sk),
        None,
    );
    nodes[0].nonce += 1;

    let mu2 = compute_mu(&tr2.tr, tbs2, b"");
    let ct2 = compute_c_tilde(&mu2, &pub2.slots_w1_encoded[0]);
    let cp2 = sample_in_ball(&ct2);
    let c2_u64: [u64; 256] = core::array::from_fn(|k| mod_q(cp2.0[k] as i64) as u64);
    let lams2 = lagrange_coefficients(&e2_qset);

    let mut disp_txs = vec![open2_tx];
    for idx in 0..8usize {
        let nid = (idx + 1) as NodeId;
        let pmap: BTreeMap<NodeId, [Poly; L]> = e2_qset
            .iter()
            .copied()
            .filter(|&peer| peer != nid)
            .map(|peer| {
                (
                    peer,
                    e2_reps[&nid]
                        .prf_book
                        .derive_single_pair_slot_mask::<L>(
                            nid,
                            peer,
                            &e2_qset,
                            b"online-z-resp",
                            disp_bundle,
                            0,
                        )
                        .unwrap(),
                )
            })
            .collect();
        let opening = WirePairwiseMaskOpening::from_signed(
            nid,
            disp_bundle,
            0,
            &e2_qset,
            &pmap,
            nodes[idx].sk.raw_sk_bytes(),
        )
        .unwrap();
        let mz = opening.sum_mask_z().unwrap();
        let inv_l = inv_mod_q(lams2[&nid]);
        let v_pub: [Poly; L] = core::array::from_fn(|j| {
            p2_shares[idx].masked_z_shares[0][j]
                .sub(&mz[j])
                .scale(inv_l)
        });
        let s_u64 = mldsa_share_to_u64(&new_shares_e2[&nid]);
        let y_u64 = mldsa_share_to_u64(&nonces2[&nid].y_shares[0]);
        let v_u64 = mldsa_share_to_u64(&v_pub);
        let prf = prove_sign_dispute(
            &SignDisputeStatement {
                key_slot_tag: ThresholdKeySlot::Ica.tag_byte(),
                epoch: 2,
                bundle_id: disp_bundle,
                node_id: nid,
                slot_idx: 0,
                c_prime: &c2_u64,
                v_pub: &v_u64,
                share_commitment: &new_comms_e2[&nid],
                nonce_commitment: &n2_comms[&nid],
            },
            &SignDisputeWitness {
                share_coeffs: &s_u64,
                share_salt: &new_salts_e2[&nid],
                nonce_coeffs: &y_u64,
                nonce_salt: &n2_salts[&nid],
                quot_salt: &seed_bytes(b"E2-QSALT|", seed, nid as u64),
            },
        )
        .unwrap();
        let n = &mut nodes[idx];
        disp_txs.push(sign_passkey_tx(
            n.acct,
            &n.cid,
            n.nonce,
            SystemPrimitivePayload::RespondSigningDispute {
                key_slot: ThresholdKeySlot::Ica,
                bundle_id: disp_bundle,
                slot_idx: 0,
                node_id: nid,
                pairwise_opening: opening,
                sign_dispute_proof: ByteBuf::from(prf),
            },
            Some(&n.fips_sk),
            None,
        ));
        n.nonce += 1;
    }
    cur_height += 1;
    exec_block(&mut chain, cur_height, disp_txs);

    cur_height += SIGNING_DISPUTE_WINDOW_BLOCKS + 1;
    let fin_tx = sign_passkey_tx(
        nodes[0].acct,
        &nodes[0].cid,
        nodes[0].nonce,
        SystemPrimitivePayload::FinalizeSigningDispute {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id: disp_bundle,
            slot_idx: 0,
        },
        Some(&nodes[0].fips_sk),
        None,
    );
    nodes[0].nonce += 1;
    exec_block(&mut chain, cur_height, vec![fin_tx]);

    // No slashing for #9 on timeout alone,
    // #13 (malicious reshare dealer) = 25% (SLASH_BPS_COMPLAINT_FAULT);
    // ALL 11 honest L2 signers keep 100% of their bond!
    assert_eq!(chain.accounts[&nodes[8].acct].locked_bond_uqtn, BOND);
    assert!(chain.l2_signers[&nodes[8].acct].active);
    assert_eq!(
        chain.accounts[&nodes[12].acct].locked_bond_uqtn,
        expected_after_complaint
    );
    assert!(!chain.l2_signers[&nodes[12].acct].active);
    for (i, n) in nodes.iter().enumerate() {
        if i != 8 && i != 12 {
            assert_eq!(
                chain.accounts[&n.acct].locked_bond_uqtn, BOND,
                "honest L2 signer #{} bond must be untouched",
                n.id
            );
        }
    }

    // Full deterministic replay_simplex_block reproduces every V7 state root & final header!
    for blk in &recorded_blocks {
        replay_follower.replay_simplex_block(blk).unwrap();
    }
    assert_eq!(replay_follower.height, chain.height);
    assert_eq!(
        replay_follower.last_block_header_hash,
        chain.last_block_header_hash
    );
    assert_eq!(replay_follower.aux_root(), chain.aux_root());
    assert_eq!(
        replay_follower.committee_epochs[&ThresholdKeySlot::Ica].epoch,
        2
    );
}
