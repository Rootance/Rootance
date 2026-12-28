use super::*;

#[test]
fn early_wots_shares_can_progress_after_buffer_saturation() {
    let mut early = BTreeMap::<u64, usize>::new();
    for id in 1..=32 {
        *early_share_bucket(&mut early, id) = 1;
    }
    *early_share_bucket(&mut early, 2) += 1;
    assert_eq!(early.len(), 32);
    assert_eq!(early[&2], 2);
    *early_share_bucket(&mut early, 33) = 1;
    assert!(!early.contains_key(&1));
    assert_eq!(early[&33], 1);
    assert_eq!(early.len(), 32);
}

#[test]
fn largest_tkd_handover_fits_the_http_and_proposal_limit() {
    use rta_core::pq_tkd::PackedTkdIdentityKeyV3;
    use serde_bytes::{ByteArray, ByteBuf};
    let members: Vec<u32> = (65_505..=65_535).collect();
    let ids: Vec<_> = (0..16).map(|i| ByteArray::new([i; 32])).collect();
    let anchors: BTreeMap<_, _> = members.iter().map(|&id| (id, ids[0])).collect();
    let mut pairs = BTreeMap::new();
    for &i in &members {
        for &j in &members {
            if i < j {
                pairs.insert((i, j), ids[0]);
            }
        }
    }
    let signatures: BTreeMap<_, _> = members.iter().map(|&id| {
        (id, ByteBuf::from(vec![0; rta_core::ring::SIG_BYTES]))
    }).collect();
    let op = SystemOp::CompleteTkdBatchHandover {
        target_epoch: u64::MAX,
        master_anchors: ids.iter().map(|&k| (k, anchors.clone())).collect(),
        master_pairs: ids.iter().map(|&k| (k, pairs.clone())).collect(),
        master_capacities: ids.iter().map(|&k| (k, u64::MAX)).collect(),
        outgoing_signatures: signatures.clone(),
        readiness_signatures: signatures,
        test_keys: ids.iter().map(|&k| (k, PackedTkdIdentityKeyV3 {
            version: 5,
            mpk_digest: k,
            canister_scope: "X".repeat(256),
            identity: "0".repeat(64),
            sk_packed_22bit: ByteBuf::from(vec![0; rta_core::pq_tkd::TKD_PACKED_SK_20BIT_BYTES]),
        })).collect(),
    };
    let size = cbor2::to_canonical_vec(&op).unwrap().len();
    assert!(size + 16 * 1024 < MAX_PROPOSAL_BEACON_OP_BYTES, "{size}");
    assert!(size < crate::validator_rpc::MAX_BEACON_OP_HTTP_BYTES);
}

#[test]
fn proposer_builds_ephemeral_seeds_and_orders_beacon_pool_ops() {
    use rta_core::beacon_pke::{
        beacon_pke_decrypt, reconstruct_beacon_round_secret, run_beacon_batch_keygen,
        BeaconPkBatchRecord,
    };
    use rta_core::state_delta::{beacon_batch_state_key, BeaconNamespaceEntry};
    let val_pk = MlDsa65PrivateKey::from_seed_bytes([0x43; 32]).public_key();
    let val_accts = BTreeMap::from([(
        val_pk.clone(),
        derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, val_pk.as_array(), 0),
    )]);
    let template = GenesisTemplate::deterministic(
        rta_core::chain_kernel::DEFAULT_CHAIN_ID,
        0x4343,
        1_750_000_000_000,
        val_accts,
    );
    let mut chain = template
        .instantiate_chain(&template.genesis_snapshot)
        .unwrap();
    assert!(chain.strong_beacon_enabled());
    let user_pk = MlDsa65PrivateKey::from_seed_bytes([0xB7; 32]).public_key();
    let user = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, user_pk.as_array(), 0);
    chain
        .apply_system_op(SystemOp::RegisterAccount {
            account: user,
            add_bond_urta: rta_core::chain_kernel::MIN_BEACON_CONTRIBUTOR_BOND_URTA,
            add_liquid_urta: MICRO_RTA,
            credential: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "validator-0".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: user_pk.as_array().to_vec().into(),
            },
            derivation_nonce: 0,
            pq_lock: true,
        })
        .unwrap();
    chain.beacon_l1_validators.insert(user);

    // An active batch covering the next round, round keys carried in committed state.
    let next_round = chain.latest_strong_beacon_round + 1;
    let mut rng = ChaCha20Rng::seed_from_u64(0xEB5E);
    let (manifest, pks, vaults) =
        run_beacon_batch_keygen(&chain.chain_id, 1, 1, next_round, 4, 2, &[1, 2, 3], &mut rng)
            .unwrap();
    let record = BeaconPkBatchRecord {
        manifest: manifest.clone(),
        committee_signatures: BTreeMap::new(),
        round_pks: pks.values().map(|(pk, _)| pk.pk_packed.clone()).collect(),
    };
    chain.beacon_entries.insert(
        beacon_batch_state_key(1),
        BeaconNamespaceEntry::EphemeralBatch {
            batch: record.clone(),
        },
    );
    chain.active_beacon_batch_id = Some(1);

    let randao = [7u8; 32];
    let next_ts = chain.last_block_timestamp_ms + 2_000;
    let mut cache = None;
    let op = ConsensusState::maybe_build_beacon_seed_sysop(
        &randao,
        None,
        &mut cache,
        &chain,
        user,
        chain.height + 1,
        next_ts,
    )
    .expect("ephemeral seed without any MP12 master");
    let SystemOp::SubmitEphemeralBeaconSeed {
        round,
        account,
        ephemeral_ciphertext,
    } = op.as_ref()
    else {
        panic!("expected an ephemeral seed");
    };
    assert_eq!((*round, *account), (next_round, user));

    // The seed decrypts under the round secret the members later open.
    let mut auth_seeds = BTreeMap::new();
    let mut auth_pks = BTreeMap::new();
    for id in [1u32, 2, 3] {
        let seed = [id as u8; 32];
        auth_pks.insert(
            id,
            <fips204::ml_dsa_65::KG as fips204::traits::KeyGen>::keygen_from_seed(&seed)
                .0
                .into_bytes(),
        );
        auth_seeds.insert(id, seed);
    }
    let reveals: Vec<_> = vaults
        .values()
        .map(|v| v.reveal_round(&chain.chain_id, next_round, &auth_seeds[&v.node_id]).unwrap())
        .collect();
    let (pk, pk_proof) = record.round_pk_with_proof(next_round).unwrap();
    let (sk, _) =
        reconstruct_beacon_round_secret(&chain.chain_id, &manifest, &pk, &pk_proof, &reveals, &auth_pks)
            .unwrap();
    let expected = ConsensusState::beacon_validator_seed(&randao, &chain, user, next_round);
    assert_eq!(
        beacon_pke_decrypt(&chain.chain_id, &pk, &sk, ephemeral_ciphertext).unwrap(),
        *expected
    );
    chain.apply_system_op((*op).clone()).unwrap();

    // Pool ops: stale settlements drop, the live one is stamped with the block's height and
    // time, and the next batch only joins at the boundary that settlement creates.
    let settle = |round| SystemOp::SettleEphemeralBeaconRound {
        round,
        height: 0,
        timestamp_unix_ms: 0,
        pk: pk.clone(),
        pk_proof: pk_proof.clone(),
        sk_s_packed: sk.pack_s().into(),
        sk_e_packed: sk.pack_e().into(),
    };
    let mut next_batch = record.clone();
    next_batch.manifest.batch_id = 2;
    next_batch.manifest.start_round = next_round + 1;
    next_batch.manifest.end_round = next_round + 5;
    let register = SystemOp::RegisterBeaconPkBatch { batch: next_batch };
    let stale = settle(next_round - 1);
    let pool = vec![
        Arc::new(stale),
        Arc::new(settle(next_round)),
        Arc::new(register.clone()),
    ];
    let ops = ConsensusState::beacon_pool_ops_for(&chain, &pool, 77, 1_234);
    assert_eq!(ops.len(), 2);
    assert!(matches!(
        &ops[0],
        SystemOp::SettleEphemeralBeaconRound { round, height: 77, timestamp_unix_ms: 1_234, .. }
            if *round == next_round
    ));
    assert_eq!(ops[1], register);
    // Without a settlement in the same block, switching now would drop coverage of the round.
    assert!(ConsensusState::beacon_pool_ops_for(&chain, &[Arc::new(register)], 77, 1_234)
        .is_empty());
    assert_eq!(beacon_op_rank(&settle(next_round)), Some(0));
}

#[test]
fn submit_beacon_op_rejects_unverified_multimaster_and_round_squatting() {
    use rta_core::beacon_pke::{
        reconstruct_beacon_round_secret, run_beacon_batch_keygen, sign_beacon_batch_manifest,
        BeaconPkBatchRecord,
    };
    use rta_core::committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot};
    use rta_core::pq_tkd::lifecycle::{MasterBudget, MasterLifecycleStatus, Purpose};
    use rta_core::state_delta::{beacon_batch_state_key, BeaconNamespaceEntry, TkdMasterRecord};

    let (template, schemes) = four_validator_setup(0x51);
    let mut st = ConsensusState::new(template, schemes[0].clone());

    // Install a 2-of-4 TKD committee and active batch 1 covering rounds [1, 5).
    let mut l2_seeds = BTreeMap::new();
    let mut l2_pks = BTreeMap::new();
    let mut members = BTreeMap::new();
    let mut share_coms = BTreeMap::new();
    let roster = vec![1u32, 2, 3, 4];
    for &id in &roster {
        let seed = [id as u8 + 0x70; 32];
        let (pk, _) = <fips204::ml_dsa_65::KG as fips204::traits::KeyGen>::keygen_from_seed(&seed);
        let pk_bytes = pk.into_bytes();
        l2_seeds.insert(id, seed);
        l2_pks.insert(id, pk_bytes);
        let acct = derive_account_id(
            CosePasskeyAlg::MlDsa65PostQuantum,
            &pk_bytes,
            u128::from(id),
        );
        st.canonical_chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: acct,
                add_bond_urta: rta_core::chain_kernel::MIN_L2_SIGNER_BOND_URTA,
                add_liquid_urta: 0,
                credential: rta_core::chain_kernel::PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: format!("l2-{id}"),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: ByteBuf::from(pk_bytes.to_vec()),
                },
                derivation_nonce: u128::from(id),
                pq_lock: true,
            })
            .unwrap();
        st.canonical_chain
            .move_genesis_l1_bond_to_l2_signer(
                acct,
                rta_core::chain_kernel::MIN_L2_SIGNER_BOND_URTA,
            )
            .unwrap();
        st.canonical_chain.l2_signers.insert(
            acct,
            L2SignerRegistration {
                account: acct,
                auth_pk: ByteArray::new(pk_bytes),
                kem_ek: ByteBuf::from(vec![0u8; 32]),
                endpoint_hint: format!("127.0.0.1:{}", 34_100 + id),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
        members.insert(id, acct);
        share_coms.insert(id, ByteArray::new([id as u8; 32]));
    }
    let mpk_cbor = cbor2::to_canonical_vec(&st.canonical_chain.tkd_mpk).unwrap();
    st.canonical_chain
        .bootstrap_committee_epoch(CommitteeEpochState {
            key_slot: ThresholdKeySlot::Tkd,
            epoch: 1,
            threshold: 3,
            public_key_bytes: ByteBuf::from(mpk_cbor),
            members,
            share_commitments: share_coms,
            pending_reshare: None,
            transport_keys: BTreeMap::new(),
            pair_versions: BTreeMap::new(),
            pairwise_seed_commitments: BTreeMap::new(),
            active_signing_disputes: BTreeMap::new(),
        })
        .unwrap();
    st.canonical_chain.clear_genesis_system_ops();
    let mut rng = ChaCha20Rng::seed_from_u64(0xB00F_0001);
    let (manifest, pks, vaults) = run_beacon_batch_keygen(
        &st.canonical_chain.chain_id,
        1,
        1,
        1,
        4,
        3,
        &roster,
        &mut rng,
    )
    .unwrap();
    let record = BeaconPkBatchRecord {
        manifest: manifest.clone(),
        committee_signatures: roster
            .iter()
            .map(|&id| {
                (
                    id,
                    sign_beacon_batch_manifest(
                        &st.canonical_chain.chain_id,
                        &manifest,
                        &l2_seeds[&id],
                    )
                    .unwrap(),
                )
            })
            .collect(),
        round_pks: pks.values().map(|(pk, _)| pk.pk_packed.clone()).collect(),
    };
    st.canonical_chain.beacon_entries.insert(
        beacon_batch_state_key(1),
        BeaconNamespaceEntry::EphemeralBatch {
            batch: record.clone(),
        },
    );
    st.canonical_chain.active_beacon_batch_id = Some(1);
    st.canonical_chain.latest_strong_beacon_round = 1; // round 1 already settled; next = 2

    let open_round = |round: u64| {
        let reveals: Vec<_> = vaults
            .values()
            .map(|v| {
                v.reveal_round(&st.canonical_chain.chain_id, round, &l2_seeds[&v.node_id])
                    .unwrap()
            })
            .collect();
        let (pk, pk_proof) = record.round_pk_with_proof(round).unwrap();
        let (sk, _) = reconstruct_beacon_round_secret(
            &st.canonical_chain.chain_id,
            &manifest,
            &pk,
            &pk_proof,
            &reveals,
            &l2_pks,
        )
        .unwrap();
        (pk, pk_proof, sk)
    };
    let (pk1, proof1, sk1) = open_round(1);
    let (pk2, proof2, sk2) = open_round(2);
    let (pk3, proof3, sk3) = open_round(3);
    let bogus_mpk = st.canonical_chain.tkd_mpk.clone();
    let bogus_kid = ByteArray::new([0xAA; 32]);
    let bogus_purpose = Purpose::Utc { first_year: 2027 };
    let bogus_master = SystemOp::RegisterTkdMaster {
        master_record: TkdMasterRecord {
            master_key_id: bogus_kid,
            generation: 1,
            purpose: bogus_purpose,
            status: MasterLifecycleStatus::Active,
            mpk: bogus_mpk,
            budget: MasterBudget::prepare(bogus_kid, bogus_purpose).unwrap(),
            activated_epoch: 1,
            activated_height: 0,
            plan_id: ByteArray::new([0x11; 32]),
            anchor_commitments: BTreeMap::new(),
            epoch_slots_used: BTreeMap::new(),
            epoch_pool_capacity: [(1, 64)].into(),
            pair_commitments: BTreeMap::new(),
            prior_anchor_generations: BTreeMap::new(),
            retired_effective_height: None,
            authority: None,
        },
        readiness_signatures: BTreeMap::new(),
    };
    let bogus_transition = SystemOp::TransitionTkdMasterStatus {
        target_master_key_id: bogus_kid,
        new_status: MasterLifecycleStatus::ExtractOnly { sunset_height: 100 },
        height: 1,
        readiness_signatures: BTreeMap::new(),
    };
    let bogus_handover = SystemOp::CompleteTkdBatchHandover {
        target_epoch: 2,
        master_anchors: BTreeMap::new(),
        master_pairs: BTreeMap::new(),
        master_capacities: BTreeMap::new(),
        outgoing_signatures: BTreeMap::new(),
        test_keys: BTreeMap::new(),
        readiness_signatures: BTreeMap::new(),
    };
    // Wrong-epoch batch signed by the same keys must also fail admission.
    let (bad_ep_manifest, bad_ep_pks, _) = run_beacon_batch_keygen(
        &st.canonical_chain.chain_id,
        2,
        99, // wrong epoch
        2,
        4,
        3,
        &roster,
        &mut rng,
    )
    .unwrap();
    let bad_epoch_batch = SystemOp::RegisterBeaconPkBatch {
        batch: BeaconPkBatchRecord {
            manifest: bad_ep_manifest.clone(),
            committee_signatures: roster
                .iter()
                .map(|&id| {
                    (
                        id,
                        sign_beacon_batch_manifest(
                            &st.canonical_chain.chain_id,
                            &bad_ep_manifest,
                            &l2_seeds[&id],
                        )
                        .unwrap(),
                    )
                })
                .collect(),
            round_pks: bad_ep_pks.values().map(|(pk, _)| pk.pk_packed.clone()).collect(),
        },
    };

    let state = Mutex::new(st);

    assert!(transient_proposal_error("TKD_MASTER_CAPACITY_BUSY"));
    assert!(transient_proposal_error(
        "TIMELOCK_DERIVATION_ALREADY_PENDING"
    ));
    assert!(!transient_proposal_error("NO_UNRESERVED_CAPACITY"));
    let mut alternate = bogus_transition.clone();
    if let SystemOp::TransitionTkdMasterStatus {
        readiness_signatures,
        ..
    } = &mut alternate
    {
        readiness_signatures.insert(2, vec![1; 16].into());
    }
    assert_eq!(
        beacon_op_key(&alternate).unwrap(),
        beacon_op_key(&bogus_transition).unwrap()
    );
    let pool = vec![(1, Arc::new(alternate)); MAX_BEACON_OP_POOL];
    assert_eq!(
        beacon_pool_keep(&pool, 0, 1).unwrap(),
        MAX_BEACON_OP_POOL - 1
    );
    assert!(beacon_pool_keep(&pool, 3, 1).is_err());
    // P0-A: Unverified multi-master ops MUST be rejected before admission.
    assert!(ConsensusState::submit_beacon_op(&state, bogus_master).is_err());
    assert!(ConsensusState::submit_beacon_op(&state, bogus_transition).is_err());
    assert!(ConsensusState::submit_beacon_op(&state, bogus_handover).is_err());
    assert!(ConsensusState::submit_beacon_op(&state, bad_epoch_batch).is_err());

    // P0-B: Historical round-1 key replayed with outer `round = 2` MUST NOT squat round 2!
    let squat_round2 = SystemOp::SettleEphemeralBeaconRound {
        round: 2,
        height: 0,
        timestamp_unix_ms: 0,
        pk: pk1,
        pk_proof: proof1,
        sk_s_packed: sk1.pack_s().into(),
        sk_e_packed: sk1.pack_e().into(),
    };
    assert_eq!(
        ConsensusState::submit_beacon_op(&state, squat_round2).unwrap_err(),
        "BEACON_PK_ROUND_MISMATCH"
    );
    // Future round 3 cannot be squatted while round 2 is active.
    let future_round3 = SystemOp::SettleEphemeralBeaconRound {
        round: 3,
        height: 0,
        timestamp_unix_ms: 0,
        pk: pk3,
        pk_proof: proof3,
        sk_s_packed: sk3.pack_s().into(),
        sk_e_packed: sk3.pack_e().into(),
    };
    assert!(ConsensusState::submit_beacon_op(&state, future_round3)
        .unwrap_err()
        .starts_with("BEACON_ROUND_MISMATCH"));

    assert_eq!(state.lock().unwrap().beacon_op_pool.len(), 0);
    assert_eq!(state.lock().unwrap().beacon_op_revision, 0);

    // Genuine round-2 settlement is admitted, bumps `beacon_op_revision`, and deduplicates.
    let real_round2 = SystemOp::SettleEphemeralBeaconRound {
        round: 2,
        height: 0,
        timestamp_unix_ms: 0,
        pk: pk2,
        pk_proof: proof2,
        sk_s_packed: sk2.pack_s().into(),
        sk_e_packed: sk2.pack_e().into(),
    };
    assert_eq!(
        ConsensusState::submit_beacon_op(&state, real_round2.clone()).unwrap(),
        true
    );
    assert_eq!(state.lock().unwrap().beacon_op_revision, 1);
    assert_eq!(
        ConsensusState::submit_beacon_op(&state, real_round2).unwrap(),
        false
    );
    assert_eq!(state.lock().unwrap().beacon_op_revision, 1);
}

#[test]
fn ephemeral_seed_cache_and_same_block_switch_respect_batch_id() {
    use rta_core::beacon_pke::{run_beacon_batch_keygen, BeaconPkBatchRecord};
    use rta_core::state_delta::{beacon_batch_state_key, BeaconNamespaceEntry};

    let val_pk = MlDsa65PrivateKey::from_seed_bytes([0x52; 32]).public_key();
    let val_acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, val_pk.as_array(), 0);
    let template = GenesisTemplate::deterministic(
        rta_core::chain_kernel::DEFAULT_CHAIN_ID,
        0x5252,
        1_750_000_000_000,
        BTreeMap::from([(val_pk.clone(), val_acct)]),
    );
    let mut chain = template
        .instantiate_chain(&template.genesis_snapshot)
        .unwrap();
    let user_pk = MlDsa65PrivateKey::from_seed_bytes([0xC7; 32]).public_key();
    let user = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, user_pk.as_array(), 0);
    chain
        .apply_system_op(SystemOp::RegisterAccount {
            account: user,
            add_bond_urta: rta_core::chain_kernel::MIN_BEACON_CONTRIBUTOR_BOND_URTA,
            add_liquid_urta: MICRO_RTA,
            credential: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "val-cache".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: user_pk.as_array().to_vec().into(),
            },
            derivation_nonce: 0,
            pq_lock: true,
        })
        .unwrap();
    chain.beacon_l1_validators.insert(user);

    let next_round = chain.latest_strong_beacon_round + 1;
    let mut rng = ChaCha20Rng::seed_from_u64(0xCAFE_0002);
    let make_rec = |batch_id: u64, start_round: u64, rng: &mut ChaCha20Rng| {
        let (m, pks, _) = run_beacon_batch_keygen(
            &chain.chain_id,
            batch_id,
            1,
            start_round,
            4,
            2,
            &[1, 2, 3],
            rng,
        )
        .unwrap();
        BeaconPkBatchRecord {
            manifest: m,
            committee_signatures: BTreeMap::new(),
            round_pks: pks.values().map(|(pk, _)| pk.pk_packed.clone()).collect(),
        }
    };
    let batch1 = make_rec(1, next_round, &mut rng);
    let batch2 = make_rec(2, next_round, &mut rng);
    let batch3_future = make_rec(3, next_round + 1, &mut rng);

    chain.beacon_entries.insert(
        beacon_batch_state_key(1),
        BeaconNamespaceEntry::EphemeralBatch { batch: batch1 },
    );
    chain.active_beacon_batch_id = Some(1);

    let randao = [9u8; 32];
    let next_ts = chain.last_block_timestamp_ms + 2_000;
    let mut cache = None;

    // 1. Seed built & cached under batch 1.
    let op1 = ConsensusState::maybe_build_beacon_seed_sysop(
        &randao,
        None,
        &mut cache,
        &chain,
        user,
        chain.height + 1,
        next_ts,
    )
    .unwrap();
    assert!(matches!(
        op1.as_ref(),
        SystemOp::SubmitEphemeralBeaconSeed { ephemeral_ciphertext, .. }
            if ephemeral_ciphertext.batch_id == 1
    ));

    // 2. Same-block switch to batch 2 (covering `next_round`) MUST NOT reuse stale batch-1
    //    cache; it must re-encrypt under batch 2!
    let op2 = ConsensusState::maybe_build_beacon_seed_sysop_with_batch(
        &randao,
        None,
        &mut cache,
        &chain,
        Some(&batch2),
        user,
        chain.height + 1,
        next_ts,
    )
    .unwrap();
    assert!(matches!(
        op2.as_ref(),
        SystemOp::SubmitEphemeralBeaconSeed { ephemeral_ciphertext, .. }
            if ephemeral_ciphertext.batch_id == 2
    ));

    // 3. Same-block switch to a batch starting after `next_round` emits NO conflicting seed.
    assert!(ConsensusState::maybe_build_beacon_seed_sysop_with_batch(
        &randao,
        None,
        &mut cache,
        &chain,
        Some(&batch3_future),
        user,
        chain.height + 1,
        next_ts,
    )
    .is_none());
}
