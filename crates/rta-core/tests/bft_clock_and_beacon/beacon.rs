use super::*;

#[test]
fn pq_tkd_public_tpk_subset_invariant_strong_beacon_slashing_timelock_and_tsa() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x57B0_0021);
    let (_addr, shared_st) =
        rta_core::acme_server::start_cached_test_rta_acme_cluster("127.0.0.1:0", 19998, 0, false);
    let mut chain = Box::new(shared_st.lock().unwrap().detach_chain_for_test());
    chain.clock = ChainClock::Manual;
    chain.genesis_unix_ms = 1_750_000_000_000;
    chain.last_block_timestamp_ms = 1_750_000_000_000;
    chain.beacon_window_blocks = 3;
    chain.beacon_window_slots = 0;
    chain.active_beacon_round_start_height = chain.height;
    let trigger_height = chain.height + 3;
    chain.set_local_randao_seed_from_genesis(&[0x77; 32]);

    // Register 13 L2 signers in `chain.l2_signers` + bootstrap `CommitteeEpochState(Tkd)`.
    let mpk_cbor = cbor2::to_canonical_vec(&chain.tkd_mpk).unwrap();
    let mut members = BTreeMap::new();
    let mut share_coms = BTreeMap::new();
    for i in 1..=13u32 {
        let (s_acct, s_pk, _) =
            register_pq_account(&mut chain, &mut rng, &format!("l2-{i}"), 5_000 * MICRO_RTA, 0);
        chain
            .move_genesis_l1_bond_to_l2_signer(s_acct, 5_000 * MICRO_RTA)
            .unwrap();
        let ek = rta_zk::kem_delivery::ml_kem_768_keygen_from_seed([i as u8; 32], [i as u8; 32]).0;
        chain.l2_signers.insert(
            s_acct,
            L2SignerRegistration {
                account: s_acct,
                auth_pk: ByteArray::new(s_pk),
                kem_ek: ByteBuf::from(ek.to_vec()),
                endpoint_hint: format!("127.0.0.1:{}", 29000 + i),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
        members.insert(i, s_acct);
        share_coms.insert(i, ByteArray::new([i as u8; 32]));
    }
    chain
        .bootstrap_committee_epoch(CommitteeEpochState {
            key_slot: ThresholdKeySlot::Tkd,
            epoch: 1,
            threshold: 9,
            public_key_bytes: mpk_cbor.into(),
            members,
            share_commitments: share_coms,
            pending_reshare: None,
            transport_keys: BTreeMap::new(),
            pair_versions: BTreeMap::new(),
            pairwise_seed_commitments: BTreeMap::new(),
            active_signing_disputes: BTreeMap::new(),
        })
        .unwrap();

    let (val1, _, _) =
        register_pq_account(&mut chain, &mut rng, "honest-v1", 400 * MICRO_RTA, 5 * MICRO_RTA);
    let (val2, _, _) =
        register_pq_account(&mut chain, &mut rng, "honest-v2", 400 * MICRO_RTA, 5 * MICRO_RTA);
    let (bad_val, _, _) =
        register_pq_account(&mut chain, &mut rng, "garbage-v3", 400 * MICRO_RTA, 5 * MICRO_RTA);
    let mut l1_roster = std::collections::BTreeSet::from([val1, val2, bad_val]);
    // Lightweight local roster only. K = floor((67 - 1) / 3) + 1 = 23.
    let mut extra_accounts = Vec::new();
    for extra in 4..=23u32 {
        let (v, _, _) = register_pq_account(
            &mut chain,
            &mut rng,
            &format!("honest-v{extra}"),
            400 * MICRO_RTA,
            5 * MICRO_RTA,
        );
        l1_roster.insert(v);
        extra_accounts.push(v);
    }
    for id in 24..=67 {
        l1_roster.insert(AccountId::from_u128((1u128 << 64) + id));
    }
    chain.beacon_l1_validators = l1_roster;
    assert_eq!(chain.max_beacon_seed_contributors(), 23);
    chain.clear_genesis_system_ops();

    let r1_scope =
        TkdIdentityScope::BeaconRound { round: 1 }.canonical_scope_for_chain(&chain.chain_id);

    // 1. Prove subset-invariance of FO-IBE decrypted seeds across distinct t-of-n subsets `[1, 2]` vs `[2, 3]`!
    let (tpk_pub, tsk_pub) = derive_public_transport_keypair(
        &chain.chain_id,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
    );
    {
        let prf3 = setup_pairwise_prf_network(3, &mut rng);
        let (mpk3, reps3) =
            run_pq_tkd_dkg_with_ids(1, 2, &[1, 2, 3], 4, &prf3, &mut rng).unwrap();
        let sub_ct = pq_tkd_encrypt(
            &mpk3,
            &r1_scope,
            DEFAULT_STRONG_BEACON_IDENTITY,
            &[0xA5; 32],
            &mut rng,
        );
        let (sh12, _) = derive_quorum_encrypted_tkd_shares(
            &reps3,
            &[1, 2],
            101,
            1,
            &r1_scope,
            DEFAULT_STRONG_BEACON_IDENTITY,
            None,
            &tpk_pub,
            &mut rng,
        )
        .unwrap();
        let (sh23, _) = derive_quorum_encrypted_tkd_shares(
            &reps3,
            &[2, 3],
            102,
            2,
            &r1_scope,
            DEFAULT_STRONG_BEACON_IDENTITY,
            None,
            &tpk_pub,
            &mut rng,
        )
        .unwrap();
        let agg12 = aggregate_encrypted_tkd_shares(&sh12, 2).unwrap();
        let agg23 = aggregate_encrypted_tkd_shares(&sh23, 2).unwrap();
        let sk12 = client_recover_and_verify_identity_key(
            &mpk3,
            &tsk_pub,
            &r1_scope,
            DEFAULT_STRONG_BEACON_IDENTITY,
            &agg12,
        )
        .unwrap();
        let sk23 = client_recover_and_verify_identity_key(
            &mpk3,
            &tsk_pub,
            &r1_scope,
            DEFAULT_STRONG_BEACON_IDENTITY,
            &agg23,
        )
        .unwrap();
        assert_ne!(sk12.canonical_sk_digest(), sk23.canonical_sk_digest());
        assert_eq!(
            tkd_ibe_decrypt(&mpk3, &sk12, &sub_ct).unwrap(),
            tkd_ibe_decrypt(&mpk3, &sk23, &sub_ct).unwrap()
        );

        // Verify 20-bit compact packing (`26,880 B` payload) roundtrips losslessly!
        let compact = sk12.to_compact_cbor_bytes().unwrap();
        assert!(compact.len() >= TKD_PACKED_SK_22BIT_BYTES && compact.len() < 27_500);
        let unpacked = TkdDerivedIdentityKeyV3::from_cbor_bytes(&mpk3, &compact).unwrap();
        assert_eq!(
            unpacked.canonical_sk_digest().unwrap(),
            sk12.canonical_sk_digest().unwrap()
        );
    }

    // 2. Submit 22 honest validator encrypted seeds and one malformed ciphertext.
    for (i, account) in extra_accounts.into_iter().enumerate() {
        let ciphertext = pq_tkd_encrypt(
            &chain.tkd_mpk,
            &r1_scope,
            DEFAULT_STRONG_BEACON_IDENTITY,
            &[i as u8 + 64; 32],
            &mut rng,
        );
        chain
            .apply_system_op(SystemOp::SubmitBeaconSeed {
                round: 1,
                account,
                ciphertext,
            })
            .unwrap();
    }
    let ct1 = pq_tkd_encrypt(
        &chain.tkd_mpk,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0x11; 32],
        &mut rng,
    );
    let ct2 = pq_tkd_encrypt(
        &chain.tkd_mpk,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0x22; 32],
        &mut rng,
    );
    let mut bad_ct = pq_tkd_encrypt(
        &chain.tkd_mpk,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0x33; 32],
        &mut rng,
    );
    bad_ct.encrypted_payload[0] ^= 0xFF;

    for (acct, ct) in [(val1, ct1), (val2, ct2), (bad_val, bad_ct)] {
        chain
            .apply_system_op(SystemOp::SubmitBeaconSeed {
                round: 1,
                account: acct,
                ciphertext: ct,
            })
            .unwrap();
    }

    while chain.height < trigger_height {
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap();
    }
    assert_eq!(chain.height, trigger_height);
    assert_eq!(chain.beacon_buffer.len(), 23);
    assert_eq!(chain.pending_syscalls.len(), 1);

    let bad_bond_before = chain.accounts[&bad_val].validator_bond();
    let frozen = chain.export_ledger_snapshot();
    let started = std::time::Instant::now();
    let blk4 = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    eprintln!(
        "23-seed settlement including local L2 extraction: {:?}",
        started.elapsed()
    );
    let after = chain.export_ledger_snapshot();
    let pk = chain.fast_consensus.pk.clone();
    chain.restore_ledger_snapshot(frozen).unwrap();
    let started = std::time::Instant::now();
    chain.replay_block(&blk4, &pk).unwrap();
    let elapsed = started.elapsed();
    eprintln!("23-seed settlement replay with recorded receipt: {elapsed:?}");
    assert!(!elapsed.is_zero());
    assert_eq!(chain.v8_state_root(), blk4.state_root);
    assert_eq!(chain.latest_strong_beacon, *after.latest_strong_beacon);
    assert_eq!(chain.latest_strong_beacon_round, 1);
    assert_ne!(chain.latest_strong_beacon, [0u8; 32]);
    assert!(chain.beacon_buffer.is_empty());
    assert_eq!(
        chain.accounts[&bad_val].validator_bond(),
        bad_bond_before - bad_bond_before / 100,
        "garbage ciphertext contributor must be slashed 1% (100 bps)"
    );
    assert_eq!(chain.accounts[&val1].validator_bond(), 400 * MICRO_RTA);
    assert_eq!(chain.accounts[&val2].validator_bond(), 400 * MICRO_RTA);

    let deleted_buf_key = beacon_buf_state_key(1, &val1);
    let excl = chain.v8_state_proof(&deleted_buf_key).unwrap();
    assert!(verify_standalone_v8_state_proof(&excl, &deleted_buf_key, &blk4.state_root)
        .unwrap()
        .is_none());

    // 3. Test `TimeLockUnixSec` archival + `AnchorTimestampDigest` + offline light-client verifiers!
    let unlock_secs = chain.last_block_timestamp_ms / 1_000;
    let tl_scope = TkdIdentityScope::TimeLockUnixSec {
        unlock_unix_secs: unlock_secs,
    }
    .canonical_scope_for_chain(&chain.chain_id);
    let tl_ct = pq_tkd_encrypt(
        &chain.tkd_mpk,
        &tl_scope,
        DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
        b"sealed-until-utc",
        &mut rng,
    );
    let (tl_tpk, tl_tsk) =
        derive_public_transport_keypair(&chain.chain_id, &tl_scope, DEFAULT_PUBLIC_TIMELOCK_IDENTITY);
    let tl_agg = chain
        .p2p_cluster
        .derive_tkd_with_live_quorum_optional_ct(
            9001,
            &tl_scope,
            DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
            9,
            None,
            &tl_tpk,
        )
        .unwrap();
    let tl_sk = client_recover_and_verify_identity_key(
        &chain.tkd_mpk,
        &tl_tsk,
        &tl_scope,
        DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
        &tl_agg,
    )
    .unwrap();
    let tl_compact = tl_sk.to_compact_cbor_bytes().unwrap();

    let next_h = chain.height + 1;
    assert!(chain
        .apply_system_op(SystemOp::ArchivePublicTimelockKey {
            unlock_unix_secs: unlock_secs + 100,
            height: next_h,
            timestamp_unix_ms: unlock_secs * 1_000,
            packed_sk_cbor: tl_compact.clone().into(),
            master_key_id: None,
        })
        .unwrap_err()
        .contains("TIMELOCK_LOCKED"));

    chain
        .apply_system_op(SystemOp::ArchivePublicTimelockKey {
            unlock_unix_secs: unlock_secs,
            height: next_h,
            timestamp_unix_ms: chain.last_block_timestamp_ms + 1_000,
            packed_sk_cbor: tl_compact.into(),
            master_key_id: None,
        })
        .unwrap();
    let doc_digest = [0xD0; 32];
    chain
        .apply_system_op(SystemOp::AnchorTimestampDigest {
            digest: ByteArray::new(doc_digest),
            height: next_h,
            timestamp_unix_ms: chain.last_block_timestamp_ms + 1_000,
            owner: val1,
        })
        .unwrap();
    let blk5 = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    assert_eq!(blk5.height, next_h);

    let Some(BeaconNamespaceEntry::PublicTimelockKey { timelock_key }) =
        chain.beacon_entries.get(&timelock_utc_state_key(unlock_secs))
    else {
        panic!("missing archived PublicTimelockKeyRecord");
    };
    let timelock_key = timelock_key.clone();
    let loaded_tl_sk =
        TkdDerivedIdentityKeyV3::from_cbor_bytes(&chain.tkd_mpk, &timelock_key.packed_sk_cbor)
            .unwrap();
    assert_eq!(
        tkd_ibe_decrypt(&chain.tkd_mpk, &loaded_tl_sk, &tl_ct).unwrap(),
        b"sealed-until-utc"
    );

    let pk_pin = chain.fast_consensus.pk.digest();
    let tip_blk = chain.finalized_chain.last().unwrap();
    let latest_env = BeaconProofEnvelope::Standalone(StandaloneBeaconProof {
        beacon_kind: "latest".into(),
        chain_id: chain.chain_id.clone(),
        height: chain.height,
        timestamp_unix_ms: chain.last_block_timestamp_ms,
        fast_beacon: Some(ByteArray::new(chain.fast_beacon)),
        strong_beacon_included: true,
        latest_strong_beacon: Some(ByteArray::new(chain.latest_strong_beacon)),
        strong_beacon_round: Some(chain.latest_strong_beacon_round),
        randao_reveal: None,
        next_randao_commit: None,
        strong_beacon: None,
        beacon_window_blocks: Some(chain.beacon_window_blocks),
        beacon_window_slots: Some(chain.beacon_window_slots),
        threshold_entropy: true,
        finality: StandaloneFinalityAnchor::from_chain_block(tip_blk, &chain.fast_consensus.pk),
        state_key: Some(ByteArray::new(global_state_key())),
        state_proof: Some(chain.v8_state_proof(&global_state_key()).unwrap()),
    });
    let latest_bundle = rta_core::wire_codec::to_json_value(&latest_env).unwrap();
    let v_latest = verify_randomness_beacon_proof_json(
        &latest_bundle,
        Some(&pk_pin),
        Some(("raffle-v1", b"ctx")),
    )
    .unwrap();
    assert!(v_latest.consensus_pk_pinned);
    for (field, value) in [
        ("timestamp_unix_ms", json!(chain.last_block_timestamp_ms + 1)),
        ("strong_beacon_included", json!(false)),
        ("threshold_entropy", json!(false)),
        ("beacon_window_blocks", json!(chain.beacon_window_blocks + 1)),
        ("beacon_window_slots", json!(chain.beacon_window_slots + 1)),
        ("randao_reveal", json!("11".repeat(32))),
    ] {
        let mut inconsistent = latest_bundle.clone();
        inconsistent["Standalone"][field] = value;
        assert!(
            verify_randomness_beacon_proof_json(&inconsistent, Some(&pk_pin), None).is_err(),
            "inconsistent latest {field}"
        );
    }
    assert_eq!(
        v_latest.derived_randomness.unwrap(),
        derive_onchain_randomness(
            &chain.chain_id,
            chain.height,
            &chain.fast_beacon,
            &chain.latest_strong_beacon,
            "raffle-v1",
            b"ctx",
        )
    );

    let round_key = beacon_round_state_key(1);
    let Some(BeaconNamespaceEntry::StrongBeacon { strong_beacon: sb1 }) =
        chain.beacon_entries.get(&round_key)
    else {
        unreachable!()
    };
    let sb1 = sb1.clone();
    assert_eq!(sb1.contributor_count, 22);
    assert_eq!(sb1.slashed_contributors, vec![bad_val]);
    let round_env = BeaconProofEnvelope::Standalone(StandaloneBeaconProof {
        beacon_kind: "round".into(),
        chain_id: chain.chain_id.clone(),
        height: sb1.resolved_height,
        timestamp_unix_ms: sb1.resolved_timestamp_unix_ms,
        fast_beacon: None,
        strong_beacon_included: true,
        latest_strong_beacon: Some(sb1.beacon_output),
        strong_beacon_round: Some(1),
        randao_reveal: None,
        next_randao_commit: None,
        strong_beacon: Some(sb1.clone()),
        beacon_window_blocks: None,
        beacon_window_slots: None,
        threshold_entropy: true,
        finality: StandaloneFinalityAnchor::from_chain_block(tip_blk, &chain.fast_consensus.pk),
        state_key: Some(ByteArray::new(round_key)),
        state_proof: Some(chain.v8_state_proof(&round_key).unwrap()),
    });
    let round_bundle = rta_core::wire_codec::to_json_value(&round_env).unwrap();
    let v_round = verify_randomness_beacon_proof_json(&round_bundle, Some(&pk_pin), None).unwrap();
    assert_eq!(v_round.latest_strong_beacon, chain.latest_strong_beacon);
    for (field, value) in [
        ("height", json!(sb1.resolved_height + 1)),
        (
            "timestamp_unix_ms",
            json!(sb1.resolved_timestamp_unix_ms + 1),
        ),
        ("latest_strong_beacon", json!("00".repeat(32))),
        ("strong_beacon_round", Value::Null),
        ("fast_beacon", json!("00".repeat(32))),
        ("randao_reveal", json!("22".repeat(32))),
        ("beacon_window_blocks", json!(30)),
        ("threshold_entropy", json!(false)),
    ] {
        let mut inconsistent = round_bundle.clone();
        inconsistent["Standalone"][field] = value;
        assert!(
            verify_randomness_beacon_proof_json(&inconsistent, Some(&pk_pin), None).is_err(),
            "inconsistent {field}"
        );
    }

    let tsa_key = tsa_digest_state_key(&doc_digest);
    let Some(BeaconNamespaceEntry::TimestampAnchor { timestamp_anchor }) =
        chain.beacon_entries.get(&tsa_key)
    else {
        panic!("missing TimestampAnchorRecord");
    };
    let tsa_env = TimestampTokenEnvelope::Standalone(StandaloneTsaToken {
        digest: timestamp_anchor.digest,
        submitter: val1,
        anchored_height: timestamp_anchor.anchored_height,
        anchored_timestamp_unix_ms: timestamp_anchor.timestamp_unix_ms,
        fast_beacon: timestamp_anchor.fast_beacon,
        latest_strong_beacon: timestamp_anchor.latest_strong_beacon,
        idempotent_retry: false,
        already_anchored: false,
        state_proof: build_standalone_state_proof(&chain, &tsa_key),
    });
    let tsa_bundle = rta_core::wire_codec::to_json_value(&tsa_env).unwrap();
    let v_tsa =
        verify_timestamp_token_json(&tsa_bundle, Some(&doc_digest), Some(&pk_pin)).unwrap();
    assert_eq!(v_tsa.anchored_height, blk5.height);
    assert_eq!(v_tsa.anchored_timestamp_unix_ms, blk5.timestamp_unix_ms);

    // Write-once archive guard (`R2-TB-05`, `B18`): re-archiving the same UTC second MUST fail.
    assert!(chain
        .apply_system_op(SystemOp::ArchivePublicTimelockKey {
            unlock_unix_secs: unlock_secs,
            height: blk5.height + 1,
            timestamp_unix_ms: blk5.timestamp_unix_ms + 2_000,
            packed_sk_cbor: timelock_key.packed_sk_cbor.clone(),
            master_key_id: None,
        })
        .unwrap_err()
        .contains("TIMELOCK_ALREADY_ARCHIVED"));

    // Historical `"height"` proof MUST NOT accept an unverified strong beacon claim (`B02`).
    let blk1 = &chain.finalized_chain[0];
    let mut hist_proof = StandaloneBeaconProof {
        beacon_kind: "height".into(),
        chain_id: blk1.chain_id.clone(),
        height: blk1.height,
        timestamp_unix_ms: blk1.timestamp_unix_ms,
        fast_beacon: Some(ByteArray::new(blk1.block_entropy)),
        strong_beacon_included: true,
        latest_strong_beacon: Some(ByteArray::new([0xAAu8; 32])),
        strong_beacon_round: Some(99),
        randao_reveal: Some(blk1.pos_seal.randao_reveal),
        next_randao_commit: Some(blk1.pos_seal.next_randao_commit),
        strong_beacon: None,
        beacon_window_blocks: None,
        beacon_window_slots: None,
        threshold_entropy: false,
        finality: StandaloneFinalityAnchor::from_chain_block(blk1, &chain.fast_consensus.pk),
        state_key: None,
        state_proof: None,
    };
    let hist_bundle =
        rta_core::wire_codec::to_json_value(&BeaconProofEnvelope::Standalone(hist_proof.clone()))
            .unwrap();
    assert!(
        verify_randomness_beacon_proof_json(&hist_bundle, Some(&pk_pin), None)
            .unwrap_err()
            .contains("BEACON_PROOF_MISSING_STRONG_BEACON_PROOF")
    );
    hist_proof.strong_beacon_included = false;
    hist_proof.latest_strong_beacon = None;
    hist_proof.strong_beacon_round = None;
    let hist_bundle =
        rta_core::wire_codec::to_json_value(&BeaconProofEnvelope::Standalone(hist_proof)).unwrap();
    let v_hist = verify_randomness_beacon_proof_json(&hist_bundle, Some(&pk_pin), None).unwrap();
    assert!(!v_hist.strong_beacon_verified);
    assert_eq!(v_hist.fast_beacon, blk1.block_entropy);
    for (field, value) in [
        ("strong_beacon_round", json!(1)),
        ("threshold_entropy", json!(true)),
        ("state_key", json!("33".repeat(32))),
        ("beacon_window_slots", json!(30)),
        (
            "strong_beacon",
            rta_core::wire_codec::to_json_value(&sb1).unwrap(),
        ),
    ] {
        let mut inconsistent = hist_bundle.clone();
        inconsistent["Standalone"][field] = value;
        assert!(
            verify_randomness_beacon_proof_json(&inconsistent, Some(&pk_pin), None).is_err(),
            "inconsistent unverified height {field}"
        );
    }

    // Tip `"height"` proof with `GLOBAL` state_proof must also validate `state_key`, flags, and window metadata.
    let tip_blk = chain.finalized_chain.last().unwrap();
    let tip_height_env = BeaconProofEnvelope::Standalone(StandaloneBeaconProof {
        beacon_kind: "height".into(),
        chain_id: tip_blk.chain_id.clone(),
        height: tip_blk.height,
        timestamp_unix_ms: tip_blk.timestamp_unix_ms,
        fast_beacon: Some(ByteArray::new(tip_blk.block_entropy)),
        strong_beacon_included: true,
        latest_strong_beacon: Some(ByteArray::new(chain.latest_strong_beacon)),
        strong_beacon_round: Some(chain.latest_strong_beacon_round),
        randao_reveal: Some(tip_blk.pos_seal.randao_reveal),
        next_randao_commit: Some(tip_blk.pos_seal.next_randao_commit),
        strong_beacon: None,
        beacon_window_blocks: None,
        beacon_window_slots: None,
        threshold_entropy: true,
        finality: StandaloneFinalityAnchor::from_chain_block(tip_blk, &chain.fast_consensus.pk),
        state_key: Some(ByteArray::new(global_state_key())),
        state_proof: Some(chain.v8_state_proof(&global_state_key()).unwrap()),
    });
    let tip_height_bundle = rta_core::wire_codec::to_json_value(&tip_height_env).unwrap();
    assert!(verify_randomness_beacon_proof_json(&tip_height_bundle, Some(&pk_pin), None).is_ok());
    for (field, value) in [
        ("state_key", json!("44".repeat(32))),
        ("strong_beacon_included", json!(false)),
        ("threshold_entropy", json!(false)),
        ("beacon_window_blocks", json!(chain.beacon_window_blocks + 1)),
    ] {
        let mut inconsistent = tip_height_bundle.clone();
        inconsistent["Standalone"][field] = value;
        assert!(
            verify_randomness_beacon_proof_json(&inconsistent, Some(&pk_pin), None).is_err(),
            "inconsistent tip height {field}"
        );
    }

    // `"round"` proof derives immutable randomness independent of proof height (`B03`).
    let v_round_derived = verify_randomness_beacon_proof_json(
        &round_bundle,
        Some(&pk_pin),
        Some(("lottery-v1", b"draw-1")),
    )
    .unwrap();
    assert!(!v_round_derived.weak);
    assert_eq!(v_round_derived.min_contributors, Some(23));
    assert_eq!(v_round_derived.contributor_count, Some(22));
    assert_eq!(
        v_round_derived.derived_randomness.unwrap(),
        derive_strong_beacon_round_randomness(
            &chain.chain_id,
            1,
            sb1.resolved_height,
            &*sb1.beacon_output,
            "lottery-v1",
            b"draw-1",
        )
    );
}

#[test]
fn r2_tb_strong_beacon_sybil_frozen_window_weak_round_and_unbond_lock() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x57B0_0099);
    let (_addr, shared_st) =
        rta_core::acme_server::start_cached_test_rta_acme_cluster("127.0.0.1:0", 21050, 0, false);
    let mut chain = Box::new(shared_st.lock().unwrap().detach_chain_for_test());
    chain.clock = ChainClock::Manual;
    chain.genesis_unix_ms = 1_750_000_000_000;
    chain.last_block_timestamp_ms = 1_750_000_000_000;
    chain.beacon_window_blocks = 3;
    chain.beacon_window_slots = 0; // block-cadence test first
    chain.active_beacon_round_start_height = chain.height;
    let trigger_height = chain.height + 3;
    chain.set_local_randao_seed_from_genesis(&[0x55; 32]);

    // Bootstrap Tkd committee epoch (9-of-13).
    let mpk_cbor = cbor2::to_canonical_vec(&chain.tkd_mpk).unwrap();
    let mut members = BTreeMap::new();
    let mut share_coms = BTreeMap::new();
    for i in 1..=13u32 {
        let (s_acct, s_pk, _) =
            register_pq_account(&mut chain, &mut rng, &format!("l2w-{i}"), 5_000 * MICRO_RTA, 0);
        chain
            .move_genesis_l1_bond_to_l2_signer(s_acct, 5_000 * MICRO_RTA)
            .unwrap();
        let ek = rta_zk::kem_delivery::ml_kem_768_keygen_from_seed([i as u8; 32], [i as u8; 32]).0;
        chain.l2_signers.insert(
            s_acct,
            L2SignerRegistration {
                account: s_acct,
                auth_pk: ByteArray::new(s_pk),
                kem_ek: ByteBuf::from(ek.to_vec()),
                endpoint_hint: format!("127.0.0.1:{}", 29100 + i),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
        members.insert(i, s_acct);
        share_coms.insert(i, ByteArray::new([i as u8; 32]));
    }
    chain
        .bootstrap_committee_epoch(CommitteeEpochState {
            key_slot: ThresholdKeySlot::Tkd,
            epoch: 1,
            threshold: 9,
            public_key_bytes: mpk_cbor.into(),
            members,
            share_commitments: share_coms,
            pending_reshare: None,
            transport_keys: BTreeMap::new(),
            pair_versions: BTreeMap::new(),
            pairwise_seed_commitments: BTreeMap::new(),
            active_signing_disputes: BTreeMap::new(),
        })
        .unwrap();

    // Certified 4-validator L1 roster (`n = 4 -> f = 1 -> K = min_contributors = 2`).
    let mut l1_roster = std::collections::BTreeSet::new();
    let mut l1_accounts = Vec::new();
    for i in 0..4u32 {
        let (acct, _, sk) =
            register_pq_account(&mut chain, &mut rng, &format!("l1-{i}"), 500 * MICRO_RTA, 50 * MICRO_RTA);
        l1_roster.insert(acct);
        l1_accounts.push((acct, sk));
    }
    // Non-L1 1-µRTA Sybil account (`R2-TB-02`, `B05`).
    let (sybil, _, sybil_sk) = register_pq_account(&mut chain, &mut rng, "sybil", 1, 50 * MICRO_RTA);
    chain.beacon_l1_validators = l1_roster;
    chain.clear_genesis_system_ops();

    let r1_scope =
        TkdIdentityScope::BeaconRound { round: 1 }.canonical_scope_for_chain(&chain.chain_id);
    let sybil_ct = pq_tkd_encrypt(
        &chain.tkd_mpk,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0x99; 32],
        &mut rng,
    );
    let sybil_err = chain
        .apply_system_op(SystemOp::SubmitBeaconSeed {
            round: 1,
            account: sybil,
            ciphertext: sybil_ct.clone(),
        })
        .unwrap_err();
    assert!(
        sybil_err.contains("NOT_CERTIFIED_L1_BEACON_VALIDATOR"),
        "expected non-L1 Sybil rejection, got: {sybil_err}"
    );
    let _ = sybil_sk;

    // Only 1 L1 validator commits before round 1 closes (`1 < min_contributors = 2`) ->
    // 1) ClaimUnbonded MUST be blocked while seed sits in `NS_BEACON_BUF` (`B05`),
    // 2) Frozen collection window at height 3 rejects late seeds (`R2-TB-01`, `V07`),
    // 3) Settlement marks `weak = true`, preserves `latest_strong_beacon == [0; 32]`, and
    //    `verify_randomness_beacon_proof_json` refuses `--domain` derivation on `weak = true` (`R2-TB-03`)!
    let (v0, ref v0_sk) = l1_accounts[0];
    let (v1, _) = l1_accounts[1];
    let ct0 = pq_tkd_encrypt(
        &chain.tkd_mpk,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0x12; 32],
        &mut rng,
    );
    let ct1 = pq_tkd_encrypt(
        &chain.tkd_mpk,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0x34; 32],
        &mut rng,
    );
    let mint_rate = chain.next_block_gas_mint_rate_urta();
    let gas_tx = sign_passkey_tx(
        v0,
        "l1-0",
        1,
        SystemPrimitivePayload::BurnRtaForGas {
            recipient: v0,
            gas_amount: 10,
            max_burn_urta: 20 * mint_rate,
        },
        Some(v0_sk),
        None,
    );
    let unbond_tx = sign_passkey_tx(
        v0,
        "l1-0",
        2,
        SystemPrimitivePayload::InitiateUnbond {
            amount_urta: 100 * MICRO_RTA,
        },
        Some(v0_sk),
        None,
    );
    chain
        .apply_system_op(SystemOp::SubmitBeaconSeed {
            round: 1,
            account: v0,
            ciphertext: ct0,
        })
        .unwrap();
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![gas_tx, unbond_tx])
        .unwrap();
    // Force unlock timestamp into the past to verify the `NS_BEACON_BUF` unbond guard triggers independently!
    {
        let t = &mut chain
            .accounts
            .get_mut(&v0)
            .unwrap()
            .stake
            .as_mut()
            .unwrap()
            .unbonding[0];
        t.unlock_unix_ms = 1;
        t.unlock_height = 0;
    }
    let claim_tx = sign_passkey_tx(
        v0,
        "l1-0",
        3,
        SystemPrimitivePayload::ClaimUnbonded,
        Some(v0_sk),
        None,
    );
    let unbond_lock_err = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![claim_tx])
        .unwrap_err();
    assert!(
        unbond_lock_err.contains("BEACON_SEED_UNSETTLED_BOND_LOCKED"),
        "expected BEACON_SEED_UNSETTLED_BOND_LOCKED while unsettled seed exists, got: {unbond_lock_err}"
    );

    // Advance to `trigger_height` so round 1 freezes and enqueues its threshold derivation.
    while chain.height < trigger_height {
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap();
    }
    assert_eq!(chain.pending_syscalls.len(), 1);
    assert!(
        chain
            .apply_system_op(SystemOp::SubmitBeaconSeed {
                round: 1,
                account: v1,
                ciphertext: ct1,
            })
            .unwrap_err()
            .contains("BEACON_ROUND_COLLECTION_FROZEN"),
        "post-freeze seed must be rejected"
    );

    // Settle round 1 at height 4: only 1 committer < min_contributors=2 => `weak = true`!
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    assert_eq!(chain.latest_strong_beacon_round, 1);
    assert_eq!(
        chain.latest_strong_beacon, [0u8; 32],
        "weak round must NOT advance latest_strong_beacon"
    );
    let r1_key = beacon_round_state_key(1);
    let Some(BeaconNamespaceEntry::StrongBeacon { strong_beacon: sb1 }) =
        chain.beacon_entries.get(&r1_key)
    else {
        panic!("missing round 1 record");
    };
    assert!(sb1.weak, "round 1 with 1/2 contributors must be marked weak");
    assert_eq!(sb1.min_contributors, 2);

    let pk_pin = chain.fast_consensus.pk.digest();
    let tip = chain.finalized_chain.last().unwrap();
    let weak_env = BeaconProofEnvelope::Standalone(StandaloneBeaconProof {
        beacon_kind: "round".into(),
        chain_id: chain.chain_id.clone(),
        height: sb1.resolved_height,
        timestamp_unix_ms: sb1.resolved_timestamp_unix_ms,
        fast_beacon: None,
        strong_beacon_included: true,
        latest_strong_beacon: Some(sb1.beacon_output),
        strong_beacon_round: Some(1),
        randao_reveal: None,
        next_randao_commit: None,
        strong_beacon: Some(sb1.clone()),
        beacon_window_blocks: None,
        beacon_window_slots: None,
        threshold_entropy: false,
        finality: StandaloneFinalityAnchor::from_chain_block(tip, &chain.fast_consensus.pk),
        state_key: Some(ByteArray::new(r1_key)),
        state_proof: Some(chain.v8_state_proof(&r1_key).unwrap()),
    });
    let weak_bundle = rta_core::wire_codec::to_json_value(&weak_env).unwrap();
    let weak_derive_err = verify_randomness_beacon_proof_json(
        &weak_bundle,
        Some(&pk_pin),
        Some(("raffle", b"1")),
    )
    .unwrap_err();
    assert!(
        weak_derive_err.contains("BEACON_ROUND_WEAK"),
        "expected BEACON_ROUND_WEAK, got: {weak_derive_err}"
    );
    let v_weak = verify_randomness_beacon_proof_json(&weak_bundle, Some(&pk_pin), None).unwrap();
    assert!(v_weak.weak);

    // Wall-slot cadence & downtime recovery check (`R2-TB-08`): switch to `DEFAULT_STRONG_BEACON_WINDOW_SLOTS` (30),
    // simulate a 30-slot downtime gap (60 s), and confirm the very next block triggers round 2 cleanly!
    chain.beacon_window_slots = DEFAULT_STRONG_BEACON_WINDOW_SLOTS;
    chain.last_block_timestamp_ms += DEFAULT_STRONG_BEACON_WINDOW_SLOTS * 2_000;
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    assert!(
        chain.latest_strong_beacon_round >= 2 || !chain.pending_syscalls.is_empty(),
        "wall-slot StrongBeacon cadence must trigger round 2 immediately after 30-slot gap"
    );
}

#[test]
fn test_frontier_only_mtc_ledger_undo_and_expired_strong_beacon_retirement() {
    use rta_core::mtc_plants::{
        encode_mtc_serial, leaf_or_mtc_cert_smt_key, CertLifecycleStatus, CtCertRecord, MtcCaTrack,
        MtcLogEntry, TbsCertLogEntryParams, DER_ALG_ID_ML_DSA_65, RTA_DEFAULT_PEN,
    };

    let (mut full_chain, mut rng) = build_headless_test_chain(0x862D_BE21);
    let (mut frontier_chain, _) = build_headless_test_chain(0x862D_BE21);
    let genesis_ms = 1_780_000_000_000u64;
    full_chain.genesis_unix_ms = genesis_ms;
    full_chain.last_block_timestamp_ms = genesis_ms;
    frontier_chain.genesis_unix_ms = genesis_ms;
    frontier_chain.last_block_timestamp_ms = genesis_ms;

    let (alice_pk, _alice_sk) = ml_dsa_65::KG::keygen_from_seed(&rng.random());
    let alice = derive_account_id(
        CosePasskeyAlg::MlDsa65PostQuantum,
        &alice_pk.into_bytes(),
        0,
    );

    frontier_chain.cert_registry.mtc_logs = frontier_chain
        .cert_registry
        .mtc_logs
        .to_frontier_only_clone();
    assert!(frontier_chain.cert_registry.mtc_logs.is_frontier_only());

    // Build 2 Track A MTC entries and apply across 2 consecutive Simplex blocks (`prev_size == 1`
    // on block #2 exercises `LedgerUndo::capture` on a non-empty `frontier_only` MTC log, plus an
    // explicit failed block rollback at `prev_size == 1` to exercise `LedgerUndo::restore`!).
    let track_a = MtcCaTrack::TrackAPublicWebPki;
    for idx in 0..2u64 {
        let h = idx + 1;
        let nb = 1_780_000_000u64;
        let na = nb + 2_000 - 1; // lifetime_secs = 2_000 -> expected_expires = h + 1_000
        let spki_hash = [0x40 + idx as u8; 32];
        let cn = format!("undo-{idx}.example.com");
        let tbs_entry = (TbsCertLogEntryParams {
            issuer_ca_id: track_a.ca_id(RTA_DEFAULT_PEN),
            track: track_a,
            not_before_unix: nb,
            not_after_unix: na,
            common_name: cn.clone(),
            dns_sans: vec![cn.clone()],
            ip_sans: vec![],
            uri_sans: vec![],
            email_sans: vec![],
            spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
            spki_sha256: spki_hash,
            subject_key_id: None,
            authority_key_id: None,
            aia_ca_issuers_url: None,
        })
        .encode_entry()
        .unwrap();
        let entry_tls = MtcLogEntry::new_tbs_cert(tbs_entry).encode().unwrap();
        let serial_be = encode_mtc_serial(1, idx).unwrap().to_be_bytes();
        let smt_key = leaf_or_mtc_cert_smt_key(&full_chain.ica_ski, RTA_DEFAULT_PEN, &serial_be);
        let op = SystemOp::AppendMtcLogEntry {
            track: track_a,
            expected_log_number: 1,
            expected_index: idx,
            entry_tls: ByteBuf::from(entry_tls),
            record_key: ByteArray::new(smt_key),
            height: h,
            record: CtCertRecord {
                serial_bytes: ByteBuf::from(serial_be.to_vec()),
                subject_dn: format!("CN={cn}"),
                spki_sha256: ByteArray::new(spki_hash),
                logged_at_height: h,
                updated_at_height: h,
                expires_at_height: h + 1_000,
                status: CertLifecycleStatus::Active,
                expires_at_unix_secs: na,
            },
            owner: alice,
        };
        let ts = genesis_ms + h * 2_000;
        if idx == 1 {
            // Exercise `LedgerUndo::restore` when `frontier_only` Track A already has `prev_size == 1`:
            let bad_follow_op = SystemOp::RevokeCertRecord {
                record_key: ByteArray::new([0xFF; 32]),
                height: h,
                reason_code: 1,
                revocation_utc: "20260601000000Z".into(),
            };
            assert!(frontier_chain
                .prepare_simplex_block(
                    AccountId::GATEWAY_PROPOSER,
                    h,
                    ts,
                    h,
                    [0x99; 32],
                    vec![op.clone(), bad_follow_op],
                    vec![],
                )
                .is_err());
            assert_eq!(
                frontier_chain.cert_registry.mtc_logs.current_log(track_a).tree_size(),
                1
            );
        }
        let prep_full = full_chain
            .prepare_simplex_block(
                AccountId::GATEWAY_PROPOSER,
                h,
                ts,
                h,
                [0x20 + idx as u8; 32],
                vec![op.clone()],
                vec![],
            )
            .unwrap();
        let (blk_full, _) = full_chain
            .finalize_prepared_simplex_block(prep_full, None)
            .unwrap();

        let prep_fo = frontier_chain
            .prepare_simplex_block(
                AccountId::GATEWAY_PROPOSER,
                h,
                ts,
                h,
                [0x20 + idx as u8; 32],
                vec![op],
                vec![],
            )
            .unwrap();
        let (blk_fo, _) = frontier_chain
            .finalize_prepared_simplex_block(prep_fo, None)
            .unwrap();
        assert_eq!(blk_fo.ct_mmb_root, blk_full.ct_mmb_root);
        assert_eq!(blk_fo.block_state_root, blk_full.block_state_root);
    }

    // Verify `StrongBeacon` syscall expiry retires `round = 1` as `weak = true`, purges
    // `beacon_buffer`, leaves `latest_strong_beacon` unchanged, and advances to `round = 2`!
    let (mut bchain, mut brng) = build_headless_test_chain(0x862D_BE22);
    bchain.genesis_unix_ms = genesis_ms;
    bchain.last_block_timestamp_ms = genesis_ms;
    bchain.beacon_window_slots = 2;
    let mpk_cbor = cbor2::to_canonical_vec(&bchain.tkd_mpk).unwrap();
    let mut members = BTreeMap::new();
    let mut share_coms = BTreeMap::new();
    for i in 1..=13u32 {
        let (s_acct, s_pk, _) =
            register_pq_account(&mut bchain, &mut brng, &format!("bl2-{i}"), 5_000 * MICRO_RTA, 0);
        bchain
            .move_genesis_l1_bond_to_l2_signer(s_acct, 5_000 * MICRO_RTA)
            .unwrap();
        let ek = rta_zk::kem_delivery::ml_kem_768_keygen_from_seed([i as u8; 32], [i as u8; 32]).0;
        bchain.l2_signers.insert(
            s_acct,
            L2SignerRegistration {
                account: s_acct,
                auth_pk: ByteArray::new(s_pk),
                kem_ek: ByteBuf::from(ek.to_vec()),
                endpoint_hint: format!("127.0.0.1:{}", 31000 + i),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
        members.insert(i, s_acct);
        share_coms.insert(i, ByteArray::new([i as u8; 32]));
    }
    bchain
        .bootstrap_committee_epoch(CommitteeEpochState {
            key_slot: ThresholdKeySlot::Tkd,
            epoch: 1,
            threshold: 9,
            public_key_bytes: mpk_cbor.into(),
            members,
            share_commitments: share_coms,
            pending_reshare: None,
            transport_keys: BTreeMap::new(),
            pair_versions: BTreeMap::new(),
            pairwise_seed_commitments: BTreeMap::new(),
            active_signing_disputes: BTreeMap::new(),
        })
        .unwrap();
    let (val, _, vsk) =
        register_pq_account(&mut bchain, &mut brng, "val-1", 20 * MICRO_RTA, 50 * MICRO_RTA);
    bchain.beacon_l1_validators = vec![val].into_iter().collect();
    let round1_scope = TkdIdentityScope::BeaconRound { round: 1 }
        .canonical_scope_for_chain(&bchain.chain_id);
    let ct1 = pq_tkd_encrypt(
        &bchain.tkd_mpk,
        &round1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0x55u8; 32],
        &mut brng,
    );
    let burn_tx = rta_core::chain_kernel::sign_passkey_tx_for_chain(
        &bchain.chain_id,
        val,
        "val-1",
        1,
        SystemPrimitivePayload::BurnRtaForGas {
            recipient: val,
            gas_amount: 60,
            max_burn_urta: 5 * MICRO_RTA,
        },
        Some(&vsk),
        None,
    );
    let seed_tx = rta_core::chain_kernel::sign_passkey_tx_for_chain(
        &bchain.chain_id,
        val,
        "val-1",
        2,
        SystemPrimitivePayload::SubmitBeaconSeed {
            beacon_round: 1,
            ciphertext: ct1,
        },
        Some(&vsk),
        None,
    );
    // Block #1 at +2s seals pending genesis accounts + commits seed for round 1:
    let _ = bchain
        .execute_simplex_block(
            AccountId::GATEWAY_PROPOSER,
            1,
            genesis_ms + 2_000,
            1,
            [1; 32],
            vec![],
            vec![burn_tx, seed_tx],
        )
        .unwrap();
    assert_eq!(bchain.beacon_buffer.len(), 1);
    let orig_strong = bchain.latest_strong_beacon;
    // Block #2 at +6s (`effective_slot = 3 >= 2`) enqueues StrongBeacon syscall for round 1:
    let _ = bchain
        .execute_simplex_block(
            AccountId::GATEWAY_PROPOSER,
            2,
            genesis_ms + 6_000,
            2,
            [2; 32],
            vec![],
            vec![],
        )
        .unwrap();
    assert_eq!(bchain.pending_syscalls.len(), 1);
    let round1_call_id = bchain.pending_syscalls[0].call_id();
    let exp_h = bchain.pending_syscalls[0]
        .execution()
        .unwrap()
        .context
        .expires_at_height;
    // Advance strictly past `exp_h` (`exp_h + 1`) without delivering threshold receipt -> round 1 expires cleanly!
    for h in 3..=(exp_h + 1) {
        let _ = bchain
            .execute_simplex_block(
                AccountId::GATEWAY_PROPOSER,
                h,
                genesis_ms + (h + 4) * 2_000,
                h,
                [3; 32],
                vec![],
                vec![],
            )
            .unwrap();
    }
    assert!(
        bchain.pending_syscalls.iter().all(|c| c.call_id() != round1_call_id),
        "expired round 1 StrongBeacon syscall must be retired"
    );
    assert!(
        bchain.beacon_buffer.is_empty(),
        "expired StrongBeacon round must purge NS_BEACON_BUF"
    );
    assert_eq!(bchain.latest_strong_beacon_round, 1);
    assert_eq!(bchain.latest_strong_beacon, orig_strong);
    let Some(BeaconNamespaceEntry::StrongBeacon { strong_beacon }) =
        bchain.beacon_entries.get(&beacon_round_state_key(1))
    else {
        panic!("expected retired weak StrongBeaconRecord for round 1");
    };
    assert!(strong_beacon.weak);
    assert_eq!(strong_beacon.contributor_count, 0);
}

#[test]
fn pruned_beacon_seeds_replay_and_stalled_window_releases_bonds() {
    use rta_core::block::{StoredCanonicalBlock, SysOpWitnessEntry};
    let (mut chain, mut rng) = build_headless_test_chain(0xBEC0);
    let genesis = 1_750_000_000_000;
    chain.genesis_unix_ms = genesis;
    chain.last_block_timestamp_ms = genesis;
    chain.beacon_window_slots = 2;
    let (val, _, sk) =
        register_pq_account(&mut chain, &mut rng, "val", 50 * MICRO_RTA, 10 * MICRO_RTA);
    let (leader, _, _) = register_pq_account(&mut chain, &mut rng, "leader", 50 * MICRO_RTA, 0);
    chain.set_beacon_l1_validators([
        val,
        leader,
        AccountId::from_u128(1 << 64),
        AccountId::from_u128(2 << 64),
    ]);
    chain.clear_genesis_system_ops();
    let snapshot = chain.export_ledger_snapshot();
    let scope =
        TkdIdentityScope::BeaconRound { round: 1 }.canonical_scope_for_chain(&chain.chain_id);
    let mut seed = |byte| {
        pq_tkd_encrypt(
            &chain.tkd_mpk,
            &scope,
            DEFAULT_STRONG_BEACON_IDENTITY,
            &[byte; 32],
            &mut rng,
        )
    };
    let op = SystemOp::SubmitBeaconSeed {
        round: 1,
        account: leader,
        ciphertext: seed(9),
    };
    let sign = |nonce, payload| sign_passkey_tx(val, "val", nonce, payload, Some(&sk), None);
    let fallback = sign(
        2,
        SystemPrimitivePayload::SubmitBeaconSeed {
            beacon_round: 1,
            ciphertext: seed(8),
        },
    );
    let (canon, mut w) = fallback.split_witness();
    assert_eq!(canon.tx_id(), fallback.signing_digest());
    assert_eq!(canon.reattach_witness(&w).unwrap(), fallback);
    w.beacon_seed.as_mut().unwrap().encrypted_payload[0] ^= 1;
    assert!(canon.reattach_witness(&w).is_err());
    let (sys, mut sw) = op.split_witness();
    assert_eq!(sys.reattach_witness(&sw).unwrap(), op);
    let SysOpWitnessEntry::BeaconSeed { ciphertext } = &mut sw else {
        panic!()
    };
    ciphertext.kem_packed[0] ^= 1;
    assert!(sys.reattach_witness(&sw).is_err());
    assert!(chain
        .apply_system_op(sys.into_witness_free_sysop().unwrap())
        .is_err());
    let txs = vec![
        sign(
            1,
            SystemPrimitivePayload::BurnRtaForGas {
                recipient: val,
                gas_amount: 60,
                max_burn_urta: 5 * MICRO_RTA,
            },
        ),
        fallback,
        sign(
            3,
            SystemPrimitivePayload::InitiateUnbond {
                amount_urta: MICRO_RTA,
            },
        ),
    ];
    let first = chain
        .execute_simplex_block(leader, 1, genesis + 2_000, 1, [1; 32], vec![op], txs)
        .unwrap();
    assert_eq!(first.gas_consumed, 52);
    assert_eq!(chain.beacon_buffer.len(), 2);
    let first_header = first.to_standalone_simplex_header(chain.latest_strong_beacon, 0, None);
    let cold = StoredCanonicalBlock::from_finalized(first_header, &first, "cold");
    assert!(cbor2::serialized_size(&cold).unwrap() < 4096);
    let mut replay = build_headless_test_chain(0xBEC0).0;
    replay.restore_ledger_snapshot(snapshot).unwrap();
    replay.replay_canonical_block(&cold, None).unwrap();
    assert_eq!(replay.v8_state_root(), chain.v8_state_root());
    assert!(replay
        .beacon_buffer
        .values()
        .all(|r| r.ciphertext.is_none()));
    let bond = chain.accounts[&val].validator_bond();
    let ts = genesis + UNBOND_COOLDOWN_MS + 4_000;
    let claim = sign(4, SystemPrimitivePayload::ClaimUnbonded);
    assert!(chain
        .execute_simplex_block(leader, 2, ts, 2, [2; 32], vec![], vec![claim.clone()])
        .unwrap_err()
        .contains("BEACON_SEED_UNSETTLED_BOND_LOCKED"));
    let retired = chain
        .execute_simplex_block(leader, 2, ts, 2, [2; 32], vec![], vec![])
        .unwrap();
    assert!(chain.beacon_buffer.is_empty());
    assert_eq!(chain.accounts[&val].validator_bond(), bond);
    let BeaconNamespaceEntry::StrongBeacon {
        strong_beacon: result,
    } = &chain.beacon_entries[&beacon_round_state_key(1)]
    else {
        panic!()
    };
    assert!(result.weak && result.slashed_contributors.is_empty());
    assert_eq!(chain.latest_strong_beacon, [0; 32]);
    let header =
        retired.to_standalone_simplex_header(chain.latest_strong_beacon, 1, Some(result.clone()));
    replay
        .replay_canonical_block(
            &StoredCanonicalBlock::from_finalized(header, &retired, "cold"),
            None,
        )
        .unwrap();
    assert_eq!(chain.v8_state_root(), replay.v8_state_root());
    assert_eq!(chain.header_log_frontier.root_hash(), replay.header_log_frontier.root_hash());
    chain
        .execute_simplex_block(leader, 3, ts + 1, 3, [3; 32], vec![], vec![claim])
        .unwrap();
    assert_eq!(chain.accounts[&val].unbonding_total(), 0);
}
