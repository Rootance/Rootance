use super::*;

#[test]
fn public_transport_cold_and_cached_derivation() {
    use std::time::Instant;
    let scope = "chain:bench|beacon-round:7";
    let derive = || derive_public_transport_keypair("bench", scope, "seed");
    let start = Instant::now();
    let (pk, sk) = derive();
    let cold = start.elapsed();
    let start = Instant::now();
    for _ in 0..10_000 {
        std::hint::black_box(derive());
    }
    let hit = start.elapsed() / 10_000;
    eprintln!("public transport cold {cold:?}, average cache hit {hit:?}");
    // Relative to the cold RLWE keygen, so scheduler noise on shared CI hosts cannot flip it.
    assert!(hit * 100 < cold, "cache hit {hit:?} vs cold {cold:?}");
    let (again, _) = derive();
    assert!(Arc::ptr_eq(&pk.b_tpk_packed, &again.b_tpk_packed));
    rta_core::pq_vetkd::verify_transport_keypair(&pk, &sk).unwrap();
}

#[test]
fn permanent_timelock_replays_from_canonical_gateway_block() {
    use rta_core::block::{CanonicalSysOpEntry, StoredCanonicalBlock, SysOpWitnessEntry};
    use rta_core::chain_kernel::GatewayOperation;
    let (mut chain, mut rng, shares) = headless_chain_with_shares(501);
    let (payer, _, _) =
        register_pq_account(&mut chain, &mut rng, "payer", 20 * MICRO_QTN, 5 * MICRO_QTN);
    chain.pending_system_ops.clear();
    let scope = VetKdIdentityScope::TimeLockUnixSec {
        unlock_unix_secs: 1,
    }
    .canonical_scope_for_chain(&chain.chain_id);
    let id = DEFAULT_PUBLIC_TIMELOCK_IDENTITY;
    let (pk, sk) = derive_public_transport_keypair(&chain.chain_id, &scope, id);
    let (parts, _) = derive_quorum_encrypted_vetkd_shares(
        &shares,
        &[1, 2],
        101,
        1,
        &scope,
        id,
        None,
        &pk,
        &mut rng,
    )
    .unwrap();
    let agg = aggregate_encrypted_vetkd_shares(&parts, 2).unwrap();
    let packed = client_recover_and_verify_identity_key(&chain.vetkd_mpk, &sk, &scope, id, &agg)
        .unwrap()
        .to_compact_cbor_bytes()
        .unwrap();
    let parent = chain.export_ledger_snapshot();
    let operation = |height, bytes: Vec<u8>| GatewayOperation {
        payer_account: payer,
        sponsor: Some((payer, "test".into())),
        gas_cost: 50,
        note: "archive".into(),
        ops: vec![SystemOp::ArchivePublicTimelockKey {
            unlock_unix_secs: 1,
            height,
            timestamp_unix_ms: 1_000,
            packed_sk_cbor: bytes.into(),
            master_key_id: None,
        }],
        at_height: Some(height),
    };
    let balance = chain.accounts[&payer].clone();
    let gas = chain.cumulative_gas_consumed;
    for rejected in [operation(1, vec![0]), operation(2, packed.clone())] {
        assert!(chain
            .settle_gateway_operation(AccountId::GATEWAY_PROPOSER, rejected)
            .is_err());
        assert_eq!(chain.accounts[&payer], balance);
        assert_eq!((chain.height, chain.cumulative_gas_consumed), (0, gas));
        assert!(!chain
            .beacon_entries
            .contains_key(&timelock_utc_state_key(1)));
    }
    let (block, _) = chain
        .settle_gateway_operation(AccountId::GATEWAY_PROPOSER, operation(1, packed.clone()))
        .unwrap();
    let (entry, witness) = block.system_ops[0].split_witness();
    assert!(matches!(entry, CanonicalSysOpEntry::Standard { .. }));
    assert_eq!(witness, SysOpWitnessEntry::None);
    assert_eq!(
        entry.into_witness_free_sysop().unwrap(),
        block.system_ops[0]
    );
    let header = block.to_standalone_simplex_header(chain.latest_strong_beacon, 0, None);
    let stored = StoredCanonicalBlock::from_finalized(header, &block, "archive");
    let bytes = cbor2::to_canonical_vec(&stored).unwrap();
    assert!(
        bytes.len() < packed.len() + 4096,
        "key must be stored only once"
    );
    let stored: StoredCanonicalBlock = cbor2::from_slice(&bytes).unwrap();
    let expected_log = chain.header_log_frontier.root_hash();
    let expected_balance = chain.accounts[&payer].liquid_uqtn;
    chain.restore_ledger_snapshot(parent).unwrap();
    let mut tampered = stored.clone();
    tampered.gateway_fee.as_mut().unwrap().gas_cost = 0;
    assert!(chain.replay_canonical_block(&tampered, None).is_err());
    let (replayed, delta) = chain.replay_canonical_block(&stored, None).unwrap();
    assert_eq!(replayed.gateway_fee, block.gateway_fee);
    assert_eq!(chain.v8_state_root(), block.state_root);
    assert_eq!(chain.header_log_frontier.root_hash(), expected_log);
    assert_eq!(chain.accounts[&payer].liquid_uqtn, expected_balance);
    assert_eq!(
        delta.accounts[&payer].as_ref().unwrap().liquid_uqtn,
        expected_balance
    );
    let key = timelock_utc_state_key(1);
    let Some(BeaconNamespaceEntry::PublicTimelockKey { timelock_key }) =
        &delta.beacon_entries[&key]
    else {
        panic!("missing public key delta")
    };
    assert_eq!(timelock_key.packed_sk_cbor.as_slice(), packed);
}

#[test]
fn key_scoped_timelock_utc_archive_isolation_and_replay() {
    use fips204::traits::Signer;
    use rta_core::pq_vetkd::lifecycle::{MasterBudget, MasterLifecycleStatus, Purpose};
    use rta_core::pq_vetkd::run_pq_vetkd_dkg_with_rho;
    use rta_core::state_delta::{timelock_utc_key_scoped_state_key, VetKdMasterRecord};

    let (mut chain, mut rng, k0_shares) = headless_chain_with_shares(0x71E1_0C4B);
    let unlock_secs = 1_800_000_000u64; // 2027-01-15 UTC (inside 2027..2057 UtcLong)
    let genesis_ms = (unlock_secs + 2) * 1_000;
    chain.genesis_unix_ms = genesis_ms;
    chain.last_block_timestamp_ms = genesis_ms;
    chain.beacon_window_blocks = 0;
    chain.beacon_window_slots = 0;

    let (l2_seeds, _) = setup_2_of_4_l2_committee(&mut chain, &mut rng);

    // Derive K_1 sharing `rho_a = chain.vetkd_mpk.rho_a` for 30-year tiered `UtcLong`.
    let prf = setup_pairwise_prf_network(4, &mut rng);
    let (k1_mpk, k1_shares) = run_pq_vetkd_dkg_with_rho(
        1,
        3,
        &[1, 2, 3, 4],
        4,
        &prf,
        *chain.vetkd_mpk.rho_a,
        &mut rng,
    )
    .unwrap();
    let k1_id = k1_mpk.master_key_id().unwrap();
    let mut k1_anchors = BTreeMap::new();
    for (&nid, sh) in &k1_shares {
        k1_anchors.insert(
            nid,
            ByteArray::new(sh.public_anchor.anchor_commitment(sh.epoch, sh.node_id).unwrap()),
        );
    }
    let k1_purpose = Purpose::UtcLong {
        first_year: 2027,
        span_years: 30,
        tiered: true,
    };
    let k1_pairs: BTreeMap<_, _> = [(1, 2), (1, 3), (2, 3), (1, 4), (2, 4), (3, 4)]
        .into_iter()
        .map(|(i, j)| {
            (
                (i, j),
                rta_core::pq_vetkd::protocol::epoch_pair_commitment(
                    &chain.chain_id,
                    &k1_id,
                    1,
                    (i, j),
                    1,
                    prf[&i].peer_seed(j).unwrap(),
                )
                .unwrap()
                .into(),
            )
        })
        .collect();
    let k1_rec = VetKdMasterRecord {
        master_key_id: ByteArray::new(k1_id),
        generation: 1,
        purpose: k1_purpose,
        status: MasterLifecycleStatus::Active,
        mpk: k1_mpk.clone(),
        budget: MasterBudget::prepare(k1_id.into(), k1_purpose).unwrap(),
        activated_epoch: 1,
        activated_height: chain.next_block_height().unwrap(),
        anchor_commitments: k1_anchors,
        epoch_slots_used: BTreeMap::new(),
        epoch_pool_capacity: [(1, 64)].into(),
        pair_commitments: k1_pairs,
        prior_anchor_generations: BTreeMap::new(),
        retired_effective_height: None,
        authority: None,
        plan_id: ByteArray::new([0xAA; 32]),
    };
    let ready_digest =
        Chain::vetkd_master_readiness_digest(&chain.chain_id, &k1_rec).unwrap();
    let mut ready_sigs = BTreeMap::new();
    for nid in [1u32, 2, 3, 4] {
        let (_, sk) = ml_dsa_65::KG::keygen_from_seed(&l2_seeds[&nid]);
        ready_sigs.insert(
            nid,
            ByteBuf::from(
                sk.try_sign(&ready_digest, b"QTN-VETKD-MASTER-READY-SIG-V1")
                    .unwrap()
                    .to_vec(),
            ),
        );
    }

    let pre_snap = chain.export_ledger_snapshot();
    let mut blocks = Vec::new();
    chain
        .apply_system_op(SystemOp::RegisterVetKdMaster {
            master_record: k1_rec,
            readiness_signatures: ready_sigs,
        })
        .unwrap();
    blocks.push(
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap(),
    );

    // Encrypt two distinct plaintexts to the SAME `unlock_secs`, one under K0 and one under K1.
    let scope = VetKdIdentityScope::TimeLockUnixSec {
        unlock_unix_secs: unlock_secs,
    };
    let canister_scope = scope.canonical_scope_for_chain(&chain.chain_id);
    let ct_k0 = pq_vetkd_encrypt(
        &chain.vetkd_mpk,
        &canister_scope,
        DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
        b"legacy-k0-secret",
        &mut rng,
    );
    let ct_k1 = pq_vetkd_encrypt(
        &k1_mpk,
        &canister_scope,
        DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
        b"long-horizon-k1-secret",
        &mut rng,
    );

    // Derive and archive BOTH K0 (legacy key) and K1 (key-scoped `"TL2|"`) at the exact same unlock_secs!
    let (tpk, tsk) = derive_public_transport_keypair(
        &chain.chain_id,
        &canister_scope,
        DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
    );
    let derive_packed = |mpk: &rta_core::pq_vetkd::VetKdIbeMasterPublicKeyV3,
                         shares: &BTreeMap<u32, rta_core::pq_vetkd::ReplicaVetKdShare>,
                         signers: &[u32],
                         sid: u64,
                         r: &mut ChaCha20Rng| {
        let (enc_shares, _) = derive_quorum_encrypted_vetkd_shares(
            shares,
            signers,
            sid,
            1,
            &canister_scope,
            DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
            None,
            &tpk,
            r,
        )
        .unwrap();
        let agg = aggregate_encrypted_vetkd_shares(&enc_shares, signers.len()).unwrap();
        let sk = client_recover_and_verify_identity_key(
            mpk,
            &tsk,
            &canister_scope,
            DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
            &agg,
        )
        .unwrap();
        ByteBuf::from(sk.to_compact_cbor_bytes().unwrap())
    };
    let packed_k0 = derive_packed(&chain.vetkd_mpk, &k0_shares, &[1, 2], 101, &mut rng);
    let packed_k1 = derive_packed(&k1_mpk, &k1_shares, &[1, 2, 3], 102, &mut rng);

    let archive_h = chain.next_block_height().unwrap();
    let archive_ts = chain.last_block_timestamp_ms + 2_000;
    // Guardrail: legacy K0 archive MUST use `master_key_id: None`, never `Some(k0_id)`.
    let k0_id = chain.vetkd_mpk.master_key_id().unwrap();
    assert_eq!(
        chain
            .apply_system_op(SystemOp::ArchivePublicTimelockKey {
                unlock_unix_secs: unlock_secs,
                height: archive_h,
                timestamp_unix_ms: archive_ts,
                packed_sk_cbor: packed_k0.clone(),
                master_key_id: Some(ByteArray::new(k0_id)),
            })
            .unwrap_err(),
        "USE_LEGACY_ARCHIVE_FOR_K0"
    );
    chain
        .apply_system_op(SystemOp::ArchivePublicTimelockKey {
            unlock_unix_secs: unlock_secs,
            height: archive_h,
            timestamp_unix_ms: archive_ts,
            packed_sk_cbor: packed_k0,
            master_key_id: None,
        })
        .unwrap();
    chain
        .apply_system_op(SystemOp::ArchivePublicTimelockKey {
            unlock_unix_secs: unlock_secs,
            height: archive_h,
            timestamp_unix_ms: archive_ts,
            packed_sk_cbor: packed_k1,
            master_key_id: Some(ByteArray::new(k1_id)),
        })
        .unwrap();
    blocks.push(
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap(),
    );

    // Verify both entries coexist cleanly without colliding and decrypt strictly their own ciphertexts!
    let k0_entry = chain.beacon_entries.get(&timelock_utc_state_key(unlock_secs)).unwrap();
    let k1_entry = chain
        .beacon_entries
        .get(&timelock_utc_key_scoped_state_key(&k1_id, unlock_secs))
        .unwrap();
    let BeaconNamespaceEntry::PublicTimelockKey { timelock_key: tl0 } = k0_entry else {
        panic!("expected K0 timelock");
    };
    let BeaconNamespaceEntry::PublicTimelockKey { timelock_key: tl1 } = k1_entry else {
        panic!("expected K1 timelock");
    };
    assert_eq!(tl0.master_key_id, None);
    assert_eq!(tl1.master_key_id, Some(ByteArray::new(k1_id)));
    let rec_sk0 =
        VetKdDerivedIdentityKeyV3::from_cbor_bytes(&chain.vetkd_mpk, &tl0.packed_sk_cbor).unwrap();
    let rec_sk1 =
        VetKdDerivedIdentityKeyV3::from_cbor_bytes(&k1_mpk, &tl1.packed_sk_cbor).unwrap();
    assert_eq!(
        vetkd_ibe_decrypt(&chain.vetkd_mpk, &rec_sk0, &ct_k0).unwrap(),
        b"legacy-k0-secret"
    );
    assert_eq!(
        vetkd_ibe_decrypt(&k1_mpk, &rec_sk1, &ct_k1).unwrap(),
        b"long-horizon-k1-secret"
    );
    // Cross-master decryption MUST fail!
    assert!(vetkd_ibe_decrypt(&k1_mpk, &rec_sk1, &ct_k0).is_err());
    assert!(vetkd_ibe_decrypt(&chain.vetkd_mpk, &rec_sk0, &ct_k1).is_err());
    assert!(k1_purpose.check_scope(&scope).is_ok());

    // Replay & cold restore verify bit-identical V8 roots.
    let expected_root = chain.v8_state_root();
    let exported_entries: Vec<([u8; 32], Vec<u8>)> = chain
        .export_full_state_delta()
        .to_kv_writes()
        .unwrap()
        .into_iter()
        .filter_map(|(k, v)| Some((k, v?)))
        .collect();
    let static_anchor = chain.export_genesis_static_anchor();
    let last_hdr = chain.last_block_header_hash;
    let fast_pk = chain.fast_consensus.pk.clone();

    chain.restore_ledger_snapshot(pre_snap).unwrap();
    for blk in &blocks {
        chain.replay_block(blk, &fast_pk).unwrap();
        assert_eq!(chain.v8_state_root(), blk.state_root);
    }
    assert_eq!(chain.v8_state_root(), expected_root);

    let (mut restored, _) = build_headless_test_chain(0x71E1_0C4B);
    restored
        .restore_from_state_entries(&static_anchor, last_hdr, exported_entries)
        .unwrap();
    assert_eq!(restored.v8_state_root(), expected_root);
    assert!(restored
        .beacon_entries
        .contains_key(&timelock_utc_state_key(unlock_secs)));
    assert!(restored
        .beacon_entries
        .contains_key(&timelock_utc_key_scoped_state_key(&k1_id, unlock_secs)));
    assert!(restored.vetkd_masters.contains_key(&k1_id));
}
