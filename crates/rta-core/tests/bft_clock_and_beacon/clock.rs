use super::*;

#[test]
fn bft_wall_clock_same_slot_burst_emission_unbond_cooldown_and_randao_enforcement() {
    let (mut chain, mut rng) = build_headless_test_chain(0xBF7C_10C4);
    let genesis_ms = 1_750_000_000_000u64;
    chain.genesis_unix_ms = genesis_ms;
    chain.last_block_timestamp_ms = genesis_ms;

    let (val1, _, val1_sk) =
        register_pq_account(&mut chain, &mut rng, "val1", 500 * MICRO_RTA, 20 * MICRO_RTA);
    chain.clear_genesis_system_ops();

    let val1_seed = derive_validator_randao_master_seed(&[0xA1; 32]);
    let (r0, _) = derive_randao_step(&val1_seed, &chain.chain_id, val1, 0);
    let c0 = compute_randao_commit(&chain.chain_id, val1, 0, &r0);
    chain.accounts.get_mut(&val1).unwrap().set_randao_commit(c0);

    let mint_rate = chain.next_block_gas_mint_rate_urta();
    let burn_tx = sign_passkey_tx(
        val1,
        "val1",
        1,
        SystemPrimitivePayload::BurnRtaForGas {
            recipient: val1,
            gas_amount: 40,
            max_burn_urta: 50 * mint_rate,
        },
        Some(&val1_sk),
        None,
    );

    let genesis_snap = chain.export_ledger_snapshot();

    // 1. Omitting RANDAO reveal or flipping 1 bit MUST fail with `INVALID_RANDAO_REVEAL`!
    let omit_err = chain
        .execute_simplex_block(val1, 1, genesis_ms + 2_000, 1, [0x11; 32], vec![], vec![])
        .unwrap_err();
    assert!(
        omit_err.contains("INVALID_RANDAO_REVEAL"),
        "expected INVALID_RANDAO_REVEAL on omitted reveal, got: {omit_err}"
    );
    let (mut bad_r0, c1_bad) = derive_randao_step(&val1_seed, &chain.chain_id, val1, 0);
    bad_r0[7] ^= 0x01;
    let flip_err = chain
        .execute_simplex_block_with_randao(
            val1,
            1,
            genesis_ms + 2_000,
            1,
            [0x11; 32],
            Some((bad_r0, c1_bad)),
            vec![],
            vec![],
        )
        .unwrap_err();
    assert!(
        flip_err.contains("INVALID_RANDAO_REVEAL"),
        "expected INVALID_RANDAO_REVEAL on bit flip, got: {flip_err}"
    );

    // 2. Five burst blocks inside slot 1 (`+2000, +2100, +2200, +2300, +2400 ms`):
    //    total emission across all 5 blocks equals ONE single 2-second slot!
    let mut burst_blocks = Vec::new();
    for i in 0..5u64 {
        let nonce = chain.accounts[&val1].randao_nonce();
        let (rk, ck_next) = derive_randao_step(&val1_seed, &chain.chain_id, val1, nonce);
        let txs = if i == 0 {
            vec![burn_tx.clone()]
        } else {
            vec![]
        };
        let blk = chain
            .execute_simplex_block_with_randao(
                val1,
                i + 1,
                genesis_ms + 2_000 + i * 100,
                i + 1,
                [0u8; 32],
                Some((rk, ck_next)),
                vec![],
                txs,
            )
            .unwrap();
        if i == 0 {
            assert_eq!(blk.emission_slots, 1);
            assert!(blk.pos_seal.base_emission_urta > 0);
        } else {
            assert_eq!(
                blk.emission_slots, 0,
                "same-slot burst block #{} must emit 0 slots",
                blk.height
            );
            assert_eq!(blk.pos_seal.base_emission_urta, 0);
        }
        assert_eq!(blk.block_entropy, chain.fast_beacon);
        burst_blocks.push(blk);
    }
    assert_eq!(burst_blocks.iter().map(|b| b.emission_slots).sum::<u64>(), 1);

    let post_burst_snap = chain.export_ledger_snapshot();
    chain.restore_ledger_snapshot(genesis_snap).unwrap();
    for blk in &burst_blocks {
        chain.replay_simplex_block(blk).unwrap();
        assert_eq!(chain.v8_state_root(), blk.state_root);
    }
    assert_eq!(
        chain.export_ledger_snapshot().last_block_header_hash,
        post_burst_snap.last_block_header_hash
    );

    let mut tampered = burst_blocks.last().unwrap().clone();
    tampered.pos_seal.randao_reveal[0] ^= 0x80;
    assert_ne!(tampered.recompute_state_root(), tampered.block_state_root);

    // 3. Physical wall-clock unbonding cooldown (`unlock_unix_ms`):
    let unbond_ts = genesis_ms + 4_000;
    let (rk5, ck6) = derive_randao_step(&val1_seed, &chain.chain_id, val1, 5);
    let unbond_tx = sign_passkey_tx(
        val1,
        "val1",
        2,
        SystemPrimitivePayload::InitiateUnbond {
            amount_urta: 100 * MICRO_RTA,
        },
        Some(&val1_sk),
        None,
    );
    chain
        .execute_simplex_block_with_randao(
            val1,
            6,
            unbond_ts,
            6,
            [0; 32],
            Some((rk5, ck6)),
            vec![],
            vec![unbond_tx],
        )
        .unwrap();
    assert_eq!(
        chain.accounts[&val1]
            .stake
            .as_ref()
            .unwrap()
            .unbonding[0]
            .unlock_unix_ms,
        unbond_ts + UNBOND_COOLDOWN_MS
    );

    let claim_unbonded = sign_passkey_tx(
        val1,
        "val1",
        3,
        SystemPrimitivePayload::ClaimUnbonded,
        Some(&val1_sk),
        None,
    );
    let (rk6, ck7) = derive_randao_step(&val1_seed, &chain.chain_id, val1, 6);
    let early_err = chain
        .execute_simplex_block_with_randao(
            val1,
            7,
            unbond_ts + UNBOND_COOLDOWN_MS - 1,
            7,
            [0; 32],
            Some((rk6, ck7)),
            vec![],
            vec![claim_unbonded.clone()],
        )
        .unwrap_err();
    assert!(
        early_err.contains("UNBOND_COOLDOWN_ACTIVE"),
        "got: {early_err}"
    );

    let liq_before = chain.accounts[&val1].liquid_urta;
    let val_pool_before = chain.accounts[&AccountId::VALIDATOR_POOL].liquid_urta;
    let blk_unlocked = chain
        .execute_simplex_block_with_randao(
            val1,
            7,
            unbond_ts + UNBOND_COOLDOWN_MS,
            7,
            [0; 32],
            Some((rk6, ck7)),
            vec![],
            vec![claim_unbonded],
        )
        .unwrap();
    assert_eq!(blk_unlocked.height, 7);
    let proposer_bonus = val_pool_before + blk_unlocked.validator_pool_urta
        - chain.accounts[&AccountId::VALIDATOR_POOL].liquid_urta;
    assert_eq!(
        chain.accounts[&val1].liquid_urta,
        liq_before + 100 * MICRO_RTA + proposer_bonus
    );

    // 4. Unbiased Fisher-Yates dACME attestor subset selection determinism & uniqueness:
    let candidates: Vec<u32> = (1..=32).collect();
    let sub1 = select_dacme_attestor_subset(
        &candidates,
        13,
        &chain.chain_id,
        7,
        &chain.fast_beacon,
        &chain.latest_strong_beacon,
        b"example.com",
    );
    let sub2 = select_dacme_attestor_subset(
        &candidates,
        13,
        &chain.chain_id,
        7,
        &chain.fast_beacon,
        &chain.latest_strong_beacon,
        b"other.example.com",
    );
    assert_eq!(sub1.len(), 13);
    assert_ne!(sub1, sub2);
}

#[test]
fn r2_tb_clock_jump_recovery_wall_block_verify_cross_day_burn_and_portable_simplex_proofs() {
    // 1. `MonotonicWallClock` forward-jump recovery (`R2-TB-07`, `B22`).
    let mut clk = MonotonicWallClock::new(1_750_000_000_000, 0);
    // Anomalous +20 s forward UTC jump detected:
    let (spiked, jumped1) = clk.sample(1_750_000_020_000, 1_000);
    assert!(jumped1 && spiked == 1_750_000_020_000);
    // NTP corrects host clock back down to true time (`+2_000 ms` steady): MUST NOT stay pinned at `+20_000 ms`!
    let (recovered, jumped2) = clk.sample(1_750_000_002_000, 2_000);
    assert!(jumped2 && recovered == 1_750_000_002_000);
    assert_eq!(clk.jump_events(), 2);

    // 2. Wall-clock `verify_finalized_block_with_clock` + cross-day slot boundary (`B01`, `B13`, `B14`, `R2-TB-10`).
    let (mut chain, mut rng) = build_headless_test_chain(0xB13B_1401);
    let genesis_ms = 1_750_000_000_000u64;
    chain.genesis_unix_ms = genesis_ms;
    chain.last_block_timestamp_ms = genesis_ms;
    let (alice, _, alice_sk) =
        register_pq_account(&mut chain, &mut rng, "alice", 500 * MICRO_RTA, 200 * MICRO_RTA);
    chain.clear_genesis_system_ops();
    let mint_rate = chain.next_block_gas_mint_rate_urta();
    let burn_tx = sign_passkey_tx(
        alice,
        "alice",
        1,
        SystemPrimitivePayload::BurnRtaForGas {
            recipient: alice,
            gas_amount: 50,
            max_burn_urta: 60 * mint_rate,
        },
        Some(&alice_sk),
        None,
    );
    let anchor_digest = [0xAB; 32];
    let tsa_tx = sign_passkey_tx(
        alice,
        "alice",
        2,
        SystemPrimitivePayload::AnchorTimestampDigest {
            digest: ByteArray::new(anchor_digest),
        },
        Some(&alice_sk),
        None,
    );
    let blk1 = chain
        .execute_simplex_block(
            alice,
            1,
            genesis_ms + 2_000,
            1,
            [0; 32],
            vec![],
            vec![burn_tx, tsa_tx.clone()],
        )
        .unwrap();
    // Verify `AnchorTimestampDigest` tx anchored at exact block timestamp & charged 1 Gas (`R2-TB-06`, `B11`).
    let Some(BeaconNamespaceEntry::TimestampAnchor { timestamp_anchor }) =
        chain.beacon_entries.get(&tsa_digest_state_key(&anchor_digest))
    else {
        panic!("AnchorTimestampDigest tx did not write NS_BEACON");
    };
    assert_eq!(timestamp_anchor.anchored_height, 1);
    assert_eq!(timestamp_anchor.timestamp_unix_ms, blk1.timestamp_unix_ms);
    assert_eq!(timestamp_anchor.submitter, alice);

    // Cross-day jump across `EPOCH_BLOCKS` boundary (`B13`) verifies clean integer emission & EMA roll!
    // Step 1: move right before the day boundary (capped at `MAX_EMISSION_SLOTS_PER_BLOCK = 1_800`).
    let pre_day = chain
        .execute_simplex_block(
            alice,
            2,
            genesis_ms + (EPOCH_BLOCKS - 5) * 2_000,
            2,
            [0; 32],
            vec![],
            vec![],
        )
        .unwrap();
    assert_eq!(pre_day.pos_seal.epoch, 0);
    assert_eq!(pre_day.emission_slots, rta_core::clock::MAX_EMISSION_SLOTS_PER_BLOCK);
    // Step 2: cross `EPOCH_BLOCKS` by 10 slots (`5` in day 0 + `5` in day 1) so `B13` splits cleanly!
    let blk2 = chain
        .execute_simplex_block(
            alice,
            3,
            genesis_ms + (EPOCH_BLOCKS + 5) * 2_000,
            3,
            [0; 32],
            vec![],
            vec![],
        )
        .unwrap();
    assert_eq!(blk2.pos_seal.epoch, 1, "economic epoch must reflect wall-slot day 1 (B01)");
    assert_eq!(
        blk2.emission_slots,
        10,
        "cross-day block must emit exact 10 wall slots (5 in day 0 + 5 in day 1)"
    );

    // Wall-clock standalone verifier (`R2-TB-10`, `B14`): valid block passes, forged emission fails!
    let blk_standalone = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    verify_finalized_block_with_clock(
        &blk_standalone,
        Some(&blk2),
        &chain.fast_consensus.pk,
        genesis_ms,
    )
    .unwrap();
    let mut forged = blk_standalone.clone();
    forged.pos_seal.base_emission_urta += 1;
    assert!(verify_finalized_block_with_clock(
        &forged,
        Some(&blk2),
        &chain.fast_consensus.pk,
        genesis_ms,
    )
    .is_err());

    // 3. Portable `"simplex-mldsa65"` multi-host offline verifier for Randomness Beacon & TSA (`B10`, `B11`, `R2-TB-04`)!
    use fips204::traits::Signer as FipsSigner;
    use rta_core::block::{build_tx_inclusion_proof, compute_tx_subtree_root, SimplexHeader, SIMPLEX_HEADER_VERSION};
    use rta_core::light_client::{SimplexBeaconProofCbor, SimplexProofAuthCbor, SimplexTsaProofCbor};
    let mut vals: Vec<([u8; ml_dsa_65::PK_LEN], ml_dsa_65::PrivateKey)> = (0..4u8)
        .map(|i| {
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0xC0 + i; 32]);
            (pk.into_bytes(), sk)
        })
        .collect();
    vals.sort_by_key(|(pk, _)| *pk);
    let sorted_pks: Vec<[u8; ml_dsa_65::PK_LEN]> = vals.iter().map(|(pk, _)| *pk).collect();
    let val_set_digest = compute_simplex_validator_set_digest(&sorted_pks);

    let (canonical_tsa_tx, _) = tsa_tx.split_witness();
    let tx_ids = [canonical_tsa_tx.tx_id()];
    let tx_subtree_root = compute_tx_subtree_root(&tx_ids);
    let tx_inc_proof = build_tx_inclusion_proof(&tx_ids, 0).unwrap();

    let simplex_hdr = SimplexHeader {
        version: SIMPLEX_HEADER_VERSION,
        chain_id: chain.chain_id.clone(),
        epoch: 0,
        view: 1,
        parent_view: 0,
        parent_digest: ByteArray::new([0u8; 32]),
        proposer_validator_idx: 0,
        proposer_account: alice,
        height: 1,
        timestamp_unix_ms: blk1.timestamp_unix_ms,
        block_state_root: ByteArray::new(blk1.block_state_root),
        header_hash: ByteArray::new(blk1.header_hash()),
        state_root: ByteArray::new(blk1.state_root),
        parent_header_log_root: ByteArray::new([0u8; 32]),
        ct_mmb_root: ByteArray::new(blk1.ct_mmb_root),
        tx_subtree_root: ByteArray::new(tx_subtree_root),
        system_ops_subtree_root: ByteArray::new([0u8; 32]),
        receipts_subtree_root: ByteArray::new([0u8; 32]),
        witness_subtree_root: ByteArray::new([0u8; 32]),
        tx_count: 1,
        system_op_count: 0,
        block_entropy: ByteArray::new(blk1.block_entropy),
        randao_reveal: ByteArray::new(*blk1.pos_seal.randao_reveal),
        next_randao_commit: ByteArray::new(*blk1.pos_seal.next_randao_commit),
        latest_strong_beacon: ByteArray::new([0x77; 32]),
        latest_strong_beacon_round: 2,
        settled_strong_beacon: None,
    };
    let hdr_digest = simplex_hdr.simplex_digest();
    let mut fin_ns = rta_core::committee::derive_simplex_namespace(
        &simplex_hdr.chain_id,
        &val_set_digest,
        None,
    );
    fin_ns.extend_from_slice(b"_FINALIZE");
    let mut fin_msg = Vec::new();
    fin_msg.push(0u8); // epoch = 0
    fin_msg.push(1u8); // view = 1
    fin_msg.push(0u8); // parent_view = 0
    fin_msg.extend_from_slice(&hdr_digest);
    let mut signatures = Vec::new();
    for (idx, (_, sk)) in vals.iter().take(3).enumerate() {
        let fin_payload =
            rta_core::committee::rta_simplex_vote_payload(&fin_ns, idx as u32, &fin_msg);
        let sig = sk
            .try_sign(&fin_payload, rta_core::committee::RTA_COMMONWARE_MLDSA65_CTX)
            .unwrap();
        signatures.push((idx as u16, ByteBuf::from(sig.to_vec())));
    }
    let auth = SimplexProofAuthCbor::Mldsa65 {
        validator_set_digest: ByteArray::new(val_set_digest),
        validator_pks: sorted_pks.iter().map(|pk| ByteBuf::from(pk.to_vec())).collect(),
        ancestry_proof: None,
        signatures,
    };

    let simplex_beacon_env = BeaconProofEnvelope::Simplex(SimplexBeaconProofCbor {
        version: 1,
        beacon_kind: "latest".into(),
        target_header: simplex_hdr.clone(),
        auth: auth.clone(),
    });
    let simplex_beacon_bundle = rta_core::wire_codec::to_json_value(&simplex_beacon_env).unwrap();
    let sv_beacon = verify_randomness_beacon_proof_json(
        &simplex_beacon_bundle,
        Some(&val_set_digest),
        Some(("multi-host-raffle", b"r1")),
    )
    .unwrap();
    assert!(sv_beacon.consensus_pk_pinned);
    assert!(sv_beacon.strong_beacon_verified);
    assert_eq!(sv_beacon.latest_strong_beacon, [0x77; 32]);
    assert_eq!(sv_beacon.strong_beacon_round, 2);
    let mut spoofed_hdr = simplex_hdr.clone();
    spoofed_hdr.chain_id = "spoofed-chain-id".into();
    let spoofed_chain_bundle = rta_core::wire_codec::to_json_value(&BeaconProofEnvelope::Simplex(
        SimplexBeaconProofCbor {
            version: 1,
            beacon_kind: "latest".into(),
            target_header: spoofed_hdr,
            auth: auth.clone(),
        },
    ))
    .unwrap();
    assert!(verify_randomness_beacon_proof_json(
        &spoofed_chain_bundle,
        Some(&val_set_digest),
        Some(("multi-host-raffle", b"r1")),
    )
    .is_err());

    let simplex_tsa_env = TimestampTokenEnvelope::Simplex(SimplexTsaProofCbor {
        version: 1,
        digest: ByteArray::new(anchor_digest),
        submitter: alice,
        target_header: simplex_hdr,
        tx_ordinal: 0,
        tx_entry: Some(canonical_tsa_tx),
        tx_inclusion_proof: ByteBuf::from(tx_inc_proof),
        auth,
        sysop_entry: None,
    });
    let simplex_tsa_bundle = rta_core::wire_codec::to_json_value(&simplex_tsa_env).unwrap();
    let sv_tsa = verify_timestamp_token_json(
        &simplex_tsa_bundle,
        Some(&anchor_digest),
        Some(&val_set_digest),
    )
    .unwrap();
    assert!(sv_tsa.consensus_pk_pinned);
    assert_eq!(sv_tsa.anchored_height, 1);
    assert_eq!(sv_tsa.submitter, alice);
}

#[test]
fn gateway_burn_tracks_wall_slots_across_bursts_and_idle_days() {
    use rta_core::chain_kernel::{EPOCH_BLOCKS, GAS_RATE_WINDOW_BLOCKS, RESERVE_RATE_STEP_BLOCKS};
    let (mut chain, mut rng) = build_headless_test_chain(0xDEC7);
    let (payer, _, _) =
        register_pq_account(&mut chain, &mut rng, "burn", 50 * MICRO_RTA, 10 * MICRO_RTA);
    chain.genesis_unix_ms = 1_750_000_000_000;
    let burn = SystemOp::MintGasByBurn {
        payer,
        recipient: payer,
        gas_amount: 2,
        max_burn_urta: MICRO_RTA,
    };
    chain.height = EPOCH_BLOCKS;
    chain.last_block_timestamp_ms = chain.genesis_unix_ms + 250;
    chain.apply_system_op(burn.clone()).unwrap();
    assert_eq!(
        (chain.gas_rate.window_index, chain.gas_rate.price_epoch),
        (0, 0)
    );
    chain.height += 1;
    chain.last_block_timestamp_ms = chain.genesis_unix_ms + 2 * EPOCH_BLOCKS * 2_000;
    chain.apply_system_op(burn).unwrap();
    assert_eq!(
        chain.gas_rate.window_index,
        2 * EPOCH_BLOCKS / GAS_RATE_WINDOW_BLOCKS
    );
    assert_eq!(chain.gas_rate.window_open_height, chain.height);
    assert_eq!(chain.gas_rate.window_gas_minted, 2);
    assert_eq!(
        chain.gas_rate.price_epoch,
        2 * EPOCH_BLOCKS / RESERVE_RATE_STEP_BLOCKS
    );
}
