use super::*;

#[test]
fn test_pure_bme_gas_rate_controller_atomicity_and_slashing() {
    let mut rng = ChaCha20Rng::seed_from_u64(2026_88);
    let (mut chain, attestor_sks) = boot_test_sovereign_chain();
    let val_acct = AccountId::GATEWAY_PROPOSER;
    let (whale_pk, whale_sk) = keygen_ml_dsa_65(&mut rng);
    let whale_pk_bytes = whale_pk.into_bytes();
    let whale = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &whale_pk_bytes, 0);

    // 1. Pure BME invariant: bonded RTA earns ZERO free Gas (neither whale nor Sybil accounts)!
    chain
        .register_derived_account(
            whale,
            PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "whale-cose49".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: whale_pk_bytes.to_vec().into(),
            },
            0,
            true,
            100 * MICRO_RTA,
            10 * MICRO_RTA,
        )
        .unwrap();
    assert_eq!(chain.accounts[&whale].total_gas(), 0);

    let mut peer_id = whale;
    let mut peer_sk = None;
    for i in 0..10u128 {
        let (pk, sk) = keygen_ml_dsa_65(&mut rng);
        let pk_bytes = pk.into_bytes();
        let id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, i);
        chain
            .register_derived_account(
                id,
                PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: "s".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: pk_bytes.to_vec().into(),
                },
                i,
                true,
                10 * MICRO_RTA,
                0,
            )
            .unwrap();
        assert_eq!(chain.accounts[&id].total_gas(), 0);
        peer_id = id;
        peer_sk = Some(sk);
    }
    let peer_sk = peer_sk.unwrap();

    // 2. Normal tx at 0 Gas MUST fail atomically with INSUFFICIENT_GAS
    let supply_snap0 = chain.total_liquid_and_locked_supply_urta;
    let tx_no_gas = sign_passkey_tx(
        whale,
        "whale-cose49",
        1,
        SystemPrimitivePayload::TransferRta {
            to: peer_id,
            amount_urta: MICRO_RTA,
        },
        Some(&whale_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![tx_no_gas])
        .unwrap_err()
        .contains("INSUFFICIENT_GAS"));
    assert_eq!(chain.accounts[&whale].tx_nonce, 0);
    assert_eq!(chain.total_liquid_and_locked_supply_urta, supply_snap0);

    // 3. Slippage protection, reserved ID guard, and window mint cap on BurnRtaForGas
    let tx_bad_slip = sign_passkey_tx(
        whale,
        "whale-cose49",
        1,
        SystemPrimitivePayload::BurnRtaForGas {
            recipient: whale,
            gas_amount: 310,
            max_burn_urta: 310 * INITIAL_GAS_MINT_RATE_URTA, // missing +1 inline auto-fee!
        },
        Some(&whale_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![tx_bad_slip])
        .unwrap_err()
        .contains("GAS_SLIPPAGE_EXCEEDED"));

    let tx_bad_sys = sign_passkey_tx(
        whale,
        "whale-cose49",
        1,
        SystemPrimitivePayload::BurnRtaForGas {
            recipient: AccountId::SIGNER_POOL,
            gas_amount: 10,
            max_burn_urta: u64::MAX,
        },
        Some(&whale_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![tx_bad_sys])
        .unwrap_err()
        .contains("ACCOUNT_ID_SYSTEM_RESERVED"));

    let tx_over_cap = sign_passkey_tx(
        whale,
        "whale-cose49",
        1,
        SystemPrimitivePayload::BurnRtaForGas {
            recipient: whale,
            gas_amount: DEFAULT_TARGET_GAS_PER_WINDOW * 2 + 1,
            max_burn_urta: u64::MAX,
        },
        Some(&whale_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![tx_over_cap])
        .unwrap_err()
        .contains("GAS_WINDOW_MINT_CAP_EXCEEDED"));

    // 4. Zero-soft-lock bootstrap self-mint (0 Gas -> burns 381 * rate -> exact 380 Gas credited)
    //    plus third-party sponsor top-up (whale burns 20 * rate to credit peer_id with 20 Gas,
    //    paying 1 Gas execution fee from whale's freshly minted balance).
    let tx_self_mint = sign_passkey_tx(
        whale,
        "whale-cose49",
        1,
        SystemPrimitivePayload::BurnRtaForGas {
            recipient: whale,
            gas_amount: 380,
            max_burn_urta: 381 * INITIAL_GAS_MINT_RATE_URTA,
        },
        Some(&whale_sk),
        None,
    );
    let tx_sponsor_topup = sign_passkey_tx(
        whale,
        "whale-cose49",
        2,
        SystemPrimitivePayload::BurnRtaForGas {
            recipient: peer_id,
            gas_amount: 20,
            max_burn_urta: 20 * INITIAL_GAS_MINT_RATE_URTA,
        },
        Some(&whale_sk),
        None,
    );
    let blk_mint = chain
        .produce_and_finalize_block(val_acct, vec![tx_self_mint, tx_sponsor_topup])
        .unwrap();
    let expected_burn = 401 * INITIAL_GAS_MINT_RATE_URTA;
    assert_eq!(blk_mint.gas_minted, 401);
    assert_eq!(blk_mint.gas_consumed, 2);
    assert_eq!(blk_mint.gas_mint_burned_urta, expected_burn);
    assert_eq!(blk_mint.insurance_overflow_burned_urta, 0);
    assert_eq!(blk_mint.burned_urta, expected_burn);
    assert_eq!(blk_mint.burn_recycled_urta, 0);
    // E-RoT five-pool PoS split (35 / 40 / 15 / 7 / 3) with exact conservation!
    assert_eq!(blk_mint.validator_pool_urta, INITIAL_BLOCK_REWARD_URTA * 35 / 100);
    assert_eq!(blk_mint.signer_pool_urta, INITIAL_BLOCK_REWARD_URTA * 40 / 100);
    assert_eq!(blk_mint.archive_pool_urta, INITIAL_BLOCK_REWARD_URTA * 15 / 100);
    assert_eq!(blk_mint.treasury_pool_urta, INITIAL_BLOCK_REWARD_URTA * 7 / 100);
    assert_eq!(blk_mint.insurance_pool_urta, INITIAL_BLOCK_REWARD_URTA * 3 / 100);
    assert_eq!(
        blk_mint.validator_pool_urta
            + blk_mint.signer_pool_urta
            + blk_mint.archive_pool_urta
            + blk_mint.treasury_pool_urta
            + blk_mint.insurance_pool_urta
            + blk_mint.insurance_overflow_burned_urta,
        BASE_BLOCK_REWARD_URTA
    );
    assert_eq!(chain.accounts[&whale].minted_gas, 379);
    assert_eq!(chain.accounts[&whale].received_gas, 0);
    assert_eq!(chain.accounts[&peer_id].minted_gas, 20);
    assert_eq!(chain.accounts[&peer_id].received_gas, 0);
    assert_eq!(chain.total_gas_supply, 399);
    assert_eq!(
        chain.total_liquid_and_locked_supply_urta,
        supply_snap0 + BASE_BLOCK_REWARD_URTA - expected_burn
    );
    verify_finalized_block(&blk_mint, None, &chain.fast_consensus.pk).unwrap();

    // 4b. One-hop TransferGas: guards, voluntary refund back to sponsor, received_gas-first fee
    //     consumption, and strict 2nd-hop rejection (blocks multi-hop DEX pools)!
    let tx_self_xgas = sign_passkey_tx(
        whale,
        "whale-cose49",
        3,
        SystemPrimitivePayload::TransferGas {
            to: whale,
            amount: 1,
        },
        Some(&whale_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![tx_self_xgas])
        .unwrap_err()
        .contains("INVALID_GAS_TRANSFER"));

    let tx_zero_xgas = sign_passkey_tx(
        whale,
        "whale-cose49",
        3,
        SystemPrimitivePayload::TransferGas {
            to: peer_id,
            amount: 0,
        },
        Some(&whale_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![tx_zero_xgas])
        .unwrap_err()
        .contains("INVALID_GAS_AMOUNT"));

    let tx_sys_xgas = sign_passkey_tx(
        whale,
        "whale-cose49",
        3,
        SystemPrimitivePayload::TransferGas {
            to: AccountId::SIGNER_POOL,
            amount: 1,
        },
        Some(&whale_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![tx_sys_xgas])
        .unwrap_err()
        .contains("ACCOUNT_ID_SYSTEM_RESERVED"));

    // peer_id has 20 minted_gas; transferring all 20 leaves no room for the 1 Gas tx fee!
    let tx_peer_over = sign_passkey_tx(
        peer_id,
        "s",
        1,
        SystemPrimitivePayload::TransferGas {
            to: whale,
            amount: 20,
        },
        Some(&peer_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![tx_peer_over])
        .unwrap_err()
        .contains("INSUFFICIENT_MINTED_GAS"));

    // peer_id voluntarily refunds 19 Gas back to whale (lands in whale.received_gas), then
    // whale sends 10 minted_gas to peer_id (1 Gas tx fee drains whale.received_gas FIRST!).
    let tx_peer_refund = sign_passkey_tx(
        peer_id,
        "s",
        1,
        SystemPrimitivePayload::TransferGas {
            to: whale,
            amount: 19,
        },
        Some(&peer_sk),
        None,
    );
    let tx_whale_send = sign_passkey_tx(
        whale,
        "whale-cose49",
        3,
        SystemPrimitivePayload::TransferGas {
            to: peer_id,
            amount: 10,
        },
        Some(&whale_sk),
        None,
    );
    let blk_xgas = chain
        .produce_and_finalize_block(val_acct, vec![tx_peer_refund, tx_whale_send])
        .unwrap();
    assert_eq!(blk_xgas.gas_minted, 0);
    assert_eq!(blk_xgas.gas_consumed, 2);
    assert_eq!(chain.accounts[&whale].minted_gas, 369);
    assert_eq!(chain.accounts[&whale].received_gas, 18); // 19 - 1 fee!
    assert_eq!(chain.accounts[&peer_id].minted_gas, 0);
    assert_eq!(chain.accounts[&peer_id].received_gas, 10);
    assert_eq!(chain.total_gas_supply, 397);
    verify_finalized_block(&blk_xgas, Some(&blk_mint), &chain.fast_consensus.pk).unwrap();

    // Second hop MUST fail atomically: peer_id only holds received_gas (0 minted_gas)!
    let tx_second_hop = sign_passkey_tx(
        peer_id,
        "s",
        2,
        SystemPrimitivePayload::TransferGas {
            to: whale,
            amount: 5,
        },
        Some(&peer_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![tx_second_hop])
        .unwrap_err()
        .contains("INSUFFICIENT_MINTED_GAS"));
    assert_eq!(chain.accounts[&peer_id].received_gas, 10);
    assert_eq!(chain.accounts[&peer_id].tx_nonce, 1);

    // 5. Unverified on-chain X.509 issuance (empty dACME attestations) MUST fail atomically!
    let (sub_pk, _) = keygen_ml_dsa_65(&mut rng);
    let tx_unverified = sign_passkey_tx(
        whale,
        "whale-cose49",
        4,
        SystemPrimitivePayload::RequestThresholdX509Cert {
            org_claim_ref: None,
            validity_days_override: None,
            profile: crate::x509::CertProfile::EndEntityTlsServer,
            uri_sans: vec![],
            email_sans: vec![],
            common_name: "google.com".into(),
            dns_sans: vec!["google.com".into()],
            subject_pk: sub_pk.into_bytes().into(),
            dacme_attestations: vec![],
            shortlived: false,
        },
        Some(&whale_sk),
        None,
    );
    let supply_snap = chain.total_liquid_and_locked_supply_urta;
    let bal_snap = chain.accounts[&whale].liquid_urta;
    let minted_snap = chain.accounts[&whale].minted_gas;
    let recv_snap = chain.accounts[&whale].received_gas;
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![tx_unverified])
        .unwrap_err()
        .contains("DACME_QUORUM_REQUIRED"));
    assert_eq!(chain.accounts[&whale].liquid_urta, bal_snap);
    assert_eq!(chain.accounts[&whale].minted_gas, minted_snap);
    assert_eq!(chain.accounts[&whale].received_gas, recv_snap);
    assert_eq!(chain.accounts[&whale].tx_nonce, 3);
    assert_eq!(chain.total_liquid_and_locked_supply_urta, supply_snap);

    // 6. Submit 3 verified 90d X.509 certs: consumes 360 Gas (drains 18 received_gas + 342 minted_gas)
    let mut txs = Vec::new();
    for idx in 1..=3u64 {
        let dom = format!("edge-{}.dmsg.net", idx);
        let (pk, _) = keygen_ml_dsa_65(&mut rng);
        let pk_bytes = pk.into_bytes();
        let spki_hash: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&pk_bytes)).into();
        let atts: Vec<_> = (1..=9u32)
            .map(|id| {
                DAcmeReplicaAttestation::sign_bound(
                    id,
                    dom.clone(),
                    true,
                    true,
                    spki_hash,
                    whale,
                    chain.height,
                    chain.height + 100,
                    idx,
                    &attestor_sks[&id],
                )
            })
            .collect();
        txs.push(sign_passkey_tx(
            whale,
            "whale-cose49",
            idx + 3,
            SystemPrimitivePayload::RequestThresholdX509Cert {
                org_claim_ref: None,
                validity_days_override: None,
                profile: crate::x509::CertProfile::EndEntityTlsServer,
                uri_sans: vec![],
                email_sans: vec![],
                common_name: dom.clone(),
                dns_sans: vec![dom],
                subject_pk: pk_bytes.into(),
                dacme_attestations: atts,
                shortlived: false,
            },
            Some(&whale_sk),
            None,
        ));
    }

    let blk = chain.produce_and_finalize_block(val_acct, txs).unwrap();
    assert_eq!(blk.gas_minted, 0);
    assert_eq!(blk.gas_consumed, 3 * GAS_COST_THRESHOLD_X509);
    assert_eq!(blk.gas_mint_burned_urta, 0);
    assert_eq!(blk.burned_urta, blk.insurance_overflow_burned_urta);
    assert_eq!(chain.accounts[&whale].received_gas, 0);
    assert_eq!(chain.accounts[&whale].minted_gas, 27);
    assert_eq!(chain.total_gas_supply, 37);
    assert_eq!(
        chain.total_liquid_and_locked_supply_urta,
        supply_snap + BASE_BLOCK_REWARD_URTA - blk.insurance_overflow_burned_urta
    );
    verify_finalized_block(&blk, Some(&blk_xgas), &chain.fast_consensus.pk).unwrap();

    // 7. E-RoT dual-layer Stock-Flow GasRateState controller math checks
    let mut gr = GasRateState::genesis(0);
    // 2x target minting -> +12.5% (10_000 -> 11_250)
    gr.window_gas_minted = DEFAULT_TARGET_GAS_PER_WINDOW * 2;
    gr.advance_to_height(GAS_RATE_WINDOW_BLOCKS, 1_000);
    assert_eq!(gr.mint_rate_urta, 11_250);
    assert_eq!(gr.window_index, 1);
    assert_eq!(gr.window_gas_minted, 0);
    // Exact target (below overhang buffer) -> unchanged
    gr.window_gas_consumed = DEFAULT_TARGET_GAS_PER_WINDOW;
    gr.advance_to_height(GAS_RATE_WINDOW_BLOCKS * 2, 1_000);
    assert_eq!(gr.mint_rate_urta, 11_250);
    // Consumption-only spike (> target, 0 minted) -> still rises!
    gr.window_gas_consumed = DEFAULT_TARGET_GAS_PER_WINDOW * 2;
    gr.advance_to_height(GAS_RATE_WINDOW_BLOCKS * 3, 1_000);
    assert!(gr.mint_rate_urta > 11_250);
    // Overhang brake: idle window with unspent supply > 24 * target freezes downward decay
    let frozen_rate = gr.mint_rate_urta;
    let high_supply = DEFAULT_TARGET_GAS_PER_WINDOW * GAS_OVERHANG_BUFFER_WINDOWS + 1;
    gr.advance_to_height(GAS_RATE_WINDOW_BLOCKS * 10, high_supply);
    assert_eq!(gr.mint_rate_urta, frozen_rate);
    // Cold-start floor protection: idle decay NEVER collapses below r_reserve (10_000 at genesis)!
    let mut gr_floor = GasRateState::genesis(0);
    gr_floor.advance_to_height(GAS_RATE_WINDOW_BLOCKS * 200, 0);
    assert_eq!(gr_floor.mint_rate_urta, INITIAL_GAS_MINT_RATE_URTA);
    // With r_reserve explicitly lowered to protocol MIN, idle window decays -12.5% down to 100
    let mut gr_decay = GasRateState::genesis(0);
    gr_decay.reserve_rate_urta = MIN_GAS_MINT_RATE_URTA;
    gr_decay.advance_to_height(GAS_RATE_WINDOW_BLOCKS, 0);
    assert_eq!(gr_decay.mint_rate_urta, 8_750);
    gr_decay.advance_to_height(GAS_RATE_WINDOW_BLOCKS * 200, 0);
    assert_eq!(gr_decay.mint_rate_urta, MIN_GAS_MINT_RATE_URTA);
    // Silent exact-target hoarding defense: minting == target with 0 consumption over 7 days
    // pushes overhang_pressure > 0 and drives mint_rate_urta up to MAX_GAS_MINT_RATE_URTA!
    let mut gr_hoard = GasRateState::genesis(0);
    let mut hoard_supply = 0u64;
    for w in 1..=168u64 {
        gr_hoard.window_gas_minted = DEFAULT_TARGET_GAS_PER_WINDOW;
        hoard_supply += DEFAULT_TARGET_GAS_PER_WINDOW;
        gr_hoard.advance_to_height(GAS_RATE_WINDOW_BLOCKS * w, hoard_supply);
    }
    assert_eq!(gr_hoard.mint_rate_urta, MAX_GAS_MINT_RATE_URTA);
    // Ceiling clamp
    let mut gr_ceil = GasRateState::genesis(0);
    gr_ceil.mint_rate_urta = MAX_GAS_MINT_RATE_URTA;
    gr_ceil.window_gas_minted = DEFAULT_TARGET_GAS_PER_WINDOW * 2;
    gr_ceil.advance_to_height(GAS_RATE_WINDOW_BLOCKS, 0);
    assert_eq!(gr_ceil.mint_rate_urta, MAX_GAS_MINT_RATE_URTA);

    // 8. Tampered snapshot gas supply & reserve floor MUST be rejected on restore
    let mut bad_snap = chain.export_ledger_snapshot();
    bad_snap.total_gas_supply += 1;
    assert!(chain
        .restore_ledger_snapshot(bad_snap)
        .unwrap_err()
        .contains("total_gas_supply"));
    let mut bad_floor = chain.export_ledger_snapshot();
    bad_floor.gas_rate.mint_rate_urta = bad_floor.gas_rate.reserve_rate_urta - 1;
    assert!(chain
        .restore_ledger_snapshot(bad_floor)
        .unwrap_err()
        .contains("mint_rate_urta"));

    // Check smooth exponential emission decay (zero cliff halvings) & tail floor
    assert_eq!(block_base_emission_urta(0), INITIAL_BLOCK_REWARD_URTA);
    assert_eq!(block_base_emission_urta(EMISSION_DECAY_STEP_BLOCKS * 30), 880_962);
    assert_eq!(block_base_emission_urta(EMISSION_DECAY_STEP_BLOCKS * 61), 561_315);
    assert_eq!(
        block_base_emission_urta(EMISSION_DECAY_STEP_BLOCKS * 1000),
        TAIL_BLOCK_REWARD_URTA
    );
    for s in 0..120u64 {
        assert!(
            block_base_emission_urta(s * EMISSION_DECAY_STEP_BLOCKS)
                >= block_base_emission_urta((s + 1) * EMISSION_DECAY_STEP_BLOCKS)
        );
    }

    // Check 14-day unbonding cooldown (nonces 7 & 8 after 2 mints + 1 transfer-gas + 3 X.509 txs)
    let tx_unbond = sign_passkey_tx(
        whale,
        "whale-cose49",
        7,
        SystemPrimitivePayload::InitiateUnbond {
            amount_urta: 20 * MICRO_RTA,
        },
        Some(&whale_sk),
        None,
    );
    let blk_u = chain
        .produce_and_finalize_block(val_acct, vec![tx_unbond])
        .unwrap();
    assert_eq!(blk_u.delivered_receipts.len(), 3);
    assert_eq!(
        chain.accounts[&whale]
            .stake
            .as_ref()
            .unwrap()
            .unbonding[0]
            .unlock_height,
        blk_u.height + UNBOND_COOLDOWN_BLOCKS
    );
    let tx_early_claim = sign_passkey_tx(
        whale,
        "whale-cose49",
        8,
        SystemPrimitivePayload::ClaimUnbonded,
        Some(&whale_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![tx_early_claim])
        .unwrap_err()
        .contains("UNBOND_COOLDOWN_ACTIVE"));

    // Check validator slashing (50% burned, 50% added to insurance pool)
    let ins_before = chain.accounts[&chain.insurance_pool_account].liquid_urta;
    let (sl_burn, sl_ins) = chain.slash_validator(whale, 10 * MICRO_RTA).unwrap();
    assert_eq!(sl_burn, 5 * MICRO_RTA);
    assert_eq!(sl_ins, 5 * MICRO_RTA);
    assert_eq!(
        chain.accounts[&chain.insurance_pool_account].liquid_urta,
        ins_before + 5 * MICRO_RTA
    );
}

#[test]
fn test_erot_reserve_votes_ema_recycle_insurance_cap_shortlived_and_l2_unbond() {
    let mut rng = ChaCha20Rng::seed_from_u64(2026_99);
    let (mut chain, attestor_sks) = boot_test_sovereign_chain();
    let val_acct = AccountId::GATEWAY_PROPOSER;

    // 1. BFT stake-weighted 50% median resists < 1/3 Byzantine extreme outlier votes
    let med_high_byz = compute_stake_weighted_median_rate(&[
        (10_000, 35),
        (11_000, 35),
        (MAX_GAS_MINT_RATE_URTA, 30), // 30% Byzantine high spike
    ]);
    assert_eq!(med_high_byz, Some(11_000));
    let med_low_byz = compute_stake_weighted_median_rate(&[
        (MIN_GAS_MINT_RATE_URTA, 30), // 30% Byzantine crash attempt
        (10_000, 35),
        (11_000, 35),
    ]);
    assert_eq!(med_low_byz, Some(10_000));
    assert_eq!(compute_stake_weighted_median_rate(&[]), None);

    // 2. On-chain SetReserveGasRateVote validation & 24h epoch ±12.5% clamped update
    let (v_pk, v_sk) = keygen_ml_dsa_65(&mut rng);
    let v_pk_b = v_pk.into_bytes();
    let voter = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &v_pk_b, 0);
    let v_open = test_faucet_opening(&chain.chain_id, voter, "v-pq", &v_pk_b, &v_sk, true);
    chain
        .faucet_credit_devnet(voter, Some(v_open), 100 * MICRO_RTA, 10 * MICRO_RTA, 200)
        .unwrap();
    let (z_pk, z_sk) = keygen_ml_dsa_65(&mut rng);
    let z_pk_b = z_pk.into_bytes();
    let zero_stake = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &z_pk_b, 0);
    let z_open = test_faucet_opening(&chain.chain_id, zero_stake, "z-pq", &z_pk_b, &z_sk, true);
    chain
        .faucet_credit_devnet(zero_stake, Some(z_open), 0, 1 * MICRO_RTA, 10)
        .unwrap();
    // Zero-stake account cannot vote
    let tx_z_vote = sign_passkey_tx(
        zero_stake,
        "z-pq",
        1,
        SystemPrimitivePayload::SetReserveGasRateVote {
            reserve_rate_urta: 20_000,
        },
        Some(&z_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![tx_z_vote])
        .unwrap_err()
        .contains("INSUFFICIENT_VALIDATOR_STAKE"));
    // Out-of-bounds rate vote rejected
    let tx_oob_vote = sign_passkey_tx(
        voter,
        "v-pq",
        1,
        SystemPrimitivePayload::SetReserveGasRateVote {
            reserve_rate_urta: MIN_GAS_MINT_RATE_URTA - 1,
        },
        Some(&v_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![tx_oob_vote])
        .unwrap_err()
        .contains("INVALID_RESERVE_RATE_VOTE"));
    // Valid vote (20_000 uRTA/Gas) recorded on-chain and clamped +12.5% (10_000 -> 11_250) on next epoch
    let tx_ok_vote = sign_passkey_tx(
        voter,
        "v-pq",
        1,
        SystemPrimitivePayload::SetReserveGasRateVote {
            reserve_rate_urta: 20_000,
        },
        Some(&v_sk),
        None,
    );
    chain
        .produce_and_finalize_block(val_acct, vec![tx_ok_vote])
        .unwrap();
    assert_eq!(chain.current_reserve_vote_median_urta(), Some(20_000));
    assert_eq!(
        chain.gas_rate.next_epoch_reserve_rate(chain.current_reserve_vote_median_urta()),
        11_250
    );
    let mut gr_ep = chain.gas_rate.clone();
    gr_ep.advance_to_height_with_reserve(RESERVE_RATE_STEP_BLOCKS, 0, Some(20_000));
    assert_eq!(gr_ep.reserve_rate_urta, 11_250);
    assert_eq!(gr_ep.mint_rate_urta, 11_250);
    gr_ep.advance_to_height_with_reserve(EPOCH_BLOCKS, 0, Some(20_000));
    assert_eq!(gr_ep.reserve_rate_urta, 20_000);
    assert_eq!(gr_ep.mint_rate_urta, 20_000);

    // 3. 30-day EMA burn recycling (α = 25%)
    let mut ema = EmissionEmaState::genesis(0);
    ema.epoch_burned_urta = 30 * 1_000 * MICRO_RTA; // 30,000 RTA burned in day 0
    ema.advance_to_height(EPOCH_BLOCKS);
    assert_eq!(ema.ema_daily_burned_urta, 1_000 * MICRO_RTA);
    assert_eq!(ema.epoch_burned_urta, 0);
    let expected_per_blk = ((1_000u128 * MICRO_RTA as u128 * BURN_RECYCLE_BPS as u128)
        / (10_000u128 * EPOCH_BLOCKS as u128)) as u64;
    assert_eq!(ema.per_block_recycle_urta(), expected_per_blk);
    assert!(expected_per_blk > 0);

    // 4. Short-lived MTC (2 Gas, 7d expiry), 0-Gas prepaid revocation (works even at 0 Gas!),
    //    and short-lived threshold X.509 (80 Gas)
    let tx_mtc_short = sign_passkey_tx(
        voter,
        "v-pq",
        2,
        SystemPrimitivePayload::RegisterMtcCert {
            root_track: crate::pki_chain::RootTrack::SovereignNative,
            // Account-scoped identity: no DNS proof needed (owned by `voter` by construction).
            identity_uri: format!("rta://{}/short/v1", voter),
            spki_sha256: [0xAB; 32].into(),
            dacme_attestations: vec![],
            shortlived: true,
            spki_der: None,
        },
        Some(&v_sk),
        None,
    );
    let (sub_pk, _) = keygen_ml_dsa_65(&mut rng);
    let sub_pk_b = sub_pk.into_bytes();
    let spki_h: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&sub_pk_b)).into();
    let atts: Vec<_> = (1..=9u32)
        .map(|id| {
            DAcmeReplicaAttestation::sign_bound(
                id,
                "short.dmsg.net".into(),
                true,
                true,
                spki_h,
                voter,
                chain.height,
                chain.height + 100,
                1,
                &attestor_sks[&id],
            )
        })
        .collect();
    let tx_x509_short = sign_passkey_tx(
        voter,
        "v-pq",
        3,
        SystemPrimitivePayload::RequestThresholdX509Cert {
            org_claim_ref: None,
            validity_days_override: None,
            profile: crate::x509::CertProfile::EndEntityTlsServer,
            uri_sans: vec![],
            email_sans: vec![],
            common_name: "short.dmsg.net".into(),
            dns_sans: vec!["short.dmsg.net".into()],
            subject_pk: sub_pk_b.into(),
            dacme_attestations: atts,
            shortlived: true,
        },
        Some(&v_sk),
        None,
    );
    let blk_short = chain
        .produce_and_finalize_block(val_acct, vec![tx_mtc_short, tx_x509_short])
        .unwrap();
    assert_eq!(
        blk_short.gas_consumed,
        GAS_COST_MTC_SHORTLIVED + GAS_COST_THRESHOLD_X509_SHORTLIVED
    );
    let mtc_serial = chain
        .cert_owners
        .iter()
        .find(|(_, owner)| **owner == voter)
        .map(|(s, _)| s.clone())
        .unwrap();
    let mtc_rec = &chain.cert_registry.records[&crate::mtc_plants::leaf_or_mtc_cert_smt_key(
        &chain.ica_ski,
        crate::mtc_plants::RTA_DEFAULT_PEN,
        &mtc_serial,
    )];
    assert_eq!(
        mtc_rec.expires_at_height,
        blk_short.height + CHROME_CQRP_SHORTLIVED_BLOCKS
    );
    // Drain voter gas balance artificially to 0 and prove RevokeCert STILL succeeds (0 Gas prepaid)!
    let rem_gas = chain.accounts[&voter].minted_gas;
    chain.accounts.get_mut(&voter).unwrap().minted_gas = 0;
    chain.total_gas_supply -= rem_gas;
    assert_eq!(GAS_COST_REVOCATION, 0);
    let tx_free_revoke = sign_passkey_tx(
        voter,
        "v-pq",
        4,
        SystemPrimitivePayload::RevokeCert {
            serial_be: mtc_serial.into(),
            reason_code: 1,
            revocation_utc: String::new(),
        },
        Some(&v_sk),
        None,
    );
    let blk_rev = chain
        .produce_and_finalize_block(val_acct, vec![tx_free_revoke])
        .unwrap();
    assert_eq!(blk_rev.gas_consumed, 0);

    // 5. L2 signer 28-day unbonding cooldown (double L1's 14-day cooldown)
    chain.accounts.get_mut(&voter).unwrap().minted_gas = 10;
    chain.total_gas_supply += 10;
    let tx_l2_bond = sign_passkey_tx(
        voter,
        "v-pq",
        5,
        SystemPrimitivePayload::BondL2SignerStake {
            amount_urta: 10 * MICRO_RTA,
        },
        Some(&v_sk),
        None,
    );
    let tx_l2_unbond = sign_passkey_tx(
        voter,
        "v-pq",
        6,
        SystemPrimitivePayload::InitiateL2Unbond {
            amount_urta: 10 * MICRO_RTA,
        },
        Some(&v_sk),
        None,
    );
    let blk_l2 = chain
        .produce_and_finalize_block(val_acct, vec![tx_l2_bond, tx_l2_unbond])
        .unwrap();
    let l2_tranche = &chain.accounts[&voter].stake.as_ref().unwrap().unbonding[0];
    assert_eq!(l2_tranche.source, crate::stake::UnbondSource::L2SignerSelf);
    assert_eq!(
        l2_tranche.unlock_height,
        blk_l2.height + L2_SIGNER_UNBOND_COOLDOWN_BLOCKS
    );
    assert_eq!(L2_SIGNER_UNBOND_COOLDOWN_BLOCKS, UNBOND_COOLDOWN_BLOCKS * 2);

    // 6. INSURANCE_POOL 5% supply cap auto-burn (excluded from EMA burn recycling!)
    let cap_fill = 50 * MICRO_RTA; // far above 5% of ~118 RTA supply
    chain
        .accounts
        .get_mut(&chain.insurance_pool_account)
        .unwrap()
        .liquid_urta += cap_fill;
    chain.total_liquid_and_locked_supply_urta += cap_fill;
    let ema_burn_before = chain.emission_ema.epoch_burned_urta;
    let blk_cap = chain.produce_and_finalize_block(val_acct, vec![]).unwrap();
    assert_eq!(blk_cap.insurance_pool_urta, 0);
    assert_eq!(
        blk_cap.insurance_overflow_burned_urta,
        INITIAL_BLOCK_REWARD_URTA * 3 / 100
    );
    assert_eq!(blk_cap.gas_mint_burned_urta, 0);
    assert_eq!(blk_cap.burned_urta, blk_cap.insurance_overflow_burned_urta);
    assert_eq!(chain.emission_ema.epoch_burned_urta, ema_burn_before);
    verify_finalized_block(&blk_cap, Some(&blk_l2), &chain.fast_consensus.pk).unwrap();
}

#[test]
fn test_p0_p2_tokenomics_upgrades_end_to_end() {
    use crate::chain_kernel::{ChainLedgerSnapshot, GAS_COST_BEACON_SEED};
    use crate::committee::{CommitteeEpochPhase, L2SignerRegistration, ReshareSession, ThresholdKeySlot};
    use crate::rewards::validator_weight;
    use crate::stable_codec::{from_compact_slice, to_canonical_compact_vec};
    use crate::stake::{
        L2_MAX_CONSECUTIVE_MISSED_DUTIES, L2_WORKLOAD_UNITS_ICA, L2_WORKLOAD_UNITS_ROOT,
        L2_WORKLOAD_UNITS_TKD, MAX_DAILY_COMMISSION_HIKE_BPS, MAX_VALIDATOR_COMMISSION_BPS,
    };

    assert_eq!(ARCHIVE_POOL_CAP_BPS, 200);
    let mut rng = ChaCha20Rng::seed_from_u64(2026_1229);
    let (mut chain, _) = boot_headless_test_chain();

    let open_user = |chain: &mut Chain, rng: &mut ChaCha20Rng, cid: &str, liquid: u64, gas: u64| {
        let (pk, sk) = keygen_ml_dsa_65(rng);
        let pk_b = pk.into_bytes();
        let id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_b, 0);
        chain
            .register_derived_account(
                id,
                PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: cid.into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: pk_b.to_vec().into(),
                },
                0,
                true,
                0,
                liquid,
            )
            .unwrap();
        if gas > 0 {
            chain.accounts.get_mut(&id).unwrap().minted_gas = gas;
            chain.total_gas_supply += gas;
        }
        (id, sk)
    };

    let (val1, val1_sk) = open_user(&mut chain, &mut rng, "val1", 50 * MICRO_RTA, 50);
    let (del1, del1_sk) = open_user(&mut chain, &mut rng, "del1", 400 * MICRO_RTA, 50);

    // 1. 0-self-bond delegation rejected; 20x leverage cap; snapshotted StakeLot commissions & +100 bps/day hike cap.
    let bad_del_zero = sign_passkey_tx(
        del1,
        "del1",
        1,
        SystemPrimitivePayload::DelegateStake {
            validator_account: val1,
            amount_urta: 10 * MICRO_RTA,
        },
        Some(&del1_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![bad_del_zero])
        .unwrap_err()
        .contains("VALIDATOR_SELF_BOND_REQUIRED"));

    let tx_val_bond = sign_passkey_tx(
        val1,
        "val1",
        1,
        SystemPrimitivePayload::BondStake {
            amount_urta: 10 * MICRO_RTA,
        },
        Some(&val1_sk),
        None,
    );
    let tx_bad_comm = sign_passkey_tx(
        val1,
        "val1",
        2,
        SystemPrimitivePayload::SetValidatorCommission {
            commission_bps: MAX_VALIDATOR_COMMISSION_BPS + 1,
        },
        Some(&val1_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_val_bond.clone(), tx_bad_comm])
        .is_err());

    let tx_set_comm_10 = sign_passkey_tx(
        val1,
        "val1",
        2,
        SystemPrimitivePayload::SetValidatorCommission {
            commission_bps: 1_000, // 10% allowed immediately when inbound_delegated == 0
        },
        Some(&val1_sk),
        None,
    );
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_val_bond, tx_set_comm_10])
        .unwrap();

    // 20x leverage cap: 10 RTA self-bond caps inbound delegation at 200 RTA.
    let tx_over_cap = sign_passkey_tx(
        del1,
        "del1",
        1,
        SystemPrimitivePayload::DelegateStake {
            validator_account: val1,
            amount_urta: (10 * MAX_VALIDATOR_DELEGATION_MULTIPLIER + 1) * MICRO_RTA,
        },
        Some(&del1_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_over_cap])
        .unwrap_err()
        .contains("VALIDATOR_DELEGATION_CAP_EXCEEDED"));

    let tx_del_100 = sign_passkey_tx(
        del1,
        "del1",
        1,
        SystemPrimitivePayload::DelegateStake {
            validator_account: val1,
            amount_urta: 100 * MICRO_RTA,
        },
        Some(&del1_sk),
        None,
    );
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_del_100])
        .unwrap();
    // Validator weight = 10 self + 10% of 100 = 20 RTA; Delegator weight = 90 RTA; sum = 110 RTA!
    assert_eq!(validator_weight(&chain.accounts[&val1]), 20 * MICRO_RTA);
    assert_eq!(validator_weight(&chain.accounts[&del1]), 90 * MICRO_RTA);
    assert_eq!(
        chain.staking_rewards.header.validator.weight,
        110 * MICRO_RTA
    );

    // Hike > +100 bps rejected while holding delegations; +100 bps accepted once per UTC day,
    // AND existing StakeLot stays locked at 1,000 bps (zero retroactive rug-pull!).
    let tx_hike_too_fast = sign_passkey_tx(
        val1,
        "val1",
        3,
        SystemPrimitivePayload::SetValidatorCommission {
            commission_bps: 1_000 + MAX_DAILY_COMMISSION_HIKE_BPS + 1,
        },
        Some(&val1_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_hike_too_fast])
        .is_err());

    let tx_hike_ok = sign_passkey_tx(
        val1,
        "val1",
        3,
        SystemPrimitivePayload::SetValidatorCommission {
            commission_bps: 1_100,
        },
        Some(&val1_sk),
        None,
    );
    let tx_del_new_20 = sign_passkey_tx(
        del1,
        "del1",
        2,
        SystemPrimitivePayload::DelegateStake {
            validator_account: val1,
            amount_urta: 20 * MICRO_RTA,
        },
        Some(&del1_sk),
        None,
    );
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_hike_ok, tx_del_new_20])
        .unwrap();
    // Second hike on same UTC day rejected.
    let tx_hike_same_day = sign_passkey_tx(
        val1,
        "val1",
        4,
        SystemPrimitivePayload::SetValidatorCommission {
            commission_bps: 1_150,
        },
        Some(&val1_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_hike_same_day])
        .is_err());

    // Old 100 RTA lot stays at 10% (10 RTA comm), new 20 RTA lot is at 11% (2.2 RTA comm) => val1 = 22.2 RTA, del1 = 107.8 RTA!
    assert_eq!(validator_weight(&chain.accounts[&val1]), 22_200_000);
    assert_eq!(validator_weight(&chain.accounts[&del1]), 107_800_000);
    assert_eq!(
        validator_weight(&chain.accounts[&val1]) + validator_weight(&chain.accounts[&del1]),
        chain.staking_rewards.header.validator.weight
    );

    // Partial undelegation across lots preserves exact 0-ULP weight conservation.
    let tx_partial_undel = sign_passkey_tx(
        del1,
        "del1",
        3,
        SystemPrimitivePayload::UndelegateStake {
            validator_account: val1,
            amount_urta: 15_555_555,
        },
        Some(&del1_sk),
        None,
    );
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_partial_undel])
        .unwrap();
    assert_eq!(
        validator_weight(&chain.accounts[&val1]) + validator_weight(&chain.accounts[&del1]),
        chain.staking_rewards.header.validator.weight
    );
    assert_reward_pools_solvent(&chain);

    // 2. Proposer 10% inclusion bonus: 0 bonus on empty block, scaled bonus on non-empty tx block.
    let val1_liq_before_empty = chain.accounts[&val1].liquid_urta;
    let blk_empty = chain.produce_and_finalize_block(val1, vec![]).unwrap();
    assert_eq!(chain.accounts[&val1].liquid_urta, val1_liq_before_empty);
    assert_eq!(blk_empty.gas_consumed, 0);

    let val1_liq_before_tx = chain.accounts[&val1].liquid_urta;
    let pool_before_tx = chain.accounts[&chain.validator_pool_account].liquid_urta;
    let tx_1gas = sign_passkey_tx(
        del1,
        "del1",
        4,
        SystemPrimitivePayload::TransferRta {
            to: val1,
            amount_urta: 100,
        },
        Some(&del1_sk),
        None,
    );
    let blk_with_tx = chain
        .produce_and_finalize_block(val1, vec![tx_1gas])
        .unwrap();
    let expected_bonus = ((blk_with_tx.validator_pool_urta as u128)
        * (PROPOSER_INCLUSION_SHARE_BPS as u128)
        * (blk_with_tx.gas_consumed as u128)
        / (10_000u128 * (PROPOSER_INCLUSION_TARGET_GAS as u128))) as u64;
    assert!(expected_bonus > 0);
    assert_eq!(
        chain.accounts[&val1].liquid_urta,
        val1_liq_before_tx + 100 + expected_bonus
    );
    assert_eq!(
        chain.accounts[&chain.validator_pool_account].liquid_urta - pool_before_tx,
        blk_with_tx.validator_pool_urta - expected_bonus
    );
    assert_reward_pools_solvent(&chain);

    // 3. ARCHIVE_POOL 2% supply cap auto-burn (excluded from EMA burn recycling).
    let archive_fill = 500 * MICRO_RTA; // well above 2% of current ~3,200 RTA supply
    chain
        .accounts
        .get_mut(&chain.archive_pool_account)
        .unwrap()
        .liquid_urta += archive_fill;
    chain.total_liquid_and_locked_supply_urta += archive_fill;
    let ema_before = chain.emission_ema.epoch_burned_urta;
    let blk_arch = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    assert_eq!(blk_arch.archive_pool_urta, 0);
    assert_eq!(
        blk_arch.archive_overflow_burned_urta,
        INITIAL_BLOCK_REWARD_URTA * 15 / 100
    );
    assert_eq!(chain.emission_ema.epoch_burned_urta, ema_before);
    verify_finalized_block(&blk_arch, Some(&blk_with_tx), &chain.fast_consensus.pk).unwrap();

    // 4. Per-bucket X.509 congestion surge pricing (isolated from PQ-TKD shard expansion).
    let mut gr = GasRateState::genesis(0);
    let target = gr.target_gas_per_window;
    assert_eq!(gr.quote_x509_gas(80, target).unwrap(), 80);
    gr.window_x509_gas_consumed = target + 1;
    assert_eq!(gr.quote_x509_gas(80, target).unwrap(), 81); // rounds up
    gr.window_x509_gas_consumed = target * 2;
    assert_eq!(gr.quote_x509_gas(80, target).unwrap(), 160);
    gr.window_x509_gas_consumed = target * 10;
    assert_eq!(gr.quote_x509_gas(80, target).unwrap(), 320); // capped at 4x
    gr.advance_to_slot_at_height_with_reserve_for_shards(
        GAS_RATE_WINDOW_BLOCKS,
        GAS_RATE_WINDOW_BLOCKS,
        0,
        None,
        8,
    );
    assert_eq!(gr.window_x509_gas_consumed, 0);

    // 5. Counterfactual TransferRta (>= 1.0 RTA) + self-signed ActivateAccount + full block replay.
    let (cf_pk, cf_sk) = keygen_ml_dsa_65(&mut rng);
    let cf_pk_b = cf_pk.into_bytes();
    let cf_nonce = 77u128;
    let cf_id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &cf_pk_b, cf_nonce);
    let cf_cred = PasskeyCredential {
        webauthn_rp_id_sha256: None,
        cred_id: "cf-pq".into(),
        alg: CosePasskeyAlg::MlDsa65PostQuantum,
        public_key_bytes: cf_pk_b.to_vec().into(),
    };

    // Dust < 1.0 RTA rejected.
    let tx_cf_dust = sign_passkey_tx(
        del1,
        "del1",
        5,
        SystemPrimitivePayload::TransferRta {
            to: cf_id,
            amount_urta: MIN_COUNTERFACTUAL_DEPOSIT_URTA - 1,
        },
        Some(&del1_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_cf_dust])
        .unwrap_err()
        .contains("COUNTERFACTUAL_DEPOSIT_TOO_SMALL"));

    let snap_before_cf = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
    let tx_cf_fund = sign_passkey_tx(
        del1,
        "del1",
        5,
        SystemPrimitivePayload::TransferRta {
            to: cf_id,
            amount_urta: 5 * MICRO_RTA,
        },
        Some(&del1_sk),
        None,
    );
    let blk_cf_fund = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_cf_fund])
        .unwrap();
    assert!(chain.accounts[&cf_id].is_unactivated_counterfactual());
    assert_eq!(chain.accounts[&cf_id].liquid_urta, 5 * MICRO_RTA);

    // Unactivated counterfactual account cannot send normal transactions or receive Gas before activation.
    let tx_cf_premature = sign_passkey_tx(
        cf_id,
        "cf-pq",
        1,
        SystemPrimitivePayload::TransferRta {
            to: del1,
            amount_urta: MICRO_RTA,
        },
        Some(&cf_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_cf_premature])
        .unwrap_err()
        .contains("UNACTIVATED_COUNTERFACTUAL_ACCOUNT"));

    let rate = chain.gas_rate.mint_rate_urta;
    let tx_cf_activate = sign_passkey_tx(
        cf_id,
        "cf-pq",
        1,
        SystemPrimitivePayload::ActivateAccount {
            act_cred: cf_cred,
            act_derivation_nonce: cf_nonce,
            act_pq_lock: true,
            act_gas_amount: 25,
            act_max_burn_urta: MICRO_RTA,
        },
        Some(&cf_sk),
        None,
    );
    let blk_cf_act = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_cf_activate])
        .unwrap();
    assert!(!chain.accounts[&cf_id].is_unactivated_counterfactual());
    assert!(chain.accounts[&cf_id].pq_lock);
    assert_eq!(chain.accounts[&cf_id].tx_nonce, 1);
    assert_eq!(chain.accounts[&cf_id].minted_gas, 25);
    assert_eq!(
        chain.accounts[&cf_id].liquid_urta,
        5 * MICRO_RTA - 26 * rate
    );

    // Full deterministic block replay reproduces state root across counterfactual deposit + ActivateAccount.
    let mut replica = boot_headless_replica_from(&chain);
    let snap_decoded: ChainLedgerSnapshot = from_compact_slice(&snap_before_cf).unwrap();
    replica.restore_ledger_snapshot(snap_decoded).unwrap();
    replica
        .replay_block(&blk_cf_fund, &chain.fast_consensus.pk)
        .unwrap();
    replica
        .replay_block(&blk_cf_act, &chain.fast_consensus.pk)
        .unwrap();
    assert_eq!(replica.v8_state_root(), chain.v8_state_root());

    // 6. L2 SIGNER_POOL 5x per-seat bond cap, multi-committee workload units (1 + 2 + 3 = 6),
    //    real AdvanceResharePhase missed-duty suspension (0% principal slash), and heartbeat recovery.
    let (mut chain2, _) = boot_headless_test_chain();
    let (sig_whale, sig_whale_sk) =
        open_user(&mut chain2, &mut rng, "sig-whale2", 100 * MICRO_RTA, 50);
    let (sig_peer, sig_peer_sk) =
        open_user(&mut chain2, &mut rng, "sig-peer2", 100 * MICRO_RTA, 50);
    let (sig_tkd2, _sig_tkd2_sk) =
        open_user(&mut chain2, &mut rng, "sig-tkd2", 100 * MICRO_RTA, 50);
    let (sig_tkd3, _sig_tkd3_sk) =
        open_user(&mut chain2, &mut rng, "sig-tkd3", 100 * MICRO_RTA, 50);
    chain2
        .seed_genesis_l2_signer_bond(sig_whale, 2_000 * MICRO_RTA)
        .unwrap();
    for acct in [sig_peer, sig_tkd2, sig_tkd3] {
        chain2
            .seed_genesis_l2_signer_bond(acct, 100 * MICRO_RTA)
            .unwrap();
    }
    let mut whale_auth_pk = [0u8; PK_BYTES];
    let mut whale_kem_ek = Vec::new();
    for (idx, acct) in [sig_whale, sig_peer, sig_tkd2, sig_tkd3].into_iter().enumerate() {
        let (ek, _) = rta_zk::ml_kem_768_keygen_from_seed([idx as u8 + 21; 32], [idx as u8 + 31; 32]);
        let (apk, _) = keygen_ml_dsa_65(&mut rng);
        let apk_b = apk.into_bytes();
        if acct == sig_whale {
            whale_auth_pk = apk_b;
            whale_kem_ek = ek.to_vec();
        }
        chain2.l2_signers.insert(
            acct,
            L2SignerRegistration {
                account: acct,
                auth_pk: serde_bytes::ByteArray::new(apk_b),
                kem_ek: serde_bytes::ByteBuf::from(ek.to_vec()),
                endpoint_hint: "127.0.0.1:9200".into(),
                registered_height: chain2.height,
                active: true,
                key_lock_until_height: 0,
            },
        );
    }
    // Bootstrap Root (2-of-2: whale & peer), Ica (2-of-2: whale & peer), Tkd (3-of-4: whale, peer, tkd2, tkd3).
    for (slot, thr, members) in [
        (ThresholdKeySlot::Root, 2usize, vec![(1, sig_whale), (2, sig_peer)]),
        (ThresholdKeySlot::Ica, 2usize, vec![(1, sig_whale), (2, sig_peer)]),
        (
            ThresholdKeySlot::Tkd,
            3usize,
            vec![(1, sig_whale), (2, sig_peer), (3, sig_tkd2), (4, sig_tkd3)],
        ),
    ] {
        chain2
            .bootstrap_committee_epoch(crate::committee::CommitteeEpochState {
                key_slot: slot,
                epoch: 1,
                threshold: thr,
                public_key_bytes: serde_bytes::ByteBuf::from(
                    chain2.ica_transcript.pk_bytes.to_vec(),
                ),
                members: members.iter().copied().collect(),
                share_commitments: members
                    .iter()
                    .map(|(i, _)| (*i, serde_bytes::ByteArray::new([*i as u8; 32])))
                    .collect(),
                transport_keys: Default::default(),
                pending_reshare: None,
                pairwise_seed_commitments: Default::default(),
                pair_versions: Default::default(),
                active_signing_disputes: Default::default(),
            })
            .unwrap();
    }
    chain2.clear_genesis_system_ops();

    let cap_5x = MIN_L2_SIGNER_BOND_URTA * MAX_L2_REWARD_BOND_MULTIPLIER; // 500 RTA
    let all3_units =
        u64::from(L2_WORKLOAD_UNITS_ROOT + L2_WORKLOAD_UNITS_ICA + L2_WORKLOAD_UNITS_TKD); // 6
    let tkd_only_units = u64::from(L2_WORKLOAD_UNITS_TKD); // 3
    assert_eq!(
        chain2.accounts[&sig_whale].active_signer_weight(),
        cap_5x * all3_units
    );
    assert_eq!(
        chain2.accounts[&sig_peer].active_signer_weight(),
        100 * MICRO_RTA * all3_units
    );
    assert_eq!(
        chain2.accounts[&sig_tkd2].active_signer_weight(),
        100 * MICRO_RTA * tkd_only_units
    );
    assert_eq!(
        chain2.staking_rewards.header.signer.weight,
        cap_5x * all3_units
            + 100 * MICRO_RTA * all3_units
            + 2 * (100 * MICRO_RTA * tkd_only_units)
    );

    // Trigger 2 consecutive Accumulating timeouts where sig_whale failed to commit (peer committed)
    // via real AdvanceResharePhase transactions -> suspends sig_whale rewards (0% principal slash!).
    for strike in 1..=L2_MAX_CONSECUTIVE_MISSED_DUTIES {
        let rot_id = serde_bytes::ByteArray::new([strike as u8 + 0x40; 32]);
        let cur_h = chain2.height;
        let st = chain2
            .committee_epochs
            .get_mut(&ThresholdKeySlot::Ica)
            .unwrap();
        st.pending_reshare = Some(ReshareSession {
            rotation_id: Some(rot_id),
            transport_keys: Default::default(),
            target_pairs: Default::default(),
            target_pair_versions: Default::default(),
            target_epoch: 2,
            attempt: u32::from(strike),
            target_threshold: 2,
            target_members: [(1, sig_whale), (2, sig_peer)].into(),
            phase: CommitteeEpochPhase::Accumulating {
                deadline_height: cur_h,
            },
            dealings: Default::default(),
            qualified_dealers: vec![1, 2],
            complaints: vec![],
            new_share_commitments: [(2, serde_bytes::ByteArray::new([0x22; 32]))].into(),
            test_message_digest: serde_bytes::ByteArray::new([0; 32]),
            phase_deadline_unix_ms: 0,
        });
        let tx_adv = sign_passkey_tx(
            sig_peer,
            "sig-peer2",
            u64::from(strike),
            SystemPrimitivePayload::AdvanceResharePhase {
                rotation_id: rot_id,
                key_slot: ThresholdKeySlot::Ica,
            },
            Some(&sig_peer_sk),
            None,
        );
        chain2
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_adv])
            .unwrap();
        assert_eq!(chain2.accounts[&sig_whale].l2_missed_duties(), strike);
    }
    assert_eq!(chain2.accounts[&sig_whale].active_signer_weight(), 0);
    assert_eq!(chain2.accounts[&sig_whale].signer_bond(), 2_000 * MICRO_RTA);
    assert_eq!(
        chain2.accounts[&sig_peer].active_signer_weight(),
        100 * MICRO_RTA * all3_units
    );

    // RegisterL2Signer heartbeat restores sig_whale's l2_missed_duties = 0 and full 6x workload weight!
    let _ = GAS_COST_BEACON_SEED;
    let tx_heartbeat = sign_passkey_tx(
        sig_whale,
        "sig-whale2",
        1,
        SystemPrimitivePayload::RegisterL2Signer {
            auth_pk: serde_bytes::ByteArray::new(whale_auth_pk),
            kem_ek: serde_bytes::ByteBuf::from(whale_kem_ek),
            endpoint_hint: "127.0.0.1:9201".into(),
        },
        Some(&sig_whale_sk),
        None,
    );
    chain2
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_heartbeat])
        .unwrap();
    assert_eq!(chain2.accounts[&sig_whale].l2_missed_duties(), 0);
    assert_eq!(
        chain2.accounts[&sig_whale].active_signer_weight(),
        cap_5x * all3_units
    );
    assert_reward_pools_solvent(&chain2);
}

fn stake_tx(
    (id, cid, sk): (AccountId, &str, &ml_dsa_65::PrivateKey),
    nonce: u64,
    payload: SystemPrimitivePayload,
) -> crate::chain_kernel::SignedPasskeyTx {
    sign_passkey_tx(id, cid, nonce, payload, Some(sk), None)
}

/// Restores `parent` on a fresh replica, replays `blocks` and requires the same final state.
fn assert_replays(
    chain: &Chain,
    parent: &[u8],
    blocks: &[crate::chain_kernel::FinalizedPublicBlock],
) {
    let mut replica = boot_headless_replica_from(chain);
    replica
        .restore_ledger_snapshot(crate::stable_codec::from_compact_slice(parent).unwrap())
        .unwrap();
    for b in blocks {
        replica.replay_block(b, &chain.fast_consensus.pk).unwrap();
    }
    assert_eq!(replica.v8_state_root(), chain.v8_state_root());
}

fn compact_snapshot(chain: &Chain) -> Vec<u8> {
    crate::stable_codec::to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap()
}

#[test]
fn redelegation_moves_every_commission_lot_and_restores_with_pending_bond() {
    let mut rng = ChaCha20Rng::seed_from_u64(2026_1230);
    let (mut chain, _) = boot_headless_test_chain();
    let gw = AccountId::GATEWAY_PROPOSER;
    let (v1, v1_sk) = open_test_staker(&mut chain, &mut rng, "v1", 10 * MICRO_RTA);
    let (v2, v2_sk) = open_test_staker(&mut chain, &mut rng, "v2", 10 * MICRO_RTA);
    let (d, d_sk) = open_test_staker(&mut chain, &mut rng, "d", 0);
    chain
        .faucet_credit_devnet(d, None, 0, 100 * MICRO_RTA, 0)
        .unwrap();
    let commission =
        |commission_bps| SystemPrimitivePayload::SetValidatorCommission { commission_bps };
    let delegate = |amount_urta| SystemPrimitivePayload::DelegateStake {
        validator_account: v1,
        amount_urta,
    };
    for txs in [
        vec![
            stake_tx((v1, "v1", &v1_sk), 1, commission(500)),
            stake_tx((v2, "v2", &v2_sk), 1, commission(1_000)),
        ],
        vec![stake_tx((d, "d", &d_sk), 1, delegate(10 * MICRO_RTA))],
        vec![
            stake_tx((v1, "v1", &v1_sk), 2, commission(600)),
            stake_tx((d, "d", &d_sk), 2, delegate(10 * MICRO_RTA)),
        ],
    ] {
        chain.produce_and_finalize_block(gw, txs).unwrap();
    }
    let parent = compact_snapshot(&chain);
    let moved = stake_tx(
        (d, "d", &d_sk),
        3,
        SystemPrimitivePayload::RedelegateStake {
            validator_account: v1,
            new_validator_account: v2,
            amount_urta: 15 * MICRO_RTA,
        },
    );
    let blk = chain.produce_and_finalize_block(gw, vec![moved]).unwrap();
    assert_eq!(chain.accounts[&v1].inbound_delegated(), 5 * MICRO_RTA);
    assert_eq!(chain.accounts[&v2].inbound_delegated(), 15 * MICRO_RTA);
    // The moved 15 RTA pay v2's 10%, whatever v1 charged before.
    let v2_stake = chain.accounts[&v2].stake.as_ref().unwrap();
    assert_eq!(v2_stake.inbound_commission_weight_urta, 1_500_000);
    assert_reward_pools_solvent(&chain);
    assert_replays(&chain, &parent, &[blk]);

    // An unsealed system bond on a delegator that pays commission survives a restart.
    chain
        .apply_system_op(crate::system_ops::SystemOp::FaucetCredit {
            account: d,
            opening: None,
            add_bond_urta: MICRO_RTA,
            add_liquid_urta: 0,
            add_gas: 0,
        })
        .unwrap();
    let pending = chain.accounts[&d].stake.as_ref().unwrap().pending_system;
    assert!(pending.unwrap().parent_l1 < chain.accounts[&d].outbound_delegated());
    let snap = compact_snapshot(&chain);
    let mut restored = boot_headless_replica_from(&chain);
    restored
        .restore_ledger_snapshot(crate::stable_codec::from_compact_slice(&snap).unwrap())
        .unwrap();
    assert_eq!(compact_snapshot(&restored), snap);
}

#[test]
fn gateway_openings_register_prefunded_counterfactual_accounts() {
    use crate::system_ops::SystemOp;
    let mut rng = ChaCha20Rng::seed_from_u64(2026_1231);
    let (mut chain, _) = boot_headless_test_chain();
    let gw = AccountId::GATEWAY_PROPOSER;
    let (payer, payer_sk) = open_test_staker(&mut chain, &mut rng, "payer", 0);
    let mut fresh = |cid: &str| {
        let (pk, sk) = keygen_ml_dsa_65(&mut rng);
        let pk = pk.into_bytes();
        let id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk, 0);
        (
            id,
            test_faucet_opening(&chain.chain_id, id, cid, &pk, &sk, true),
        )
    };
    let (by_faucet, faucet_opening) = fresh("faucet");
    let (by_acme, acme_opening) = fresh("acme-1");
    let fund = [(1, by_faucet), (2, by_acme)].map(|(nonce, to)| {
        stake_tx(
            (payer, "payer", &payer_sk),
            nonce,
            SystemPrimitivePayload::TransferRta {
                to,
                amount_urta: 2 * MICRO_RTA,
            },
        )
    });
    chain.produce_and_finalize_block(gw, fund.into()).unwrap();
    assert!(chain.accounts[&by_faucet].is_unactivated_counterfactual());

    let supply = chain.total_liquid_and_locked_supply_urta;
    let parent = compact_snapshot(&chain);
    // Without a credential the deposit stays activatable by its owner.
    let credit = |opening| SystemOp::FaucetCredit {
        account: by_faucet,
        opening,
        add_bond_urta: MICRO_RTA,
        add_liquid_urta: MICRO_RTA,
        add_gas: 5,
    };
    assert!(chain
        .apply_system_op(credit(None))
        .unwrap_err()
        .contains("FAUCET_POP_REQUIRED"));
    assert!(chain.accounts[&by_faucet].is_unactivated_counterfactual());
    chain.apply_system_op(credit(Some(faucet_opening))).unwrap();
    chain
        .apply_system_op(SystemOp::RegisterAccount {
            account: by_acme,
            add_bond_urta: 0,
            add_liquid_urta: 0,
            credential: acme_opening.credential,
            derivation_nonce: 0,
            pq_lock: false,
        })
        .unwrap();
    let a = &chain.accounts[&by_faucet];
    assert_eq!((a.credentials.len(), a.key_epoch), (1, 1));
    assert_eq!(a.liquid_urta, 3 * MICRO_RTA);
    assert_eq!((a.validator_bond(), a.minted_gas), (MICRO_RTA, 5));
    assert_eq!(chain.accounts[&by_acme].liquid_urta, 2 * MICRO_RTA);
    assert_eq!(chain.accounts[&by_acme].credentials.len(), 1);
    assert_eq!(
        chain.total_liquid_and_locked_supply_urta,
        supply + 2 * MICRO_RTA
    );
    let blk = chain.produce_and_finalize_block(gw, vec![]).unwrap();
    assert_replays(&chain, &parent, &[blk]);
}

#[test]
fn proposer_bonus_is_capped_at_one_slot_on_catch_up_blocks() {
    let mut rng = ChaCha20Rng::seed_from_u64(2027_0101);
    let (mut chain, _) = boot_headless_test_chain();
    let (val, _) = open_test_staker(&mut chain, &mut rng, "val", 10 * MICRO_RTA);
    let (user, user_sk) = open_test_staker(&mut chain, &mut rng, "user", 0);
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    let genesis = 1_780_000_000_000;
    let height = chain.height + 1;
    let start = genesis + height * crate::clock::SLOT_MS;
    chain.genesis_unix_ms = genesis;
    chain.last_block_timestamp_ms = start;
    let before = chain.accounts[&val].liquid_urta;
    let tx = stake_tx(
        (user, "user", &user_sk),
        1,
        SystemPrimitivePayload::TransferRta {
            to: val,
            amount_urta: 1,
        },
    );
    let slots = 600;
    let blk = chain
        .execute_simplex_block(
            val,
            height,
            start + slots * crate::clock::SLOT_MS,
            1,
            [7; 32],
            vec![],
            vec![tx],
        )
        .unwrap();
    assert_eq!((blk.emission_slots, blk.gas_consumed), (slots, 1));
    let one_slot = blk.validator_pool_urta / slots;
    let bonus = one_slot * PROPOSER_INCLUSION_SHARE_BPS / 10_000 / PROPOSER_INCLUSION_TARGET_GAS;
    assert!(bonus > 0);
    assert_eq!(chain.accounts[&val].liquid_urta, before + 1 + bonus);
    assert_reward_pools_solvent(&chain);
}

#[test]
fn aborted_complaint_window_only_counts_dealers_past_their_own_deadline() {
    use crate::committee::{
        CommitteeEpochPhase, CommitteeEpochState, L2SignerRegistration, ReshareComplaintRecord,
        ReshareSession, ThresholdKeySlot,
    };
    use serde_bytes::{ByteArray, ByteBuf};
    let mut rng = ChaCha20Rng::seed_from_u64(2027_0102);
    let (mut chain, _) = boot_headless_test_chain();
    let staked = 100 * MICRO_RTA;
    let (late, late_sk) = open_test_l2_staker(&mut chain, &mut rng, "late", staked);
    let (on_time, _) = open_test_l2_staker(&mut chain, &mut rng, "on-time", staked);
    for (i, account) in [late, on_time].into_iter().enumerate() {
        let (ek, _) = rta_zk::ml_kem_768_keygen_from_seed([i as u8 + 1; 32], [i as u8 + 3; 32]);
        let (auth, _) = keygen_ml_dsa_65(&mut rng);
        chain.l2_signers.insert(
            account,
            L2SignerRegistration {
                account,
                auth_pk: ByteArray::new(auth.into_bytes()),
                kem_ek: ByteBuf::from(ek.to_vec()),
                endpoint_hint: "127.0.0.1:9200".into(),
                registered_height: chain.height,
                active: true,
                key_lock_until_height: 0,
            },
        );
    }
    let members: BTreeMap<NodeId, AccountId> = [(1, late), (2, on_time)].into();
    chain
        .bootstrap_committee_epoch(CommitteeEpochState {
            key_slot: ThresholdKeySlot::Ica,
            epoch: 1,
            threshold: 2,
            public_key_bytes: ByteBuf::from(chain.ica_transcript.pk_bytes.to_vec()),
            members: members.clone(),
            share_commitments: [(1, ByteArray::new([1; 32])), (2, ByteArray::new([2; 32]))].into(),
            transport_keys: Default::default(),
            pending_reshare: None,
            pairwise_seed_commitments: Default::default(),
            pair_versions: Default::default(),
            active_signing_disputes: Default::default(),
        })
        .unwrap();
    chain.clear_genesis_system_ops();
    let h = chain.height;
    let complaint =
        |dealer_id, complainant_account, response_deadline_height| ReshareComplaintRecord {
            dealer_id,
            receiver_id: 3 - dealer_id,
            complainant_account,
            filed_height: h,
            response_deadline_height,
            resolved: false,
            response_deadline_unix_ms: 0,
        };
    let rotation_id = ByteArray::new([0x55; 32]);
    chain
        .committee_epochs
        .get_mut(&ThresholdKeySlot::Ica)
        .unwrap()
        .pending_reshare = Some(ReshareSession {
        rotation_id: Some(rotation_id),
        transport_keys: Default::default(),
        target_pairs: Default::default(),
        target_pair_versions: Default::default(),
        target_epoch: 2,
        attempt: 1,
        target_threshold: 2,
        target_members: members,
        phase: CommitteeEpochPhase::ComplaintWindow { deadline_height: h },
        dealings: Default::default(),
        qualified_dealers: vec![1, 2],
        complaints: vec![complaint(1, on_time, h), complaint(2, late, h + 100)],
        new_share_commitments: Default::default(),
        test_message_digest: ByteArray::new([0; 32]),
        phase_deadline_unix_ms: 0,
    });
    let abort = stake_tx(
        (late, "late", &late_sk),
        1,
        SystemPrimitivePayload::AdvanceResharePhase {
            rotation_id,
            key_slot: ThresholdKeySlot::Ica,
        },
    );
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![abort])
        .unwrap();
    assert!(chain.committee_epochs[&ThresholdKeySlot::Ica]
        .pending_reshare
        .is_none());
    assert_eq!(chain.accounts[&late].l2_missed_duties(), 1);
    assert_eq!(chain.accounts[&on_time].l2_missed_duties(), 0);
}
