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
    gr_ep.advance_to_height_with_reserve(EPOCH_BLOCKS, 0, Some(20_000));
    assert_eq!(gr_ep.reserve_rate_urta, 11_250);
    assert_eq!(gr_ep.mint_rate_urta, 11_250);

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
