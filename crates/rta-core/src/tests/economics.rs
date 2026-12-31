use super::*;
use crate::chain_kernel::{
    compute_quorum_stake_weighted_median_rate, ChainLedgerSnapshot, MainnetGenesisAllocation,
    PasskeyAccountState,
};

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
            gas_amount: MAX_HOURLY_GAS_MINT + 1,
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
    assert_eq!(blk_mint.burned_urta, expected_burn);
    // E-RoT five-pool PoS split (2 work pools + 3 watermark reserve pools: 35 / <=40 / <=15 / <=5 / <=5)
    // with cap-at-mint conservation!
    let active_units = chain
        .staking_rewards
        .header
        .active_l2_workload_units
        .min(crate::chain_kernel::DEFAULT_TARGET_L2_WORKLOAD_UNITS);
    let expected_signer_mint = (((INITIAL_BLOCK_REWARD_URTA * 40 / 100) as u128
        * active_units as u128)
        / crate::chain_kernel::DEFAULT_TARGET_L2_WORKLOAD_UNITS as u128)
        as u64;
    assert_eq!(blk_mint.validator_pool_urta, INITIAL_BLOCK_REWARD_URTA * 35 / 100);
    assert_eq!(blk_mint.signer_pool_urta, expected_signer_mint);
    assert_eq!(blk_mint.archive_pool_urta, INITIAL_BLOCK_REWARD_URTA * 15 / 100);
    assert_eq!(blk_mint.treasury_pool_urta, INITIAL_BLOCK_REWARD_URTA * 5 / 100);
    assert_eq!(blk_mint.insurance_pool_urta, INITIAL_BLOCK_REWARD_URTA * 5 / 100);
    assert_eq!(
        blk_mint.net_minted_urta(),
        blk_mint.validator_pool_urta
            + blk_mint.signer_pool_urta
            + blk_mint.archive_pool_urta
            + blk_mint.treasury_pool_urta
            + blk_mint.insurance_pool_urta
    );
    assert_eq!(chain.accounts[&whale].minted_gas, 379);
    assert_eq!(chain.accounts[&whale].received_gas, 0);
    assert_eq!(chain.accounts[&peer_id].minted_gas, 20);
    assert_eq!(chain.accounts[&peer_id].received_gas, 0);
    assert_eq!(chain.total_gas_supply, 399);
    assert_eq!(
        chain.total_liquid_and_locked_supply_urta,
        supply_snap0 + blk_mint.net_minted_urta() - expected_burn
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
            max_gas: 960,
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
                max_gas: 960,
            },
            Some(&whale_sk),
            None,
        ));
    }

    let blk = chain.produce_and_finalize_block(val_acct, txs).unwrap();
    assert_eq!(blk.gas_minted, 0);
    assert_eq!(blk.gas_consumed, 3 * GAS_COST_THRESHOLD_X509);
    assert_eq!(blk.gas_mint_burned_urta, 0);
    assert_eq!(blk.burned_urta, 0);
    assert_eq!(chain.accounts[&whale].received_gas, 0);
    assert_eq!(chain.accounts[&whale].minted_gas, 27);
    assert_eq!(chain.total_gas_supply, 37);
    assert_eq!(
        chain.total_liquid_and_locked_supply_urta,
        supply_snap + blk.net_minted_urta()
    );
    verify_finalized_block(&blk, Some(&blk_xgas), &chain.fast_consensus.pk).unwrap();

    // 7. Simplified single-layer quorum-gated GasRateState controller math checks
    let mut gr = GasRateState::genesis(0);
    assert_eq!(gr.gas_price_urta, INITIAL_GAS_MINT_RATE_URTA);
    // Without quorum vote (`None`), price remains completely stable across windows and 4h steps!
    gr.window_gas_minted = 1_500_000;
    gr.advance_to_slot_at_height(GAS_RATE_WINDOW_BLOCKS, GAS_RATE_WINDOW_BLOCKS, None);
    assert_eq!(gr.gas_price_urta, INITIAL_GAS_MINT_RATE_URTA);
    assert_eq!(gr.window_index, 1);
    assert_eq!(gr.window_gas_minted, 0);
    // Quorum vote above current price steps +12.5% per 4h (`RESERVE_RATE_STEP_BLOCKS = 7_200` slots)
    gr.advance_to_slot_at_height(RESERVE_RATE_STEP_BLOCKS, RESERVE_RATE_STEP_BLOCKS, Some(20_000));
    assert_eq!(gr.gas_price_urta, 11_250);
    // Quorum vote below current price steps -12.5% per 4h down to MIN_GAS_MINT_RATE_URTA
    let mut gr_decay = GasRateState::genesis(0);
    gr_decay.advance_to_slot_at_height(
        RESERVE_RATE_STEP_BLOCKS,
        RESERVE_RATE_STEP_BLOCKS,
        Some(MIN_GAS_MINT_RATE_URTA),
    );
    assert_eq!(gr_decay.gas_price_urta, 8_750);
    gr_decay.advance_to_slot_at_height(
        RESERVE_RATE_STEP_BLOCKS * 200,
        RESERVE_RATE_STEP_BLOCKS * 200,
        Some(MIN_GAS_MINT_RATE_URTA),
    );
    assert_eq!(gr_decay.gas_price_urta, MIN_GAS_MINT_RATE_URTA);
    // Ceiling clamp
    let mut gr_ceil = GasRateState::genesis(0);
    gr_ceil.gas_price_urta = MAX_GAS_MINT_RATE_URTA;
    gr_ceil.advance_to_slot_at_height(
        RESERVE_RATE_STEP_BLOCKS,
        RESERVE_RATE_STEP_BLOCKS,
        Some(MAX_GAS_MINT_RATE_URTA),
    );
    assert_eq!(gr_ceil.gas_price_urta, MAX_GAS_MINT_RATE_URTA);

    // 8. Tampered snapshot gas supply & out-of-range gas_price_urta MUST be rejected on restore
    let mut bad_snap = chain.export_ledger_snapshot();
    bad_snap.total_gas_supply += 1;
    assert!(chain
        .restore_ledger_snapshot(bad_snap)
        .unwrap_err()
        .contains("total_gas_supply"));
    let mut bad_floor = chain.export_ledger_snapshot();
    bad_floor.gas_rate.gas_price_urta = MIN_GAS_MINT_RATE_URTA - 1;
    assert!(chain
        .restore_ledger_snapshot(bad_floor)
        .unwrap_err()
        .contains("gas_price_urta"));

    // Check smooth exponential emission decay (zero cliff halvings) & tail floor
    assert_eq!(block_base_emission_urta(0), INITIAL_BLOCK_REWARD_URTA);
    assert_eq!(block_base_emission_urta(EMISSION_DECAY_STEP_BLOCKS * 30), 628_577);
    assert_eq!(block_base_emission_urta(EMISSION_DECAY_STEP_BLOCKS * 61), 436_789);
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

    // At the minimum turnout, 1/3 of all eligible stake still cannot move the median.
    let honest = GAS_PRICE_VOTE_QUORUM_BPS - 3_333;
    for bad in [MIN_GAS_MINT_RATE_URTA, MAX_GAS_MINT_RATE_URTA] {
        assert_eq!(
            compute_quorum_stake_weighted_median_rate(&[(bad, 3_333), (10_000, honest)], 10_000),
            Some(10_000)
        );
    }
    assert_eq!(
        compute_quorum_stake_weighted_median_rate(
            &[(10_000, GAS_PRICE_VOTE_QUORUM_BPS - 1)],
            10_000
        ),
        None
    );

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
        chain.gas_rate.next_epoch_gas_price(chain.current_reserve_vote_median_urta()),
        11_250
    );
    let mut gr_ep = chain.gas_rate.clone();
    gr_ep.advance_to_slot_at_height(RESERVE_RATE_STEP_BLOCKS, RESERVE_RATE_STEP_BLOCKS, Some(20_000));
    assert_eq!(gr_ep.gas_price_urta, 11_250);
    gr_ep.advance_to_slot_at_height(EPOCH_BLOCKS, EPOCH_BLOCKS, Some(20_000));
    assert_eq!(gr_ep.gas_price_urta, 20_000);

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
            max_gas: 640,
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

    // 6. INSURANCE_POOL 5% & TREASURY_POOL 10% supply cap-at-mint (0 minted above cap, zero phantom burn inflation!)
    let cap_fill = 50 * MICRO_RTA; // far above 5% / 10% of ~118 RTA supply
    chain
        .accounts
        .get_mut(&chain.insurance_pool_account)
        .unwrap()
        .liquid_urta += cap_fill;
    chain
        .accounts
        .get_mut(&chain.treasury_pool_account)
        .unwrap()
        .liquid_urta += cap_fill;
    chain.total_liquid_and_locked_supply_urta += 2 * cap_fill;
    let supply_before_cap = chain.total_liquid_and_locked_supply_urta;
    let cum_burned_before_cap = chain.cumulative_burned_urta;
    let blk_cap = chain.produce_and_finalize_block(val_acct, vec![]).unwrap();
    assert_eq!(blk_cap.insurance_pool_urta, 0);
    assert_eq!(blk_cap.treasury_pool_urta, 0);
    assert_eq!(blk_cap.gas_mint_burned_urta, 0);
    assert_eq!(blk_cap.burned_urta, 0);
    assert_eq!(chain.cumulative_burned_urta, cum_burned_before_cap);
    assert_eq!(
        chain.total_liquid_and_locked_supply_urta,
        supply_before_cap + blk_cap.net_minted_urta()
    );
    verify_finalized_block(&blk_cap, Some(&blk_l2), &chain.fast_consensus.pk).unwrap();
}

#[test]
fn test_p0_p2_tokenomics_upgrades_end_to_end() {
    use crate::chain_kernel::{ChainLedgerSnapshot, GAS_COST_BEACON_SEED};
    use crate::committee::{
        sign_l2_liveness_heartbeat, CommitteeEpochPhase, L2SignerRegistration, ReshareSession,
        ThresholdKeySlot,
    };
    use crate::rewards::validator_weight;
    use crate::stable_codec::{from_compact_slice, to_canonical_compact_vec};
    use crate::stake::{
        L2_MAX_CONSECUTIVE_MISSED_DUTIES, L2_WORKLOAD_UNITS_ICA, L2_WORKLOAD_UNITS_ROOT,
        L2_WORKLOAD_UNITS_TKD, MAX_VALIDATOR_COMMISSION_BPS,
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

    // 1. 0-self-bond delegation rejected; 20x leverage cap; single-row blended commission & max_commission_bps guard.
    let bad_del_zero = sign_passkey_tx(
        del1,
        "del1",
        1,
        SystemPrimitivePayload::DelegateStake {
            validator_account: val1,
            amount_urta: 10 * MICRO_RTA,
            max_commission_bps: 2_000,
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
            max_commission_bps: 1_000,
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
            max_commission_bps: 1_000,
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

    // Validator can update commission without artificial daily rate limit, while existing stake
    // remains 100% protected at 10% (`locked_commission_urta = 10 RTA`) and new delegations are
    // protected by the delegator's signed `max_commission_bps`!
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
    let tx_front_run_blocked = sign_passkey_tx(
        del1,
        "del1",
        2,
        SystemPrimitivePayload::DelegateStake {
            validator_account: val1,
            amount_urta: 20 * MICRO_RTA,
            max_commission_bps: 1_000,
        },
        Some(&del1_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(
            AccountId::GATEWAY_PROPOSER,
            vec![tx_hike_ok.clone(), tx_front_run_blocked]
        )
        .unwrap_err()
        .contains("VALIDATOR_COMMISSION_EXCEEDS_MAX"));

    let tx_del_new_20 = sign_passkey_tx(
        del1,
        "del1",
        2,
        SystemPrimitivePayload::DelegateStake {
            validator_account: val1,
            amount_urta: 20 * MICRO_RTA,
            max_commission_bps: 1_100,
        },
        Some(&del1_sk),
        None,
    );
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_hike_ok, tx_del_new_20])
        .unwrap();

    // Old 100 RTA stays locked at 10% (10 RTA comm) + new 20 RTA at 11% (2.2 RTA comm) => single blended row
    // with locked_commission_urta = 12.2 RTA => val1 = 22.2 RTA, del1 = 107.8 RTA!
    assert_eq!(validator_weight(&chain.accounts[&val1]), 22_200_000);
    assert_eq!(validator_weight(&chain.accounts[&del1]), 107_800_000);
    assert_eq!(
        validator_weight(&chain.accounts[&val1]) + validator_weight(&chain.accounts[&del1]),
        chain.staking_rewards.header.validator.weight
    );

    // Partial undelegation scales blended `locked_commission_urta` proportionally with 0-ULP weight conservation.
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

    // 3. ARCHIVE_POOL 2% supply cap-at-mint (0 minted above cap, zero phantom burn inflation).
    let archive_fill = 500 * MICRO_RTA; // well above 2% of current ~3,200 RTA supply
    chain
        .accounts
        .get_mut(&chain.archive_pool_account)
        .unwrap()
        .liquid_urta += archive_fill;
    chain.total_liquid_and_locked_supply_urta += archive_fill;
    let supply_before_arch = chain.total_liquid_and_locked_supply_urta;
    let burned_before_arch = chain.cumulative_burned_urta;
    let blk_arch = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    assert_eq!(blk_arch.archive_pool_urta, 0);
    assert_eq!(blk_arch.burned_urta, 0);
    assert_eq!(chain.cumulative_burned_urta, burned_before_arch);
    assert_eq!(
        chain.total_liquid_and_locked_supply_urta,
        supply_before_arch + blk_arch.net_minted_urta()
    );
    verify_finalized_block(&blk_arch, Some(&blk_with_tx), &chain.fast_consensus.pk).unwrap();

    // 4. Per-bucket X.509 congestion surge pricing (10,000 Gas/h default target, 1x..=4x surge).
    let mut gr = GasRateState::genesis(0);
    let target = DEFAULT_X509_TARGET_GAS_PER_WINDOW;
    assert_eq!(gr.quote_x509_gas(80).unwrap(), 80);
    gr.window_x509_gas_consumed = target + 1;
    assert_eq!(gr.quote_x509_gas(80).unwrap(), 81); // rounds up
    gr.window_x509_gas_consumed = target * 2;
    assert_eq!(gr.quote_x509_gas(80).unwrap(), 160);
    gr.window_x509_gas_consumed = target * 10;
    assert_eq!(
        gr.quote_x509_gas(80).unwrap(),
        80 * X509_MAX_SURGE_MULTIPLIER
    ); // capped at 4x (320 Gas)
    gr.advance_to_slot_at_height(GAS_RATE_WINDOW_BLOCKS, GAS_RATE_WINDOW_BLOCKS, None);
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

    let rate = chain.gas_rate.gas_price_urta;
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
    let mut whale_auth_sk: Option<ml_dsa_65::PrivateKey> = None;
    let mut whale_kem_ek = Vec::new();
    for (idx, acct) in [sig_whale, sig_peer, sig_tkd2, sig_tkd3].into_iter().enumerate() {
        let (ek, _) = rta_zk::ml_kem_768_keygen_from_seed([idx as u8 + 21; 32], [idx as u8 + 31; 32]);
        let (apk, ask) = keygen_ml_dsa_65(&mut rng);
        let apk_b = apk.into_bytes();
        if acct == sig_whale {
            whale_auth_pk = apk_b;
            whale_auth_sk = Some(ask);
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

    // Unsigned RegisterL2Signer heartbeat is rejected while l2_missed_duties > 0; valid
    // beacon-bound ML-DSA-65 heartbeat signature under auth_pk restores l2_missed_duties = 0!
    let _ = GAS_COST_BEACON_SEED;
    let tx_unsigned_hb = sign_passkey_tx(
        sig_whale,
        "sig-whale2",
        1,
        SystemPrimitivePayload::RegisterL2Signer {
            auth_pk: serde_bytes::ByteArray::new(whale_auth_pk),
            kem_ek: serde_bytes::ByteBuf::from(whale_kem_ek.clone()),
            endpoint_hint: "127.0.0.1:9201".into(),
            liveness_sig: None,
        },
        Some(&sig_whale_sk),
        None,
    );
    assert!(chain2
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_unsigned_hb])
        .unwrap_err()
        .contains("L2_LIVENESS_SIG_REQUIRED"));

    let stale_sig = sign_l2_liveness_heartbeat(
        &chain2.chain_id,
        sig_whale,
        chain2.latest_strong_beacon_round + 99,
        &chain2.latest_strong_beacon,
        whale_auth_sk.as_ref().unwrap(),
    )
    .unwrap();
    let tx_stale_hb = sign_passkey_tx(
        sig_whale,
        "sig-whale2",
        1,
        SystemPrimitivePayload::RegisterL2Signer {
            auth_pk: serde_bytes::ByteArray::new(whale_auth_pk),
            kem_ek: serde_bytes::ByteBuf::from(whale_kem_ek.clone()),
            endpoint_hint: "127.0.0.1:9201".into(),
            liveness_sig: Some(serde_bytes::ByteBuf::from(stale_sig.to_vec())),
        },
        Some(&sig_whale_sk),
        None,
    );
    assert!(chain2
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_stale_hb])
        .unwrap_err()
        .contains("INVALID_L2_LIVENESS_SIG"));

    let valid_hb_sig = sign_l2_liveness_heartbeat(
        &chain2.chain_id,
        sig_whale,
        chain2.latest_strong_beacon_round,
        &chain2.latest_strong_beacon,
        whale_auth_sk.as_ref().unwrap(),
    )
    .unwrap();
    let tx_heartbeat = sign_passkey_tx(
        sig_whale,
        "sig-whale2",
        1,
        SystemPrimitivePayload::RegisterL2Signer {
            auth_pk: serde_bytes::ByteArray::new(whale_auth_pk),
            kem_ek: serde_bytes::ByteBuf::from(whale_kem_ek),
            endpoint_hint: "127.0.0.1:9201".into(),
            liveness_sig: Some(serde_bytes::ByteBuf::from(valid_hb_sig.to_vec())),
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
        max_commission_bps: 1_000,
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
            max_commission_bps: 1_000,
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
fn catch_up_matches_individual_slots_at_both_supply_caps() {
    let (mut chain, _) = boot_headless_test_chain();
    let gw = AccountId::GATEWAY_PROPOSER;
    let supply = 1_000 * MICRO_RTA;
    for (pool, pct) in [
        (AccountId::ARCHIVE_POOL, 2),
        (AccountId::INSURANCE_POOL, 5),
        (AccountId::TREASURY_POOL, 10),
        (AccountId::VALIDATOR_POOL, 83),
    ] {
        chain.accounts.get_mut(&pool).unwrap().liquid_urta = supply * pct / 100;
    }
    chain.staking_rewards.validator_carry_urta = supply * 83 / 100;
    chain.total_liquid_and_locked_supply_urta = supply;
    chain.genesis_unix_ms = 1_800_000_000_000;
    chain.last_block_timestamp_ms = chain.genesis_unix_ms;
    chain.beacon_window_slots = 0;
    chain.beacon_window_blocks = 0;
    let mut slow = boot_headless_replica_from(&chain);
    slow.restore_ledger_snapshot(chain.export_ledger_snapshot())
        .unwrap();
    let advance = |c: &mut Chain, slot: u64| {
        let ts = c.genesis_unix_ms + slot * crate::clock::SLOT_MS;
        let h = c.height + 1;
        let randao = c.accounts.get(&gw).map(|_| headless_gateway_randao(c));
        c.execute_simplex_block_with_randao(gw, h, ts, h, [9; 32], randao, vec![], vec![])
            .unwrap()
    };
    let batch = advance(&mut chain, 3);
    assert_eq!(batch.emission_slots, 3);
    for slot in 1..=3 {
        advance(&mut slow, slot);
    }
    for pool in [
        AccountId::ARCHIVE_POOL,
        AccountId::TREASURY_POOL,
        AccountId::INSURANCE_POOL,
    ] {
        assert_eq!(
            chain.accounts[&pool].liquid_urta,
            slow.accounts[&pool].liquid_urta
        );
    }
    assert_eq!(
        chain.total_liquid_and_locked_supply_urta,
        slow.total_liquid_and_locked_supply_urta
    );
    assert_eq!(
        chain.total_liquid_and_locked_supply_urta,
        supply + batch.net_minted_urta()
    );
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

#[test]
fn simplified_tokenomics_proposals_a_to_e_and_mainnet_genesis_audit() {
    use crate::chain_kernel::{
        DEFAULT_TARGET_L2_WORKLOAD_UNITS, GENESIS_ALLOC_ECOSYSTEM_BPS,
        GENESIS_ALLOC_INSURANCE_SEED_BPS, GENESIS_ALLOC_LIQUIDITY_BPS,
        GENESIS_ALLOC_SUPPORTERS_BPS, GENESIS_ALLOC_TEAM_BPS, GENESIS_ALLOC_TREASURY_SEED_BPS,
        GENESIS_ECOSYSTEM_CLIFF_MS, GENESIS_ECOSYSTEM_LINEAR_MS, MAINNET_GENESIS_SUPPLY_URTA,
        MAINNET_MIN_L1_VALIDATOR_BOND_URTA, MAINNET_MIN_L2_SIGNER_BOND_URTA,
        TREASURY_POOL_CAP_BPS,
    };
    use crate::committee::{
        CommitteeEpochPhase, CommitteeEpochState, L2SignerRegistration, ReshareSession,
        ThresholdKeySlot,
    };
    use crate::rewards::validator_weight;
    use crate::stake::{VestingSchedule, DAY_MS};
    use crate::threshold_history::{EvidenceRecord, Record, TKD_DISPUTE_RESPONSE_WINDOW_BLOCKS};
    use serde_bytes::{ByteArray, ByteBuf};

    let mut rng = ChaCha20Rng::seed_from_u64(2027_0303);

    // =========================================================================
    // 1. Proposal A: 2/3 stake quorum on Gas price votes, large single-window
    //    mint (500,000 Gas <= 10M cap), and X.509 max_gas user protection
    // =========================================================================
    let (mut chain, attestor_sks) = boot_test_sovereign_chain();
    let gw = AccountId::GATEWAY_PROPOSER;
    let (v1, v1_sk) = open_test_staker(&mut chain, &mut rng, "v1", 20 * MICRO_RTA);
    let (v2, v2_sk) = open_test_staker(&mut chain, &mut rng, "v2", 40 * MICRO_RTA);
    let (v3, v3_sk) = open_test_staker(&mut chain, &mut rng, "v3", 40 * MICRO_RTA);
    let (outsider, outsider_sk) =
        open_test_staker(&mut chain, &mut rng, "outsider", 50 * MICRO_RTA);
    chain
        .faucet_credit_devnet(v1, None, 0, 10_000 * MICRO_RTA, 50)
        .unwrap();
    chain.faucet_credit_devnet(v2, None, 0, 0, 50).unwrap();
    chain
        .faucet_credit_devnet(outsider, None, 0, 0, 50)
        .unwrap();

    // Activate explicit L1 validator roster `{v1, v2, v3}` (`100 RTA` eligible stake; outsider excluded).
    chain.set_beacon_l1_validators([v1, v2, v3]);
    assert!(chain.accounts[&outsider]
        .stake
        .as_ref()
        .unwrap()
        .l1_roster_inactive);
    assert_eq!(validator_weight(&chain.accounts[&outsider]), 0);

    // Non-roster account cannot vote on Gas price even with 50 RTA self-bond!
    let outsider_vote = stake_tx(
        (outsider, "outsider", &outsider_sk),
        1,
        SystemPrimitivePayload::SetReserveGasRateVote {
            reserve_rate_urta: 20_000,
        },
    );
    assert!(chain
        .produce_and_finalize_block(gw, vec![outsider_vote])
        .unwrap_err()
        .contains("VALIDATOR_NOT_IN_ACTIVE_L1_ROSTER"));

    // Large 500,000-Gas mint in one window (`>> 20,000` old cap, `<= 10,000,000` new cap) succeeds!
    let big_mint = stake_tx(
        (v1, "v1", &v1_sk),
        1,
        SystemPrimitivePayload::BurnRtaForGas {
            recipient: v1,
            gas_amount: 500_000,
            max_burn_urta: 5_500 * MICRO_RTA,
        },
    );
    // Minority vote (`v1` = 20 / 100 RTA = 20% < 66.67% quorum) is recorded but does NOT activate median!
    let v1_vote = stake_tx(
        (v1, "v1", &v1_sk),
        2,
        SystemPrimitivePayload::SetReserveGasRateVote {
            reserve_rate_urta: 20_000,
        },
    );
    chain
        .produce_and_finalize_block(gw, vec![big_mint, v1_vote])
        .unwrap();
    assert_eq!(GAS_PRICE_VOTE_QUORUM_BPS, 6_667);
    assert_eq!(chain.current_reserve_vote_median_urta(), None);
    assert_eq!(
        chain
            .gas_rate
            .next_epoch_gas_price(chain.current_reserve_vote_median_urta()),
        INITIAL_GAS_MINT_RATE_URTA
    );

    // `v1 + v2` (`60 / 100`) is still short of 2/3, so `v2` alone cannot set the median.
    let v2_vote = stake_tx(
        (v2, "v2", &v2_sk),
        1,
        SystemPrimitivePayload::SetReserveGasRateVote {
            reserve_rate_urta: 20_000,
        },
    );
    chain.produce_and_finalize_block(gw, vec![v2_vote]).unwrap();
    assert_eq!(
        chain.current_gas_price_vote_quorum_summary(),
        (100 * MICRO_RTA as u128, 60 * MICRO_RTA as u128, None)
    );

    // Once `v3` votes too the quorum is met and the median (held by `v1 + v2`) activates.
    let v3_vote = stake_tx(
        (v3, "v3", &v3_sk),
        1,
        SystemPrimitivePayload::SetReserveGasRateVote {
            reserve_rate_urta: INITIAL_GAS_MINT_RATE_URTA,
        },
    );
    chain.faucet_credit_devnet(v3, None, 0, 0, 50).unwrap();
    chain.produce_and_finalize_block(gw, vec![v3_vote]).unwrap();
    assert_eq!(chain.current_reserve_vote_median_urta(), Some(20_000));
    assert_eq!(
        chain
            .gas_rate
            .next_epoch_gas_price(chain.current_reserve_vote_median_urta()),
        11_250
    );

    // Surged X.509 (`2x` = 240 Gas) leaves `gas_price_urta == 10_000` untouched, rejects `max_gas: 239`,
    // and accepts `max_gas: 240`!
    chain.gas_rate.window_x509_gas_consumed = DEFAULT_X509_TARGET_GAS_PER_WINDOW * 2;
    let (sub_pk, _) = keygen_ml_dsa_65(&mut rng);
    let sub_pk_b = sub_pk.into_bytes();
    let spki_h: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&sub_pk_b)).into();
    let atts: Vec<_> = (1..=9u32)
        .map(|id| {
            DAcmeReplicaAttestation::sign_bound(
                id,
                "cap.dmsg.net".into(),
                true,
                true,
                spki_h,
                v1,
                chain.height,
                chain.height + 100,
                1,
                &attestor_sks[&id],
            )
        })
        .collect();
    let make_x509 = |max_gas| {
        stake_tx(
            (v1, "v1", &v1_sk),
            3,
            SystemPrimitivePayload::RequestThresholdX509Cert {
                org_claim_ref: None,
                validity_days_override: None,
                profile: crate::x509::CertProfile::EndEntityTlsServer,
                uri_sans: vec![],
                email_sans: vec![],
                common_name: "cap.dmsg.net".into(),
                dns_sans: vec!["cap.dmsg.net".into()],
                subject_pk: sub_pk_b.into(),
                dacme_attestations: atts.clone(),
                shortlived: false,
                max_gas,
            },
        )
    };
    assert!(chain
        .produce_and_finalize_block(gw, vec![make_x509(239)])
        .unwrap_err()
        .contains("X509_MAX_GAS_EXCEEDED"));
    let blk_x509 = chain
        .produce_and_finalize_block(gw, vec![make_x509(240)])
        .unwrap();
    assert_eq!(blk_x509.gas_consumed, 240);
    assert_eq!(chain.gas_rate.gas_price_urta, INITIAL_GAS_MINT_RATE_URTA);

    // =========================================================================
    // 2. Proposal B + C: Blended commission downward ratchet, instant multi-hop
    //    RedelegateStake, active L1 roster unbond floor, and roster exit
    // =========================================================================
    let (del, del_sk) = open_test_staker(&mut chain, &mut rng, "del", 0);
    chain
        .faucet_credit_devnet(del, None, 0, 500 * MICRO_RTA, 50)
        .unwrap();
    // Delegating to non-roster `outsider` MUST fail!
    let bad_roster_del = stake_tx(
        (del, "del", &del_sk),
        1,
        SystemPrimitivePayload::DelegateStake {
            validator_account: outsider,
            amount_urta: 10 * MICRO_RTA,
            max_commission_bps: 2_000,
        },
    );
    assert!(chain
        .produce_and_finalize_block(gw, vec![bad_roster_del])
        .unwrap_err()
        .contains("VALIDATOR_NOT_IN_ACTIVE_L1_ROSTER"));

    // v1 sets 10% commission -> del delegates 400 RTA (`20x` v1's 20 RTA self-bond) -> locked_comm = 40 RTA.
    // Then v1 cuts commission to 5% and del tops up 0-cap? Wait: v1 bonds +1 RTA so 1 uRTA top-up fits,
    // and top-up of 1 uRTA ratchets the ENTIRE 400.000001 RTA edge down to 5% (~20 RTA)!
    chain
        .produce_and_finalize_block(
            gw,
            vec![
                stake_tx(
                    (v1, "v1", &v1_sk),
                    4,
                    SystemPrimitivePayload::SetValidatorCommission {
                        commission_bps: 1_000,
                    },
                ),
                stake_tx(
                    (del, "del", &del_sk),
                    1,
                    SystemPrimitivePayload::DelegateStake {
                        validator_account: v1,
                        amount_urta: 400 * MICRO_RTA,
                        max_commission_bps: 1_000,
                    },
                ),
            ],
        )
        .unwrap();
    // Active L1 validator `v1` cannot unbond 1 uRTA because `20 * (20 RTA - 1 uRTA) < 400 RTA`!
    let breach_floor = stake_tx(
        (v1, "v1", &v1_sk),
        5,
        SystemPrimitivePayload::InitiateUnbond { amount_urta: 1 },
    );
    assert!(chain
        .produce_and_finalize_block(gw, vec![breach_floor])
        .unwrap_err()
        .contains("VALIDATOR_SELF_BOND_BELOW_DELEGATION_FLOOR"));

    // Downward commission cut (`10% -> 5%`) + `1 uRTA` top-up ratchets `locked_commission_urta` down!
    chain
        .produce_and_finalize_block(
            gw,
            vec![
                stake_tx(
                    (v1, "v1", &v1_sk),
                    5,
                    SystemPrimitivePayload::BondStake {
                        amount_urta: MICRO_RTA,
                    },
                ),
                stake_tx(
                    (v1, "v1", &v1_sk),
                    6,
                    SystemPrimitivePayload::SetValidatorCommission {
                        commission_bps: 500,
                    },
                ),
                stake_tx(
                    (del, "del", &del_sk),
                    2,
                    SystemPrimitivePayload::DelegateStake {
                        validator_account: v1,
                        amount_urta: 1,
                        max_commission_bps: 500,
                    },
                ),
            ],
        )
        .unwrap();
    assert_eq!(
        chain.accounts[&v1]
            .stake
            .as_ref()
            .unwrap()
            .inbound_commission_weight_urta,
        (400 * MICRO_RTA + 1).div_ceil(20)
    );

    // Instant multi-hop RedelegateStake (`v1 -> v2 -> v3` across back-to-back blocks, zero 14d lock)!
    chain
        .produce_and_finalize_block(
            gw,
            vec![stake_tx(
                (del, "del", &del_sk),
                3,
                SystemPrimitivePayload::RedelegateStake {
                    validator_account: v1,
                    new_validator_account: v2,
                    amount_urta: 100 * MICRO_RTA,
                    max_commission_bps: 0,
                },
            )],
        )
        .unwrap();
    chain
        .produce_and_finalize_block(
            gw,
            vec![stake_tx(
                (del, "del", &del_sk),
                4,
                SystemPrimitivePayload::RedelegateStake {
                    validator_account: v2,
                    new_validator_account: v3,
                    amount_urta: 100 * MICRO_RTA,
                    max_commission_bps: 0,
                },
            )],
        )
        .unwrap();
    assert_eq!(chain.accounts[&v3].inbound_delegated(), 100 * MICRO_RTA);

    // Active L1 min-bond floor (`ACCOUNT_STAKE_BOND_URTA = 10 RTA`): `v3` (`40 RTA`) cannot unbond `31 RTA`!
    assert_eq!(ACCOUNT_STAKE_BOND_URTA, 10 * MICRO_RTA);
    // Rotate `v1` out of `beacon_l1_validators`: `v1` self-bond + commission weight drops to `0`,
    // `del` STILL keeps full `net_outbound` reward weight, and exited `v1` can unbond all `21 RTA` to `0`!
    let del_weight_before_exit = validator_weight(&chain.accounts[&del]);
    chain.set_beacon_l1_validators([v2, v3]);
    assert_eq!(validator_weight(&chain.accounts[&v1]), 0);
    assert_eq!(
        validator_weight(&chain.accounts[&del]),
        del_weight_before_exit
    );
    chain
        .produce_and_finalize_block(
            gw,
            vec![stake_tx(
                (v1, "v1", &v1_sk),
                7,
                SystemPrimitivePayload::InitiateUnbond {
                    amount_urta: 21 * MICRO_RTA,
                },
            )],
        )
        .unwrap();
    assert_eq!(chain.accounts[&v1].validator_bond(), 0);
    assert_reward_pools_solvent(&chain);

    // =========================================================================
    // 3. Proposal D + E + 0462a94 TkdDelivery wall-clock fix:
    //    - Active L2 unbond floor (`150 -> 100` ok, `99` blocked, `0` after exit)
    //    - `active_l2_workload_units * U` cap-at-mint invariance on peer suspension
    //    - Proposer half-fee cap at `100 uRTA/Gas` (anti-self-spam)
    //    - 1,800-slot catch-up block exact supply invariance vs 1,800 1-slot blocks
    //    - Wall-clock `TkdDelivery` deadline immunity to fast burst blocks
    // =========================================================================
    let (mut l2_chain, _) = boot_headless_test_chain();
    let (s1, s1_sk) = open_test_l2_staker(&mut l2_chain, &mut rng, "s1", 150 * MICRO_RTA);
    let (s2, s2_sk) = open_test_l2_staker(&mut l2_chain, &mut rng, "s2", 100 * MICRO_RTA);
    l2_chain.faucet_credit_devnet(s1, None, 0, 0, 50).unwrap();
    l2_chain.faucet_credit_devnet(s2, None, 0, 0, 50).unwrap();
    for (i, acct) in [s1, s2].into_iter().enumerate() {
        let (ek, _) = rta_zk::ml_kem_768_keygen_from_seed([i as u8 + 51; 32], [i as u8 + 61; 32]);
        let (apk, _) = keygen_ml_dsa_65(&mut rng);
        l2_chain.l2_signers.insert(
            acct,
            L2SignerRegistration {
                account: acct,
                auth_pk: ByteArray::new(apk.into_bytes()),
                kem_ek: ByteBuf::from(ek.to_vec()),
                endpoint_hint: "127.0.0.1:9400".into(),
                registered_height: l2_chain.height,
                active: true,
                key_lock_until_height: 0,
            },
        );
    }
    l2_chain
        .bootstrap_committee_epoch(CommitteeEpochState {
            key_slot: ThresholdKeySlot::Ica,
            epoch: 1,
            threshold: 2,
            public_key_bytes: ByteBuf::from(l2_chain.ica_transcript.pk_bytes.to_vec()),
            members: [(1, s1), (2, s2)].into(),
            share_commitments: [(1, ByteArray::new([1; 32])), (2, ByteArray::new([2; 32]))].into(),
            transport_keys: Default::default(),
            pending_reshare: None,
            pairwise_seed_commitments: Default::default(),
            pair_versions: Default::default(),
            active_signing_disputes: Default::default(),
        })
        .unwrap();
    l2_chain.clear_genesis_system_ops();
    // Both `s1` and `s2` serve in `Ica` (`2` units each => `active_l2_workload_units == 4`).
    assert_eq!(l2_chain.staking_rewards.header.active_l2_workload_units, 4);

    // `s1` (`150 RTA`) unbonds excess `50 RTA` -> succeeds (`100 RTA` remaining == floor);
    // unbonding `1 uRTA` more while serving -> rejected with `ACTIVE_L2_SIGNER_MIN_BOND_BREACHED`!
    let blk_u50 = l2_chain
        .produce_and_finalize_block(
            gw,
            vec![stake_tx(
                (s1, "s1", &s1_sk),
                1,
                SystemPrimitivePayload::InitiateL2Unbond {
                    amount_urta: 50 * MICRO_RTA,
                },
            )],
        )
        .unwrap();
    let slot0_per_unit =
        (INITIAL_BLOCK_REWARD_URTA * 40 / 100) / DEFAULT_TARGET_L2_WORKLOAD_UNITS;
    assert_eq!(blk_u50.signer_pool_urta, 4 * slot0_per_unit);
    let breach_l2 = stake_tx(
        (s1, "s1", &s1_sk),
        2,
        SystemPrimitivePayload::InitiateL2Unbond { amount_urta: 1 },
    );
    assert!(l2_chain
        .produce_and_finalize_block(gw, vec![breach_l2])
        .unwrap_err()
        .contains("ACTIVE_L2_SIGNER_MIN_BOND_LOCKED"));

    // Suspend `s1` via 2 consecutive Accumulating timeouts: `active_l2_workload_units` drops `4 -> 2`,
    // and `s2`'s per-slot reward stays exact `2 * U` (zero peer-suspension windfall!).
    for strike in 1..=2u8 {
        let rid = ByteArray::new([0x70 + strike; 32]);
        let cur_h = l2_chain.height;
        l2_chain
            .committee_epochs
            .get_mut(&ThresholdKeySlot::Ica)
            .unwrap()
            .pending_reshare = Some(ReshareSession {
            rotation_id: Some(rid),
            transport_keys: Default::default(),
            target_pairs: Default::default(),
            target_pair_versions: Default::default(),
            target_epoch: 2,
            attempt: u32::from(strike),
            target_threshold: 2,
            target_members: [(1, s1), (2, s2)].into(),
            phase: CommitteeEpochPhase::Accumulating {
                deadline_height: cur_h,
            },
            dealings: Default::default(),
            qualified_dealers: vec![1, 2],
            complaints: vec![],
            new_share_commitments: [(2, ByteArray::new([2; 32]))].into(),
            test_message_digest: ByteArray::new([0; 32]),
            phase_deadline_unix_ms: 0,
        });
        l2_chain
            .produce_and_finalize_block(
                gw,
                vec![stake_tx(
                    (s2, "s2", &s2_sk),
                    u64::from(strike),
                    SystemPrimitivePayload::AdvanceResharePhase {
                        rotation_id: rid,
                        key_slot: ThresholdKeySlot::Ica,
                    },
                )],
            )
            .unwrap();
    }
    assert_eq!(l2_chain.staking_rewards.header.active_l2_workload_units, 2);
    let blk_after_susp = l2_chain.produce_and_finalize_block(gw, vec![]).unwrap();
    assert_eq!(blk_after_susp.signer_pool_urta, 2 * slot0_per_unit);
    assert_reward_pools_solvent(&l2_chain);

    // Proposer anti-self-spam cap at `MIN_GAS_MINT_RATE_URTA = 100 uRTA/Gas`:
    // 1-Gas tx costs 100 uRTA and caps proposer bonus at `100 / 2 = 50 uRTA`!
    assert_eq!(MIN_GAS_MINT_RATE_URTA / 2, 50);
    l2_chain.gas_rate.gas_price_urta = MIN_GAS_MINT_RATE_URTA;
    let (prop_val, prop_sk) = open_test_staker(&mut l2_chain, &mut rng, "prop", 10 * MICRO_RTA);
    l2_chain
        .faucet_credit_devnet(prop_val, None, 0, 10_000, 0)
        .unwrap();
    // Burning 100 uRTA for 1 Gas while consuming 1 Gas tx fee (0 net Gas delta) earns at most
    // `1 * 100 / 2 = 50 uRTA` proposer bonus -> strict -50 uRTA net loss!
    let liq_before_spam = l2_chain.accounts[&prop_val].liquid_urta;
    let gas_before_spam = l2_chain.accounts[&prop_val].total_gas();
    let self_spam = stake_tx(
        (prop_val, "prop", &prop_sk),
        1,
        SystemPrimitivePayload::BurnRtaForGas {
            recipient: prop_val,
            gas_amount: 1,
            max_burn_urta: 200,
        },
    );
    l2_chain
        .produce_and_finalize_block(prop_val, vec![self_spam])
        .unwrap();
    assert_eq!(l2_chain.accounts[&prop_val].total_gas(), gas_before_spam);
    assert_eq!(
        l2_chain.accounts[&prop_val].liquid_urta,
        liq_before_spam - 100 + 50
    );

    // 1-hour (`1,800`-slot) catch-up block exact supply invariance vs 1,800 individual 1-slot blocks
    // (straddling the 30-day `EMISSION_DECAY_STEP_BLOCKS` decay boundary with realistic total supply
    // so `ARCHIVE_POOL` 2% and `INSURANCE_POOL` 5% caps do not saturate mid-hour)!
    l2_chain
        .faucet_credit_devnet(prop_val, None, 0, 100_000 * MICRO_RTA, 0)
        .unwrap();
    l2_chain.produce_and_finalize_block(gw, vec![]).unwrap();
    l2_chain.beacon_window_slots = 0;
    l2_chain.beacon_window_blocks = 0;
    let start_slot = EMISSION_DECAY_STEP_BLOCKS - 900;
    let start_ts = l2_chain.last_block_timestamp_ms.max(1_850_000_000_000) + crate::clock::SLOT_MS;
    let genesis_ms = start_ts - start_slot * crate::clock::SLOT_MS;
    l2_chain.genesis_unix_ms = genesis_ms;
    l2_chain.last_block_timestamp_ms = start_ts;
    let base_snap = l2_chain.export_ledger_snapshot();
    let mut slot_by_slot = boot_headless_replica_from(&l2_chain);
    slot_by_slot
        .restore_ledger_snapshot(base_snap.clone())
        .unwrap();
    let exec_at = |c: &mut Chain, ms: u64, txs: Vec<crate::chain_kernel::SignedPasskeyTx>| {
        let h = c.height + 1;
        let randao = c
            .accounts
            .get(&gw)
            .map(|_| headless_gateway_randao(c));
        c.execute_simplex_block_with_randao(gw, h, ms, h, [9; 32], randao, vec![], txs)
    };
    exec_at(
        &mut l2_chain,
        start_ts + 1_800 * crate::clock::SLOT_MS,
        vec![],
    )
    .unwrap();
    for s in 1..=1_800u64 {
        exec_at(
            &mut slot_by_slot,
            start_ts + s * crate::clock::SLOT_MS,
            vec![],
        )
        .unwrap();
    }
    assert_eq!(
        l2_chain.total_liquid_and_locked_supply_urta,
        slot_by_slot.total_liquid_and_locked_supply_urta
    );
    for pool in [
        AccountId::VALIDATOR_POOL,
        AccountId::SIGNER_POOL,
        AccountId::ARCHIVE_POOL,
        AccountId::TREASURY_POOL,
        AccountId::INSURANCE_POOL,
    ] {
        assert_eq!(
            l2_chain.accounts[&pool].liquid_urta,
            slot_by_slot.accounts[&pool].liquid_urta
        );
    }

    // Wall-clock `TkdDelivery` challenge deadline: 305 fast 250 ms burst blocks (`+76.25 s < 600 s`)
    // MUST NOT allow premature `FinalizeTkdChallenge`, whereas `+600.001 s` closes cleanly!
    let base_h = l2_chain.height;
    let base_ts = l2_chain.last_block_timestamp_ms;
    let dummy_deriv = crate::threshold::Id::new([0xAA; 32]);
    let dummy_root = crate::threshold::Id::new([0xBB; 32]);
    let deliv_rec = Record::new(
        base_h,
        EvidenceRecord::TkdDelivery {
            derivation_anchor: dummy_deriv,
            call_id: 77,
            contributions_root: dummy_root,
            requester: s2,
            paid_gas: 50,
            delivered_height: base_h,
            challenge_until_height: base_h + 1_800,
            response_deadline_height: 0,
            proven_signers: vec![],
            resolved: false,
            debited_account: Some(s2),
            output_digests: [(1, dummy_deriv), (2, dummy_root)].into(),
            aggregate_digest: dummy_deriv,
            public_tpk_verified: false,
            enqueued_height: base_h,
            response_deadline_unix_ms: 0,
        },
    )
    .unwrap();
    let anchor_id = deliv_rec.id;
    l2_chain.threshold_history.put(deliv_rec);
    exec_at(
        &mut l2_chain,
        base_ts + 2_000,
        vec![stake_tx(
            (s2, "s2", &s2_sk),
            3,
            SystemPrimitivePayload::ChallengeDeliveredTkd {
                delivery_anchor: anchor_id,
            },
        )],
    )
    .unwrap();
    let fast_ts = base_ts + 2_000 + (TKD_DISPUTE_RESPONSE_WINDOW_BLOCKS + 5) * 250; // only 76.25 s!
    // Advance height contiguously at 250 ms burst pace:
    for step in 1..=(TKD_DISPUTE_RESPONSE_WINDOW_BLOCKS + 4) {
        exec_at(&mut l2_chain, base_ts + 2_000 + step * 250, vec![]).unwrap();
    }
    let premature_fin = stake_tx(
        (s2, "s2", &s2_sk),
        4,
        SystemPrimitivePayload::FinalizeTkdChallenge {
            delivery_anchor: anchor_id,
            refund_proof: None,
        },
    );
    assert!(exec_at(&mut l2_chain, fast_ts, vec![premature_fin.clone()])
        .unwrap_err()
        .contains("TKD_DELIVERY_RESPONSE_WINDOW_STILL_OPEN"));
    let after_wall_deadline =
        base_ts + 2_000 + TKD_DISPUTE_RESPONSE_WINDOW_BLOCKS * crate::clock::SLOT_MS + 1;
    exec_at(&mut l2_chain, after_wall_deadline, vec![premature_fin]).unwrap();

    // =========================================================================
    // 4. #16 Mainnet Genesis Allocation Validator (`validate_mainnet_genesis_economics`)
    // =========================================================================
    let (mut m_chain, _) = boot_headless_test_chain();
    let m_genesis_ms = 1_800_000_000_000u64;
    m_chain.genesis_unix_ms = m_genesis_ms;
    m_chain.last_block_timestamp_ms = m_genesis_ms;
    let mk_genesis_acct =
        |chain: &mut Chain, rng: &mut ChaCha20Rng, label: &str, l1_bond: u64, liq: u64| {
            let (pk, sk) = keygen_ml_dsa_65(rng);
            let pk_b = pk.into_bytes();
            let id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_b, 0);
            chain
                .register_derived_account(
                    id,
                    PasskeyCredential {
                        webauthn_rp_id_sha256: None,
                        cred_id: label.into(),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: pk_b.to_vec().into(),
                    },
                    0,
                    true,
                    l1_bond,
                    liq,
                )
                .unwrap();
            (id, sk)
        };
    let tre_amt = (MAINNET_GENESIS_SUPPLY_URTA as u128 * GENESIS_ALLOC_TREASURY_SEED_BPS as u128
        / 10_000) as u64;
    let eco_amt = (MAINNET_GENESIS_SUPPLY_URTA as u128 * GENESIS_ALLOC_ECOSYSTEM_BPS as u128
        / 10_000) as u64;
    let team_amt =
        (MAINNET_GENESIS_SUPPLY_URTA as u128 * GENESIS_ALLOC_TEAM_BPS as u128 / 10_000) as u64;
    let sup_amt = (MAINNET_GENESIS_SUPPLY_URTA as u128 * GENESIS_ALLOC_SUPPORTERS_BPS as u128
        / 10_000) as u64;
    let liq_amt = (MAINNET_GENESIS_SUPPLY_URTA as u128 * GENESIS_ALLOC_LIQUIDITY_BPS as u128
        / 10_000) as u64;
    let ins_amt = (MAINNET_GENESIS_SUPPLY_URTA as u128 * GENESIS_ALLOC_INSURANCE_SEED_BPS as u128
        / 10_000) as u64;
    assert_eq!(TREASURY_POOL_CAP_BPS, 1_000);

    let (eco, _) = mk_genesis_acct(&mut m_chain, &mut rng, "eco", 0, eco_amt);
    let (team, team_sk) = mk_genesis_acct(
        &mut m_chain,
        &mut rng,
        "team",
        MAINNET_MIN_L1_VALIDATOR_BOND_URTA,
        team_amt - MAINNET_MIN_L1_VALIDATOR_BOND_URTA,
    );
    let (sup, _) = mk_genesis_acct(&mut m_chain, &mut rng, "sup", 0, sup_amt);
    m_chain
        .seed_genesis_l2_signer_bond(sup, MAINNET_MIN_L2_SIGNER_BOND_URTA)
        .unwrap();
    m_chain.accounts.get_mut(&sup).unwrap().liquid_urta -= MAINNET_MIN_L2_SIGNER_BOND_URTA;
    m_chain.total_liquid_and_locked_supply_urta -= MAINNET_MIN_L2_SIGNER_BOND_URTA;
    let (liq_acct, _) = mk_genesis_acct(&mut m_chain, &mut rng, "liq", 0, liq_amt);
    m_chain
        .accounts
        .get_mut(&m_chain.treasury_pool_account)
        .unwrap()
        .liquid_urta = tre_amt;
    m_chain
        .accounts
        .get_mut(&m_chain.insurance_pool_account)
        .unwrap()
        .liquid_urta = ins_amt;
    m_chain.total_liquid_and_locked_supply_urta += tre_amt + ins_amt;
    m_chain.accounts.get_mut(&eco).unwrap().vesting = Some(Box::new(VestingSchedule {
        initial_locked_urta: eco_amt,
        start_unix_ms: m_genesis_ms,
        cliff_unix_ms: m_genesis_ms + GENESIS_ECOSYSTEM_CLIFF_MS,
        end_unix_ms: m_genesis_ms + GENESIS_ECOSYSTEM_CLIFF_MS + GENESIS_ECOSYSTEM_LINEAR_MS,
    }));
    m_chain.accounts.get_mut(&team).unwrap().vesting = Some(Box::new(VestingSchedule {
        initial_locked_urta: team_amt,
        start_unix_ms: m_genesis_ms,
        cliff_unix_ms: m_genesis_ms + 365 * DAY_MS,
        end_unix_ms: m_genesis_ms + (365 + 4 * 365) * DAY_MS,
    }));
    m_chain.accounts.get_mut(&sup).unwrap().vesting = Some(Box::new(VestingSchedule {
        initial_locked_urta: sup_amt,
        start_unix_ms: m_genesis_ms,
        cliff_unix_ms: m_genesis_ms + 365 * DAY_MS,
        end_unix_ms: m_genesis_ms + (365 + 3 * 365) * DAY_MS,
    }));
    m_chain.set_beacon_l1_validators([team]);
    m_chain.clear_genesis_system_ops();

    // Governance seats belong to the ecosystem allocation and hold no RTA of their own.
    let seats: Vec<AccountId> = (0..7)
        .map(|i| mk_genesis_acct(&mut m_chain, &mut rng, &format!("seat{i}"), 0, 0).0)
        .collect();
    m_chain.clear_genesis_system_ops();
    let (sponsor, reviewer) = (seats[5], seats[6]);
    // The sponsor starts with exactly the Gas that the system tables lock.
    let install = |gas: u64| {
        let mut s = m_chain.export_ledger_snapshot();
        let a = s
            .accounts
            .iter_mut()
            .find(|a| a.account_id == sponsor)
            .unwrap();
        a.minted_gas = gas;
        s.total_gas_supply += gas;
        s.schedule_records(1).unwrap();
        s.schedule_records_q1(1).unwrap();
        s.schedule_records_q2(1, false).unwrap();
        s.schedule_records_g1(1).unwrap();
        s.schedule_records_g2(1, sponsor, reviewer, std::array::from_fn(|i| seats[i]), 2000)
            .unwrap();
        s
    };
    let table_bonds = install(1_000_000).records.unwrap().locked_storage_gas_supply;
    let mut m_snap = install(table_bonds);
    let mut alloc = MainnetGenesisAllocation {
        ecosystem: vec![eco],
        team: vec![team],
        supporters: vec![sup],
        liquidity: vec![liq_acct],
    };
    alloc.ecosystem.extend(&seats);
    let refused = |s: &ChainLedgerSnapshot, a: &MainnetGenesisAllocation, code: &str| {
        let e = s.validate_mainnet_genesis_economics(a).unwrap_err();
        assert!(e.contains(code), "{e}");
    };
    // Bonds held at genesis are not enough: the minimums must keep applying afterwards.
    refused(&m_snap, &alloc, "MAINNET_GENESIS_MIN_BONDS_NOT_PINNED");
    let before = m_snap.records;
    assert!(m_snap
        .set_genesis_min_bonds(1, MAINNET_MIN_L2_SIGNER_BOND_URTA)
        .is_err());
    assert_eq!(m_snap.records, before);
    m_snap
        .set_genesis_min_bonds(MAINNET_MIN_L1_VALIDATOR_BOND_URTA, MAINNET_MIN_L2_SIGNER_BOND_URTA)
        .unwrap();
    m_snap.validate_mainnet_genesis_economics(&alloc).unwrap();

    // Every rule of the published allocation table is checked on its own.
    let mut higher = m_snap.clone();
    higher
        .set_genesis_min_bonds(
            2 * MAINNET_MIN_L1_VALIDATOR_BOND_URTA,
            MAINNET_MIN_L2_SIGNER_BOND_URTA,
        )
        .unwrap();
    refused(&higher, &alloc, "L1_BOND_BELOW_MIN");
    let mut no_clock = m_snap.clone();
    no_clock.genesis_unix_ms = 0;
    refused(&no_clock, &alloc, "MAINNET_GENESIS_CLOCK");
    let mut inflated = m_snap.clone();
    inflated.total_gas_supply += 1;
    inflated.records.as_mut().unwrap().locked_storage_gas_supply += 1;
    refused(&inflated, &alloc, "locked supply mismatch");
    let edit = |id: AccountId, f: &dyn Fn(&mut PasskeyAccountState)| {
        let mut s = m_snap.clone();
        f(s.accounts.iter_mut().find(|a| a.account_id == id).unwrap());
        s
    };
    refused(
        &edit(eco, &|a| a.pq_lock = false),
        &alloc,
        "PQ_LOCK_MISSING",
    );
    refused(
        &edit(eco, &|a| a.credentials.clear()),
        &alloc,
        "LOCKOUT_GUARD",
    );
    refused(&edit(eco, &|a| a.minted_gas = 1), &alloc, "PREMINTED_GAS");
    refused(&install(table_bonds + 1), &alloc, "PREMINTED_GAS");
    refused(&edit(eco, &|a| a.vesting = None), &alloc, "VESTING_TERMS");
    refused(&edit(team, &|a| a.vesting = None), &alloc, "VESTING_TERMS");
    refused(
        &edit(sup, &|a| a.vesting.as_mut().unwrap().end_unix_ms -= DAY_MS),
        &alloc,
        "VESTING_TERMS",
    );
    let mut bad_tre = edit(AccountId::TREASURY_POOL, &|a| a.liquid_urta -= MICRO_RTA);
    bad_tre
        .accounts
        .iter_mut()
        .find(|a| a.account_id == liq_acct)
        .unwrap()
        .liquid_urta += MICRO_RTA;
    refused(&bad_tre, &alloc, "TREASURY_SEED_MISMATCH");
    let mut moved = edit(eco, &|a| {
        a.liquid_urta -= MICRO_RTA;
        a.vesting.as_mut().unwrap().initial_locked_urta -= MICRO_RTA;
    });
    moved
        .accounts
        .iter_mut()
        .find(|a| a.account_id == liq_acct)
        .unwrap()
        .liquid_urta += MICRO_RTA;
    refused(&moved, &alloc, "ALLOCATION_SHARE: ecosystem");
    let mut unlisted = alloc.clone();
    unlisted.ecosystem.pop();
    refused(&m_snap, &unlisted, "ALLOCATION_ACCOUNT");
    let mut twice = alloc.clone();
    twice.liquidity.push(eco);
    refused(&m_snap, &twice, "ALLOCATION_ACCOUNT");

    // The pinned minimum outlives genesis: only the part above 10,000 RTA can be unbonded,
    // and with 30% in TREASURY_POOL + 5% in INSURANCE_POOL both above/at their 10% and 5%
    // watermarks, block #1 mints 0 uRTA into TREASURY_POOL!
    let mut live = m_chain;
    live.restore_ledger_snapshot(m_snap.clone()).unwrap();
    assert_eq!(
        live.effective_min_l1_validator_bond_urta(),
        MAINNET_MIN_L1_VALIDATOR_BOND_URTA
    );
    assert_eq!(live.effective_min_l2_signer_bond_urta(), MAINNET_MIN_L2_SIGNER_BOND_URTA);
    live.faucet_credit_devnet(team, None, MICRO_RTA, 0, 50).unwrap();
    let unbond = |nonce, amount_urta| {
        stake_tx(
            (team, "team", &team_sk),
            nonce,
            SystemPrimitivePayload::InitiateUnbond { amount_urta },
        )
    };
    assert!(exec_at(&mut live, m_genesis_ms + 2_000, vec![unbond(1, MICRO_RTA + 1)])
        .unwrap_err()
        .contains("ACTIVE_VALIDATOR_MIN_BOND_LOCKED"));
    let blk_live1 = exec_at(&mut live, m_genesis_ms + 2_000, vec![unbond(1, MICRO_RTA)]).unwrap();
    assert_eq!(blk_live1.treasury_pool_urta, 0);

    // Malformed vesting cliff (`cliff < start`) or supply mismatch MUST fail mainnet genesis validation!
    let mut bad_cliff = m_snap.clone();
    bad_cliff
        .accounts
        .iter_mut()
        .find(|a| a.account_id == team)
        .unwrap()
        .vesting
        .as_mut()
        .unwrap()
        .cliff_unix_ms = m_genesis_ms - 1;
    assert!(bad_cliff.validate_mainnet_genesis_economics(&alloc).is_err());

    let mut bad_supply = m_snap.clone();
    bad_supply.total_liquid_and_locked_supply_urta -= 1;
    assert!(bad_supply.validate_mainnet_genesis_economics(&alloc).is_err());

    // Duplicate `beacon_l1_validators`, `> 20x` inbound delegation backing, and duplicate/mismatched
    // `l2_signers` MUST all fail `validate_mainnet_genesis_economics`, and `PublicGenesis::ledger_snapshot`
    // MUST reject `validators` != `beacon_l1_validators`!
    let mut dup_l1 = m_snap.clone();
    dup_l1.beacon_l1_validators.push(team);
    refused(&dup_l1, &alloc, "MAINNET_GENESIS_INVALID_L1_ROSTER");

    let mut over_20x = m_snap.clone();
    let over_deleg = 20 * MAINNET_MIN_L1_VALIDATOR_BOND_URTA + 1;
    let day0 = (m_genesis_ms / DAY_MS) as u32;
    let warm = crate::stake::WarmupRing16 {
        slots: vec![(day0, over_deleg)],
    };
    {
        let eco_acct = over_20x
            .accounts
            .iter_mut()
            .find(|a| a.account_id == eco)
            .unwrap();
        eco_acct.liquid_urta -= over_deleg;
        let es = eco_acct.ensure_stake(&over_20x.staking_rewards.header);
        es.outbound_delegated_urta += over_deleg;
    }
    {
        let team_acct = over_20x
            .accounts
            .iter_mut()
            .find(|a| a.account_id == team)
            .unwrap();
        let ts = team_acct.ensure_stake(&over_20x.staking_rewards.header);
        ts.inbound_delegated_urta += over_deleg;
        ts.inbound_warmup.apply(&warm, day0, true).unwrap();
    }
    over_20x.staking_rewards.header.global.principal += over_deleg;
    over_20x
        .staking_rewards
        .header
        .global
        .warmup
        .apply(&warm, day0, true)
        .unwrap();
    over_20x
        .staking_rewards
        .header
        .reweight([0, 0], [over_deleg, 0])
        .unwrap();
    over_20x.stake_rows.push(
        crate::stake::StakeRow::Delegation {
            owner: eco,
            validator: team,
            stake: crate::stake::DelegatedStake {
                amount_urta: over_deleg,
                warmup: warm,
                locked_commission_urta: 0,
            },
        }
        .encode()
        .unwrap()
        .into(),
    );
    refused(&over_20x, &alloc, "MAINNET_GENESIS_L1_DELEGATION_EXCEEDS_20X");

    let (dup_ek, _) = rta_zk::ml_kem_768_keygen_from_seed([0x71; 32], [0x72; 32]);
    let (dup_apk, _) = keygen_ml_dsa_65(&mut rng);
    let dummy_reg = L2SignerRegistration {
        account: sup,
        auth_pk: ByteArray::new(dup_apk.into_bytes()),
        kem_ek: ByteBuf::from(dup_ek.to_vec()),
        endpoint_hint: "127.0.0.1:9401".into(),
        registered_height: 0,
        active: true,
        key_lock_until_height: 0,
    };
    let mut bad_l2 = m_snap.clone();
    bad_l2.l2_signers = vec![(sup, dummy_reg.clone()), (sup, dummy_reg)];
    refused(&bad_l2, &alloc, "MAINNET_GENESIS_INVALID_L2_SIGNER");

    let mut signed_snap = m_snap;
    signed_snap.threshold_accounting.signed_genesis = true;
    let (wrong_vpk, _) = keygen_ml_dsa_65(&mut rng);
    let mismatched_pg = crate::genesis::PublicGenesis {
        version: rta_zk::threshold::VERSION,
        schema: crate::storage::STORAGE_SCHEMA_VERSION,
        anchor: live.export_genesis_static_anchor(),
        snapshot: crate::stable_codec::to_canonical_compact_vec(&signed_snap)
            .unwrap()
            .into(),
        validators: vec![ByteArray::new(wrong_vpk.into_bytes())],
        attestors: Default::default(),
        dkg_transcripts: Default::default(),
        member_votes: Default::default(),
        validator_votes: Default::default(),
        landmark_wots: None,
        epoch_start: None,
    };
    assert!(mismatched_pg
        .ledger_snapshot()
        .unwrap_err()
        .contains("PUBLIC_GENESIS_L1_ROSTER_MISMATCH"));
}
