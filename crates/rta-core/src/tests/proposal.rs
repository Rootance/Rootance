use super::*;

#[test]
fn test_wave_l1_1_single_pass_propose_filter_savepoint_and_gateway_order_exhaustion() {
    let mut rng = ChaCha20Rng::seed_from_u64(4041);
    let (mut chain, _) = boot_headless_test_chain();
    let chain_id = chain.chain_id.clone();

    let (alice_pk, alice_sk) = keygen_ml_dsa_65(&mut rng);
    let alice_pk_bytes = alice_pk.into_bytes();
    let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &alice_pk_bytes, 0);
    let alice_open = test_faucet_opening(
        &chain_id,
        alice,
        "alice-pq",
        &alice_pk_bytes,
        &alice_sk,
        true,
    );

    let (bob_pk, bob_sk) = keygen_ml_dsa_65(&mut rng);
    let bob_pk_bytes = bob_pk.into_bytes();
    let bob = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &bob_pk_bytes, 0);
    let bob_open =
        test_faucet_opening(&chain_id, bob, "bob-pq", &bob_pk_bytes, &bob_sk, true);

    // Bob's initial Gas plus the transfer covers his transaction and one order.
    chain
        .apply_system_op(crate::system_ops::SystemOp::FaucetCredit {
            account: alice,
            opening: Some(alice_open),
            add_bond_uqtn: 10 * MICRO_QTN,
            add_liquid_uqtn: 100 * MICRO_QTN,
            add_gas: 51,
        })
        .unwrap();
    chain
        .apply_system_op(crate::system_ops::SystemOp::FaucetCredit {
            account: bob,
            opening: Some(bob_open),
            add_bond_uqtn: 0,
            add_liquid_uqtn: 100 * MICRO_QTN,
            add_gas: 1,
        })
        .unwrap();
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();

    let pre_root = chain.v8_state_root();
    let next_h = chain.height + 1;
    let next_ts = chain.last_block_timestamp_ms + 2_000;

    // This action passes validation, then fails after the debit. The next
    // candidate needs both the same nonce and every unit of the original Gas.
    let overdraw = crate::chain_kernel::sign_passkey_tx_for_chain(
        &chain_id,
        alice,
        "alice-pq",
        1,
        SystemPrimitivePayload::TransferGas { to: bob, amount: 51 },
        Some(&alice_sk),
        None,
    );
    let overdraw_digest = overdraw.signing_digest();
    // Tx 1 (valid): Alice transfers 50 Gas to Bob (consumes 1 Gas fee + 50 minted_gas => 0 Gas left!).
    let tx1 = crate::chain_kernel::sign_passkey_tx_for_chain(
        &chain_id,
        alice,
        "alice-pq",
        1,
        SystemPrimitivePayload::TransferGas {
            to: bob,
            amount: 50,
        },
        Some(&alice_sk),
        None,
    );
    // Tx 2 (invalid, must roll back via 3-state MapSavepoint): Alice tries TransferQtn with 0 Gas!
    let tx2_bad = crate::chain_kernel::sign_passkey_tx_for_chain(
        &chain_id,
        alice,
        "alice-pq",
        2,
        SystemPrimitivePayload::TransferQtn {
            to: bob,
            amount_uqtn: 5 * MICRO_QTN,
        },
        Some(&alice_sk),
        None,
    );
    // Tx 3 (valid): Bob spends 1 received_gas (from Tx 1!) to transfer 2 QTN back to Alice.
    let tx3 = crate::chain_kernel::sign_passkey_tx_for_chain(
        &chain_id,
        bob,
        "bob-pq",
        1,
        SystemPrimitivePayload::TransferQtn {
            to: alice,
            amount_uqtn: 2 * MICRO_QTN,
        },
        Some(&bob_sk),
        None,
    );

    // Alice has spent all her Gas. Only the order carrying Bob's fee consent
    // can succeed, even though both orders have the same request digest.
    let (tpk, _tsk) = generate_transport_keypair(&mut rng);
    let ct = pq_vetkd_encrypt(
        &chain.vetkd_mpk,
        &compute_kernel_vetkd_scope("dmsg-vault"),
        &format!("{alice}:inbox"),
        b"secret-key-material",
        &mut rng,
    );
    let order_req = crate::chain_kernel::sign_passkey_tx_for_chain(
        &chain_id,
        alice,
        "alice-pq",
        2,
        SystemPrimitivePayload::CallAppVaultDerive {
            identity_suffix: "inbox".into(),
            ciphertext: ct,
            tpk,
        },
        Some(&alice_sk),
        None,
    );
    let unpaid_order = crate::threshold::GatewayOrder {
        request: order_req.clone(),
        fee: None,
    };
    let paid_order = crate::threshold::GatewayOrder {
        request: order_req.clone(),
        fee: Some(crate::chain_kernel::sign_passkey_tx_for_chain(
            &chain_id,
            bob,
            "bob-pq",
            2,
            SystemPrimitivePayload::AuthorizeThresholdFee {
                order_digest: order_req.signing_digest().into(),
                max_gas: 50,
                valid_until: next_h,
            },
            Some(&bob_sk),
            None,
        )),
    };

    let randao = headless_gateway_randao(&chain);
    let outcome = chain
        .prepare_simplex_block_filtered_with_randao(
            AccountId::GATEWAY_PROPOSER,
            next_h,
            next_ts,
            1,
            [0xAB; 32],
            Some(randao),
            vec![],
            vec![],
            vec![unpaid_order, paid_order.clone()],
            vec![overdraw, tx1.clone(), tx2_bad.clone(), tx3.clone()],
            true,
        )
        .expect("single-pass ProposeFilter must succeed");

    // Speculative rollback must leave canonical chain 100% untouched:
    assert_eq!(chain.v8_state_root(), pre_root);
    assert_eq!(outcome.accepted_txs.len(), 2);
    assert_eq!(outcome.accepted_txs[0].signing_digest(), tx1.signing_digest());
    assert_eq!(outcome.accepted_txs[1].signing_digest(), tx3.signing_digest());
    assert_eq!(outcome.rejected_txs.len(), 2);
    assert_eq!(outcome.rejected_txs[0].0, overdraw_digest);
    assert!(outcome.rejected_txs[0].4.starts_with("INSUFFICIENT_MINTED_GAS"));
    assert_eq!(outcome.rejected_txs[1].0, tx2_bad.signing_digest());
    assert_eq!(outcome.rejected_order_digests.len(), 1);
    assert_eq!(
        outcome.rejected_order_digests[0].0,
        order_req.signing_digest()
    );
    assert!(outcome.rejected_order_digests[0]
        .1
        .starts_with("INSUFFICIENT_GAS"));
    assert_eq!(
        outcome.prepared.system_ops(),
        &[crate::system_ops::SystemOp::EnqueueGatewayOrder { order: paid_order }]
    );
    assert!(chain.pending_system_ops.is_empty());

    let accepted_ops = outcome.prepared.system_ops().to_vec();
    let accepted_txs = outcome.accepted_txs.clone();
    let (filtered_blk, _) = outcome.prepared.seal_standalone(&chain_id, None).unwrap();

    // VerifyStrict on `(accepted_ops, accepted_txs)` must produce a bit-identical block!
    let strict_prep = chain
        .prepare_simplex_block_speculative_with_randao(
            AccountId::GATEWAY_PROPOSER,
            next_h,
            next_ts,
            1,
            [0xAB; 32],
            Some(randao),
            accepted_ops,
            accepted_txs,
            true,
        )
        .expect("VerifyStrict must accept ProposeFilter output");
    let (strict_blk, _) = strict_prep.seal_standalone(&chain_id, None).unwrap();
    assert_eq!(filtered_blk.state_root, strict_blk.state_root);
    assert_eq!(filtered_blk.block_state_root, strict_blk.block_state_root);
    assert_eq!(filtered_blk.header_hash(), strict_blk.header_hash());

    // VerifyStrict also refuses a block that does not strictly extend the tip.
    let (tip, tip_ts) = (chain.height, chain.last_block_timestamp_ms);
    for (height, ts) in [(tip, next_ts), (next_h, tip_ts)] {
        let refused = chain.prepare_simplex_block_speculative(
            AccountId::GATEWAY_PROPOSER,
            height,
            ts,
            1,
            [0xAB; 32],
            vec![],
            vec![],
            false,
        );
        assert!(refused.err().unwrap().starts_with("SIMPLEX_LINKAGE"));
    }
}

#[test]
fn test_filtered_proposal_recorded_journal_order_fails_closed() {
    let mut rng = ChaCha20Rng::seed_from_u64(4042);
    let (mut chain, _) = boot_headless_test_chain();
    let chain_id = chain.chain_id.clone();

    let (alice_pk, alice_sk) = keygen_ml_dsa_65(&mut rng);
    let alice_pk_bytes = alice_pk.into_bytes();
    let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &alice_pk_bytes, 0);
    let alice_open = test_faucet_opening(
        &chain_id,
        alice,
        "alice-pq",
        &alice_pk_bytes,
        &alice_sk,
        true,
    );

    let (bob_pk, bob_sk) = keygen_ml_dsa_65(&mut rng);
    let bob_pk_bytes = bob_pk.into_bytes();
    let bob = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &bob_pk_bytes, 0);
    let bob_open = test_faucet_opening(&chain_id, bob, "bob-pq", &bob_pk_bytes, &bob_sk, true);

    chain
        .apply_system_op(crate::system_ops::SystemOp::FaucetCredit {
            account: alice,
            opening: Some(alice_open),
            add_bond_uqtn: 10 * MICRO_QTN,
            add_liquid_uqtn: 100 * MICRO_QTN,
            add_gas: 51,
        })
        .unwrap();
    chain
        .apply_system_op(crate::system_ops::SystemOp::FaucetCredit {
            account: bob,
            opening: Some(bob_open),
            add_bond_uqtn: 0,
            add_liquid_uqtn: 100 * MICRO_QTN,
            add_gas: 1,
        })
        .unwrap();
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();

    let next_h = chain.height + 1;
    let next_ts = chain.last_block_timestamp_ms + 2_000;
    let tx1 = crate::chain_kernel::sign_passkey_tx_for_chain(
        &chain_id,
        alice,
        "alice-pq",
        1,
        SystemPrimitivePayload::TransferGas {
            to: bob,
            amount: 50,
        },
        Some(&alice_sk),
        None,
    );

    let (tpk, _tsk) = generate_transport_keypair(&mut rng);
    let ct = pq_vetkd_encrypt(
        &chain.vetkd_mpk,
        &compute_kernel_vetkd_scope("dmsg-vault"),
        &format!("{alice}:inbox"),
        b"secret-key-material",
        &mut rng,
    );
    let order_req = crate::chain_kernel::sign_passkey_tx_for_chain(
        &chain_id,
        alice,
        "alice-pq",
        2,
        SystemPrimitivePayload::CallAppVaultDerive {
            identity_suffix: "inbox".into(),
            ciphertext: ct,
            tpk,
        },
        Some(&alice_sk),
        None,
    );
    let paid_order = crate::threshold::GatewayOrder {
        request: order_req.clone(),
        fee: Some(crate::chain_kernel::sign_passkey_tx_for_chain(
            &chain_id,
            bob,
            "bob-pq",
            1,
            SystemPrimitivePayload::AuthorizeThresholdFee {
                order_digest: order_req.signing_digest().into(),
                max_gas: 50,
                valid_until: next_h,
            },
            Some(&bob_sk),
            None,
        )),
    };
    let unpaid_order = crate::threshold::GatewayOrder {
        request: order_req,
        fee: None,
    };

    let randao = headless_gateway_randao(&chain);

    // 1. A valid pre-recorded journal order executes once without duplication and matches strict verify.
    let paid_op = crate::system_ops::SystemOp::EnqueueGatewayOrder {
        order: paid_order,
    };
    chain.pending_system_ops.push(paid_op.clone());
    let pre_ok_root = chain.v8_state_root();
    let outcome = chain
        .prepare_simplex_block_filtered_with_randao(
            AccountId::GATEWAY_PROPOSER,
            next_h,
            next_ts,
            1,
            [0xAC; 32],
            Some(randao),
            vec![],
            vec![],
            vec![],
            vec![tx1.clone()],
            true,
        )
        .expect("valid pre-recorded journal order must succeed in filtered proposal");
    assert_eq!(chain.v8_state_root(), pre_ok_root);
    assert_eq!(chain.pending_system_ops, vec![paid_op.clone()]);
    assert!(outcome.rejected_order_digests.is_empty());
    assert_eq!(outcome.prepared.system_ops(), &[paid_op]);
    let accepted_ops = outcome.prepared.system_ops().to_vec();
    let accepted_txs = outcome.accepted_txs.clone();
    let (filtered_blk, _) = outcome.prepared.seal_standalone(&chain_id, None).unwrap();

    chain.pending_system_ops.clear();
    let strict_prep = chain
        .prepare_simplex_block_speculative_with_randao(
            AccountId::GATEWAY_PROPOSER,
            next_h,
            next_ts,
            1,
            [0xAC; 32],
            Some(randao),
            accepted_ops,
            accepted_txs,
            true,
        )
        .expect("strict verification must accept filtered proposal with pre-recorded order");
    let (strict_blk, _) = strict_prep.seal_standalone(&chain_id, None).unwrap();
    assert_eq!(filtered_blk.state_root, strict_blk.state_root);
    assert_eq!(filtered_blk.header_hash(), strict_blk.header_hash());

    // 2. A failing pre-recorded journal order must fail closed rather than stay sealed unexecuted.
    let unpaid_op = crate::system_ops::SystemOp::EnqueueGatewayOrder {
        order: unpaid_order,
    };
    chain.pending_system_ops = vec![unpaid_op.clone()];
    let pre_err_root = chain.v8_state_root();
    let err = chain
        .prepare_simplex_block_filtered_with_randao(
            AccountId::GATEWAY_PROPOSER,
            next_h,
            next_ts,
            1,
            [0xAD; 32],
            Some(randao),
            vec![],
            vec![],
            vec![],
            vec![tx1],
            true,
        )
        .err()
        .expect("failing pre-recorded journal order must abort filtered proposal");
    assert!(
        err.starts_with("INSUFFICIENT_GAS"),
        "unexpected error for failing pre-recorded journal order: {err}"
    );
    assert_eq!(chain.v8_state_root(), pre_err_root);
    assert_eq!(chain.pending_system_ops, vec![unpaid_op]);
}

#[test]
fn test_wave_l1_1_thousand_mldsa65_txs_single_pass_parallel_filter_and_strict_parity() {
    let mut rng = ChaCha20Rng::seed_from_u64(20261216);
    let (mut chain, _) = boot_headless_test_chain();
    let chain_id = chain.chain_id.clone();

    // Provision 50 distinct PQ accounts (each signs 20 pipelined txs => 1,000 ML-DSA-65 txs!),
    // rotating account #0's Passkey mid-block and injecting 50 invalid txs to test rollback!
    const NUM_ACCOUNTS: usize = 50;
    const TXS_PER_ACCOUNT: usize = 20;
    let mut signers = Vec::with_capacity(NUM_ACCOUNTS);
    for i in 0..NUM_ACCOUNTS {
        let (pk, sk) = keygen_ml_dsa_65(&mut rng);
        let pk_bytes = pk.into_bytes();
        let id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, 0);
        let cred_id = format!("acct-{i}-k0");
        let open = test_faucet_opening(&chain_id, id, &cred_id, &pk_bytes, &sk, true);
        chain
            .apply_system_op(crate::system_ops::SystemOp::FaucetCredit {
                account: id,
                opening: Some(open),
                add_bond_uqtn: 0,
                add_liquid_uqtn: 500 * MICRO_QTN,
                add_gas: 500,
            })
            .unwrap();
        signers.push((id, cred_id, sk));
    }
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();

    let recipient = signers[NUM_ACCOUNTS - 1].0;
    let (rot_pk, rot_sk) = keygen_ml_dsa_65(&mut rng);
    let rot_cred = PasskeyCredential {
        webauthn_rp_id_sha256: None,
        cred_id: "acct-0-rotated".into(),
        alg: CosePasskeyAlg::MlDsa65PostQuantum,
        public_key_bytes: rot_pk.into_bytes().to_vec().into(),
    };

    let mut candidates = Vec::with_capacity(NUM_ACCOUNTS * TXS_PER_ACCOUNT);
    for (idx, (acct, base_cred, sk)) in signers.iter().enumerate() {
        let mut nonce = 1u64;
        let mut active_cred = base_cred.clone();
        let mut active_sk = sk;
        for step in 0..TXS_PER_ACCOUNT {
            if step == 7 {
                // Inject 1 invalid tx per account (50 total invalid txs across the 1,000 batch):
                // excessive QTN transfer (`999_999 QTN`) that fails balance check and triggers savepoint rollback!
                candidates.push(crate::chain_kernel::sign_passkey_tx_for_chain(
                    &chain_id,
                    *acct,
                    &active_cred,
                    nonce,
                    SystemPrimitivePayload::TransferQtn {
                        to: recipient,
                        amount_uqtn: 999_999 * MICRO_QTN,
                    },
                    Some(active_sk),
                    None,
                ));
                continue;
            }
            if idx == 0 && step == 3 {
                // Rotate/add a new PQ credential on account #0 and immediately use it for steps 4..20
                // in the SAME block (exercising `mutated_cred_accounts` dynamic fallback!).
                candidates.push(crate::chain_kernel::sign_passkey_tx_for_chain(
                    &chain_id,
                    *acct,
                    &active_cred,
                    nonce,
                    SystemPrimitivePayload::RotateOrAddPasskey {
                        new_cred: rot_cred.clone(),
                        enable_pq_lock: true,
                    },
                    Some(active_sk),
                    None,
                ));
                nonce += 1;
                active_cred = "acct-0-rotated".into();
                active_sk = &rot_sk;
                continue;
            }
            let target = if *acct == recipient {
                signers[0].0
            } else {
                recipient
            };
            candidates.push(crate::chain_kernel::sign_passkey_tx_for_chain(
                &chain_id,
                *acct,
                &active_cred,
                nonce,
                SystemPrimitivePayload::TransferQtn {
                    to: target,
                    amount_uqtn: 1_000,
                },
                Some(active_sk),
                None,
            ));
            nonce += 1;
        }
    }
    assert_eq!(candidates.len(), 1_000);

    // Lock-free `ChainAuthSnapshot` parallel batch verification check:
    let auth_snap = crate::chain_kernel::ChainAuthSnapshot::from_chain(&chain);
    let par_results = auth_snap.preverify_tx_batch_parallel(&candidates[..100]);
    assert!(par_results[0].is_ok());

    let next_h = chain.height + 1;
    let next_ts = chain.last_block_timestamp_ms + 2_000;
    let randao = headless_gateway_randao(&chain);
    let t0 = std::time::Instant::now();
    let outcome = chain
        .prepare_simplex_block_filtered_with_randao(
            AccountId::GATEWAY_PROPOSER,
            next_h,
            next_ts,
            1,
            [0x55; 32],
            Some(randao),
            vec![],
            vec![],
            vec![],
            candidates,
            false,
        )
        .expect("1,000 ML-DSA-65 txs single-pass ProposeFilter must succeed");
    let elapsed = t0.elapsed();
    println!(
        "[Wave L1-1] 1,000 ML-DSA-65 txs (950 accepted + 50 rolled back) single-pass elapsed: {:?}",
        elapsed
    );

    assert_eq!(outcome.accepted_txs.len(), 950);
    assert_eq!(outcome.rejected_txs.len(), 50);

    let strict_prep = chain
        .prepare_simplex_block_speculative_with_randao(
            AccountId::GATEWAY_PROPOSER,
            next_h,
            next_ts,
            1,
            [0x55; 32],
            Some(randao),
            outcome.prepared.system_ops().to_vec(),
            outcome.accepted_txs.clone(),
            false,
        )
        .expect("VerifyStrict must match 950 accepted txs");
    let dummy_commit = crate::state_delta::ExternalBlockCommitments {
        state_root: [0x11; 32],
        block_mmb_root: [0x22; 32],
        ct_mmb_root: chain.cert_registry.root(),
    };
    let (b1, _) = outcome
        .prepared
        .seal_standalone(&chain_id, Some(dummy_commit))
        .unwrap();
    let (b2, _) = strict_prep
        .seal_standalone(&chain_id, Some(dummy_commit))
        .unwrap();
    assert_eq!(b1.block_state_root, b2.block_state_root);
    assert_eq!(b1.header_hash(), b2.header_hash());
}

#[test]
fn test_wave_l1_2_surgical_pq_segwit_mixed_block_witness_free_replay_and_active_dacme_guard() {
    use crate::block::{
        build_tx_inclusion_proof, verify_tx_inclusion_proof, SimplexAncestryProof,
        StoredCanonicalBlock,
    };
    use crate::mtc_plants::L1HeaderTiledLog;
    use crate::pki_chain::RootTrack;

    let mut rng = ChaCha20Rng::seed_from_u64(20261217);
    let (mut live_chain, attestor_sks) = boot_headless_test_chain();
    let chain_id = live_chain.chain_id.clone();

    // Provision Alice (primary user), Sponsor (gateway fee payer), and Charlie (registered via RegisterAccount).
    let (alice_pk, alice_sk) = keygen_ml_dsa_65(&mut rng);
    let alice_pk_b = alice_pk.into_bytes();
    let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &alice_pk_b, 0);
    let alice_open = test_faucet_opening(&chain_id, alice, "alice-k0", &alice_pk_b, &alice_sk, true);

    let (sponsor_pk, sponsor_sk) = keygen_ml_dsa_65(&mut rng);
    let sponsor_pk_b = sponsor_pk.into_bytes();
    let sponsor = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &sponsor_pk_b, 0);
    let sponsor_open =
        test_faucet_opening(&chain_id, sponsor, "sponsor-k0", &sponsor_pk_b, &sponsor_sk, true);

    live_chain
        .apply_system_op(crate::system_ops::SystemOp::FaucetCredit {
            account: alice,
            opening: Some(alice_open),
            add_bond_uqtn: 20 * MICRO_QTN,
            add_liquid_uqtn: 200 * MICRO_QTN,
            add_gas: 500,
        })
        .unwrap();
    live_chain
        .apply_system_op(crate::system_ops::SystemOp::FaucetCredit {
            account: sponsor,
            opening: Some(sponsor_open),
            add_bond_uqtn: 10 * MICRO_QTN,
            add_liquid_uqtn: 200 * MICRO_QTN,
            add_gas: 500,
        })
        .unwrap();
    live_chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();

    // Snapshot at height #1 so an independent witness-free replica starts from identical base state!
    let base_snap = live_chain.export_ledger_snapshot();
    let (mut replay_chain, _) = boot_headless_test_chain();
    replay_chain.dacme_attestor_pks = live_chain.dacme_attestor_pks.clone();
    replay_chain.restore_ledger_snapshot(base_snap).unwrap();
    assert_eq!(live_chain.v8_state_root(), replay_chain.v8_state_root());

    // 1. Negative security check: 9 valid active dACME attestations + 1 forged active dACME signature
    // MUST reject the entire transaction (`DACME_INVALID_SIGNATURE`) so witness-free replay never diverges!
    let mut cert_seed = [0u8; 32];
    rng.fill(&mut cert_seed);
    let (cert_pk, _) = fips204::ml_dsa_44::KG::keygen_from_seed(&cert_seed);
    let spki_der = crate::x509::encode_spki_ml_dsa_44(&cert_pk.into_bytes());
    let spki_sha: [u8; 32] = Sha256::digest(&spki_der).into();
    let at_h = live_chain.height;
    let make_atts = |domain: &str, ids: &[u32], tag: u64| -> Vec<DAcmeReplicaAttestation> {
        ids.iter()
            .map(|&id| {
                DAcmeReplicaAttestation::sign_bound(
                    id,
                    domain.into(),
                    true,
                    true,
                    spki_sha,
                    alice,
                    at_h,
                    at_h + 100,
                    tag * 100 + u64::from(id),
                    &attestor_sks[&id],
                )
            })
            .collect()
    };

    let mut poisoned_atts = make_atts("mtb.dmsg.net", &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 1);
    let mut bad_sig = poisoned_atts[9].signature.to_vec();
    bad_sig[0] ^= 0xFF;
    poisoned_atts[9].signature = bad_sig.into();
    let poisoned_tx = crate::chain_kernel::sign_passkey_tx_for_chain(
        &chain_id,
        alice,
        "alice-k0",
        1,
        SystemPrimitivePayload::RegisterMtcCert {
            root_track: RootTrack::PublicCqrpCompliant,
            identity_uri: "https://mtb.dmsg.net".into(),
            spki_sha256: spki_sha.into(),
            dacme_attestations: poisoned_atts,
            shortlived: true,
            spki_der: Some(spki_der.clone().into()),
        },
        Some(&alice_sk),
        None,
    );
    let err = live_chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![poisoned_tx])
        .unwrap_err();
    assert!(
        err.contains("DACME_INVALID_SIGNATURE"),
        "active attestor forged dACME sig must fail closed: {err}"
    );

    // 2. Build a mixed block with heavy PQ witnesses:
    //    - Tx 0: RegisterAccount (Charlie, with 3,309 B `initial_pop`)
    //    - Tx 1: RegisterMtcCert (9-of-13 active `dACME` attestations = ~30 KB of ML-DSA-65 sigs)
    //    - Tx 2: AnchorTimestampDigest (`[0x77; 32]`)
    //    - SystemOp 0: EnqueueGatewayOrder (Alice CallAppVaultDerive sponsored by Sponsor via AuthorizeThresholdFee!)
    let (charlie_pk, charlie_sk) = keygen_ml_dsa_65(&mut rng);
    let charlie_pk_b = charlie_pk.into_bytes();
    let charlie_nonce = 42u128;
    let charlie = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &charlie_pk_b, charlie_nonce);
    let charlie_pop = sign_account_registration_pop(
        &chain_id,
        charlie,
        charlie_nonce,
        "charlie-k0",
        true,
        Some(&charlie_sk),
        None,
    );
    let tx_reg_acct = crate::chain_kernel::sign_passkey_tx_for_chain(
        &chain_id,
        alice,
        "alice-k0",
        1,
        SystemPrimitivePayload::RegisterAccount {
            new_account_id: charlie,
            initial_cred: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "charlie-k0".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: charlie_pk_b.to_vec().into(),
            },
            derivation_nonce: charlie_nonce,
            initial_pop: charlie_pop.into(),
            pq_lock: true,
            initial_bond_uqtn: 10 * MICRO_QTN,
            initial_liquid_uqtn: 5 * MICRO_QTN,
        },
        Some(&alice_sk),
        None,
    );

    let clean_atts = make_atts("mtb.dmsg.net", &[1, 2, 3, 4, 5, 6, 7, 8, 9], 2);
    let tx_mtc = crate::chain_kernel::sign_passkey_tx_for_chain(
        &chain_id,
        alice,
        "alice-k0",
        2,
        SystemPrimitivePayload::RegisterMtcCert {
            root_track: RootTrack::PublicCqrpCompliant,
            identity_uri: "https://mtb.dmsg.net".into(),
            spki_sha256: spki_sha.into(),
            dacme_attestations: clean_atts,
            shortlived: true,
            spki_der: Some(spki_der.into()),
        },
        Some(&alice_sk),
        None,
    );
    let auth = crate::chain_kernel::ChainAuthSnapshot::from_chain(&live_chain);
    for ids in [
        vec![2, 1, 3, 4, 5, 6, 7, 8, 9],
        vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 9],
    ] {
        let mut payload = tx_mtc.payload.clone();
        let SystemPrimitivePayload::RegisterMtcCert {
            dacme_attestations, ..
        } = &mut payload
        else {
            unreachable!()
        };
        *dacme_attestations = make_atts("mtb.dmsg.net", &ids, 2);
        let tx = crate::chain_kernel::sign_passkey_tx_for_chain(
            &chain_id,
            alice,
            "alice-k0",
            1,
            payload,
            Some(&alice_sk),
            None,
        );
        assert!(auth
            .verify_mempool_tx_admission(&tx)
            .unwrap_err()
            .contains("DACME_NON_CANONICAL"));
        assert!(live_chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx])
            .unwrap_err()
            .contains("DACME_NON_CANONICAL"));
    }

    let tx_tsa = crate::chain_kernel::sign_passkey_tx_for_chain(
        &chain_id,
        alice,
        "alice-k0",
        3,
        SystemPrimitivePayload::AnchorTimestampDigest {
            digest: [0x77; 32].into(),
        },
        Some(&alice_sk),
        None,
    );

    let (tpk, _tsk) = generate_transport_keypair(&mut rng);
    let gw_req = crate::chain_kernel::sign_passkey_tx_for_chain(
        &chain_id,
        alice,
        "alice-k0",
        4,
        SystemPrimitivePayload::DeriveVetKdIdentityKey {
            app_read_deps: vec![],
            scope: crate::pq_vetkd::VetKdIdentityScope::AccountPrivate { owner: alice },
            sub_identity: "segwit".into(),
            tpk,
            dacme_attestations: vec![],
        },
        Some(&alice_sk),
        None,
    );
    let gw_fee = crate::chain_kernel::sign_passkey_tx_for_chain(
        &chain_id,
        sponsor,
        "sponsor-k0",
        1,
        SystemPrimitivePayload::AuthorizeThresholdFee {
            order_digest: gw_req.signing_digest().into(),
            max_gas: 50,
            valid_until: live_chain.height + 20,
        },
        Some(&sponsor_sk),
        None,
    );
    let gw_order_op = crate::system_ops::SystemOp::EnqueueGatewayOrder {
        order: crate::threshold::GatewayOrder {
            request: gw_req.clone(),
            fee: Some(gw_fee),
        },
    };
    let next_h = live_chain.height + 1;
    let next_ts = live_chain.last_block_timestamp_ms + 2_000;
    let full_blk = live_chain
        .execute_simplex_block_with_randao(
            AccountId::GATEWAY_PROPOSER,
            next_h,
            next_ts,
            next_h,
            [0x55; 32],
            Some(headless_gateway_randao(&live_chain)),
            vec![gw_order_op],
            vec![tx_reg_acct.clone(), tx_mtc.clone(), tx_tsa.clone()],
        )
        .expect("mixed block execution must succeed");

    // Verify Clean-Slate tx_id decoupling: CanonicalTxEntry::tx_id() == SignedPasskeyTx::signing_digest()!
    let (can_sys, can_txs, detached_wit) = full_blk.split_canonical_body();
    assert_eq!(can_txs.len(), 3);
    for (c, orig) in can_txs.iter().zip(full_blk.txs.iter()) {
        assert_eq!(c.tx_id(), orig.signing_digest());
    }
    let (gw_can, _) = gw_req.split_witness();
    assert_eq!(
        gw_can.tx_id(),
        gw_req.signing_digest(),
        "GatewayOrder AuthorizeThresholdFee.order_digest must match witness-stripped CanonicalTxEntry::tx_id()"
    );

    // Verify intra-block RFC 9162 `tx_subtree_root` inclusion proof for every tx ordinal:
    let tx_ids: Vec<[u8; 32]> = can_txs.iter().map(|t| t.tx_id()).collect();
    for (ord, c) in can_txs.iter().enumerate() {
        let proof = build_tx_inclusion_proof(&tx_ids, ord).unwrap();
        verify_tx_inclusion_proof(
            &full_blk.tx_merkle_root,
            can_txs.len() as u64,
            ord as u64,
            &c.tx_id(),
            &proof,
        )
        .expect("RFC 9162 tx_subtree_root inclusion proof must verify");
    }

    // Verify surgical SegWit archive size reduction (`StoredCanonicalBlock` vs full block):
    let header = full_blk.to_standalone_simplex_header(
        live_chain.latest_strong_beacon,
        live_chain.latest_strong_beacon_round,
        None,
    );
    assert_eq!(*header.witness_subtree_root, detached_wit.subtree_root());
    let stored_canonical = StoredCanonicalBlock::from_finalized(header.clone(), &full_blk, "segwit-test");
    let canonical_bytes = cbor2::to_canonical_vec(&stored_canonical).unwrap();
    let witness_bytes = cbor2::to_canonical_vec(&detached_wit).unwrap();
    let full_wire_bytes = canonical_bytes.len() + witness_bytes.len();
    let tsa_full_len = cbor2::to_canonical_vec(&tx_tsa).unwrap().len();
    let tsa_can_len = cbor2::to_canonical_vec(&can_txs[2]).unwrap().len();
    let mtc_full_len = cbor2::to_canonical_vec(&tx_mtc).unwrap().len();
    let mtc_can_len = cbor2::to_canonical_vec(&can_txs[1]).unwrap().len();
    println!(
        "[Wave L1-2] SegWit sizes: TSA tx {} B -> {} B ({:.1}% saved) | 9-dACME MTC tx {} B -> {} B ({:.1}% saved) | Mixed block (incl. PK+SPKI+RLWE tpk) {} B -> {} B",
        tsa_full_len,
        tsa_can_len,
        100.0 - (tsa_can_len as f64) * 100.0 / (tsa_full_len as f64),
        mtc_full_len,
        mtc_can_len,
        100.0 - (mtc_can_len as f64) * 100.0 / (mtc_full_len as f64),
        full_wire_bytes,
        canonical_bytes.len(),
    );
    assert!(
        tsa_can_len * 25 < tsa_full_len,
        "Standard PQ tx canonical entry ({tsa_can_len} B) must save > 96% vs full tx ({tsa_full_len} B)"
    );
    assert!(
        mtc_can_len * 10 < mtc_full_len,
        "9-of-13 dACME tx canonical entry ({mtc_can_len} B) must save > 90% vs full tx ({mtc_full_len} B)"
    );
    let user_txs_full_len = cbor2::to_canonical_vec(&full_blk.txs).unwrap().len();
    let user_txs_can_len = cbor2::to_canonical_vec(&can_txs).unwrap().len();
    assert!(
        user_txs_can_len * 8 < user_txs_full_len,
        "User txs canonical body ({user_txs_can_len} B) must save > 87.5% vs full user txs ({user_txs_full_len} B)"
    );
    assert!(
        witness_bytes.len() > 49_000 && canonical_bytes.len() < full_wire_bytes,
        "DetachedWitnessBundle ({} B) must strip ~50 KB of transient PQ signatures from wire ({} -> {} B)",
        witness_bytes.len(),
        full_wire_bytes,
        canonical_bytes.len()
    );
    assert_eq!(can_sys.len(), 1);

    // 3. Witness-free deterministic replay on an independent replica (`DetachedWitnessBundle` discarded!):
    replay_chain
        .replay_canonical_block(&stored_canonical, None)
        .expect("witness-free replay_canonical_block must reproduce every commitment bit-for-bit");
    assert_eq!(live_chain.v8_state_root(), replay_chain.v8_state_root());
    assert_eq!(
        live_chain.used_dacme_attestations,
        replay_chain.used_dacme_attestations,
        "NS_DACME single-attestation anti-replay table must match 1-to-1 after witness-free replay"
    );
    assert_eq!(live_chain.accounts.len(), replay_chain.accounts.len());
    assert_eq!(live_chain.pending_syscalls.len(), replay_chain.pending_syscalls.len());
    assert_eq!(
        replay_chain.header_log_frontier.root_hash(),
        live_chain.header_log_frontier.root_hash(),
        "replay must append the original header including its witness commitment"
    );
    let child = live_chain
        .execute_simplex_block_with_randao(
            AccountId::GATEWAY_PROPOSER,
            next_h + 1,
            next_ts + 2_000,
            next_h + 1,
            [0x56; 32],
            Some(headless_gateway_randao(&live_chain)),
            vec![],
            vec![],
        )
        .unwrap();
    let child_header = child.to_standalone_simplex_header(
        live_chain.latest_strong_beacon,
        live_chain.latest_strong_beacon_round,
        None,
    );
    replay_chain
        .replay_canonical_block(
            &StoredCanonicalBlock::from_finalized(child_header, &child, "segwit-child"),
            None,
        )
        .unwrap();
    assert_eq!(
        live_chain.last_block_header_hash,
        replay_chain.last_block_header_hash
    );

    // 4. Unified `L1HeaderTiledLog` + `k = 50`-block indirect descendant `SimplexAncestryProof` (< 1.1 KB):
    let mut header_log = L1HeaderTiledLog::new_in_memory();
    // Re-seed from fresh log over 60 sequential blocks:
    let (mut log_chain, _) = boot_headless_test_chain();
    let mut headers = Vec::with_capacity(60);
    for step in 1..=60u64 {
        let b = log_chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap();
        let hdr = b.to_standalone_simplex_header(
            log_chain.latest_strong_beacon,
            log_chain.latest_strong_beacon_round,
            None,
        );
        assert_eq!(
            *hdr.parent_header_log_root,
            header_log.root_hash(),
            "SimplexHeader(#{step}).parent_header_log_root must equal L1HeaderTiledLog MTH(0..{step}-1)"
        );
        header_log
            .append_header_digest(&hdr.simplex_digest())
            .unwrap();
        assert_eq!(header_log.root_hash(), log_chain.header_log_frontier.root_hash());
        headers.push(hdr);
    }
    // Prove target block H = 10 against descendant certified block H_cert = 60 (`k = 50` blocks later):
    // Note: in `ChainClock::Manual`, assign monotonically increasing `timestamp_unix_ms` on synthetic SimplexHeaders
    // or use clock-anchored chain for `SimplexAncestryProof::verify_target`:
    for (idx, hdr) in headers.iter_mut().enumerate() {
        if hdr.timestamp_unix_ms == 0 {
            hdr.timestamp_unix_ms = 1_750_000_000_000 + ((idx as u64) + 1) * 2_000;
        }
    }
    let mut header_log = L1HeaderTiledLog::new_in_memory();
    for hdr in &headers {
        header_log.append_header_digest(&hdr.simplex_digest()).unwrap();
    }
    let mut cert_hdr = headers[59].clone();
    cert_hdr.parent_header_log_root = header_log.historical_root(59).unwrap().into();
    let target_hdr = &headers[9]; // height 10, leaf_idx = 9
    let inc_proof = header_log
        .build_inclusion_proof_at_size(59, 9)
        .expect("build O(log N) RFC 9162 header ancestry proof");
    let ancestry = SimplexAncestryProof {
        certified_header: cert_hdr,
        inclusion_proof: inc_proof.into(),
    };
    let ancestry_cbor = cbor2::to_canonical_vec(&ancestry).unwrap();
    println!(
        "[Wave L1-2] 50-block SimplexAncestryProof CBOR size = {} B (inclusion path = {} B)",
        ancestry_cbor.len(),
        ancestry.inclusion_proof.len()
    );
    assert!(
        ancestry_cbor.len() < 1_100,
        "SimplexAncestryProof ({} B) must stay under 1.1 KB regardless of gap k",
        ancestry_cbor.len()
    );
    ancestry
        .verify_target(target_hdr)
        .expect("50-block SimplexAncestryProof must verify with zero commonware deps");

    // Tamper negative check:
    let mut tampered_target = target_hdr.clone();
    tampered_target.state_root = [0xEE; 32].into();
    assert!(ancestry.verify_target(&tampered_target).is_err());
}
