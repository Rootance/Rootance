use super::*;

#[test]
fn test_bounded_state_replay_window_retention_caps_and_checked_slashing() {
    use crate::chain_kernel::{MAX_COMPLETED_RECEIPTS, MAX_FULL_BLOCKS_IN_MEMORY};
    use crate::p2p_node::{RpcNonceWindow, RPC_NONCE_REPLAY_WINDOW};
    // 1. Replica RPC nonces: replay + stale rejection with a bounded memory footprint.
    let mut w = RpcNonceWindow::default();
    for n in 1..=(RPC_NONCE_REPLAY_WINDOW + 5_000) {
        w.check(n).unwrap();
        w.record(n);
    }
    assert!(w.len() as u64 <= RPC_NONCE_REPLAY_WINDOW + 1);
    assert!(w.check(RPC_NONCE_REPLAY_WINDOW + 5_000).unwrap_err().contains("replayed"));
    assert!(w.check(10).unwrap_err().contains("stale"));
    // Slightly out-of-order (parallel broadcast) nonces inside the window are still fine.
    let mut w2 = RpcNonceWindow::default();
    for n in [5u64, 3, 4, 1, 2] {
        w2.check(n).unwrap();
        w2.record(n);
    }
    assert!(w2.check(3).is_err());

    // 2. In-memory full-block history is capped; the hash chain still links every block.
    let (mut chain, _) = boot_headless_test_chain();
    let val = AccountId::GATEWAY_PROPOSER;
    let mut prev = None;
    for _ in 0..(MAX_FULL_BLOCKS_IN_MEMORY + 8) {
        let blk = chain.produce_and_finalize_block(val, vec![]).unwrap();
        if let Some(p) = prev {
            assert_eq!(blk.prev_block_hash, p);
        }
        prev = Some(blk.header_hash());
    }
    assert_eq!(chain.finalized_chain.len(), MAX_FULL_BLOCKS_IN_MEMORY);
    assert!(chain.block_summaries.len() > MAX_FULL_BLOCKS_IN_MEMORY);
    assert_eq!(chain.finalized_chain.last().unwrap().header_hash(), prev.unwrap());
    const { assert!(MAX_COMPLETED_RECEIPTS >= 1_024) };

    // 3. Slashing is checked and atomic: an over-slash changes nothing.
    let mut rng = ChaCha20Rng::seed_from_u64(73_004);
    let (pk, _) = keygen_ml_dsa_65(&mut rng);
    let pk_bytes = pk.into_bytes();
    let v = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, 0);
    chain
        .register_derived_account(
            v,
            PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "s1".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: pk_bytes.to_vec().into(),
            },
            0,
            true,
            10 * MICRO_QTN,
            0,
        )
        .unwrap();
    let supply0 = chain.total_liquid_and_locked_supply_uqtn;
    let ins0 = chain.accounts[&chain.insurance_pool_account].liquid_uqtn;
    assert!(chain.slash_validator(v, 10 * MICRO_QTN + 1).is_err());
    assert_eq!(chain.total_liquid_and_locked_supply_uqtn, supply0);
    assert_eq!(chain.accounts[&v].locked_bond_uqtn, 10 * MICRO_QTN);
    let (burned, to_ins) = chain.slash_validator(v, 3 * MICRO_QTN + 1).unwrap();
    assert_eq!(burned + to_ins, 3 * MICRO_QTN + 1);
    assert_eq!(chain.total_liquid_and_locked_supply_uqtn, supply0 - burned);
    assert_eq!(chain.accounts[&chain.insurance_pool_account].liquid_uqtn, ins0 + to_ins);
    let sum_all: u64 = chain
        .accounts
        .values()
        .map(|a| a.liquid_uqtn + a.locked_bond_uqtn + a.delegated_uqtn + a.unbonding_uqtn)
        .sum();
    assert_eq!(sum_all, chain.total_liquid_and_locked_supply_uqtn);
}

#[test]
fn test_presig_pool_auto_replenishment() {
    let (mut chain, _) = boot_test_sovereign_chain();
    chain.public_bundle_queue.clear();
    let prev_next = chain.next_bundle_id;
    let added = chain.ensure_presig_bundles(2, 3).unwrap();
    assert_eq!(added, 3);
    assert_eq!(chain.public_bundle_queue.len(), 3);
    assert_eq!(chain.next_bundle_id, prev_next + 3);
}

#[test]
fn test_persistent_cbor_and_wal_restart_preserves_ca_accounts_and_state() {
    use crate::acme_server::{start_gateway_with_config, GatewayConfig};
    let mut dir = std::env::temp_dir();
    let unique: u64 = {
        let mut b = [0u8; 8];
        crate::ring::os_seeded_rng().fill(&mut b);
        u64::from_le_bytes(b)
    };
    dir.push(format!("rta-core-persist-test-{}", unique));

    let mut rng = ChaCha20Rng::seed_from_u64(55_555);
    let (u_pk, u_sk) = keygen_ml_dsa_65(&mut rng);
    let u_pk_bytes = u_pk.into_bytes();
    let u_nonce: u128 = 98765432101234567890;
    let u_acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &u_pk_bytes, u_nonce);

    let (root_der_1, ica_der_1, height_1, next_bid_1, mtc_win_1, state_root_1);
    {
        let cfg = GatewayConfig {
            bind_addr: "127.0.0.1:0".into(),
            data_dir: Some(dir.clone()),
            dev_simulation_acknowledged: true,
            initial_presig_bundles: 1,
            vetkd_pool_slots: 4,
            ..GatewayConfig::default()
        };
        let (_, st_arc, shutdown) = start_gateway_with_config(cfg).unwrap();
        {
            let mut st = st_arc.lock().unwrap();
            assert_eq!(
                st.chain.beacon_window_slots,
                crate::chain_kernel::DEFAULT_STRONG_BEACON_WINDOW_SLOTS
            );
            // Reproduce the pre-rename gateway's block-based beacon configuration.
            st.chain.beacon_window_slots = 0;
            let u_open = test_faucet_opening_with_nonce(
                &st.chain.chain_id,
                u_acct,
                u_nonce,
                "u-pq",
                &u_pk_bytes,
                &u_sk,
                true,
            );
            st.chain
                .faucet_credit_devnet(u_acct, Some(u_open), 40 * MICRO_QTN, 25 * MICRO_QTN, 50)
                .unwrap();
            st.chain.set_l2_signer_status(u_acct, true).unwrap();
            st.chain.reserve_rate_votes.insert(u_acct, 12_500);
            st.chain.emission_ema.epoch_burned_uqtn = 777_000;
            st.chain
                .settle_gateway_operation(
                    AccountId::GATEWAY_PROPOSER,
                    crate::chain_kernel::GatewayOperation {
                        payer_account: u_acct,
                        gas_cost: GAS_COST_MTC_ENTRY,
                        note: "persist-test-op".into(),
                        ..Default::default()
                    },
                )
                .unwrap();
            st.roll_mtc_tree_head();
            st.persist_snapshot();
            root_der_1 = st.chain.root_cert_der.clone();
            ica_der_1 = st.chain.ica_cert_der.clone();
            height_1 = st.chain.height;
            state_root_1 = st.chain.v8_state_root();
            next_bid_1 = st.chain.next_bundle_id;
            mtc_win_1 = st.mtc_window_id;
        }
        shutdown.stop();
    }

    // Verify WAL directory + state.cbor + devnet_keys.cbor exist on disk
    assert!(dir.join("devnet_keys.cbor").exists());
    assert!(dir.join("state.cbor").exists());
    assert!(dir.join("wal").join("replica-1.wal").exists());
    // The keystore records the ONE-TIME genesis ceremony output (restarts never re-sign).
    {
        let ks = crate::storage::load_compact_cbor_if_exists::<crate::storage::DevnetKeystoreFile>(
            &dir.join("devnet_keys.cbor"),
        )
        .unwrap()
        .unwrap();
        let certs = ks.genesis_certificates().expect("genesis certs persisted");
        assert_eq!(certs.root_cert_der, root_der_1);
        assert_eq!(certs.ica_cert_der, ica_der_1);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("devnet_keys.cbor")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // Cold restart pointing at the exact same `--data-dir`!
    {
        let cfg = GatewayConfig {
            bind_addr: "127.0.0.1:0".into(),
            data_dir: Some(dir.clone()),
            dev_simulation_acknowledged: true,
            initial_presig_bundles: 0,
            eager_initial_crls: false,
            ..GatewayConfig::default()
        };
        let (_, st_arc, shutdown) = start_gateway_with_config(cfg).unwrap();
        {
            let st = st_arc.lock().unwrap();
            assert_eq!(st.chain.root_cert_der, root_der_1);
            assert_eq!(st.chain.ica_cert_der, ica_der_1);
            assert_eq!(st.chain.height, height_1);
            assert_eq!(st.chain.beacon_window_slots, 0);
            assert_eq!(st.chain.v8_state_root(), state_root_1);
            assert_eq!(st.mtc_window_id, mtc_win_1);
            assert!(st.chain.next_bundle_id >= next_bid_1);
            let restored = &st.chain.accounts[&u_acct];
            assert_eq!(restored.locked_bond_uqtn, 40 * MICRO_QTN);
            assert_eq!(restored.liquid_uqtn, 25 * MICRO_QTN);
            assert_eq!(restored.minted_gas, 45);
            assert_eq!(restored.received_gas, 0);
            assert!(restored.is_l2_signer);
            assert_eq!(st.chain.total_gas_supply, 45);
            assert_eq!(st.chain.cumulative_gas_minted, 50);
            assert_eq!(st.chain.cumulative_gas_consumed, GAS_COST_MTC_ENTRY);
            assert_eq!(st.chain.gas_rate.mint_rate_uqtn, INITIAL_GAS_MINT_RATE_UQTN);
            assert_eq!(st.chain.gas_rate.reserve_rate_uqtn, INITIAL_GAS_MINT_RATE_UQTN);
            assert_eq!(st.chain.reserve_rate_votes.get(&u_acct), Some(&12_500));
            assert_eq!(st.chain.emission_ema.epoch_burned_uqtn, 777_000);
            // Check replicas actually loaded WAL mode
            let health = st.chain.p2p_cluster.query_cluster_health();
            assert!(health.iter().all(|h| h.persistent_tombstone_wal));
        }
        // Exercise incremental `gateway.wal` (`MT-02`) across a journaled `SystemOp` + block seal:
        let (height_2, hdr_2, next_bid_2);
        {
            let mut st = st_arc.lock().unwrap();
            st.chain
                .settle_gateway_operation(
                    AccountId::GATEWAY_PROPOSER,
                    crate::chain_kernel::GatewayOperation {
                        payer_account: u_acct,
                        gas_cost: GAS_COST_MTC_ENTRY,
                        note: "incremental-wal-test-op".into(),
                        ops: vec![crate::system_ops::SystemOp::FaucetCredit {
                            account: u_acct,
                            opening: None,
                            add_bond_uqtn: 0,
                            add_liquid_uqtn: 3 * MICRO_QTN,
                            add_gas: 20,
                        }],
                        ..Default::default()
                    },
                )
                .unwrap();
            st.persist_snapshot();
            height_2 = st.chain.height;
            hdr_2 = st.chain.last_block_header_hash;
            next_bid_2 = st.chain.next_bundle_id;
        }
        shutdown.stop();

        // `gateway.wal` must carry the incremental frame (> 40-byte header) without rewriting `state.cbor`:
        let wal_bytes = std::fs::metadata(dir.join("gateway.wal")).unwrap().len();
        assert!(
            wal_bytes > 40,
            "expected incremental gateway.wal frame on disk, got {wal_bytes} B"
        );

        // Second cold restart must replay `gateway.wal` (`replay_block` verifies `blk.state_root`)
        // and preserve `last_block_header_hash`, balances, and monotonic `next_bundle_id`!
        let cfg2 = GatewayConfig {
            bind_addr: "127.0.0.1:0".into(),
            data_dir: Some(dir.clone()),
            dev_simulation_acknowledged: true,
            initial_presig_bundles: 0,
            eager_initial_crls: false,
            ..GatewayConfig::default()
        };
        let (_, st_arc_2, shutdown_2) = start_gateway_with_config(cfg2).unwrap();
        {
            let st2 = st_arc_2.lock().unwrap();
            assert_eq!(st2.chain.height, height_2);
            assert_eq!(st2.chain.last_block_header_hash, hdr_2);
            assert!(st2.chain.next_bundle_id >= next_bid_2);
            assert_eq!(st2.chain.accounts[&u_acct].liquid_uqtn, 28 * MICRO_QTN);
            assert_eq!(st2.chain.accounts[&u_acct].minted_gas, 60);
        }
        shutdown_2.stop();
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_faucet_pop_gate_blocks_account_takeover() {
    let mut rng = ChaCha20Rng::seed_from_u64(31_337);
    let (mut chain, _) = boot_headless_test_chain();
    let chain_id = chain.chain_id.clone();
    let (v_pk, v_sk) = keygen_ml_dsa_65(&mut rng);
    let v_pk_bytes = v_pk.into_bytes();
    let victim = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &v_pk_bytes, 0);
    let (a_pk, a_sk) = keygen_ml_dsa_65(&mut rng);
    let a_pk_bytes = a_pk.into_bytes();

    // 1. A NEW account can not be opened without a credential + PoP.
    assert!(chain
        .faucet_credit_devnet(victim, None, 0, MICRO_QTN, 0)
        .unwrap_err()
        .contains("FAUCET_POP_REQUIRED"));
    // 2. The attacker's key does not derive the victim's AccountId.
    let wrong_key = test_faucet_opening(&chain_id, victim, "evil", &a_pk_bytes, &a_sk, true);
    assert!(chain.faucet_credit_devnet(victim, Some(wrong_key), 0, MICRO_QTN, 0).is_err());
    // 3. The victim's public key with a PoP signed by somebody else is rejected.
    let mut forged = test_faucet_opening(&chain_id, victim, "v-pq", &v_pk_bytes, &v_sk, true);
    forged.pop_cose_sign1 =
        sign_account_registration_pop(&chain_id, victim, 0, "v-pq", true, Some(&a_sk), None).into();
    assert!(chain.faucet_credit_devnet(victim, Some(forged), 0, MICRO_QTN, 0).is_err());
    // 4. A PoP minted for another chain id can not be replayed here.
    let foreign = test_faucet_opening("qtn-other-devnet", victim, "v-pq", &v_pk_bytes, &v_sk, true);
    assert!(chain.faucet_credit_devnet(victim, Some(foreign), 0, MICRO_QTN, 0).is_err());
    assert!(!chain.accounts.contains_key(&victim));

    // 5. The legitimate owner opens the account.
    let ok = test_faucet_opening(&chain_id, victim, "v-pq", &v_pk_bytes, &v_sk, true);
    chain.faucet_credit_devnet(victim, Some(ok), 0, MICRO_QTN, 5).unwrap();

    // 6. Faucet calls against an EXISTING account only top up balances: any attached
    //    opening is ignored, so keys can never be injected into somebody else's account.
    let a_id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &a_pk_bytes, 0);
    let takeover = test_faucet_opening(&chain_id, a_id, "evil", &a_pk_bytes, &a_sk, false);
    let acct = chain
        .faucet_credit_devnet(victim, Some(takeover), 0, MICRO_QTN, 0)
        .unwrap();
    assert_eq!(acct.credentials.len(), 1);
    assert!(acct.credentials.contains_key("v-pq"));
    assert!(acct.pq_lock);
    assert_eq!(acct.liquid_uqtn, 2 * MICRO_QTN);
    assert_eq!(acct.minted_gas, 5);
}

#[test]
fn test_syscall_stage1_validation_and_stage2_failure_isolation_refund() {
    use crate::chain_kernel::{QueuedThresholdSyscall, GAS_COST_PQ_VETKD};
    let mut rng = ChaCha20Rng::seed_from_u64(4_242);
    let (mut chain, _) = boot_test_sovereign_chain();
    let val_acct = AccountId::GATEWAY_PROPOSER;
    let (pk, sk) = keygen_ml_dsa_65(&mut rng);
    let pk_bytes = pk.into_bytes();
    let caller = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, 0);
    chain
        .register_derived_account(
            caller,
            PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "vault-pq".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: pk_bytes.to_vec().into(),
            },
            0,
            true,
            25 * MICRO_QTN,
            MICRO_QTN + 60 * INITIAL_GAS_MINT_RATE_UQTN,
        )
        .unwrap();
    chain
        .mint_gas_by_burning_qtn(caller, caller, 60, 60 * INITIAL_GAS_MINT_RATE_UQTN)
        .unwrap();
    let scope = compute_kernel_vetkd_scope("dmsg-vault");
    let identity = format!("{}:inbox/1", caller);
    let ct = pq_vetkd_encrypt(&chain.vetkd_mpk, &scope, &identity, b"vault secret", &mut rng);
    let (tpk, _tsk) = generate_transport_keypair(&mut rng);
    let height0 = chain.height;
    let gas0 = chain.accounts[&caller].total_gas();
    let vault_tx = |suffix: &str, tpk| {
        sign_passkey_tx(
            caller,
            "vault-pq",
            1,
            SystemPrimitivePayload::CallAppVaultDerive {
                identity_suffix: suffix.into(),
                ciphertext: ct.clone(),
                tpk,
            },
            Some(&sk),
            None,
        )
    };

    // (a) STAGE 1 rejects a malformed transport key BEFORE charging Gas or queueing work.
    let mut bad_tpk = tpk.clone();
    bad_tpk.b_tpk_packed = serde_bytes::ByteBuf::from(vec![0u8; 64]).into();
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![vault_tx("inbox/1", bad_tpk)])
        .unwrap_err()
        .contains("INVALID_TRANSPORT_PUBLIC_KEY"));
    // (b) Empty / non-charset / oversized identity suffixes are rejected.
    for bad in ["", "inbox 1", "inbox\n1", &"x".repeat(129)] {
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![vault_tx(bad, tpk.clone())])
            .unwrap_err()
            .contains("INVALID_VETKD_IDENTITY"));
    }
    assert_eq!(chain.height, height0);
    assert!(chain.pending_syscalls.is_empty());
    assert_eq!(chain.accounts[&caller].total_gas(), gas0);

    // (c) A valid call is charged and queued for post-finality execution.
    chain
        .produce_and_finalize_block(val_acct, vec![vault_tx("inbox/1", tpk)])
        .unwrap();
    assert_eq!(chain.pending_syscalls.len(), 1);
    assert_eq!(chain.pending_syscalls[0].paid_gas(), GAS_COST_PQ_VETKD);
    assert_eq!(chain.pending_syscalls[0].caller_account(), caller);
    let call_id = chain.pending_syscalls[0].call_id();
    assert!(gas0 - chain.accounts[&caller].total_gas() >= GAS_COST_PQ_VETKD);

    // (d) Simulate a post-finality replica failure: corrupt the queued request so every
    //     replica rejects it. The block must still finalize, emit exactly one
    //     `SyscallFailed` receipt and refund the prepaid Gas into consume-only `received_gas`.
    if let QueuedThresholdSyscall::VetKdDerive { tpk, .. } = &mut chain.pending_syscalls[0] {
        tpk.b_tpk_packed = serde_bytes::ByteBuf::from(vec![0u8; 64]).into();
    }
    let recv_before = chain.accounts[&caller].received_gas;
    let minted_before = chain.accounts[&caller].minted_gas;
    let supply_before = chain.total_gas_supply;
    let blk = chain.produce_and_finalize_block(val_acct, vec![]).unwrap();
    assert_eq!(blk.delivered_receipts.len(), 1);
    let ThresholdSyscallReceipt::SyscallFailed {
        call_id: failed_id,
        caller_account,
        refunded_gas,
        error,
        ..
    } = &blk.delivered_receipts[0]
    else {
        panic!("expected SyscallFailed, got {:?}", blk.delivered_receipts[0]);
    };
    assert_eq!(*failed_id, call_id);
    assert_eq!(*caller_account, caller);
    assert_eq!(*refunded_gas, GAS_COST_PQ_VETKD);
    assert!(!error.is_empty() && error.len() <= 256);
    assert_eq!(chain.accounts[&caller].received_gas, recv_before + GAS_COST_PQ_VETKD);
    assert_eq!(chain.accounts[&caller].minted_gas, minted_before);
    assert_eq!(chain.total_gas_supply, supply_before + GAS_COST_PQ_VETKD);
    assert_eq!(chain.cumulative_gas_refunded, GAS_COST_PQ_VETKD);
    assert!(matches!(
        chain.completed_receipts.get(&call_id),
        Some(ThresholdSyscallReceipt::SyscallFailed { .. })
    ));
    let gas_sum: u64 = chain
        .accounts
        .values()
        .map(|a| a.minted_gas + a.received_gas)
        .sum();
    assert_eq!(gas_sum, chain.total_gas_supply);

    // (e) The chain keeps producing blocks; the failed call is never retried.
    assert!(chain.pending_syscalls.is_empty());
    let next = chain.produce_and_finalize_block(val_acct, vec![]).unwrap();
    assert!(next.delivered_receipts.is_empty());
}

#[test]
fn test_seeded_genesis_restores_certs_and_hedges_threshold_nonces() {
    let seed = [7u8; 32];
    let first = QuantumTrustPkiBlockchain::genesis_from_seed(&seed, None).unwrap();
    let certs = first.genesis_certificates();
    // Same seed => same committee keys, yet the signing ceremony itself is hedged.
    let second = QuantumTrustPkiBlockchain::genesis_from_seed(&seed, None).unwrap();
    assert_eq!(first.root_ca.transcript.pk_bytes, second.root_ca.transcript.pk_bytes);
    assert_eq!(first.ica_apac.transcript.pk_bytes, second.ica_apac.transcript.pk_bytes);
    assert_ne!(certs.root_cert_der, second.genesis_certificates().root_cert_der);
    drop(second);
    drop(first);

    // Restart path: persisted certificates are verified and reused verbatim.
    let mut pki = QuantumTrustPkiBlockchain::genesis_from_seed(&seed, Some(&certs)).unwrap();
    assert_eq!(pki.genesis_certificates(), certs);
    // Certificates that do not match the seed-derived keys, or were tampered with, are refused.
    assert!(QuantumTrustPkiBlockchain::genesis_from_seed(&[8u8; 32], Some(&certs)).is_err());
    let mut tampered = certs.clone();
    let n = tampered.ica_cert_der.len();
    tampered.ica_cert_der[n - 5] ^= 0x01;
    assert!(QuantumTrustPkiBlockchain::genesis_from_seed(&seed, Some(&tampered)).is_err());

    // Hedged nonces: signing the same message twice never reuses a pre-signature nonce.
    let quorum: Vec<NodeId> = (1..=11).collect();
    let (s1, _) = pki.root_ca.threshold_sign(&quorum, b"same message", b"ctx").unwrap();
    let (s2, _) = pki.root_ca.threshold_sign(&quorum, b"same message", b"ctx").unwrap();
    assert_ne!(s1, s2);
    let root_pk = ml_dsa_65::PublicKey::try_from_bytes(pki.root_ca.transcript.pk_bytes).unwrap();
    assert!(root_pk.verify(b"same message", &s1, b"ctx"));
    assert!(root_pk.verify(b"same message", &s2, b"ctx"));
    // Undersized, duplicated or foreign signer sets are rejected up-front.
    assert!(pki.root_ca.threshold_sign(&quorum[..10], b"m", b"").is_err());
    let mut dup = quorum.clone();
    dup[10] = 1;
    assert!(pki.root_ca.threshold_sign(&dup, b"m", b"").is_err());
    let mut foreign = quorum.clone();
    foreign[10] = 99;
    assert!(pki.root_ca.threshold_sign(&foreign, b"m", b"").is_err());
}
