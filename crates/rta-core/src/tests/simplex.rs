use super::*;

#[test]
fn test_rfc002_patricia_smt_and_v8_state_delta_roundtrip() {
    use crate::mtc_plants::{
        cert_smt_key, CertLifecycleStatus, CertRegistryLedger, CtCertRecord,
    };
    use serde_bytes::{ByteArray, ByteBuf};

    // 1. O(1)-counter CertRegistryLedger maintains exact active/revoked counts across lifecycle transitions.
    let mut tree = CertRegistryLedger::new();
    assert_eq!(tree.active_count(), 0);
    assert_eq!(tree.revoked_count(), 0);
    let ski = [0x42u8; 20];
    let mut keys = Vec::new();
    for i in 0..16u8 {
        let serial = [i + 1; 16];
        let key = cert_smt_key(&ski, &serial);
        let rec = CtCertRecord {
            serial_bytes: ByteBuf::from(serial.to_vec()),
            subject_dn: format!("CN=node-{i}.qtn.test"),
            spki_sha256: ByteArray::new([i; 32]),
            logged_at_height: 1,
            updated_at_height: 1,
            expires_at_height: 10_000,
            status: CertLifecycleStatus::Active,
            expires_at_unix_secs: 0,
        };
        tree.upsert_record(key, rec, 1);
        keys.push(key);
    }
    assert_eq!(tree.active_count(), 16);
    assert_eq!(tree.revoked_count(), 0);
    tree.revoke_certificate_at(&keys[3], 1, "261210000000Z", 2).unwrap();
    assert_eq!(tree.active_count(), 15);
    assert_eq!(tree.revoked_count(), 1);

    // 2. Full StateDelta + incremental StateDelta reconstruct identical chain state via
    //    restore_from_state_entries (zero ChainLedgerSnapshot dependency).
    let mut rng = ChaCha20Rng::seed_from_u64(20_261_209);
    let (mut chain, _) = boot_headless_test_chain();
    let proposer = AccountId::GATEWAY_PROPOSER;
    let (alice, alice_sk) = open_test_staker(&mut chain, &mut rng, "alice-v8", 100 * MICRO_QTN);
    chain
        .apply_system_ops_atomic(vec![crate::system_ops::SystemOp::FaucetCredit {
            account: alice,
            opening: None,
            add_bond_uqtn: 0,
            add_liquid_uqtn: 500 * MICRO_QTN,
            add_gas: 0,
        }])
        .unwrap();
    let quote = chain.gas_rate.quote_burn_uqtn(50).unwrap();
    let tx = sign_passkey_tx(
        alice,
        "alice-v8",
        1,
        SystemPrimitivePayload::BurnQtnForGas {
            recipient: alice,
            gas_amount: 50,
            max_burn_uqtn: quote,
        },
        Some(&alice_sk),
        None,
    );
    let before =
        crate::stable_codec::to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
    let credit = |amount| crate::system_ops::SystemOp::FaucetCredit {
        account: alice,
        opening: None,
        add_bond_uqtn: 0,
        add_liquid_uqtn: amount,
        add_gas: 0,
    };
    assert!(chain
        .prepare_simplex_block(
            proposer,
            chain.height + 1,
            1_700_000_000_000,
            1,
            [7; 32],
            vec![credit(1), credit(u64::MAX)],
            vec![]
        )
        .is_err());
    assert_eq!(
        before,
        crate::stable_codec::to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap()
    );
    let mut invalid = tx.clone();
    invalid.nonce = 999;
    assert!(chain
        .prepare_simplex_block(
            proposer,
            chain.height + 1,
            1_700_000_000_000,
            1,
            [7; 32],
            vec![credit(1)],
            vec![invalid]
        )
        .is_err());
    assert_eq!(
        before,
        crate::stable_codec::to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap()
    );
    let prepared = chain
        .prepare_simplex_block(
            proposer,
            chain.height + 1,
            1_700_000_000_000,
            1,
            [7u8; 32],
            Vec::new(),
            vec![tx],
        )
        .unwrap();
    assert!(prepared.state_delta().accounts.contains_key(&alice));
    let (blk, _delta) = chain
        .finalize_prepared_simplex_block(prepared, None)
        .unwrap();

    let anchor = chain.export_genesis_static_anchor();
    let kv_map = chain.build_standalone_v8_kv_map().unwrap();
    let (mut restored, _) = boot_headless_test_chain_seeded(0x97A0_1102_u64 ^ 0xDEAD);
    // A different genesis ICA transcript must be rejected on cold-boot restore!
    let mismatch_err = restored
        .restore_from_state_entries(&anchor, blk.header_hash(), kv_map.clone())
        .unwrap_err();
    assert!(
        mismatch_err.contains("ICA transcript public key mismatch"),
        "unexpected mismatch error: {mismatch_err}"
    );
    restored.ica_transcript = chain.ica_transcript.clone();
    assert!(restored
        .restore_from_state_entries(&anchor, blk.header_hash(), kv_map.clone())
        .unwrap_err()
        .contains("threshold accounting"));
    restored.vetkd_mpk = chain.vetkd_mpk.clone();
    let mut changed = anchor.clone();
    changed.vetkd_mpk.rho_a[0] ^= 1;
    assert!(restored
        .restore_from_state_entries(&changed, blk.header_hash(), kv_map.clone())
        .is_err());
    assert_eq!(restored.vetkd_mpk, chain.vetkd_mpk);
    restored
        .restore_from_state_entries(&anchor, blk.header_hash(), kv_map)
        .unwrap();
    assert_eq!(restored.height, chain.height);
    assert_eq!(restored.v8_state_root(), chain.v8_state_root());
    assert_eq!(restored.accounts[&alice], chain.accounts[&alice]);
}

#[test]
fn simplex_track_b_checks_uri_authority_and_preserves_account_case() {
    check_track_b_order(true, "rta", "pki.rootance.org");
}

#[test]
fn simplex_replays_legacy_account_uri_and_issuer_urls() {
    check_track_b_order(false, "qtn", "pki.quantumtrust.network");
}

fn check_track_b_order(rootance: bool, scheme: &str, host: &str) {
    use crate::stable_codec::{from_compact_slice, to_canonical_compact_vec};
    use crate::x509::CertProfile::*;
    let mut rng = ChaCha20Rng::seed_from_u64(108);
    let (mut chain, _) = boot_headless_test_chain();
    assert!(chain.threshold_accounting.rootance_issuer_urls);
    chain.threshold_accounting.rootance_issuer_urls = rootance;
    let (alice, sk) = open_test_staker(&mut chain, &mut rng, "agent", 0);
    chain.faucet_credit_devnet(alice, None, 0, 0, 500).unwrap();
    let (pk, _) = keygen_ml_dsa_65(&mut rng);
    let pk = pk.into_bytes();
    let uri = format!("{scheme}://{alice}/Agent/Case");
    let make = |profile, uri: String, mail: Vec<String>| {
        sign_passkey_tx(
            alice,
            "agent",
            1,
            SystemPrimitivePayload::RequestThresholdX509Cert {
                org_claim_ref: None,
                validity_days_override: None,
                profile,
                uri_sans: vec![uri],
                email_sans: mail,
                common_name: String::new(),
                dns_sans: vec![],
                subject_pk: pk.into(),
                dacme_attestations: vec![],
                shortlived: false,
            },
            Some(&sk),
            None,
        )
    };
    let h = chain.height + 1;
    let ts = chain.last_block_timestamp_ms.max(1_780_000_000_000) + 2000;
    let parent = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
    let mut run = |tx| {
        chain.execute_simplex_block(
            AccountId::GATEWAY_PROPOSER,
            h,
            ts,
            1,
            [13; 32],
            vec![],
            vec![tx],
        )
    };
    assert!(run(make(EndEntityTlsServer, uri.clone(), vec![])).is_err());
    assert!(run(make(
        EndEntityTlsClient,
        format!("{scheme}://{}/Agent", AccountId::from([9; 16])),
        vec![]
    ))
    .is_err());
    assert!(run(make(
        EndEntityTlsClient,
        "spiffe://example.org/Agent".into(),
        vec![]
    ))
    .is_err());
    assert!(run(make(
        EndEntityTlsClient,
        uri.clone(),
        vec!["Test@example.org".into()]
    ))
    .is_err());
    let block = run(make(EndEntityTlsClient, uri.clone(), vec![])).unwrap();
    let e = chain.pending_syscalls[0].execution().unwrap();
    let spec = e.spec.as_ref().unwrap();
    assert_eq!(spec.uri_sans, [uri.clone()]);
    assert_eq!(spec.cdp, format!("https://{host}/crl.pem"));
    assert_eq!(spec.aia, format!("https://{host}/ica.pem"));
    assert_eq!(spec.profile, EndEntityTlsClient);
    assert!(!chain.identity_registry.contains_key(&uri));
    let der = crate::orders::build_canonical_order_tbs_v2(&e.context, spec).unwrap();
    assert!(der.windows(uri.len()).any(|w| w == uri.as_bytes()));
    let mut wrong_policy = chain.threshold_accounting.clone();
    wrong_policy.rootance_issuer_urls = !rootance;
    assert!(chain.pending_syscalls[0]
        .validate_pending(
            &chain.chain_id,
            &wrong_policy,
            &chain.ica_transcript.pk_bytes
        )
        .is_err());
    let mut replica = boot_headless_replica_from(&chain);
    replica
        .restore_ledger_snapshot(from_compact_slice(&parent).unwrap())
        .unwrap();
    replica.replay_simplex_block(&block).unwrap();
    assert_eq!(replica.v8_state_root(), chain.v8_state_root());
    assert_eq!(replica.pending_syscalls, chain.pending_syscalls);
    let mut registry = chain.identity_registry.clone();
    crate::chain_kernel::bind_identity(&mut registry, &uri, alice, [23; 32], h);
    assert!(!spec.identities_valid(alice, &registry));
}

#[test]
fn multi_master_overdue_legacy_order_releases_capacity_in_activation_block() {
    use crate::pq_vetkd::VetKdIdentityScope;
    use crate::state_delta::{
        beacon_round_state_key, vetkd_budget_state_key, BeaconNamespaceEntry,
    };
    use crate::threshold::{VetKdPolicy, MASTER_LIMIT, TTL};

    let (mut chain, _) = boot_headless_test_chain();
    let mut rng = ChaCha20Rng::seed_from_u64(1245);
    let (alice, sk) = open_test_staker(&mut chain, &mut rng, "a", 0);
    let proposer = AccountId::GATEWAY_PROPOSER;
    let h = chain.next_block_height().unwrap();
    let ts = chain.last_block_timestamp_ms.max(1_780_000_000_000) + 2000;
    chain.clock = crate::clock::ChainClock::WallClock {
        genesis_unix_ms: ts - h * 2000,
    };
    chain.beacon_window_slots = 1;
    chain.beacon_window_blocks = 1;
    chain.threshold_accounting.master.used = MASTER_LIMIT - 1;
    chain.threshold_accounting.vetkd_policy = Some(VetKdPolicy::at_height(h + 1).unwrap());
    let key = chain.threshold_accounting.master.master_key_id;
    let state_key = vetkd_budget_state_key(&key);
    let (tpk, _) = crate::pq_vetkd::generate_transport_keypair(&mut rng);
    let legacy = crate::chain_kernel::sign_passkey_tx_for_chain(
        &chain.chain_id,
        alice,
        "a",
        1,
        SystemPrimitivePayload::DeriveVetKdIdentityKey {
            app_read_deps: vec![],
            scope: VetKdIdentityScope::AccountPrivate { owner: alice },
            sub_identity: "inbox".into(),
            tpk,
            dacme_attestations: vec![],
        },
        Some(&sk),
        None,
    );
    chain
        .execute_simplex_block(proposer, h, ts, 1, [1; 32], vec![], vec![legacy])
        .unwrap();
    chain
        .execute_simplex_block(proposer, h + 1, ts + 2000, 2, [2; 32], vec![], vec![])
        .unwrap();
    assert_eq!(chain.accounts[&alice].total_gas(), 0);
    assert!(!chain.threshold_accounting.vetkd_active());
    assert!(!chain
        .build_standalone_v8_kv_map()
        .unwrap()
        .contains_key(&state_key));

    let first_overdue = TTL + 1;
    let expired = chain
        .execute_simplex_block(
            proposer,
            h + first_overdue,
            ts + 2000 * first_overdue,
            3,
            [3; 32],
            vec![],
            vec![],
        )
        .unwrap();
    assert_eq!(expired.gas_refunded, 50);
    assert_eq!(chain.accounts[&alice].received_gas, 50);
    let b = chain.threshold_accounting.vetkd_budget().unwrap().unwrap();
    assert_eq!((b.pending, b.maintenance, b.used), (0, 1, MASTER_LIMIT - 1));
    assert!(chain
        .build_standalone_v8_kv_map()
        .unwrap()
        .contains_key(&state_key));
    let BeaconNamespaceEntry::StrongBeacon { strong_beacon } =
        &chain.beacon_entries[&beacon_round_state_key(1)]
    else {
        panic!("missing weak round");
    };
    assert!(strong_beacon.weak);
    assert_eq!(strong_beacon.master_key_id, Some(key));
}

#[test]
fn multi_master_simplex_activation_filter_restart_expiry_and_pruned_replay() {
    use crate::pq_vetkd::{lifecycle::MAINTENANCE, TransportKeyRef, VetKdIdentityScope};
    use crate::state_delta::{
        decode_state_db_entry, vetkd_budget_state_key, DecodedStateEntry,
    };
    use crate::threshold::{VetKdPolicy, MASTER_LIMIT};
    let (mut chain, _) = boot_headless_test_chain();
    let mut rng = ChaCha20Rng::seed_from_u64(1244);
    let (alice, a_sk) = open_test_staker(&mut chain, &mut rng, "a", 0);
    let (bob, b_sk) = open_test_staker(&mut chain, &mut rng, "b", 0);
    let proposer = AccountId::GATEWAY_PROPOSER;
    let h = chain.next_block_height().unwrap();
    let ts = chain.last_block_timestamp_ms.max(1_780_000_000_000) + 2000;
    chain.clock = crate::clock::ChainClock::WallClock {
        genesis_unix_ms: ts - h * 2000,
    };
    chain.beacon_window_blocks = 1;
    chain.beacon_window_slots = 1;
    chain.threshold_accounting.master.used = MASTER_LIMIT - MAINTENANCE - 5;
    chain.threshold_accounting.vetkd_policy = Some(VetKdPolicy::at_height(h).unwrap());
    let key = chain.threshold_accounting.master.master_key_id;
    let state_key = vetkd_budget_state_key(&key);
    let before = chain.export_ledger_snapshot();
    let before_root = chain.v8_state_root();
    assert!(!chain
        .build_standalone_v8_kv_map()
        .unwrap()
        .contains_key(&state_key));
    let request = |sender, cred, sk: &ml_dsa_65::PrivateKey, t, master_key_id| {
        crate::chain_kernel::sign_passkey_tx_for_chain(
            &chain.chain_id,
            sender,
            cred,
            1,
            SystemPrimitivePayload::DeriveVetKdByKey {
                app_read_deps: vec![],
                master_key_id,
                scope: VetKdIdentityScope::TimeLockUnixSec {
                    unlock_unix_secs: t,
                },
                sub_identity: String::new(),
                transport: TransportKeyRef::PublicDeterministic,
            },
            Some(sk),
            None,
        )
    };
    let a = request(alice, "a", &a_sk, 600, key);
    let b = request(bob, "b", &b_sk, 1200, key);
    let bad = request(bob, "b", &b_sk, 1200, [99; 32].into());
    let locked = request(bob, "b", &b_sk, ts / 1000 + 1, key);
    let (canonical, _) = a.split_witness();
    assert_eq!(canonical.tx_id(), a.signing_digest());
    let compact = cbor2::to_canonical_vec(&canonical).unwrap();
    eprintln!(
        "public_tpk,canonical={},signed={}",
        compact.len(),
        cbor2::to_canonical_vec(&a).unwrap().len()
    );
    assert!(compact.len() < 200);
    let outcome = chain
        .prepare_simplex_block_filtered_with_randao(
            proposer,
            h,
            ts,
            1,
            [6; 32],
            None,
            vec![],
            vec![],
            vec![],
            vec![bad, locked, a.clone(), b],
            true,
        )
        .unwrap();
    assert_eq!(outcome.accepted_txs.len(), 1, "{:?}", outcome.rejected_txs);
    assert_eq!(outcome.accepted_txs[0].signing_digest(), a.signing_digest());
    // `a`'s in-block hold may still release its unused attempts, so the proposer defers `b`
    // as transient (kept in the mempool) instead of evicting it as permanently out of capacity.
    for (r, reason) in outcome.rejected_txs.iter().zip([
        "UNKNOWN_MASTER",
        "TIMELOCK_LOCKED",
        "VETKD_MASTER_CAPACITY_BUSY",
    ]) {
        assert!(r.4.contains(reason), "{r:?}");
    }
    assert_eq!(outcome.rejected_txs.len(), 3);
    assert_eq!(chain.v8_state_root(), before_root);
    assert!(!chain.threshold_accounting.vetkd_active());
    let (filtered, _) = outcome
        .prepared
        .seal_standalone(&chain.chain_id, None)
        .unwrap();
    let blk = chain
        .execute_simplex_block(proposer, h, ts, 1, [6; 32], vec![], vec![a])
        .unwrap();
    assert_eq!(filtered.block_state_root, blk.block_state_root);
    assert_eq!(chain.accounts[&alice].total_gas(), 0);
    assert_eq!(chain.accounts[&bob].total_gas(), 50);
    assert_eq!(chain.pending_syscalls.len(), 1);
    assert_eq!(chain.latest_strong_beacon_round, 1);
    assert_eq!(chain.export_ledger_snapshot().next_call_id, 2);
    let entries = chain.build_standalone_v8_kv_map().unwrap();
    let DecodedStateEntry::VetKdBudget(budget) =
        decode_state_db_entry(&state_key, &entries[&state_key]).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        (budget.pending, budget.free().unwrap(), budget.used),
        (5, 0, MASTER_LIMIT - MAINTENANCE - 5)
    );
    let anchor = chain.export_genesis_static_anchor();
    let crate::state_delta::BeaconNamespaceEntry::StrongBeacon { strong_beacon } =
        &chain.beacon_entries[&crate::state_delta::beacon_round_state_key(1)]
    else {
        panic!("missing empty beacon round")
    };
    assert!(strong_beacon.weak);
    assert_eq!(strong_beacon.master_key_id, Some(key));
    let header = blk.to_standalone_simplex_header(
        chain.latest_strong_beacon,
        chain.latest_strong_beacon_round,
        Some(strong_beacon.clone()),
    );
    let canonical = crate::block::StoredCanonicalBlock::from_finalized(header, &blk, "vetkd");
    chain.restore_ledger_snapshot(before).unwrap();
    let (replayed, _) = chain.replay_canonical_block(&canonical, None).unwrap();
    assert_eq!(replayed.block_state_root, blk.block_state_root);
    let hash = chain.last_block_header_hash;
    let mut missing = entries.clone();
    missing.remove(&state_key);
    assert!(chain
        .restore_from_state_entries(&anchor, hash, missing)
        .is_err());
    chain
        .restore_from_state_entries(&anchor, hash, entries)
        .unwrap();
    let expired = chain
        .execute_simplex_block(proposer, h + 151, ts + 302000, 2, [7; 32], vec![], vec![])
        .unwrap();
    assert_eq!(expired.gas_refunded, 45);
    assert_eq!(chain.accounts[&alice].received_gas, 45);
    let b = chain.threshold_accounting.vetkd_budget().unwrap().unwrap();
    assert_eq!((b.pending, b.used, b.free().unwrap()), (0, budget.used, 5));
    assert!(chain.pending_syscalls.is_empty());
}

#[test]
fn simplex_threshold_authorization_is_persistent_and_expires_once_without_l2() {
    use crate::chain_kernel::QueuedThresholdSyscall;
    use crate::stable_codec::{from_compact_slice, to_canonical_compact_vec};
    use crate::state_delta::{decode_state_db_entry, syscall_state_key, DecodedStateEntry};
    let mut rng = ChaCha20Rng::seed_from_u64(105);
    let (mut chain, attestors) = boot_headless_test_chain();
    let proposer = AccountId::GATEWAY_PROPOSER;
    let (alice, sk) = open_test_staker(&mut chain, &mut rng, "pending", 0);
    chain.faucet_credit_devnet(alice, None, 0, 0, 500).unwrap();
    let (payer, payer_sk) = open_test_staker(&mut chain, &mut rng, "payer", 0);
    chain.faucet_credit_devnet(payer, None, 0, 0, 200).unwrap();
    let (pk, _) = keygen_ml_dsa_65(&mut rng);
    let subject_pk = pk.into_bytes();
    let spki = Sha256::digest(encode_spki_ml_dsa_65(&subject_pk)).into();
    let start = chain.height;
    let atts = (1..=9)
        .map(|i| {
            DAcmeReplicaAttestation::sign_bound(
                i,
                "leaf.example".into(),
                true,
                true,
                spki,
                alice,
                start,
                start + 100,
                i as u64,
                &attestors[&i],
            )
        })
        .collect();
    let tx = sign_passkey_tx(
        alice,
        "pending",
        1,
        SystemPrimitivePayload::RequestThresholdX509Cert {
            org_claim_ref: None,
            validity_days_override: None,
            profile: crate::x509::CertProfile::EndEntityTlsServer,
            uri_sans: vec![],
            email_sans: vec![],
            common_name: "leaf.example".into(),
            dns_sans: vec!["LEAF.EXAMPLE".into()],
            subject_pk: subject_pk.into(),
            dacme_attestations: atts,
            shortlived: false,
        },
        Some(&sk),
        None,
    );
    let ts = chain.last_block_timestamp_ms.max(1_780_000_000_000) + 2_000;
    chain.clock = crate::clock::ChainClock::WallClock {
        genesis_unix_ms: ts - (start + 1) * 2000,
    };
    let order = |max_gas| {
        let fee = sign_passkey_tx(
            payer,
            "payer",
            1,
            SystemPrimitivePayload::AuthorizeThresholdFee {
                order_digest: tx.signing_digest().into(),
                max_gas,
                valid_until: start + 2,
            },
            Some(&payer_sk),
            None,
        );
        crate::system_ops::SystemOp::EnqueueGatewayOrder {
            order: crate::threshold::GatewayOrder {
                request: tx.clone(),
                fee: Some(fee),
            },
        }
    };
    let before_bad = chain.v8_state_root();
    assert!(chain
        .execute_simplex_block(
            proposer,
            start + 1,
            ts,
            1,
            [13; 32],
            vec![order(119)],
            vec![]
        )
        .is_err());
    assert_eq!(chain.v8_state_root(), before_bad);
    let user_balance = chain.accounts[&alice].total_gas();
    let payer_balance = chain.accounts[&payer].total_gas();
    let block = chain
        .execute_simplex_block(
            proposer,
            start + 1,
            ts,
            1,
            [13; 32],
            vec![order(120)],
            vec![],
        )
        .unwrap();
    assert_eq!(chain.accounts[&alice].total_gas(), user_balance);
    assert_eq!(chain.accounts[&payer].total_gas(), payer_balance - 120);
    assert!(block.delivered_receipts.is_empty());
    let call = &chain.pending_syscalls[0];
    let id = call.call_id();
    let e = call.execution().unwrap();
    let spec = e.spec.as_ref().unwrap();
    let key = cert_smt_key(&chain.ica_ski, &spec.registration.serial_bytes);
    assert_eq!(
        chain.cert_registry.records[&key].status,
        CertLifecycleStatus::PendingIssuance { call_id: id }
    );
    let tbs = crate::orders::build_canonical_order_tbs_v2(&e.context, spec).unwrap();
    assert!(
        matches!(call,QueuedThresholdSyscall::ThresholdX509Sign{tbs_der,..} if tbs_der.as_slice()==tbs)
    );
    let mut bad = spec.clone();
    bad.entropy[0] ^= 1;
    assert!(crate::orders::build_canonical_order_tbs_v2(&e.context, &bad).is_err());
    let entries = chain.build_standalone_v8_kv_map().unwrap();
    let k = syscall_state_key(id);
    assert!(
        matches!(decode_state_db_entry(&k,&entries[&k]).unwrap(),DecodedStateEntry::PendingSyscall(c) if c==*call)
    );
    let before = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
    let b2 = chain
        .execute_simplex_block(proposer, start + 2, ts + 2000, 2, [14; 32], vec![], vec![])
        .unwrap();
    assert!(b2.delivered_receipts.is_empty());
    assert_eq!(chain.pending_syscalls.len(), 1);
    let b3 = chain
        .execute_simplex_block(
            proposer,
            start + 152,
            ts + 302000,
            3,
            [15; 32],
            vec![],
            vec![],
        )
        .unwrap();
    assert_eq!(b3.gas_refunded, GAS_COST_THRESHOLD_X509);
    assert_eq!(chain.accounts[&payer].total_gas(), payer_balance);
    assert!(chain.accounts[&payer].received_gas >= GAS_COST_THRESHOLD_X509);
    assert_eq!(chain.accounts[&alice].total_gas(), user_balance);
    assert_eq!(
        chain.cert_registry.records[&key].status,
        CertLifecycleStatus::CanceledIssuance {
            call_id: id,
            reason_code: 5
        }
    );
    assert!(!chain.cert_registry.revocation_dates.contains_key(&key));
    assert!(
        !crate::orders::CrlOrder::entries(&chain.cert_registry, &chain.ica_ski)
            .unwrap()
            .iter()
            .any(|r| r.serial_be == chain.cert_registry.records[&key].serial_bytes.as_slice())
    );
    assert!(
        matches!(&b3.delivered_receipts[..],[ThresholdSyscallReceipt::Expired{debited_account,..}] if *debited_account==payer)
    );
    assert!(chain.pending_syscalls.is_empty());
    let root = chain.v8_state_root();
    chain
        .restore_ledger_snapshot(from_compact_slice(&before).unwrap())
        .unwrap();
    chain.replay_simplex_block(&b2).unwrap();
    chain.replay_simplex_block(&b3).unwrap();
    assert_eq!(root, chain.v8_state_root());
    let next = chain
        .execute_simplex_block(
            proposer,
            start + 153,
            ts + 304000,
            4,
            [16; 32],
            vec![],
            vec![],
        )
        .unwrap();
    assert_eq!(next.gas_refunded, 0);
    assert_reward_pools_solvent(&chain);
}
