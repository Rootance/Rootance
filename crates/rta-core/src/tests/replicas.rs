use super::*;

/// ICA signing survives an unreachable member of the preferred quorum: the round is retried
/// with a fresh bundle and a live replacement, refills skip the suspect, the on-chain X.509
/// syscall still issues its certificate, and too few live replicas end in a clean error.
#[test]
fn test_ica_threshold_signing_routes_around_unreachable_replicas() {
    use crate::chain_kernel::QueuedThresholdSyscall;

    let mut rng = ChaCha20Rng::seed_from_u64(0x11FE_0001);
    let (mut chain, attestor_sks) = boot_test_sovereign_chain();
    let ica_pk = ml_dsa_65::PublicKey::try_from_bytes(chain.ica_transcript.pk_bytes).unwrap();
    let preferred: Vec<NodeId> = (1..=9).collect();
    with_unreachable_replicas(&mut chain, &[3]);

    // 1. Direct signing, as used by ACME finalize and CRL re-signing.
    let (sig, _) = chain.p2p_threshold_sign(&preferred, b"tbs-1").unwrap();
    assert!(ica_pk.verify(b"tbs-1", &sig, b""));
    assert!(chain.p2p_cluster.suspected_replicas().contains(&3));

    // 2. A refill while replica 3 is suspected skips it and records the 12 holders.
    //    (If all 16 slots of the first refilled bundle happen to reject — ~3.05% probability —
    //    both refilled bundles are popped; run one more sign so at least 1 refilled bundle
    //    remains queued for deterministic inspection.)
    chain.public_bundle_queue.clear();
    chain.presig_holders.clear();
    let (sig, _) = chain.p2p_threshold_sign(&preferred, b"tbs-2").unwrap();
    assert!(ica_pk.verify(b"tbs-2", &sig, b""));
    if chain.presig_holders.is_empty() {
        let (sig2b, _) = chain.p2p_threshold_sign(&preferred, b"tbs-2b").unwrap();
        assert!(ica_pk.verify(b"tbs-2b", &sig2b, b""));
    }
    assert!(!chain.presig_holders.is_empty());
    assert!(chain.presig_holders.values().all(|h| h.len() == 12 && !h.contains(&3)));

    // 3. On-chain X.509: the committed quorum still names replica 3; execution signs without it.
    let proposer = AccountId::GATEWAY_PROPOSER;
    let (alice, alice_sk) = open_test_staker(&mut chain, &mut rng, "a1", 0);
    chain
        .faucet_credit_devnet(alice, None, 0, 500 * MICRO_QTN, 2_000)
        .unwrap();
    let (sub_pk, _) = keygen_ml_dsa_65(&mut rng);
    let sub_pk_b = sub_pk.into_bytes();
    let spki_h: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&sub_pk_b)).into();
    let at = chain.height;
    let atts: Vec<_> = (1..=9u32)
        .map(|id| {
            DAcmeReplicaAttestation::sign_bound(
                id,
                "live.dmsg.net".into(),
                true,
                true,
                spki_h,
                alice,
                at,
                at + 100,
                u64::from(id),
                &attestor_sks[&id],
            )
        })
        .collect();
    let req = sign_passkey_tx(
        alice,
        "a1",
        1,
        SystemPrimitivePayload::RequestThresholdX509Cert {
            org_claim_ref: None,
            validity_days_override: None,
            profile: crate::x509::CertProfile::EndEntityTlsServer,
            uri_sans: vec![],
            email_sans: vec![],
            common_name: "live.dmsg.net".into(),
            dns_sans: vec!["live.dmsg.net".into()],
            subject_pk: sub_pk_b.into(),
            dacme_attestations: atts,
            shortlived: false,
        },
        Some(&alice_sk),
        None,
    );
    chain.produce_and_finalize_block(proposer, vec![req]).unwrap();
    assert!(matches!(
        chain.pending_syscalls.last(),
        Some(QueuedThresholdSyscall::ThresholdX509Sign { signer_quorum, .. }) if signer_quorum.contains(&3)
    ));
    let blk = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
    assert!(blk
        .delivered_receipts
        .iter()
        .any(|r| matches!(r, ThresholdSyscallReceipt::X509CertificateIssued { .. })));

    // 4. With 5 of 13 replicas down no 9-replica quorum exists: a clean error, never a panic.
    with_unreachable_replicas(&mut chain, &[1, 2, 4, 5]);
    let err = chain.p2p_threshold_sign(&preferred, b"tbs-3").unwrap_err();
    assert!(
        err.contains("THRESHOLD_SIGN_EXHAUSTED") || err.contains("PRESIG_PROVISIONING_FAILED"),
        "{err}"
    );
}

/// `TS-07` regression: when a preferred quorum member poisons its online share, the zero-`z`
/// `ZkSignDisputeProofV4` dispute ceremony deterministically attributes the culprit,
/// permanently quarantines it on `NetworkedP2pCluster`, records the slashable report, drops
/// the tainted bundle, and automatically completes signing on a clean alternate `t`-subset.
#[test]
fn test_ts07_poisoned_replica_is_quarantined_and_threshold_signing_recovers() {
    let (mut chain, _) = boot_test_sovereign_chain();
    let ica_pk = ml_dsa_65::PublicKey::try_from_bytes(chain.ica_transcript.pk_bytes).unwrap();
    let preferred: Vec<NodeId> = (1..=9).collect();

    // Poison replica #4's slot-0 online response share by `+500_000` (outside carry envelope):
    chain
        .p2p_cluster
        .set_test_replica_share_poison(4, Some(500_000))
        .unwrap();

    let (sig1, _) = chain
        .p2p_threshold_sign(&preferred, b"ts07-auto-recover-1")
        .expect("must quarantine poisoned replica #4 and auto-recover on {1..=3, 5..=10}");
    assert!(ica_pk.verify(b"ts07-auto-recover-1", &sig1, b""));
    assert_eq!(chain.p2p_cluster.quarantined_replicas(), [4].into());
    let reports = chain.p2p_cluster.take_faulty_signing_shares();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].0, 4, "attributed culprit must be replica #4");

    // Subsequent signing calls automatically skip permanently quarantined replica #4 without
    // triggering another dispute round (`take_faulty_signing_shares()` remains empty):
    let (sig2, _) = chain
        .p2p_threshold_sign(&preferred, b"ts07-auto-recover-2")
        .expect("quarantined replica #4 must stay excluded on subsequent calls");
    assert!(ica_pk.verify(b"ts07-auto-recover-2", &sig2, b""));
    assert!(chain.p2p_cluster.take_faulty_signing_shares().is_empty());
}

/// vetKD derivation survives unreachable replicas on both paths: the gateway call and the
/// on-chain syscall retry under a fresh session id with live replacements.
#[test]
fn test_vetkd_derivation_routes_around_unreachable_replicas() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x11FE_0002);
    let (mut chain, _) = boot_test_sovereign_chain();
    let proposer = AccountId::GATEWAY_PROPOSER;
    let (alice, alice_sk) = open_test_staker(&mut chain, &mut rng, "a1", 0);
    chain
        .faucet_credit_devnet(alice, None, 0, 500 * MICRO_QTN, 2_000)
        .unwrap();
    let scope = compute_kernel_vetkd_scope("dmsg-vault");
    let identity = format!("{}:inbox/1", alice);
    let threshold = chain.vetkd_mpk.threshold;

    // 1. Gateway-style derivation: replica 2 belongs to the default quorum.
    with_unreachable_replicas(&mut chain, &[2]);
    let ct = pq_vetkd_encrypt(&chain.vetkd_mpk, &scope, &identity, b"vault secret", &mut rng);
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let session = crate::p2p_node::GATEWAY_VETKD_SESSION_NAMESPACE | 7;
    let agg = chain
        .p2p_cluster
        .derive_vetkd_with_live_quorum(session, &scope, &identity, threshold, &ct, &tpk)
        .unwrap();
    let opened = client_decrypt_with_vetkd_share(&chain.vetkd_mpk, &tsk, &ct, &agg).unwrap();
    assert_eq!(opened.as_slice(), b"vault secret");
    assert!(chain.p2p_cluster.suspected_replicas().contains(&2));

    // 2. On-chain syscall: replica 4 goes down as well, unknown to the fresh coordinator view.
    with_unreachable_replicas(&mut chain, &[4]);
    let ct = pq_vetkd_encrypt(&chain.vetkd_mpk, &scope, &identity, b"inbox key", &mut rng);
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let tx = sign_passkey_tx(
        alice,
        "a1",
        1,
        SystemPrimitivePayload::CallAppVaultDerive {
            identity_suffix: "inbox/1".into(),
            ciphertext: ct.clone(),
            tpk,
        },
        Some(&alice_sk),
        None,
    );
    chain.produce_and_finalize_block(proposer, vec![tx]).unwrap();
    let blk = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
    let Some(ThresholdSyscallReceipt::VetKdDerived { aggregated_share, .. }) =
        blk.delivered_receipts.first()
    else {
        panic!("expected a VetKdDerived receipt, got {:?}", blk.delivered_receipts);
    };
    let opened =
        client_decrypt_with_vetkd_share(&chain.vetkd_mpk, &tsk, &ct, aggregated_share).unwrap();
    assert_eq!(opened.as_slice(), b"inbox key");
    assert!(chain.p2p_cluster.suspected_replicas().is_superset(&[2, 4].into()));
}

/// ICA signing must:
/// 1. Provision a fresh bundle past stale partial-holder bundles (instead of burning the whole
///    queue against known-down replicas) when a previously offline replica recovers and `f = 4`
///    others go down; and
/// 2. Recover cleanly when a reachable replica returns `missing bundle_id` (simulating a
///    single-replica restart with an empty in-memory `nonce_vault`) without marking it down.
#[test]
fn test_ica_signing_provisions_past_stale_partial_bundles_and_handles_missing_bundle() {
    let (mut chain, _) = boot_test_sovereign_chain();
    let live_addrs = chain.p2p_cluster.node_addrs.clone();
    let ica_pk = ml_dsa_65::PublicKey::try_from_bytes(chain.ica_transcript.pk_bytes).unwrap();
    let preferred: Vec<NodeId> = (1..=9).collect();

    // 1. Replica 13 is down while 8 bundles are provisioned (`holders = {1..=12}`).
    with_unreachable_replicas(&mut chain, &[13]);
    chain.public_bundle_queue.clear();
    chain.presig_holders.clear();
    chain.ensure_presig_bundles(8, 8).unwrap();
    assert_eq!(chain.public_bundle_queue.len(), 8);
    assert!(chain.presig_holders.values().all(|h| h.len() == 12 && !h.contains(&13)));

    // Replica 13 recovers, while 1, 2, 3, 4 go down (9 live: 5..=13).
    let old = std::sync::Arc::clone(&chain.p2p_cluster);
    let mut rotated = live_addrs.clone();
    for dead in [1u32, 2, 3, 4] {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        rotated.insert(dead, closed);
    }
    let next_nonce = old.next_rpc_nonce.load(std::sync::atomic::Ordering::SeqCst);
    let mut fresh_cluster = crate::p2p_node::NetworkedP2pCluster::new(
        rotated,
        old.node_auth_pks.clone(),
        old.coordinator_sk_bytes,
    );
    fresh_cluster.retain_local_daemons_from(&old);
    fresh_cluster.next_rpc_nonce.store(next_nonce, std::sync::atomic::Ordering::SeqCst);
    chain.p2p_cluster = std::sync::Arc::new(fresh_cluster);

    // Even with 8 stale bundles (which used to exhaust all 8 retries!), signing succeeds by
    // provisioning a fresh bundle that reaches replica 13 without draining the stale queue.
    let (sig, _) = chain.p2p_threshold_sign(&preferred, b"past-stale").unwrap();
    assert!(ica_pk.verify(b"past-stale", &sig, b""));
    assert!(
        chain.public_bundle_queue.len() >= 6,
        "stale bundles must not all be burned (remaining: {})",
        chain.public_bundle_queue.len()
    );

    // 2. Restore all 13 replicas; simulate replica 2 losing its in-memory share for existing
    //    queued bundles (omit `presig_holders` so coordinator thinks replica 2 holds them).
    let cur_nonce = chain.p2p_cluster.next_rpc_nonce.load(std::sync::atomic::Ordering::SeqCst);
    let mut restored = crate::p2p_node::NetworkedP2pCluster::new(
        live_addrs,
        old.node_auth_pks.clone(),
        old.coordinator_sk_bytes,
    );
    restored.retain_local_daemons_from(&old);
    restored.next_rpc_nonce.store(cur_nonce, std::sync::atomic::Ordering::SeqCst);
    chain.p2p_cluster = std::sync::Arc::new(restored);
    chain.public_bundle_queue.clear();
    chain.presig_holders.clear();
    let bid_a = chain.next_bundle_id;
    chain.next_bundle_id += 2;
    let subset_no_2: Vec<NodeId> = (1..=13).filter(|&id| id != 2).collect();
    for bid in [bid_a, bid_a + 1] {
        let (pub_b, holders, _) = chain
            .p2p_cluster
            .provision_dealerless_presig_bundle(bid, &subset_no_2, &[], 9)
            .unwrap();
        assert_eq!(holders.len(), 12);
        assert!(!holders.contains(&2));
        chain.public_bundle_queue.push_back(pub_b);
    }
    // `presig_holders` intentionally empty -> replica 2 returns `missing bundle_id`.
    let (sig, _) = chain.p2p_threshold_sign(&preferred, b"after-restart").unwrap();
    assert!(ica_pk.verify(b"after-restart", &sig, b""));
    assert!(
        !chain.p2p_cluster.suspected_replicas().contains(&2),
        "a reachable replica missing an old bundle must stay reachable for new bundles"
    );
}

/// On-chain `allocate_call_id` stops strictly below `VETKD_BASE_SESSION_LIMIT` (`2^56`) so
/// syscall IDs can never overlap `VETKD_RETRY_SHIFT` (`56..=62`), and
/// `derive_vetkd_with_live_quorum` fast-fails once fewer than `threshold` replicas remain.
#[test]
fn test_vetkd_session_and_call_id_reject_retry_bit_overlap() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x5E55_0001);
    let (mut chain, _) = boot_test_sovereign_chain();
    let proposer = AccountId::GATEWAY_PROPOSER;
    let (alice, alice_sk) = open_test_staker(&mut chain, &mut rng, "a1", 0);
    chain.faucet_credit_devnet(alice, None, 0, 500 * MICRO_QTN, 2_000).unwrap();

    let scope = compute_kernel_vetkd_scope("dmsg-vault");
    let identity = format!("{}:inbox/1", alice);
    let ct = pq_vetkd_encrypt(&chain.vetkd_mpk, &scope, &identity, b"secret", &mut rng);
    let (tpk, _) = generate_transport_keypair(&mut rng);

    // Retry-bit overlap rejected directly on `derive_vetkd_with_live_quorum`.
    for bad in [
        crate::p2p_node::VETKD_BASE_SESSION_LIMIT,
        crate::p2p_node::GATEWAY_VETKD_SESSION_NAMESPACE | crate::p2p_node::VETKD_BASE_SESSION_LIMIT,
    ] {
        let err = chain
            .p2p_cluster
            .derive_vetkd_with_live_quorum(bad, &scope, &identity, chain.vetkd_mpk.threshold, &ct, &tpk)
            .unwrap_err();
        assert!(err.contains("overlaps the retry bits"), "{err}");
    }

    // With 5 of 13 replicas down in the initial quorum `1..=9`, `derive_vetkd_with_live_quorum`
    // fast-fails after 1 attempt rather than burning all 5 retry slots on known-dead nodes.
    with_unreachable_replicas(&mut chain, &[1, 2, 3, 4, 5]);
    let err = chain
        .p2p_cluster
        .derive_vetkd_with_live_quorum(42, &scope, &identity, chain.vetkd_mpk.threshold, &ct, &tpk)
        .unwrap_err();
    assert!(err.contains("VETKD_QUORUM_UNREACHABLE") && err.contains("after 1 attempts"), "{err}");

    // On-chain `CallAppVaultDerive` fails pre-finality at `next_call_id == 2^56`.
    let mut snap = chain.export_ledger_snapshot();
    snap.next_call_id = crate::p2p_node::VETKD_BASE_SESSION_LIMIT;
    chain.restore_ledger_snapshot(snap).unwrap();
    let tx = sign_passkey_tx(
        alice,
        "a1",
        1,
        SystemPrimitivePayload::CallAppVaultDerive {
            identity_suffix: "inbox/1".into(),
            ciphertext: ct,
            tpk,
        },
        Some(&alice_sk),
        None,
    );
    let err = chain.produce_and_finalize_block(proposer, vec![tx]).unwrap_err();
    assert!(err.contains("CALL_ID_SPACE_EXHAUSTED"), "{err}");
}

/// Replica `nonce_vault` stays bounded by `MAX_REPLICA_NONCE_VAULT` (256), evicting the oldest
/// unconsumed bundle IDs and marking them consumed so they cannot be re-provisioned.
#[test]
fn test_replica_nonce_vault_evicts_oldest_when_full() {
    use crate::p2p_node::{
        spawn_test_legacy_vault_replica_tcp_daemon, NetworkedP2pCluster,
        MAX_REPLICA_NONCE_VAULT,
    };
    let mut rng = ChaCha20Rng::seed_from_u64(0xBA01_7001);
    let (tr, mut reps) = run_distributed_keygen("vault-cap", 2, 3, &mut rng);
    let (coord_pk, coord_sk) = keygen_ml_dsa_65(&mut rng);
    let (addr, auth_pk) = spawn_test_legacy_vault_replica_tcp_daemon(
        tr.clone(),
        reps.remove(&1).unwrap(),
        coord_pk.into_bytes(),
    );
    let mut addrs = BTreeMap::new();
    let mut pks = BTreeMap::new();
    addrs.insert(1, addr);
    pks.insert(1, auth_pk);
    let cluster = NetworkedP2pCluster::new(addrs, pks, coord_sk.into_bytes());

    let (_, base_shares) = PqPreSignatureStash::generate_bundle_with_id(
        1,
        &tr,
        1,
        NonceSamplingMode::UniformFipsBaseline,
        &mut rng,
    );
    let template = base_shares[&1].clone();
    let total = (MAX_REPLICA_NONCE_VAULT + 3) as u64;
    for bid in 1..=total {
        let mut sh = template.clone();
        sh.bundle_id = bid;
        cluster.provision_nonce_share(1, &sh).unwrap();
    }
    let health = cluster.query_cluster_health();
    assert_eq!(health[0].available_bundles, MAX_REPLICA_NONCE_VAULT);
    assert_eq!(health[0].consumed_bundles, 3);
    // Evicted bundle #1 cannot be re-provisioned or overwritten.
    let mut old = template;
    old.bundle_id = 1;
    let err = cluster.provision_nonce_share(1, &old).unwrap_err();
    assert!(err.contains("consumed bundle_id"), "{err}");
}
