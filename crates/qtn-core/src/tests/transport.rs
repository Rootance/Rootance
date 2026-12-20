use super::*;

#[test]
fn test_p2p_cose_rpc_auth_anti_overwrite_and_nonce_tombstone() {
    use crate::p2p_node::{NetworkedP2pCluster, PrivateOnlineSignClusterOutcome};

    let mut rng = ChaCha20Rng::seed_from_u64(515151);
    let (transcript, mut replicas) =
        run_distributed_keygen("p2p-tombstone-test", 3, 5, &mut rng);
    let (legacy_pub_b, mut legacy_nonces) = PqPreSignatureStash::generate_bundle_with_id(
        99,
        &transcript,
        2,
        NonceSamplingMode::MpcUniformDealerSum { num_dealers: 3 },
        &mut rng,
    );

    let (coord_pk, coord_sk) = keygen_ml_dsa_65(&mut rng);
    let coord_pk_bytes = coord_pk.into_bytes();
    let coord_sk_bytes = coord_sk.into_bytes();
    let (_, rogue_sk) = keygen_ml_dsa_65(&mut rng);
    let rogue_sk_bytes = rogue_sk.into_bytes();

    let mut addrs = BTreeMap::new();
    let mut pks = BTreeMap::new();
    for id in 1..=5u32 {
        let rep = replicas.remove(&id).unwrap();
        let (addr, apk) =
            spawn_replica_tcp_daemon(transcript.clone(), rep, None, coord_pk_bytes, None);
        addrs.insert(id, addr);
        pks.insert(id, apk);
    }
    let addr1 = addrs[&1];

    // 1. Unauthenticated / rogue-signed COSE_Sign1 RPC MUST be rejected!
    let rogue_env = AuthenticatedP2pRpcEnvelope::sign(
        &rogue_sk_bytes,
        1,
        &P2pRpcRequest::GetHealth,
    )
    .unwrap();
    match call_p2p_rpc_raw(addr1, &rogue_env).unwrap() {
        P2pRpcResponse::Error(msg) => assert!(msg.contains("RPC_AUTH_REJECTED")),
        _ => panic!("Replica accepted rogue-signed COSE_Sign1 RPC!"),
    }

    // 2. Valid GetHealth succeeds; replayed rpc_nonce MUST be rejected!
    assert!(matches!(
        call_p2p_rpc(addr1, &coord_sk_bytes, 1, &P2pRpcRequest::GetHealth).unwrap(),
        P2pRpcResponse::Health(_)
    ));
    match call_p2p_rpc(addr1, &coord_sk_bytes, 1, &P2pRpcRequest::GetHealth).unwrap() {
        P2pRpcResponse::Error(msg) => assert!(msg.contains("replayed rpc_nonce")),
        _ => panic!("Replica accepted replayed rpc_nonce!"),
    }

    // 3. Coordinator-dealt `ProvisionNonceShare` (T01) and pre-rejection `SignThresholdTbs` /
    //    `SignThresholdSingleSlot` (T02) MUST be disabled and fail closed on default daemons!
    let n1 = WireNonceShare::from(&legacy_nonces.remove(&1).unwrap());
    match call_p2p_rpc(
        addr1,
        &coord_sk_bytes,
        2,
        &P2pRpcRequest::ProvisionNonceShare(n1),
    )
    .unwrap()
    {
        P2pRpcResponse::Error(msg) => assert!(
            msg.contains("SECURITY_ABORT") && msg.contains("T01"),
            "unexpected error: {msg}"
        ),
        _ => panic!("Replica accepted coordinator-dealt ProvisionNonceShare!"),
    }
    let legacy_sign = P2pRpcRequest::SignThresholdTbs {
        pub_bundle: WirePublicBundle::from(&legacy_pub_b),
        signer_set: vec![1, 2, 3],
        tbs_der: b"legacy-tbs".to_vec().into(),
    };
    match call_p2p_rpc(addr1, &coord_sk_bytes, 3, &legacy_sign).unwrap() {
        P2pRpcResponse::Error(msg) => assert!(
            msg.contains("SECURITY_ABORT") && msg.contains("T02"),
            "unexpected error: {msg}"
        ),
        _ => panic!("Replica accepted pre-rejection SignThresholdTbs!"),
    }
    let legacy_slot_sign = P2pRpcRequest::SignThresholdSingleSlot {
        pub_bundle: WirePublicBundle::from(&legacy_pub_b),
        slot_idx: 0,
        signer_set: vec![1, 2, 3],
        tbs_der: b"legacy-tbs".to_vec().into(),
    };
    match call_p2p_rpc(addr1, &coord_sk_bytes, 4, &legacy_slot_sign).unwrap() {
        P2pRpcResponse::Error(msg) => assert!(
            msg.contains("SECURITY_ABORT") && msg.contains("T02"),
            "unexpected error: {msg}"
        ),
        _ => panic!("Replica accepted pre-rejection SignThresholdSingleSlot!"),
    }

    // 4. Dealerless peer-to-peer provisioning succeeds; overwriting an existing bundle_id is refused!
    let cluster = NetworkedP2pCluster::new(addrs, pks, coord_sk_bytes);
    cluster.next_rpc_nonce.store(10, std::sync::atomic::Ordering::SeqCst);
    let all_ids = vec![1u32, 2, 3, 4, 5];
    let (pub_b, holders, _) = cluster
        .provision_dealerless_presig_bundle(7, &all_ids, &[], 3)
        .unwrap();
    assert_eq!(holders.len(), 5);
    let Err(overwrite_err) = cluster.provision_dealerless_presig_bundle(7, &all_ids, &[], 3)
    else {
        panic!("Replica allowed overwriting unconsumed dealerless bundle!");
    };
    assert!(overwrite_err.contains("overwrite"), "{overwrite_err}");

    // 5. Legitimate first private-MPC sign consumes bundle 7 (and blocks any second sign or
    //    re-provisioning of bundle 7); handle the ~3% 16-slot norm-rejection retry cleanly.
    let pk = ml_dsa_65::PublicKey::try_from_bytes(transcript.pk_bytes).unwrap();
    let mut verified_sig = false;
    let first_outcome = cluster
        .sign_threshold_tbs_private_mpc(&transcript, &pub_b, &[1, 2, 3], b"first-valid-tbs")
        .unwrap();
    match first_outcome {
        PrivateOnlineSignClusterOutcome::Signed { signature, .. } => {
            assert!(pk.verify(b"first-valid-tbs", &signature, b""));
            verified_sig = true;
        }
        PrivateOnlineSignClusterOutcome::AllSlotsRejected { evaluated_slots } => {
            assert_eq!(evaluated_slots, pub_b.bundle_width);
        }
        PrivateOnlineSignClusterOutcome::MaliciousShareDetected {
            disputed_slot,
            culprits,
        } => {
            panic!("unexpected MaliciousShareDetected at slot {disputed_slot}: {culprits:?}");
        }
    }
    assert!(
        cluster
            .sign_threshold_tbs_private_mpc(
                &transcript,
                &pub_b,
                &[1, 2, 3],
                b"second-reuse-tbs",
            )
            .is_err(),
        "Replica failed to block duplicate nonce bundle_id reuse!"
    );
    let Err(re_prov_err) = cluster.provision_dealerless_presig_bundle(7, &all_ids, &[], 3)
    else {
        panic!("Replica allowed re-provisioning consumed bundle_id!");
    };
    assert!(re_prov_err.contains("consumed"), "{re_prov_err}");

    if !verified_sig {
        for retry_bid in 8..=15u64 {
            let (next_pub, _, _) = cluster
                .provision_dealerless_presig_bundle(retry_bid, &all_ids, &[], 3)
                .unwrap();
            if let PrivateOnlineSignClusterOutcome::Signed { signature, .. } = cluster
                .sign_threshold_tbs_private_mpc(
                    &transcript,
                    &next_pub,
                    &[1, 2, 3],
                    b"first-valid-tbs",
                )
                .unwrap()
            {
                assert!(pk.verify(b"first-valid-tbs", &signature, b""));
                verified_sig = true;
                break;
            }
        }
    }
    assert!(verified_sig, "expected valid threshold signature within retry budget");
}

/// Verifies `T01`, `T02`, and `T07` end-to-end across isolated `qtn-core` TCP replica daemons:
/// 1. Rejected slots record `B:<bid>:S:<slot>:REJ` in replica WALs (`0` `z` shares ever sent
///    to the coordinator) while only the winning slot records `W:<bid>:S:<win_slot>`.
/// 2. Active share poisoning on replica `#3` aborts before any `W:` winner release and
///    deterministically attributes `culprits == vec![3]` via `COSE_Sign1` + Plonky3
///    `SignDisputeAir` ZK verification with zero coordinator access to `ReplicaState`.
#[test]
fn test_p2p_zero_rejected_z_leakage_and_zk_byzantine_culprit_attribution() {
    use crate::p2p_node::{
        load_wal_tombstones, try_spawn_replica_tcp_daemon_on, NetworkedP2pCluster,
        PrivateOnlineSignClusterOutcome,
    };

    let mut rng = ChaCha20Rng::seed_from_u64(0x7017_0207);
    let (transcript, mut replicas) =
        run_distributed_keygen("p2p-private-mpc-dispute", 3, 5, &mut rng);
    let (coord_pk, coord_sk) = keygen_ml_dsa_65(&mut rng);
    let coord_pk_bytes = coord_pk.into_bytes();
    let coord_sk_bytes = coord_sk.into_bytes();

    let dir = std::env::temp_dir().join(format!(
        "qtn-p2p-private-mpc-{}-{}",
        std::process::id(),
        crate::clock::unix_now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let mut addrs = BTreeMap::new();
    let mut pks = BTreeMap::new();
    for id in 1..=5u32 {
        let wal_p = dir.join(format!("rep-{id}.wal"));
        let (addr, apk) = try_spawn_replica_tcp_daemon_on(
            "127.0.0.1:0",
            transcript.clone(),
            replicas.remove(&id).unwrap(),
            None,
            coord_pk_bytes,
            Some(wal_p),
        )
        .unwrap();
        addrs.insert(id, addr);
        pks.insert(id, apk);
    }
    assert!(replicas.is_empty());

    let cluster = NetworkedP2pCluster::new(addrs, pks, coord_sk_bytes);
    let all_ids = vec![1u32, 2, 3, 4, 5];
    let pk = ml_dsa_65::PublicKey::try_from_bytes(transcript.pk_bytes).unwrap();

    // 1. Sign across `{1, 2, 3}` until at least one bundle exercises a rejected slot (`winning_slot > 0`)
    //    so we inspect both `:REJ` and `W:` WAL tombstones on disk.
    let mut saw_rejection_wal = false;
    for bid in 1..=8u64 {
        let (pub_b, _, _) = cluster
            .provision_dealerless_presig_bundle(bid, &all_ids, &[], 3)
            .unwrap();
        let msg = format!("honest-private-mpc-{bid}");
        if let PrivateOnlineSignClusterOutcome::Signed {
            signature,
            winning_slot,
            rejected_slots_zeroized,
        } = cluster
            .sign_threshold_tbs_private_mpc(&transcript, &pub_b, &[1, 2, 3], msg.as_bytes())
            .unwrap()
        {
            assert!(pk.verify(msg.as_bytes(), &signature, b""));
            assert_eq!(rejected_slots_zeroized, winning_slot);
            let wal_text = std::fs::read_to_string(dir.join("rep-1.wal")).unwrap();
            assert!(
                wal_text.contains(&format!("W:{bid}:S:{winning_slot}\n")),
                "missing winner WAL record in:\n{wal_text}"
            );
            for r_slot in 0..winning_slot {
                assert!(
                    wal_text.contains(&format!("B:{bid}:S:{r_slot}:REJ\n")),
                    "missing rejected-slot WAL tombstone for slot {r_slot} in:\n{wal_text}"
                );
            }
            if winning_slot > 0 {
                saw_rejection_wal = true;
                break;
            }
        }
    }
    assert!(
        saw_rejection_wal,
        "expected at least one rejected slot across 8 independent signatures (~99.9999% prob)"
    );
    let (tombstoned_bids, _, _) = load_wal_tombstones(&dir.join("rep-1.wal")).unwrap();
    assert!(!tombstoned_bids.is_empty());

    // 2. Inject active share poisoning (`+4096`) into replica #3 and verify zero-knowledge
    //    Plonky3 `SignDisputeAir` attribution identifies ONLY replica #3 without releasing a signature!
    cluster.set_test_replica_share_poison(3, Some(4096)).unwrap();
    let (poison_pub_b, _, _) = cluster
        .provision_dealerless_presig_bundle(100, &all_ids, &[], 3)
        .unwrap();
    match cluster
        .sign_threshold_tbs_private_mpc(
            &transcript,
            &poison_pub_b,
            &[1, 2, 3],
            b"byzantine-poisoned-tbs",
        )
        .unwrap()
    {
        PrivateOnlineSignClusterOutcome::MaliciousShareDetected {
            disputed_slot,
            culprits,
        } => {
            assert_eq!(disputed_slot, 0);
            assert_eq!(culprits, vec![3], "exact Byzantine culprit #3 must be attributed");
        }
        _ => panic!("expected MaliciousShareDetected for poisoned replica #3"),
    }
    let wal_after_dispute = std::fs::read_to_string(dir.join("rep-1.wal")).unwrap();
    assert!(
        !wal_after_dispute.contains("W:100:"),
        "poisoned bundle 100 must never write a winner-release tombstone"
    );

    // Clear fault injection and verify honest quorum `{1, 2, 4}` continues signing cleanly.
    cluster.set_test_replica_share_poison(3, None).unwrap();
    let (clean_pub_b, _, _) = cluster
        .provision_dealerless_presig_bundle(101, &all_ids, &[], 3)
        .unwrap();
    match cluster
        .sign_threshold_tbs_private_mpc(&transcript, &clean_pub_b, &[1, 2, 4], b"post-dispute")
        .unwrap()
    {
        PrivateOnlineSignClusterOutcome::Signed { signature, .. } => {
            assert!(pk.verify(b"post-dispute", &signature, b""));
        }
        _ => panic!("expected clean signature from honest quorum {{1, 2, 4}}"),
    }

    let _ = std::fs::remove_dir_all(&dir);
}
