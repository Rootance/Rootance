use super::*;
use crate::consensus_node::{ConsensusState, GenesisTemplate};
use crate::mldsa_scheme::{default_simplex_namespace, MlDsa65PrivateKey, MlDsa65SimplexScheme};
use crate::validator_rpc::{spawn_validator_rpc_server, write_json};
use commonware_cryptography::Signer as _;
use commonware_utils::{ordered::Set, TryCollect};
use fips204::traits::SerDes;
use rta_core::{
    chain_kernel::{
        derive_account_id, sign_passkey_tx, CosePasskeyAlg, PasskeyCredential,
        SystemPrimitivePayload, DEFAULT_CHAIN_ID, MICRO_RTA,
    },
    system_ops::SystemOp,
};
use std::collections::BTreeMap;
use std::sync::Mutex;

#[test]
fn beacon_admission_is_per_peer_and_normalizes_mapped_ipv4() {
    let pool = UpstreamKeepAlivePool::new();
    for _ in 0..8 {
        assert!(pool.admit_beacon_op("192.0.2.1".parse().unwrap()));
    }
    assert!(!pool.admit_beacon_op("::ffff:192.0.2.1".parse().unwrap()));
    assert!(pool.admit_beacon_op("192.0.2.2".parse().unwrap()));
    for suffix in 1..=8 {
        assert!(pool.admit_beacon_op(format!("2001:db8::{}", suffix).parse().unwrap()));
    }
    assert!(!pool.admit_beacon_op("2001:db8::900".parse().unwrap()));
    assert!(pool.admit_beacon_op("2001:db8:0:1::1".parse().unwrap()));
}

#[test]
fn immutable_tile_cache_respects_policy_and_memory_limit() {
    let mut cache = ImmutableTiles::default();
    let body: Arc<[u8]> = vec![42; 8192].into();
    for cc in [
        "no-store",
        "public, immutable",
        "private, max-age=10, immutable",
        "public, max-age=10",
    ] {
        cache.insert("/a", "application/octet-stream", cc, body.clone());
        assert!(cache.entries.is_empty());
    }
    for n in 0..4097 {
        cache.insert(
            &n.to_string(),
            "application/octet-stream",
            "public, max-age=31536000, immutable",
            body.clone(),
        );
    }
    assert_eq!(cache.bytes, 32 * 1024 * 1024);
    assert!(!cache.entries.contains_key("0"));
    assert!(Arc::ptr_eq(&cache.entries["4096"].body, &body));
}

#[test]
fn mtc_edge_forwards_accept_and_only_reuses_immutable_tiles() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream = listener.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let shutdown = stop.clone();
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream_hits = hits.clone();
    let server = thread::spawn(move || {
        crate::validator_rpc::serve_http(
            listener,
            &shutdown,
            MAX_RPC_BODY_BYTES,
            |stream, req| {
                if req.path == "/rpc/mtc/track-a/1/checkpoint" {
                    assert_eq!(req.accept, "application/cbor");
                    write_http_response_with_headers(
                        stream,
                        200,
                        "OK",
                        "application/cbor",
                        Some("no-store"),
                        None,
                        &[0xa0],
                    );
                } else if req.path.starts_with("/rpc/mtc/track-a/1/tile/") {
                    upstream_hits.fetch_add(1, Ordering::Relaxed);
                    write_http_response_with_headers(
                        stream,
                        200,
                        "OK",
                        "application/octet-stream",
                        Some("public, max-age=31536000, immutable"),
                        None,
                        &[9; 8192],
                    );
                } else {
                    write_json(stream, 404, "Not Found", json!({}));
                }
            },
        );
    });
    let edge = spawn_gateway_edge_server(GatewayEdgeConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        public_base_url: "https://edge.example".into(),
        upstream_validators: vec![upstream],
        acme_upstream: None,
        upstream_timeout: Duration::from_secs(2),
    })
    .unwrap();
    let addr = edge.local_addr.to_string();
    let read_headers = |method: &str, path: &str| {
        let mut socket = TcpStream::connect(&addr).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        write!(
            socket,
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nAccept: application/cbor\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = Vec::new();
        socket.read_to_end(&mut response).unwrap();
        let end = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        String::from_utf8_lossy(&response[..end]).to_ascii_lowercase()
    };
    let allow_origin = "access-control-allow-origin: *";
    let tile_path = "/mtc/track-a/1/tile/0/000";
    let preflight = read_headers("OPTIONS", tile_path);
    assert!(preflight.starts_with("http/1.1 204") && preflight.contains(allow_origin));
    assert!(read_headers("GET", "/mtc/track-a/1/checkpoint").contains(allow_origin));
    for _ in 0..2 {
        assert!(read_headers("GET", tile_path).contains(allow_origin));
    }
    assert!(!read_headers("GET", "/health").contains(allow_origin));
    for _ in 0..2 {
        let (code, _, ct, cc, _, bytes) = forward_http_once_with_headers_and_accept(
            &addr,
            "GET",
            "/mtc/track-a/1/checkpoint",
            "",
            "application/cbor",
            &[],
            Duration::from_secs(3),
        )
        .unwrap();
        assert_eq!(code, 200);
        assert_eq!(ct, "application/cbor");
        assert_eq!(cc.as_deref(), Some("no-store"));
        assert_eq!(bytes, [0xa0]);
        let (code, _, _, cc, bytes) = forward_http_once_with_cache(
            &addr,
            "GET",
            "/mtc/track-a/1/tile/0/000",
            "",
            &[],
            Duration::from_secs(3),
        )
        .unwrap();
        assert_eq!(code, 200);
        assert_eq!(cc.as_deref(), Some("public, max-age=31536000, immutable"));
        assert_eq!(bytes, [9; 8192]);
    }
    edge.shutdown();
    stop.store(true, Ordering::Release);
    server.join().unwrap();
    assert_eq!(hits.load(Ordering::Relaxed), 1);
}

#[test]
fn backup_receives_transaction_while_primary_is_stalled() {
    let stalled = TcpListener::bind("127.0.0.1:0").unwrap();
    let backup = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstreams = [
        stalled.local_addr().unwrap().to_string(),
        backup.local_addr().unwrap().to_string(),
    ];
    let stop = Arc::new(AtomicBool::new(false));
    let shutdown = stop.clone();
    let server = thread::spawn(move || {
        crate::validator_rpc::serve_http(
            backup,
            &shutdown,
            MAX_RPC_BODY_BYTES,
            |stream, req| {
                assert_eq!(req.body, b"tx");
                write_json(stream, 202, "Accepted", json!({"accepted": true}));
            },
        );
    });
    let reply = deliver_to_primary_and_backup(
        &upstreams,
        &UpstreamKeepAlivePool::new(),
        0,
        1,
        "/rpc/tx",
        b"tx",
        Instant::now() + Duration::from_millis(500),
    );
    stop.store(true, Ordering::Release);
    server.join().unwrap();
    assert_eq!(reply.unwrap().0, 202);
}

#[test]
fn stalled_backup_does_not_block_healthy_primary_and_2xx_overrides_lagging_4xx() {
    let primary_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stalled_backup = TcpListener::bind("127.0.0.1:0").unwrap();
    let lagging_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstreams = [
        primary_listener.local_addr().unwrap().to_string(),
        stalled_backup.local_addr().unwrap().to_string(),
        lagging_listener.local_addr().unwrap().to_string(),
    ];
    // Hold accepted sockets on `stalled_backup` open without replying so it truly stalls.
    let stop = Arc::new(AtomicBool::new(false));
    let stop_stalled = Arc::clone(&stop);
    let stall_thread = thread::spawn(move || {
        let _ = stalled_backup.set_nonblocking(true);
        let mut held = Vec::new();
        while !stop_stalled.load(Ordering::Acquire) {
            if let Ok((s, _)) = stalled_backup.accept() {
                held.push(s);
            }
            thread::sleep(Duration::from_millis(10));
        }
    });
    let stop_p = Arc::clone(&stop);
    let primary_srv = thread::spawn(move || {
        crate::validator_rpc::serve_http(
            primary_listener,
            &stop_p,
            MAX_RPC_BODY_BYTES,
            |stream, _req| {
                write_json(stream, 202, "Accepted", json!({"accepted": true}));
            },
        );
    });
    let stop_l = Arc::clone(&stop);
    let lagging_srv = thread::spawn(move || {
        crate::validator_rpc::serve_http(
            lagging_listener,
            &stop_l,
            MAX_RPC_BODY_BYTES,
            |stream, _req| {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({"error": "unknown sender PasskeyAccount"}),
                );
            },
        );
    });

    let pool = UpstreamKeepAlivePool::new();
    // 1. Healthy primary (0) + stalled backup (1) on a 3,000 ms deadline must return 202 in well under 800 ms!
    let t0 = Instant::now();
    let reply = deliver_to_primary_and_backup(
        &upstreams,
        &pool,
        0,
        1,
        "/rpc/tx",
        b"tx",
        Instant::now() + Duration::from_millis(3_000),
    )
    .unwrap();
    assert_eq!(reply.0, 202);
    assert!(
        t0.elapsed() < Duration::from_millis(800),
        "stalled backup must not block healthy primary for full 3s deadline (took {:?})",
        t0.elapsed()
    );

    // 2. Lagging primary (2 -> 400 Bad Request) + up-to-date backup (0 -> 202 Accepted) must return 202!
    let reply_lag = deliver_to_primary_and_backup(
        &upstreams,
        &pool,
        2,
        0,
        "/rpc/tx",
        b"tx",
        Instant::now() + Duration::from_millis(1_500),
    )
    .unwrap();
    assert_eq!(
        reply_lag.0, 202,
        "backup 202 Accepted must override lagging primary 400 Bad Request"
    );

    stop.store(true, Ordering::Release);
    primary_srv.join().unwrap();
    lagging_srv.join().unwrap();
    stall_thread.join().unwrap();
}

/// A delivery returns once its healthy leg accepted, but the leg to a stalled validator keeps
/// waiting for its deadline. Those leftovers must not delay deliveries that avoid the validator.
#[test]
fn stalled_validator_does_not_delay_other_deliveries() {
    // Connections complete in the kernel backlog and are never answered.
    let stalled = TcpListener::bind("127.0.0.1:0").unwrap();
    let healthy = [
        TcpListener::bind("127.0.0.1:0").unwrap(),
        TcpListener::bind("127.0.0.1:0").unwrap(),
    ];
    let upstreams = [
        stalled.local_addr().unwrap().to_string(),
        healthy[0].local_addr().unwrap().to_string(),
        healthy[1].local_addr().unwrap().to_string(),
    ];
    let stop = Arc::new(AtomicBool::new(false));
    let servers = healthy.map(|listener| {
        let stop = Arc::clone(&stop);
        thread::spawn(move || {
            crate::validator_rpc::serve_http(listener, &stop, MAX_RPC_BODY_BYTES, |stream, _| {
                write_json(stream, 202, "Accepted", json!({"accepted": true}));
            });
        })
    });

    let pool = UpstreamKeepAlivePool::new();
    let started = Instant::now();
    let deadline = started + Duration::from_secs(6);
    let deliver = |primary, backup| {
        deliver_to_primary_and_backup(
            &upstreams, &pool, primary, backup, "/rpc/tx", b"tx", deadline,
        )
        .unwrap()
        .0
    };
    thread::scope(|s| {
        for _ in 0..24 {
            s.spawn(|| assert_eq!(deliver(0, 1), 202));
        }
    });
    assert_eq!(deliver(1, 2), 202);
    let elapsed = started.elapsed();
    stop.store(true, Ordering::Release);
    for server in servers {
        server.join().unwrap();
    }
    assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");
}

#[test]
fn saturated_delivery_pool_still_reaches_the_next_target_and_survives_panics() {
    let pool = DeliveryPool::new(1);
    let (release, blocked) = std::sync::mpsc::channel::<()>();
    assert!(pool
        .try_spawn(Box::new(move || {
            let _ = blocked.recv();
            panic!("a failing delivery");
        }))
        .is_ok());
    assert!(pool.try_spawn(Box::new(|| {})).is_err());

    // Both legs run on this thread. The stalled first one must not use up the second one's time.
    let rx = fan_out(
        &pool,
        &["stalled", "healthy"],
        Instant::now() + Duration::from_millis(400),
        |upstream: &str, deadline: Instant| -> Result<UpstreamHttpReply, String> {
            if upstream == "stalled" {
                thread::sleep(deadline.saturating_duration_since(Instant::now()));
                return Err("stalled".into());
            }
            if Instant::now() >= deadline {
                return Err("no time left".into());
            }
            Ok((
                202,
                "Accepted".into(),
                String::new(),
                None,
                None,
                Vec::new(),
            ))
        },
    );
    let replies: Vec<_> = rx.into_iter().collect();
    assert_eq!(replies.len(), 2);
    assert!(replies.iter().flatten().any(|reply| reply.0 == 202));

    // The panicking job gives its only thread back.
    release.send(()).unwrap();
    let (done, finished) = std::sync::mpsc::channel();
    let retry_until = Instant::now() + Duration::from_secs(5);
    loop {
        let done = done.clone();
        if pool
            .try_spawn(Box::new(move || done.send(()).unwrap()))
            .is_ok()
        {
            break;
        }
        assert!(Instant::now() < retry_until, "the worker slot was lost");
        thread::sleep(Duration::from_millis(5));
    }
    finished.recv_timeout(Duration::from_secs(5)).unwrap();
}

#[test]
fn stateless_gateway_proxies_to_validator_with_failover_and_verifies_passkey_tx() {
    let sks: Vec<MlDsa65PrivateKey> = (0..4)
        .map(|i| MlDsa65PrivateKey::from_seed_bytes([0x60 + i as u8; 32]))
        .collect();
    let pks: Vec<_> = sks.iter().map(|s| s.public_key()).collect();
    let participants: Set<_> = pks.iter().cloned().try_collect().unwrap();

    let alice_sk = MlDsa65PrivateKey::from_seed_bytes([0xAA; 32]);
    let alice_pk = alice_sk.public_key();
    let alice_acct =
        derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, alice_pk.as_array(), 0);

    let mut val_accts = BTreeMap::new();
    for pk in &pks {
        val_accts.insert(
            pk.clone(),
            derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0),
        );
    }
    let mut template = GenesisTemplate::deterministic(
        DEFAULT_CHAIN_ID,
        0x7777,
        1_750_000_000_000,
        val_accts,
    );
    let mut chain = template
        .instantiate_chain(&template.genesis_snapshot)
        .unwrap();
    chain
        .apply_system_op(SystemOp::RegisterAccount {
            account: alice_acct,
            add_bond_urta: 50 * MICRO_RTA,
            add_liquid_urta: 20 * MICRO_RTA,
            credential: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "alice-pq".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: alice_pk.as_array().to_vec().into(),
            },
            derivation_nonce: 0,
            pq_lock: true,
        })
        .unwrap();
    let mint_rate = chain.next_block_gas_mint_rate_urta();
    template.set_genesis_state_from_chain(&mut chain);

    let scheme =
        MlDsa65SimplexScheme::signer(default_simplex_namespace(), participants, sks[0].clone())
            .unwrap();
    let state = Arc::new(Mutex::new(ConsensusState::new(template, scheme)));

    // Bind a real validator RPC server on an ephemeral loopback port.
    let val_handle = spawn_validator_rpc_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&state),
        pks[0].clone(),
        None,
    )
    .unwrap();

    // Reserve a dead port (bind & drop) to test automatic upstream failover.
    let dead_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();

    let gw_handle = spawn_gateway_edge_server(GatewayEdgeConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        public_base_url: "https://edge.rta.test".into(),
        upstream_validators: vec![dead_port.to_string(), val_handle.local_addr.to_string()],
        acme_upstream: None,
        upstream_timeout: Duration::from_secs(2),
    })
    .unwrap();
    let gw = gw_handle.local_addr.to_string();

    // 1. /health reports stateless = true & holds_private_keys = false.
    let (st, _, _, body) =
        forward_http_once(&gw, "GET", "/health", "", &[], Duration::from_secs(2)).unwrap();
    assert_eq!(st, 200);
    let health: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(health["stateless"], true);
    assert_eq!(health["holds_private_keys"], false);

    // 2. /chain/account/{alice} fails over past dead_port to healthy validator.
    let acct_path = format!("/chain/account/{alice_acct}");
    let (st, _, _, body) =
        forward_http_once(&gw, "GET", &acct_path, "", &[], Duration::from_secs(2)).unwrap();
    assert_eq!(st, 200);
    let acct_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(acct_json["liquid_urta"], 20 * MICRO_RTA);
    assert_eq!(acct_json["pq_lock"], true);

    // Collection listings are forwarded too. This validator keeps no index and answers 503, so the
    // gateway runs out of upstreams (502); a route it does not know would be a 404.
    let list = format!("/chain/app-list/{alice_acct}/notes?limit=256");
    let (st, _, _, _) =
        forward_http_once(&gw, "GET", &list, "", &[], Duration::from_secs(2)).unwrap();
    assert_eq!(st, 502);
    // A page of proofs may be as large as on the other proof routes.
    assert_eq!(
        upstream_response_body_limit("GET", &list),
        upstream_response_body_limit("GET", "/chain/app/")
    );

    // 3. Valid Passkey-signed tx submitted via stateless gateway lands in validator mempool.
    let alice_fips_sk =
        fips204::ml_dsa_65::PrivateKey::try_from_bytes(*alice_sk.raw_sk_bytes()).unwrap();
    let tx = sign_passkey_tx(
        alice_acct,
        "alice-pq",
        1,
        SystemPrimitivePayload::BurnRtaForGas {
            recipient: alice_acct,
            gas_amount: 10,
            max_burn_urta: 15 * mint_rate,
        },
        Some(&alice_fips_sk),
        None,
    );
    let tx_cbor = cbor2::to_canonical_vec(&tx).unwrap();
    let (st, _, resp_ct, body) = forward_http_once(
        &gw,
        "POST",
        "/chain/tx",
        "application/cbor",
        &tx_cbor,
        Duration::from_secs(2),
    )
    .unwrap();
    assert_eq!(st, 202);
    assert_eq!(resp_ct, "application/cbor");
    let tx_resp: rta_core::wire_codec::AdmissionResponse =
        WireFormat::Cbor.decode(&body).unwrap();
    assert!(tx_resp.accepted);
    assert_eq!(tx_resp.deduplicated, Some(false));

    // Symmetrical `application/json` submission returns `application/json`:
    let tx_json = WireFormat::Json.encode(&tx).unwrap();
    let (st_j, _, ct_j, body_j) = forward_http_once(
        &gw,
        "POST",
        "/chain/tx",
        "application/json",
        &tx_json,
        Duration::from_secs(2),
    )
    .unwrap();
    assert_eq!((st_j, ct_j.as_str()), (202, "application/json"));
    let tx_resp_j: rta_core::wire_codec::AdmissionResponse =
        WireFormat::Json.decode(&body_j).unwrap();
    assert!(tx_resp_j.accepted);
    assert_eq!(tx_resp_j.deduplicated, Some(true));

    // The explicit-master endpoint uses the same verified transaction ingress, including
    // when an ACME upstream is absent. Only key derivation is admissible on this route.
    let post_keyed = |raw: &[u8]| forward_http_once(&gw, "POST", "/pki/tkd/derive",
        "application/cbor", raw, Duration::from_secs(2)).unwrap().0;
    assert_eq!(post_keyed(&tx_cbor),400);
    let keyed = sign_passkey_tx(alice_acct, "alice-pq", 2,
        SystemPrimitivePayload::DeriveTkdByKey {
            app_read_deps: vec![],
            master_key_id: [7;32].into(),
            scope: rta_core::pq_tkd::TkdIdentityScope::TimeLockUnixSec {unlock_unix_secs:600},
            sub_identity:"public".into(),transport:rta_core::pq_tkd::TransportKeyRef::PublicDeterministic,
        }, Some(&alice_fips_sk),None);
    assert_eq!(post_keyed(&cbor2::to_canonical_vec(&keyed).unwrap()),202);

    // 4. Forged tx signature is rejected (400) by validator RPC through gateway.
    let mut forged = tx.clone();
    forged.nonce = 2; // invalidates COSE_Sign1 over payload
    let forged_cbor = cbor2::to_canonical_vec(&forged).unwrap();
    let (st, _, _, _) = forward_http_once(
        &gw,
        "POST",
        "/chain/tx",
        "application/cbor",
        &forged_cbor,
        Duration::from_secs(2),
    )
    .unwrap();
    assert_eq!(st, 400);

    gw_handle.shutdown();
    val_handle.shutdown();
}

#[test]
fn participant_routes_follow_validator_indices_not_flag_order() {
    let mut raw = [0u8; 16];
    raw[0] = 4; // primary = 4 % 3 = 1, backup = 2
    let sender = rta_core::account_id::AccountId::from_bytes(raw);
    // `--validators` lists participants 2, 0, 1.
    let slots = [Some(1), Some(2), Some(0)];
    assert_eq!(route_by_participant_slots(&slots, &sender, 3), (2, 0));
    // Without a resolved mapping the gateway hashes over its upstreams.
    assert_eq!(route_by_participant_slots(&[], &sender, 3), (1, 2));
    // An unconfigured primary leaves the backup plus one other upstream.
    assert_eq!(
        route_by_participant_slots(&[Some(1), None, Some(0)], &sender, 2),
        (0, 1)
    );
}

#[test]
fn wave_l1_4_gateway_keepalive_pool_and_sender_hashed_batch_dual_delivery() {
    let mut sks: Vec<MlDsa65PrivateKey> = (0..3)
        .map(|i| MlDsa65PrivateKey::from_seed_bytes([0x71 + i as u8; 32]))
        .collect();
    // Configure upstreams in reverse participant order: the gateway must still deliver to
    // each sender's primary and backup validators (`RFC-004` §6.1).
    sks.sort_by_key(|sk| std::cmp::Reverse(sk.public_key()));
    let pks: Vec<_> = sks.iter().map(|s| s.public_key()).collect();
    let participants: Set<_> = pks.iter().cloned().try_collect().unwrap();
    let ordered: Vec<_> = participants.iter().cloned().collect();
    let upstream_of = |participant: usize| {
        pks.iter()
            .position(|pk| *pk == ordered[participant])
            .unwrap()
    };

    let user_seeds = [[0xA1; 32], [0xB2; 32], [0xC3; 32]];
    let user_sks: Vec<MlDsa65PrivateKey> = user_seeds
        .iter()
        .map(|s| MlDsa65PrivateKey::from_seed_bytes(*s))
        .collect();
    let user_accts: Vec<_> = user_sks
        .iter()
        .map(|sk| {
            derive_account_id(
                CosePasskeyAlg::MlDsa65PostQuantum,
                sk.public_key().as_array(),
                0,
            )
        })
        .collect();

    let mut val_accts = BTreeMap::new();
    for pk in &pks {
        val_accts.insert(
            pk.clone(),
            derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0),
        );
    }
    let mut template = GenesisTemplate::deterministic(
        DEFAULT_CHAIN_ID,
        0x8888,
        1_750_000_000_000,
        val_accts,
    );
    let mut chain = template
        .instantiate_chain(&template.genesis_snapshot)
        .unwrap();
    for (i, (&acct, sk)) in user_accts.iter().zip(user_sks.iter()).enumerate() {
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: acct,
                add_bond_urta: 50 * MICRO_RTA,
                add_liquid_urta: 50 * MICRO_RTA,
                credential: PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: format!("user-{i}"),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: sk.public_key().as_array().to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
    }
    let mint_rate = chain.next_block_gas_mint_rate_urta();
    template.set_genesis_state_from_chain(&mut chain);

    let mut states = Vec::new();
    let mut val_handles = Vec::new();
    let mut upstream_urls = Vec::new();
    for i in 0..3 {
        let scheme = MlDsa65SimplexScheme::signer(
            default_simplex_namespace(),
            participants.clone(),
            sks[i].clone(),
        )
        .unwrap();
        let st = Arc::new(Mutex::new(ConsensusState::new(template.clone(), scheme)));
        let h = spawn_validator_rpc_server(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&st),
            pks[i].clone(),
            None,
        )
        .unwrap();
        upstream_urls.push(h.local_addr.to_string());
        states.push(st);
        val_handles.push(h);
    }

    let gw_handle = spawn_gateway_edge_server(GatewayEdgeConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        public_base_url: "https://edge-w4.rta.test".into(),
        upstream_validators: upstream_urls,
        acme_upstream: None,
        upstream_timeout: Duration::from_secs(3),
    })
    .unwrap();
    let gw = gw_handle.local_addr.to_string();

    // 1. Single `POST /chain/tx` routes deterministically to `(primary, backup)` (2 of 3 validators, NOT all 3!).
    let fips0 =
        fips204::ml_dsa_65::PrivateKey::try_from_bytes(*user_sks[0].raw_sk_bytes()).unwrap();
    let tx0 = sign_passkey_tx(
        user_accts[0],
        "user-0",
        1,
        SystemPrimitivePayload::BurnRtaForGas {
            recipient: user_accts[0],
            gas_amount: 5,
            max_burn_urta: 10 * mint_rate,
        },
        Some(&fips0),
        None,
    );
    let tx0_cbor = cbor2::to_canonical_vec(&tx0).unwrap();
    let (st, _, _, _) = forward_http_once(
        &gw,
        "POST",
        "/chain/tx",
        "application/cbor",
        &tx0_cbor,
        Duration::from_secs(3),
    )
    .unwrap();
    assert_eq!(st, 202);
    let (primary0, backup0) =
        crate::consensus_node::primary_backup_validators_for_sender(&user_accts[0], 3);
    let (p0, b0) = (upstream_of(primary0), upstream_of(backup0));
    assert_eq!(
        states[p0].lock().unwrap().local_validator_index(),
        Some(primary0 as u16)
    );
    let third0 = (0..3).find(|&i| i != p0 && i != b0).unwrap();
    assert_eq!(states[p0].lock().unwrap().mempool_len(), 1);
    assert_eq!(states[b0].lock().unwrap().mempool_len(), 1);
    assert_eq!(
        states[third0].lock().unwrap().mempool_len(),
        0,
        "non-(primary, backup) validator must receive 0 copies from gateway"
    );

    // 2. `POST /chain/tx/batch` groups heterogeneous senders by `(primary, backup)` over Keep-Alive,
    //    preserves caller input order, and handles mixed valid + invalid txs!
    let fips1 =
        fips204::ml_dsa_65::PrivateKey::try_from_bytes(*user_sks[1].raw_sk_bytes()).unwrap();
    let fips2 =
        fips204::ml_dsa_65::PrivateKey::try_from_bytes(*user_sks[2].raw_sk_bytes()).unwrap();
    let b_tx1 = sign_passkey_tx(
        user_accts[1],
        "user-1",
        1,
        SystemPrimitivePayload::BurnRtaForGas {
            recipient: user_accts[1],
            gas_amount: 5,
            max_burn_urta: 10 * mint_rate,
        },
        Some(&fips1),
        None,
    );
    let mut forged_tx = b_tx1.clone();
    forged_tx.nonce = 99;
    let b_tx2 = sign_passkey_tx(
        user_accts[2],
        "user-2",
        1,
        SystemPrimitivePayload::BurnRtaForGas {
            recipient: user_accts[2],
            gas_amount: 5,
            max_burn_urta: 10 * mint_rate,
        },
        Some(&fips2),
        None,
    );
    // Include duplicate `tx0`, valid `b_tx1`, invalid `forged_tx`, valid `b_tx2`:
    let batch_vec = vec![tx0.clone(), b_tx1.clone(), forged_tx.clone(), b_tx2.clone()];
    let batch_cbor = cbor2::to_canonical_vec(&batch_vec).unwrap();
    let (st, _, ct_b, body) = forward_http_once(
        &gw,
        "POST",
        "/chain/tx/batch",
        "application/cbor",
        &batch_cbor,
        Duration::from_secs(3),
    )
    .unwrap();
    assert_eq!((st, ct_b.as_str()), (202, "application/cbor"));
    let resp: TxBatchResponse = WireFormat::Cbor.decode(&body).unwrap();
    assert_eq!(resp.accepted, 3);
    assert_eq!(resp.rejected, 1);
    assert_eq!(resp.results.len(), 4);
    assert!(resp.results[0].accepted);
    assert_eq!(resp.results[0].deduplicated, Some(true));
    assert_eq!(
        resp.results[0].tx_id,
        Some(serde_bytes::ByteArray::new(tx0.signing_digest()))
    );
    assert!(resp.results[1].accepted);
    assert_eq!(resp.results[1].deduplicated, Some(false));
    assert_eq!(
        resp.results[1].tx_id,
        Some(serde_bytes::ByteArray::new(b_tx1.signing_digest()))
    );
    assert!(!resp.results[2].accepted);
    assert!(resp.results[3].accepted);
    assert_eq!(
        resp.results[3].tx_id,
        Some(serde_bytes::ByteArray::new(b_tx2.signing_digest()))
    );

    // 3. Issue two `/gateway/status` probes and verify persistent HTTP/1.1 Keep-Alive connection reuse!
    let _ =
        forward_http_once(&gw, "GET", "/gateway/status", "", &[], Duration::from_secs(3))
            .unwrap();
    let (st, _, _, status_body) =
        forward_http_once(&gw, "GET", "/gateway/status", "", &[], Duration::from_secs(3))
            .unwrap();
    assert_eq!(st, 200);
    let gw_status: serde_json::Value = serde_json::from_slice(&status_body).unwrap();
    let reused = gw_status["keepalive_reused_connections"].as_u64().unwrap();
    assert!(
        reused >= 4,
        "UpstreamKeepAlivePool must reuse persistent HTTP/1.1 sockets across upstream calls (got reused={reused})"
    );

    gw_handle.shutdown();
    for h in val_handles {
        h.shutdown();
    }
}

#[test]
fn threshold_post_fans_out_across_validators_and_tolerates_lagging_peer() {
    let lagging = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer_a = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer_b = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstreams = vec![
        lagging.local_addr().unwrap().to_string(),
        peer_a.local_addr().unwrap().to_string(),
        peer_b.local_addr().unwrap().to_string(),
    ];
    let stop = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));

    let mut servers = Vec::new();
    {
        let shutdown = stop.clone();
        servers.push(thread::spawn(move || {
            crate::validator_rpc::serve_http(lagging, &shutdown, MAX_RPC_BODY_BYTES, |s, _| {
                write_json(
                    s,
                    400,
                    "Bad Request",
                    json!({"error": "head advanced, retry against new order"}),
                );
            });
        }));
    }
    for listener in [peer_a, peer_b] {
        let shutdown = stop.clone();
        let hits_c = hits.clone();
        servers.push(thread::spawn(move || {
            crate::validator_rpc::serve_http(listener, &shutdown, MAX_RPC_BODY_BYTES, |s, req| {
                assert_eq!(req.path, "/rpc/threshold");
                assert_eq!(req.body, b"cmd");
                hits_c.fetch_add(1, Ordering::SeqCst);
                write_json(s, 202, "Accepted", json!({"accepted": true}));
            });
        }));
    }

    let gw = spawn_gateway_edge_server(GatewayEdgeConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        upstream_validators: upstreams,
        acme_upstream: None,
        public_base_url: "http://127.0.0.1".into(),
        upstream_timeout: Duration::from_secs(2),
    })
    .unwrap();
    let gw_addr = gw.local_addr.to_string();

    let (status, _, _, _) = forward_http_once(
        &gw_addr,
        "POST",
        "/chain/threshold",
        "application/cbor",
        b"cmd",
        Duration::from_secs(2),
    )
    .unwrap();
    assert_eq!(status, 202);
    let deadline = Instant::now() + Duration::from_secs(2);
    while hits.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "both healthy peers should receive the threshold command fan-out"
    );

    gw.shutdown();
    stop.store(true, Ordering::SeqCst);
    for s in servers {
        let _ = s.join();
    }
}

#[test]
fn mempool_sender_full_returns_429_without_spraying_other_validators_and_mempool_full_preserves_503() {
    use crate::mldsa_scheme::MlDsa65PublicKey;
    use commonware_utils::TryCollect;
    use fips204::traits::SerDes;
    use rta_core::account_id::AccountId;

    let sks: Vec<MlDsa65PrivateKey> = (0..4)
        .map(|i| MlDsa65PrivateKey::from_seed_bytes([0x91 + i; 32]))
        .collect();
    let pks: Vec<MlDsa65PublicKey> = sks.iter().map(|s| s.public_key()).collect();
    let participants: commonware_utils::ordered::Set<MlDsa65PublicKey> =
        pks.iter().cloned().try_collect().unwrap();

    let user_sk = MlDsa65PrivateKey::from_seed_bytes([0xA7; 32]);
    let user_acct = derive_account_id(
        CosePasskeyAlg::MlDsa65PostQuantum,
        user_sk.public_key().as_array(),
        0,
    );
    let mut val_accts = BTreeMap::new();
    for pk in &pks {
        val_accts.insert(
            pk.clone(),
            derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0),
        );
    }
    let mut template = GenesisTemplate::deterministic(
        DEFAULT_CHAIN_ID,
        0x9191,
        1_750_000_000_000,
        val_accts,
    );
    let mut chain = template
        .instantiate_chain(&template.genesis_snapshot)
        .unwrap();
    chain
        .apply_system_op(SystemOp::RegisterAccount {
            account: user_acct,
            add_bond_urta: 50 * MICRO_RTA,
            add_liquid_urta: 50 * MICRO_RTA,
            credential: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "user".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: user_sk.public_key().as_array().to_vec().into(),
            },
            derivation_nonce: 0,
            pq_lock: true,
        })
        .unwrap();
    let mint_rate = chain.next_block_gas_mint_rate_urta();
    template.set_genesis_state_from_chain(&mut chain);

    let mut states = Vec::new();
    let mut val_handles = Vec::new();
    let mut upstream_urls = Vec::new();
    for i in 0..4 {
        let scheme = MlDsa65SimplexScheme::signer(
            default_simplex_namespace(),
            participants.clone(),
            sks[i].clone(),
        )
        .unwrap();
        let st = Arc::new(Mutex::new(ConsensusState::new(template.clone(), scheme)));
        let h = spawn_validator_rpc_server(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&st),
            pks[i].clone(),
            None,
        )
        .unwrap();
        upstream_urls.push(h.local_addr.to_string());
        states.push(st);
        val_handles.push(h);
    }

    let gw_handle = spawn_gateway_edge_server(GatewayEdgeConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        public_base_url: "https://edge-limits.rta.test".into(),
        upstream_validators: upstream_urls,
        acme_upstream: None,
        upstream_timeout: Duration::from_secs(3),
    })
    .unwrap();
    let gw = gw_handle.local_addr.to_string();

    // Fill the primary and backup with a competing transaction at the next nonce.
    // There is no nonce gap to close, so the gateway should return 429.
    let sorted_pks: Vec<MlDsa65PublicKey> = participants.iter().cloned().collect();
    let upstream_of = |part_idx: usize| -> usize {
        pks.iter().position(|pk| pk == &sorted_pks[part_idx]).unwrap()
    };
    let (primary, backup) =
        crate::consensus_node::primary_backup_validators_for_sender(&user_acct, 4);
    let (p_up, b_up) = (upstream_of(primary), upstream_of(backup));
    let filler_for_sender = SignedPasskeyTx {
        chain_id: DEFAULT_CHAIN_ID.into(),
        sender: user_acct,
        cred_id: "user".into(),
        nonce: 1,
        payload: SystemPrimitivePayload::TransferGas {
            to: user_acct,
            amount: 1,
        },
        signature: serde_bytes::ByteBuf::from(vec![
            0x5A;
            crate::consensus_node::MAX_MEMPOOL_BYTES_PER_SENDER - 1_024
        ]),
        record_witness: None,
    };
    for &idx in &[p_up, b_up] {
        assert_eq!(
            states[idx]
                .lock()
                .unwrap()
                .try_submit_tx(filler_for_sender.clone()),
            Ok(true)
        );
    }

    let fips_sk =
        fips204::ml_dsa_65::PrivateKey::try_from_bytes(*user_sk.raw_sk_bytes()).unwrap();
    let signed_tx = sign_passkey_tx(
        user_acct,
        "user",
        1,
        SystemPrimitivePayload::BurnRtaForGas {
            recipient: user_acct,
            gas_amount: 5,
            max_burn_urta: 10 * mint_rate,
        },
        Some(&fips_sk),
        None,
    );
    let raw_tx = cbor2::to_canonical_vec(&signed_tx).unwrap();
    let (status, _, body) = {
        let (s, ty, _, b) = forward_http_once(
            &gw,
            "POST",
            "/chain/tx",
            "application/cbor",
            &raw_tx,
            Duration::from_secs(3),
        )
        .unwrap();
        (s, ty, b)
    };
    assert_eq!(status, 429);
    let err_obj: ApiError = WireFormat::Cbor.decode(&body).unwrap();
    assert_eq!(err_obj.error, "MEMPOOL_SENDER_FULL");
    for idx in 0..4 {
        if idx != p_up && idx != b_up {
            assert_eq!(
                states[idx].lock().unwrap().mempool_len(),
                0,
                "429 MEMPOOL_SENDER_FULL must not fail over and spray non-(primary, backup) validators"
            );
        }
    }

    // Batch route also returns 429 when all items hit `MEMPOOL_SENDER_FULL`:
    let raw_batch = cbor2::to_canonical_vec(&vec![signed_tx.clone()]).unwrap();
    let (b_status, _, _, b_body) = forward_http_once(
        &gw,
        "POST",
        "/chain/tx/batch",
        "application/cbor",
        &raw_batch,
        Duration::from_secs(3),
    )
    .unwrap();
    assert_eq!(b_status, 429);
    let b_resp: TxBatchResponse = WireFormat::Cbor.decode(&b_body).unwrap();
    assert_eq!(
        b_resp.results[0].error.as_deref(),
        Some("MEMPOOL_SENDER_FULL")
    );

    // Now clear `user_acct`'s quota and fill all 4 validators' total 64 MiB mempool with other
    // senders (leaving < 2.1 KiB headroom so the ~3.4 KiB ML-DSA-65 `signed_tx` cannot fit):
    // `POST /chain/tx` and `POST /chain/tx/batch` must preserve `503 MEMPOOL_FULL` rather than
    // masking it as `502 Bad Gateway`!
    for st in &states {
        let mut g = st.lock().unwrap();
        g.apply_proposal_pool_cleanup(crate::consensus_node::ProposalPoolCleanup {
            permanently_rejected: std::collections::BTreeSet::from([
                filler_for_sender.signing_digest(),
            ]),
            ..Default::default()
        });
        for id in 0..80u128 {
            let other = AccountId::from_u128((1u128 << 64) + 50_000 + id);
            let big = SignedPasskeyTx {
                chain_id: DEFAULT_CHAIN_ID.into(),
                sender: other,
                cred_id: "k".into(),
                nonce: 1,
                payload: SystemPrimitivePayload::TransferGas {
                    to: other,
                    amount: 1,
                },
                signature: serde_bytes::ByteBuf::from(vec![0x5A; 1_000_000]),
                record_witness: None,
            };
            if g.try_submit_tx(big) == Err("MEMPOOL_FULL") {
                break;
            }
        }
        let mut hit_full = false;
        for id in 0..1_000u128 {
            let other = AccountId::from_u128((1u128 << 64) + 60_000 + id);
            let top_off = SignedPasskeyTx {
                chain_id: DEFAULT_CHAIN_ID.into(),
                sender: other,
                cred_id: "k".into(),
                nonce: 1,
                payload: SystemPrimitivePayload::TransferGas {
                    to: other,
                    amount: 1,
                },
                signature: serde_bytes::ByteBuf::from(vec![0x5A; 2_000]),
                record_witness: None,
            };
            if g.try_submit_tx(top_off) == Err("MEMPOOL_FULL") {
                hit_full = true;
                break;
            }
        }
        assert!(hit_full, "validator mempool should be topped off to < 2.1 KiB headroom");
    }

    let (full_status, _, _, full_body) = forward_http_once(
        &gw,
        "POST",
        "/chain/tx",
        "application/cbor",
        &raw_tx,
        Duration::from_secs(3),
    )
    .unwrap();
    assert_eq!(full_status, 503);
    let full_err: ApiError = WireFormat::Cbor.decode(&full_body).unwrap();
    assert_eq!(full_err.error, "MEMPOOL_FULL");

    let (bfull_status, _, _, bfull_body) = forward_http_once(
        &gw,
        "POST",
        "/chain/tx/batch",
        "application/cbor",
        &raw_batch,
        Duration::from_secs(3),
    )
    .unwrap();
    assert_eq!(bfull_status, 503);
    let bfull_resp: TxBatchResponse = WireFormat::Cbor.decode(&bfull_body).unwrap();
    assert_eq!(bfull_resp.results[0].error.as_deref(), Some("MEMPOOL_FULL"));

    gw_handle.shutdown();
    for h in val_handles {
        h.shutdown();
    }
}

/// Validators share their pending transactions: when one has no room, the others have none either,
/// and asking each of them would have the whole network check the signatures of a rejected batch.
#[test]
fn batch_stays_with_primary_and_backup_when_mempool_is_full() {
    // Delivers to validators 0 (primary) and 1 (backup) of four that give these answers. Returns
    // the final status code and how often each validator was asked.
    let deliver = |path: &str, answers: [(u16, serde_json::Value); 4]| {
        let stop = Arc::new(AtomicBool::new(false));
        let mut upstreams = Vec::new();
        let servers = answers.map(|(code, body)| {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            upstreams.push(listener.local_addr().unwrap().to_string());
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                let asked = Arc::new(AtomicUsize::new(0));
                let counter = Arc::clone(&asked);
                crate::validator_rpc::serve_http(
                    listener,
                    &stop,
                    MAX_RPC_BODY_BYTES,
                    move |stream, _| {
                        counter.fetch_add(1, Ordering::SeqCst);
                        write_json(stream, code, "Answer", body.clone());
                    },
                );
                asked.load(Ordering::SeqCst)
            })
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        let pool = UpstreamKeepAlivePool::new();
        let reply = deliver_to_primary_and_backup(&upstreams, &pool, 0, 1, path, b"tx", deadline);
        stop.store(true, Ordering::Release);
        (reply.unwrap().0, servers.map(|s| s.join().unwrap()))
    };
    let rejected = |code: u16, error: &str| {
        let results = json!([{ "accepted": false, "error": error }]);
        (code, json!({ "rejected_count": 1, "results": results }))
    };
    let full = || rejected(503, "MEMPOOL_FULL");
    let recovering = || rejected(503, "VALIDATOR_STORAGE_RECOVERING: cold boot");
    let accepted = || {
        let results = json!([{ "accepted": true }]);
        (202, json!({ "rejected_count": 0, "accepted_count": 1, "results": results }))
    };

    let batch = "/rpc/tx/batch";
    assert_eq!(deliver(batch, [full(), full(), accepted(), accepted()]), (503, [1, 1, 0, 0]));
    assert_eq!(deliver(batch, [recovering(), full(), accepted(), accepted()]), (503, [1, 1, 0, 0]));
    assert_eq!(deliver(batch, [full(), accepted(), accepted(), accepted()]), (202, [1, 1, 0, 0]));
    // An answer about the transactions says more than a full mempool.
    let invalid = || rejected(400, "PASSKEY_AUTH_REJECTED");
    assert_eq!(deliver(batch, [full(), invalid(), accepted(), accepted()]), (400, [1, 1, 0, 0]));

    // Validators that cannot serve requests are still passed over.
    assert_eq!(
        deliver(batch, [recovering(), recovering(), accepted(), accepted()]),
        (202, [1, 1, 1, 0])
    );
    // A single transaction still tries every validator.
    let one = || (503, json!({ "error": "MEMPOOL_FULL" }));
    assert_eq!(deliver("/rpc/tx", [one(), one(), one(), accepted()]), (202, [1, 1, 1, 1]));
}
