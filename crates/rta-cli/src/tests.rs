use super::*;

#[test]
fn tkd_output_conflict_preserves_the_existing_transport_key_pair() {
    let dir = env::temp_dir().join(format!("rta-cli-keypair-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let public = dir.join("public.json");
    let secret = dir.join("secret.cbor");
    fs::write(&public, b"old public").unwrap();
    fs::write(&secret, b"old secret").unwrap();
    let args = [
        "tkd",
        "keygen-tpk",
        "--format",
        "json",
        "--out-tpk",
        public.to_str().unwrap(),
        "--out-tsk",
        secret.to_str().unwrap(),
    ]
    .map(String::from);
    assert!(tkd::run(&args, "").unwrap_err().contains("conflicts"));
    let preserved =
        fs::read(&public).unwrap() == b"old public" && fs::read(&secret).unwrap() == b"old secret";
    fs::remove_file(public).unwrap();
    fs::remove_file(secret).unwrap();
    fs::remove_dir(dir).unwrap();
    assert!(preserved);
}

#[test]
fn cbor_chain_queries_use_the_selected_format() {
    use std::io::{BufRead, BufReader};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        for path in [
            "/chain/status",
            "/pki/status",
            "/chain/audit/smt",
            "/chain/reserve-votes",
            "/chain/status",
        ] {
            let (mut socket, _) = listener.accept().unwrap();
            let mut req = BufReader::new(&socket).lines().map(Result::unwrap);
            assert_eq!(req.next().unwrap(), format!("GET {path} HTTP/1.1"));
            let headers: Vec<_> = req.take_while(|s| !s.is_empty()).collect();
            assert!(headers.iter().any(|s| s == "Accept: application/cbor"));
            let body = WireFormat::Cbor
                .encode(&json!({"chainId": "standalone"}))
                .unwrap();
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .unwrap();
            socket.write_all(&body).unwrap();
        }
    });
    let args = ["--format=cbor".to_owned()];
    chain::status(&args, &url).unwrap();
    chain::audit_smt(&args, &url).unwrap();
    chain::reserve_votes(&args, &url).unwrap();
    assert_eq!(tkd_chain_id(&args, &url, false).unwrap(), "standalone");
    server.join().unwrap();
}

#[test]
fn tkd_chain_id_online_checks_gateway_and_zero_deadline_expires_cleanly() {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.starts_with("GET /chain/status HTTP/1.1"));
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
            }
            let body = br#"{"chainId":"rta-devnet-1"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
            stream.write_all(body).unwrap();
        }
    });

    let mismatch_args = vec!["--chain-id".into(), "rta-wrong-9".into()];
    let err = tkd_chain_id(&mismatch_args, &url, false).unwrap_err();
    assert!(err.contains("does not match gateway chain"), "{err}");

    let ok_args = vec!["--chain-id".into(), "rta-devnet-1".into()];
    assert_eq!(
        tkd_chain_id(&ok_args, &url, false).unwrap(),
        "rta-devnet-1"
    );
    server.join().unwrap();

    let err = match http_until("GET", &url, None, None, &[], Instant::now()) {
        Ok(_) => panic!("expected expired deadline"),
        Err(e) => e,
    };
    assert_eq!(err, "HTTP deadline expired");
}

#[test]
#[ignore = "waits past the ordinary 90-second HTTP deadline on loopback"]
fn long_post_waits_for_a_delayed_response_without_reposting() {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::mpsc;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/pki/tkd/derive", listener.local_addr().unwrap());
    let (tx, rx) = mpsc::channel();
    let client = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(240);
        let _ = tx.send(http_until_with_headers(
            "POST",
            &url,
            Some("application/jose+json"),
            None,
            &[],
            b"{}",
            deadline,
        ));
    });
    let (mut stream, _) = listener.accept().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    {
        let mut reader = BufReader::new(&mut stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line, "POST /pki/tkd/derive HTTP/1.1\r\n");
        loop {
            line.clear();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line == "\r\n" {
                break;
            }
        }
        let mut body = [0; 2];
        reader.read_exact(&mut body).unwrap();
        assert_eq!(&body, b"{}");
    }
    std::thread::sleep(Duration::from_secs(92));
    stream
        .write_all(
            b"HTTP/1.1 503 Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nonce",
        )
        .unwrap();
    drop(stream);
    let response = rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();
    assert_eq!(response.status, 503);
    assert_eq!(response.body, b"once");
    client.join().unwrap();
    listener.set_nonblocking(true).unwrap();
    assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
}

#[test]
fn account_tsa_and_beacon_fetch_use_the_same_proof_options() {
    let args = ["--cbor", "--known-landmark", "7", "--omit-pks"].map(String::from);
    for path in [
        "/chain/account/id/proof",
        "/pki/tsa/timestamp/00",
        "/chain/randomness/12",
    ] {
        let (url, fmt) = proof_request(path.into(), &args).unwrap();
        assert_eq!(url, format!("{path}?known_landmark=7&omit_pks=1"));
        assert_eq!(fmt, WireFormat::Cbor);
    }

    // Extension inference on `--out *.cbor` must also negotiate `application/cbor`
    // and reject conflicting explicit `--format json`.
    let inferred = ["--out", "/tmp/proof.cbor"].map(String::from);
    let (_, inferred_fmt) = proof_request("/chain/randomness/latest".into(), &inferred).unwrap();
    assert_eq!(inferred_fmt, WireFormat::Cbor);
    let conflict = ["--format", "json", "--out", "/tmp/proof.cbor"].map(String::from);
    assert!(proof_request("/chain/randomness/latest".into(), &conflict).is_err());
}

#[test]
fn keyfile_json_and_cbor_round_trip_without_format_mixing() {
    let dir = std::env::temp_dir().join(format!("rta-kf-wire-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let json_path = dir.join("alice.json");
    let cbor_path = dir.join("alice.cbor");
    let kf = KeyFile {
        version: 5,
        cred_id: "cred-test-1".into(),
        alg: "ES256".into(),
        account_id: AccountId::from_u128(1 << 80).to_string(),
        derivation_nonce: "42".into(),
        public_key: vec![0x04; 65].into(),
        secret_key: vec![0x11; 32].into(),
        jwk: AcmeJwk {
            kty: "EC".into(),
            alg: Some("ES256".into()),
            pub_b64: None,
            crv: Some("P-256".into()),
            x: Some("AA".into()),
            y: Some("BB".into()),
        },
    };
    kf.save(json_path.to_str().unwrap()).unwrap();
    kf.save(cbor_path.to_str().unwrap()).unwrap();
    assert!(
        kf.save_with_args(
            &["--format".into(), "cbor".into()],
            json_path.to_str().unwrap()
        )
        .is_err()
    );
    let from_json = KeyFile::load(json_path.to_str().unwrap()).unwrap();
    let from_cbor = KeyFile::load(cbor_path.to_str().unwrap()).unwrap();
    assert_eq!(from_json.account_id, kf.account_id);
    assert_eq!(from_json.public_key, kf.public_key);
    assert_eq!(from_json.secret_key, kf.secret_key);
    assert_eq!(from_cbor.account_id, kf.account_id);
    assert_eq!(from_cbor.public_key, kf.public_key);
    assert_eq!(from_cbor.secret_key, kf.secret_key);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mtc_prefers_tls_and_unpinned_inspection_requires_explicit_flag() {
    let urls = ["http://dev".into(), "https://public".into()];
    assert_eq!(mtc::preferred_mtc_log_prefix(&urls), Some("https://public"));
    assert_eq!(
        mtc::preferred_mtc_log_prefix(&urls[..1]),
        Some("http://dev")
    );
    let guidance = parse_http_url("https://public").unwrap_err();
    assert!(guidance.contains("--log-prefix http://") && guidance.contains("--url http://"));
    assert!(
        !load_cli_simplex_trust_bundle(&[])
            .unwrap()
            .verifier()
            .allow_unpinned
    );
    assert!(
        load_cli_simplex_trust_bundle(&["--allow-unpinned".into()])
            .unwrap()
            .verifier()
            .allow_unpinned
    );
}

#[test]
fn trusted_validator_file_must_agree_with_its_digest() {
    let json_file = std::env::temp_dir().join(format!("rta-roster-{}.json", std::process::id()));
    let cbor_file = std::env::temp_dir().join(format!("rta-roster-{}.cbor", std::process::id()));
    let roster = [[7u8; 1952]];
    let digest = compute_simplex_validator_set_digest(&roster);
    for pin in [[0u8; 32], digest] {
        let resp = ValidatorsRosterResponse {
            chain_id: DEFAULT_CHAIN_ID.into(),
            validator_count: 1,
            quorum: 1,
            consensus_pk_digest: pin.into(),
            wots_validator_set_root: None,
            validator_public_keys: vec![roster[0].to_vec().into()],
        };
        fs::write(&json_file, WireFormat::Json.encode_pretty(&resp).unwrap()).unwrap();
        let json_args = ["--trusted-pk".to_owned(), json_file.display().to_string()];
        assert_eq!(
            load_cli_simplex_trust_bundle(&json_args).is_ok(),
            pin == digest
        );
        if pin != [0u8; 32] {
            fs::write(&cbor_file, WireFormat::Cbor.encode(&resp).unwrap()).unwrap();
            let cbor_args = ["--trusted-pk".to_owned(), cbor_file.display().to_string()];
            assert!(load_cli_simplex_trust_bundle(&cbor_args).is_ok());
        }
    }
    let _ = fs::remove_file(json_file);
    let _ = fs::remove_file(cbor_file);
}

pub(super) fn first_header() -> rta_core::block::SimplexHeader {
    use rta_core::block::{SimplexHeader, SIMPLEX_HEADER_VERSION};
    use rta_core::mtc_plants::MtcSingleLogFrontier;

    let empty_frontier = MtcSingleLogFrontier::new(1);
    SimplexHeader {
        version: SIMPLEX_HEADER_VERSION,
        chain_id: DEFAULT_CHAIN_ID.to_string(),
        epoch: 0,
        view: 2,
        parent_view: 1,
        parent_digest: [0x11; 32].into(),
        proposer_validator_idx: 0,
        proposer_account: AccountId::GATEWAY_PROPOSER,
        height: 1,
        timestamp_unix_ms: 1_750_000_002_000,
        block_state_root: [0x22; 32].into(),
        header_hash: [0x33; 32].into(),
        state_root: [0x44; 32].into(),
        parent_header_log_root: empty_frontier.root_hash().into(),
        ct_mmb_root: [0x55; 32].into(),
        tx_subtree_root: [0x66; 32].into(),
        system_ops_subtree_root: [0x77; 32].into(),
        receipts_subtree_root: [0x88; 32].into(),
        witness_subtree_root: [0x99; 32].into(),
        tx_count: 0,
        system_op_count: 0,
        block_entropy: [0xAA; 32].into(),
        randao_reveal: [0xBB; 32].into(),
        next_randao_commit: [0xCC; 32].into(),
        latest_strong_beacon: [0xDD; 32].into(),
        latest_strong_beacon_round: 0,
        settled_strong_beacon: None,
    }
}

#[test]
fn verify_account_proof_offline_authenticates_all_simplex_tiers() {
    use rta_core::committee::{
        encode_commonware_varint_u64, rta_mldsa65_namespaced_payload, RTA_COMMONWARE_MLDSA65_CTX,
        RTA_SIMPLEX_BASE_NAMESPACE,
    };
    use rta_core::light_client::{
        test_stark_landmark, AccountProofResponse, QmdbStateProof, SimplexProofAuthCbor,
    };
    use rta_core::state_delta::{acct_state_key, decode_acct_value};

    // Real one-account vector from storage_engine::tests::portable_qmdb_matches_native_across_graft_boundaries.
    let id = AccountId::from_u128(1 << 80);
    let mut header = first_header();
    let root: [u8; 32] =
        hex::decode("f748c1ab016c33bfa5b726f1c6e67c6975fca6d759054506528f3031c52bd60b")
            .unwrap()
            .try_into()
            .unwrap();
    header.state_root = root.into();
    let proof_bytes = hex::decode(concat!(
        "a169496e636c7573696f6ea201581d02a5015000000000000100000000000000",
        "0000000401050707182a08050258c6020c000000000000000000000000000000",
        "00000000000000000000000000000000040002b15e4b42e1f4aae3ea33f821a3",
        "c635ed338c71ad5bbdd2f96b60f629d199ee57f85121f2cb81025823a232d446",
        "d446b8a6dd33b386e4daf13a509564fa75a11b00012c50785a40875293a2bbac",
        "e907621c10bbc81775e43e53c485cd4100543c281508a3729d49f29bacafe5b9",
        "d86e03f454a667f1316cad7680de9cfb938f90c34a6e4b8285ab134954d425b7",
        "c8477f4fc3bd807c564894b889dfff7307f788db44"
    ))
    .unwrap();
    let qmdb_proof: QmdbStateProof = cbor2::from_slice(&proof_bytes).unwrap();
    let proven_acct = match &qmdb_proof {
        QmdbStateProof::Inclusion { encoded_value, .. } => {
            decode_acct_value(&id, encoded_value).unwrap()
        }
        _ => panic!("expected inclusion"),
    };
    let mut env = SimplexStateProofCbor {
        state_key: acct_state_key(&id).into(),
        proof: qmdb_proof,
        target_header: header.clone(),
        auth: SimplexProofAuthCbor::Landmark {
            landmark_id: 1,
            landmark_tree_size: 1,
            inclusion_proof: vec![].into(),
        },
    };
    let dir = std::env::temp_dir().join(format!("rta-account-proof-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("proof");
    let json_file = dir.join("proof.json");
    let landmarks = dir.join("landmarks.cbor");
    let landmarks_json = dir.join("landmarks.json");
    let roster = dir.join("validators.json");
    let verify_file = |target: &Path, extra: &[&str]| {
        let mut args = vec!["--proof".to_owned(), target.display().to_string()];
        args.extend(extra.iter().map(|s| s.to_string()));
        verify_cli_account_proof(&args, "")
    };
    let verify = |extra: &[&str]| verify_file(&file, extra);
    let check = |report: Value| {
        assert_eq!(report["status"], "VALID");
        assert_eq!(report["accountId"], id.to_string());
        assert_eq!(report["account"]["liquidUrta"], 42);
        assert_eq!(report["account"]["txNonce"], 7);
        assert_eq!(report["exists"], true);
    };
    let (lm, pin) = test_stark_landmark(&header);
    let anchor = verify_l1_landmark_record(&lm, None, Some(&pin)).unwrap();
    let pin = hex::encode(pin);
    fs::write(&landmarks, WireFormat::Cbor.encode(&vec![anchor.clone()]).unwrap()).unwrap();
    fs::write(
        &landmarks_json,
        WireFormat::Json.encode_pretty(&vec![anchor]).unwrap(),
    )
    .unwrap();
    let compact = cbor2::to_canonical_vec(&env).unwrap();
    assert!(compact.len() < 1024);
    fs::write(&file, compact).unwrap();

    // A pinned digest must reject a STARK proof made by some other validator set.
    let stark = AccountProofResponse {
        account_id: id,
        exists: true,
        account_state_hash: None,
        account: None,
        proof: StateProofEnvelope::Simplex(SimplexStateProofCbor {
            auth: SimplexProofAuthCbor::Stark {
                landmark: Box::new(lm.clone()),
                inclusion_proof: vec![].into(),
            },
            ..env.clone()
        }),
    };
    assert!(!stark.verify_existing(Some(&id), None).unwrap().consensus_pk_pinned);
    assert_eq!(
        stark.verify_existing(Some(&id), Some(&[7; 32])).unwrap_err(),
        "SIMPLEX_PROOF_UNPINNED"
    );

    assert!(verify(&[]).is_err());
    check(verify(&["--landmarks", landmarks.to_str().unwrap()]).unwrap());
    check(verify(&["--landmarks", landmarks_json.to_str().unwrap()]).unwrap());

    // Exercise the gateway request and binary response through the same CLI entry point.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let full_resp = AccountProofResponse {
        account_id: id,
        exists: true,
        account_state_hash: Some(proven_acct.canonical_hash().into()),
        account: Some(proven_acct.clone()),
        proof: StateProofEnvelope::Simplex(env.clone()),
    };
    let response = WireFormat::Cbor.encode(&full_resp).unwrap();
    let server = std::thread::spawn(move || {
        use std::io::{BufRead, BufReader};
        let (mut socket, _) = listener.accept().unwrap();
        let mut request = BufReader::new(&socket).lines().map(Result::unwrap);
        assert_eq!(
            request.next().unwrap(),
            format!("GET /chain/account/{id}/proof?known_landmark=1&omit_pks=1 HTTP/1.1")
        );
        let headers: Vec<_> = request.take_while(|s| !s.is_empty()).collect();
        assert!(headers.iter().any(|s| s == "Accept: application/cbor"));
        write!(
            socket,
            "HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\n\r\n",
            response.len()
        )
        .unwrap();
        socket.write_all(&response).unwrap();
    });
    let args = [
        "--id",
        &id.to_string(),
        "--known-landmark",
        "1",
        "--omit-pks",
        "--cbor",
        "--landmarks",
        landmarks.to_str().unwrap(),
    ]
    .map(String::from);
    check(verify_cli_account_proof(&args, &url).unwrap());
    server.join().unwrap();

    env.auth = SimplexProofAuthCbor::Stark {
        landmark: Box::new(lm),
        inclusion_proof: vec![].into(),
    };
    fs::write(&file, cbor2::to_canonical_vec(&env).unwrap()).unwrap();
    check(verify(&["--id", &id.to_string(), "--wots-root", &pin]).unwrap());
    assert!(verify(&["--allow-unpinned", "--wots-root", &"00".repeat(32)]).is_err());

    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0x76; 32]);
    let pk = pk.into_bytes();
    let digest = compute_simplex_validator_set_digest(&[pk]);
    let mut subject = vec![];
    for n in [header.epoch, header.view, header.parent_view] {
        encode_commonware_varint_u64(n, &mut subject);
    }
    subject.extend_from_slice(&header.simplex_digest());
    let ns = [RTA_SIMPLEX_BASE_NAMESPACE, b"_FINALIZE"].concat();
    let payload = rta_mldsa65_namespaced_payload(&ns, &subject);
    let signature = sk.try_sign(&payload, RTA_COMMONWARE_MLDSA65_CTX).unwrap();
    env.auth = SimplexProofAuthCbor::Mldsa65 {
        validator_set_digest: digest.into(),
        validator_pks: vec![pk.to_vec().into()],
        ancestry_proof: None,
        signatures: vec![(0, signature.to_vec().into())],
    };
    // Forged display fields in AccountProofResponse JSON MUST be rejected!
    let mut forged_acct = proven_acct.clone();
    forged_acct.liquid_urta = 123456;
    let forged_resp = AccountProofResponse {
        account_id: id,
        exists: true,
        account_state_hash: Some(proven_acct.canonical_hash().into()),
        account: Some(forged_acct),
        proof: StateProofEnvelope::Simplex(env.clone()),
    };
    fs::write(
        &json_file,
        WireFormat::Json.encode_pretty(&forged_resp).unwrap(),
    )
    .unwrap();
    assert!(verify_file(
        &json_file,
        &["--validator-set-digest", &hex::encode(digest)]
    )
    .is_err());

    // Valid AccountProofResponse JSON authenticates identically to CBOR!
    let valid_json_resp = AccountProofResponse {
        account_id: id,
        exists: true,
        account_state_hash: Some(proven_acct.canonical_hash().into()),
        account: Some(proven_acct),
        proof: StateProofEnvelope::Simplex(env.clone()),
    };
    fs::write(
        &json_file,
        WireFormat::Json.encode_pretty(&valid_json_resp).unwrap(),
    )
    .unwrap();
    assert_eq!(verify_file(&json_file, &[]).unwrap_err(), "SIMPLEX_PROOF_UNPINNED");
    assert_eq!(
        verify_file(&json_file, &["--allow-unpinned"]).unwrap()["status"],
        "UNPINNED"
    );
    check(
        verify_file(
            &json_file,
            &["--validator-set-digest", &hex::encode(digest)],
        )
        .unwrap(),
    );
    assert!(verify_file(
        &json_file,
        &[
            "--allow-unpinned",
            "--id",
            &AccountId::from_u128(1 << 81).to_string()
        ]
    )
    .is_err());
    if let SimplexProofAuthCbor::Mldsa65 { validator_pks, .. } = &mut env.auth {
        validator_pks.clear();
    }
    let args = ["--trusted-pk", roster.to_str().unwrap()];
    fs::write(
        &roster,
        json!({"validator_public_keys":[hex::encode(pk)]}).to_string(),
    )
    .unwrap();
    fs::write(&file, cbor2::to_canonical_vec(&env).unwrap()).unwrap();
    check(verify(&args).unwrap());
    if let QmdbStateProof::Inclusion { proof_bytes, .. } = &mut env.proof {
        *proof_bytes.as_mut_slice().last_mut().unwrap() ^= 1;
    }
    fs::write(&file, cbor2::to_canonical_vec(&env).unwrap()).unwrap();
    assert_eq!(verify(&args).unwrap_err(), "QMDB_ROOT_MISMATCH");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn allow_unpinned_tofu_still_rejects_forged_or_empty_stark_landmarks() {
    use rta_core::light_client::FinalityCheckpointStatement;
    let header = first_header();
    let post_root = header.header_leaf_hash();
    let forged_record = L1LandmarkRecord {
        landmark_id: 1,
        epoch: 0,
        epoch_landmark_idx: 0,
        tree_size: 1,
        post_header_log_root: post_root.into(),
        header,
        prev_frontier_peaks: Vec::new(),
        auth: L1LandmarkAuthProof::Stark {
            statement: FinalityCheckpointStatement {
                validator_set_root: [0x01; 32].into(),
                checkpoint_digest: [0x02; 32].into(),
                checkpoint_slot: 0,
                quorum_threshold: 3,
                tree_depth: 2,
                slot_tree_depth: 11,
                epoch_landmark_idx: 0,
                validator_count: 4,
            },
            stark_proof: Vec::<u8>::new().into(),
        },
    };
    let mut trust = CliSimplexTrustOwned::default();
    assert!(
        trust.read_landmark(&forged_record, true).is_err(),
        "--allow-unpinned must still verify the STARK proof instead of accepting empty bytes"
    );
}

#[test]
fn verify_tkd_key_accepts_wots_root_landmarks_and_reports_retired_k0() {
    use rta_core::chain_kernel::{EmissionEmaState, GasRateState};
    use rta_core::light_client::{
        test_single_leaf_qmdb_inclusion_proof, test_stark_landmark, SimplexProofAuthCbor,
    };
    use rta_core::pq_tkd::run_pq_tkd_dkg_with_rho;
    use rta_core::shamir::setup_pairwise_prf_network;
    use rta_core::state_delta::{encode_global_value, global_state_key, GlobalEconomicsState};

    let mut rng = os_seeded_rng();
    let books = setup_pairwise_prf_network(3, &mut rng);
    let (mpk, _) =
        run_pq_tkd_dkg_with_rho(1, 2, &[1, 2, 3], 1, &books, [0x59; 32], &mut rng).unwrap();
    let key_id = mpk.master_key_id().unwrap();
    let mpk_cbor = cbor2::to_canonical_vec(&mpk).unwrap();

    let dir = std::env::temp_dir().join(format!("rta-verify-tkd-key-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let out_mpk = dir.join("mpk.cbor");
    let landmarks_file = dir.join("landmarks.cbor");

    for (retired, use_landmark) in [(false, false), (true, true)] {
        let mut header = first_header();
        let mut accounting = rta_core::threshold::Accounting::genesis(key_id);
        accounting.master.retired = retired;
        let g = GlobalEconomicsState {
            height: header.height,
            last_block_timestamp_ms: header.timestamp_unix_ms,
            total_liquid_and_locked_supply_urta: 0,
            cumulative_burned_urta: 0,
            cumulative_slashed_urta: 0,
            total_gas_supply: 0,
            stake_header: Default::default(),
            records: None,
            cumulative_gas_minted: 0,
            cumulative_gas_consumed: 0,
            cumulative_gas_refunded: 0,
            gas_rate: GasRateState::genesis(header.height),
            emission_ema: EmissionEmaState::genesis(header.height),
            validator_reward_carry_urta: 0,
            signer_reward_carry_urta: 0,
            next_call_id: 1,
            threshold_accounting: accounting,
            next_bundle_id: 1,
            clock_genesis_unix_ms: 0,
            genesis_unix_ms: 0,
            fast_beacon: [0u8; 32].into(),
            latest_strong_beacon: [0u8; 32].into(),
            latest_strong_beacon_round: 0,
            beacon_window_blocks: 30,
            beacon_l1_validators: Vec::new(),
            beacon_window_slots: 30,
            active_beacon_round_start_height: 1,
            active_beacon_round_start_slot: 0,
            active_beacon_batch_id: None,
            frozen_beacon: None,
            seeded_beacon_round: None,
        };
        let g_key = global_state_key();
        let g_val = encode_global_value(&g).unwrap();
        let (state_root, qmdb_proof) = test_single_leaf_qmdb_inclusion_proof(&g_key, &g_val);
        header.state_root = state_root.into();

        let (lm, wots_pin) = test_stark_landmark(&header);
        let anchor = verify_l1_landmark_record(&lm, None, Some(&wots_pin)).unwrap();
        fs::write(
            &landmarks_file,
            cbor2::to_canonical_vec(&vec![anchor]).unwrap(),
        )
        .unwrap();

        let auth = if use_landmark {
            SimplexProofAuthCbor::Landmark {
                landmark_id: 1,
                landmark_tree_size: 1,
                inclusion_proof: vec![].into(),
            }
        } else {
            SimplexProofAuthCbor::Stark {
                landmark: Box::new(lm),
                inclusion_proof: vec![].into(),
            }
        };
        let keys_resp = rta_core::light_client::TkdKeysResponse {
            legacy_master_key_id: key_id.into(),
            master_key_id: None,
            mpk: Some(mpk.clone()),
            directory: None,
            primary_proof: StateProofEnvelope::Simplex(SimplexStateProofCbor {
                state_key: g_key.into(),
                proof: qmdb_proof,
                target_header: header.clone(),
                auth,
            }),
            directory_proof: None,
            budget_proof: None,
        };
        let wire_fmt = if use_landmark {
            WireFormat::Cbor
        } else {
            WireFormat::Json
        };
        let body = wire_fmt.encode(&keys_resp).unwrap();
        let target_out = if use_landmark {
            out_mpk.clone()
        } else {
            dir.join("mpk.json")
        };

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let expected_path = if use_landmark {
            format!(
                "GET /pki/tkd/keys/{}?known_landmark=1 HTTP/1.1",
                hex::encode(key_id)
            )
        } else {
            format!("GET /pki/tkd/keys/{} HTTP/1.1", hex::encode(key_id))
        };
        let expected_accept = format!("Accept: {}", wire_fmt.content_type());
        let ct = wire_fmt.content_type();
        let server = std::thread::spawn(move || {
            use std::io::{BufRead, BufReader};
            let (mut socket, _) = listener.accept().unwrap();
            let mut req = BufReader::new(&socket).lines().map(Result::unwrap);
            assert_eq!(req.next().unwrap(), expected_path);
            let headers: Vec<_> = req.take_while(|s| !s.is_empty()).collect();
            assert!(headers.iter().any(|h| h == &expected_accept), "{headers:?}");
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .unwrap();
            socket.write_all(&body).unwrap();
        });

        let mut args = vec![
            "tkd".to_string(),
            "verify-key".to_string(),
            "--chain-id".to_string(),
            header.chain_id.clone(),
            "--key-id".to_string(),
            hex::encode(key_id),
            "--min-height".to_string(),
            "1".to_string(),
            "--out".to_string(),
            target_out.display().to_string(),
        ];
        if use_landmark {
            args.extend([
                "--cbor".to_string(),
                "--landmarks".to_string(),
                landmarks_file.display().to_string(),
                "--known-landmark".to_string(),
                "1".to_string(),
            ]);
        } else {
            args.extend(["--wots-root".to_string(), hex::encode(wots_pin)]);
        }
        let report = verify_cli_tkd_key(&args, &url).unwrap();
        server.join().unwrap();

        assert_eq!(report["status"], if retired { "Retired" } else { "Active" });
        if use_landmark {
            assert_eq!(fs::read(&target_out).unwrap(), mpk_cbor);
        } else {
            let decoded_mpk: PqTkdMasterPublicKey =
                WireFormat::Json.decode(&fs::read(&target_out).unwrap()).unwrap();
            assert_eq!(decoded_mpk, mpk);
        }
    }

    // Reject missing trust or `--allow-unpinned`.
    let unpinned_args = [
        "tkd",
        "verify-key",
        "--chain-id",
        DEFAULT_CHAIN_ID,
        "--key-id",
        &hex::encode(key_id),
        "--min-height",
        "1",
        "--out",
        out_mpk.to_str().unwrap(),
    ]
    .map(String::from);
    assert!(verify_cli_tkd_key(&unpinned_args, "http://127.0.0.1:9").is_err());
    let mut allow_flag = unpinned_args.to_vec();
    allow_flag.push("--allow-unpinned".into());
    assert!(verify_cli_tkd_key(&allow_flag, "http://127.0.0.1:9").is_err());

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cli_errors_keep_the_server_details_and_explain_missing_pins() {
    let plain = WireFormat::Cbor.encode(&ApiError::new("NOPE")).unwrap();
    assert_eq!(format_http_error_body(WireFormat::Cbor, &plain), "NOPE");
    let locked = ApiError {
        retry_after_secs: Some(9),
        unlock_unix_secs: Some(1_800_000_000),
        ..ApiError::new("TIMELOCK_LOCKED")
    };
    for fmt in [WireFormat::Json, WireFormat::Cbor] {
        let text = format_http_error_body(fmt, &fmt.encode(&locked).unwrap());
        for part in ["TIMELOCK_LOCKED", "1800000000", "\"retry_after_secs\":9"] {
            assert!(text.contains(part), "{text}");
        }
    }
    let hint = explain_unpinned("BEACON_PROOF_UNPINNED".into());
    assert!(hint.starts_with("BEACON_PROOF_UNPINNED: ") && hint.contains("--consensus-pk-digest"));
    assert_eq!(explain_unpinned("BEACON_PROOF_INVALID".into()), "BEACON_PROOF_INVALID");
}

#[test]
fn cbor_burn_gas_quotes_and_submits_in_selected_format_and_surfaces_http_errors() {
    use std::io::{BufRead, BufReader};

    let dir = env::temp_dir().join(format!("rta-cli-burn-gas-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let key_path = dir.join("alice.cbor");
    keys::keygen(&[
        "keygen".into(),
        "--alg".into(),
        "es256".into(),
        "--out".into(),
        key_path.to_str().unwrap().into(),
    ])
    .unwrap();
    let kf = KeyFile::load(key_path.to_str().unwrap()).unwrap();
    let acct_id = kf.account_id().unwrap();
    let acct_path = format!("/chain/account/{}", kf.account_id);

    let acct_view = ChainAccountView {
        account_id: acct_id,
        is_system_reserved: false,
        system_id: None,
        pq_lock: false,
        l2_reward_active: false,
        key_epoch: 1,
        tx_nonce: 3,
        liquid_urta: 10_000_000,
        spendable_liquid_urta: Some(10_000_000),
        l1_self_bond_urta: 0,
        l2_signer_bond_urta: 0,
        stake: None,
        outbound_delegated_urta: 0,
        inbound_delegated_urta: 0,
        unbonding_total_urta: 0,
        vesting: None,
        minted_gas: 0,
        received_gas: 0,
        locked_governance_gas: 0,
        locked_storage_gas: 0,
        total_gas: 0,
        guardian_account: None,
        guardian_policy_ref: None,
        pending_recovery: None,
        recovery_frozen_until_unix_ms: 0,
        reserve_rate_vote_urta: None,
        pending_validator_rewards_urta: None,
        pending_signer_rewards_urta: None,
        credential_count: 1,
        credentials: vec![],
        delegations: vec![],
    };

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let acct_path_srv = acct_path.clone();
    let acct_body = WireFormat::Cbor.encode(&acct_view).unwrap();
    let status_body = WireFormat::Cbor
        .encode(&json!({
            "chainId": "standalone",
            "gas": { "nextBlockMintRateUrta": 1_000u64 },
        }))
        .unwrap();
    let adm_body = WireFormat::Cbor
        .encode(&AdmissionResponse {
            accepted: true,
            ..Default::default()
        })
        .unwrap();
    let err_body = WireFormat::Cbor.encode(&ApiError::new("NODE_BUSY")).unwrap();

    let server = std::thread::spawn(move || {
        // First call: happy path (nonce status, nonce acct, quote status, quote acct, POST tx).
        // Second call: quote status returns 503 CBOR ApiError (nonce status, nonce acct, 503 status).
        let steps: Vec<(&str, &str, u16, &str, Vec<u8>)> = vec![
            ("GET", "/chain/status", 200, "OK", status_body.clone()),
            ("GET", &acct_path_srv, 200, "OK", acct_body.clone()),
            ("GET", "/chain/status", 200, "OK", status_body.clone()),
            ("GET", &acct_path_srv, 200, "OK", acct_body.clone()),
            ("POST", "/chain/tx", 200, "OK", adm_body),
            ("GET", "/chain/status", 200, "OK", status_body),
            ("GET", &acct_path_srv, 200, "OK", acct_body),
            ("GET", "/chain/status", 503, "Service Unavailable", err_body),
        ];
        for (method, path, code, reason, resp_body) in steps {
            let (mut socket, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&mut socket);
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
            assert_eq!(req_line.trim_end(), format!("{method} {path} HTTP/1.1"));
            let mut headers = Vec::new();
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let trimmed = line.trim_end();
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap();
                    }
                }
                headers.push(trimmed.to_string());
            }
            assert!(
                headers.iter().any(|h| h == "Accept: application/cbor"),
                "{method} {path}: {headers:?}"
            );
            if method == "POST" {
                assert!(
                    headers.iter().any(|h| h == "Content-Type: application/cbor"),
                    "{headers:?}"
                );
                let mut req_body = vec![0u8; content_len];
                reader.read_exact(&mut req_body).unwrap();
                let tx: rta_core::chain_kernel::SignedPasskeyTx =
                    WireFormat::Cbor.decode(&req_body).unwrap();
                assert_eq!(tx.nonce, 4);
                match tx.payload {
                    SystemPrimitivePayload::BurnRtaForGas {
                        gas_amount,
                        max_burn_urta,
                        ..
                    } => {
                        assert_eq!(gas_amount, 5);
                        // 0 gas on account => inline-mint 5 + 1 = 6 Gas @ 1000 uRTA + 12.5% slippage = 6750
                        assert_eq!(max_burn_urta, 6_750);
                    }
                    other => panic!("unexpected payload: {other:?}"),
                }
            }
            write!(
                socket,
                "HTTP/1.1 {code} {reason}\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            )
            .unwrap();
            socket.write_all(&resp_body).unwrap();
        }
    });

    let args = [
        "tx",
        "burn-gas",
        "--key",
        key_path.to_str().unwrap(),
        "--gas",
        "5",
        "--cbor",
    ]
    .map(String::from);
    chain::tx(&args, &url).unwrap();

    let err = chain::tx(&args, &url).unwrap_err();
    assert!(
        err.contains("HTTP 503") && err.contains("NODE_BUSY"),
        "expected HTTP 503 NODE_BUSY, got: {err}"
    );
    server.join().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn keygen_and_vanity_reject_format_extension_conflicts_early() {
    let dir = env::temp_dir().join(format!("rta-cli-keys-conflict-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let json_key = dir.join("alice.json");

    // Impossible 9-char vanity prefix proves validation happens before keygen/mining.
    let err = keys::keygen(&[
        "keygen".into(),
        "--alg".into(),
        "es256".into(),
        "--format".into(),
        "cbor".into(),
        "--prefix".into(),
        "ZZZZZZZZZ".into(),
        "--out".into(),
        json_key.to_str().unwrap().into(),
    ])
    .unwrap_err();
    assert!(err.contains("conflicts"), "{err}");
    assert!(!json_key.exists());

    fs::write(&json_key, b"untouched").unwrap();
    let err = keys::vanity(&[
        "vanity".into(),
        "--key".into(),
        json_key.to_str().unwrap().into(),
        "--format".into(),
        "cbor".into(),
        "--prefix".into(),
        "ZZZZZZZZZ".into(),
    ])
    .unwrap_err();
    assert!(err.contains("conflicts"), "{err}");
    assert_eq!(fs::read(&json_key).unwrap(), b"untouched");

    // Trailing or value-less `--out` on `vanity --key` must fail instead of overwriting `--key`.
    for bad_args in [
        vec![
            "vanity".into(),
            "--prefix".into(),
            "A".into(),
            "--key".into(),
            json_key.to_str().unwrap().into(),
            "--out".into(),
        ],
        vec![
            "vanity".into(),
            "--prefix".into(),
            "A".into(),
            "--key".into(),
            json_key.to_str().unwrap().into(),
            "--out".into(),
            "--json".into(),
        ],
    ] {
        let err = keys::vanity(&bad_args).unwrap_err();
        assert!(err.contains("--out"), "{err}");
        assert_eq!(fs::read(&json_key).unwrap(), b"untouched");
    }

    let missing_out = keys::keygen(&["keygen".into(), "--out".into()]).unwrap_err();
    assert!(missing_out.contains("--out"), "{missing_out}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn threshold_order_and_staged_tx_reject_cross_format_mixing_and_honor_rta_format() {
    let dir = env::temp_dir().join(format!("rta-cli-order-fmt-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // Validate `resolve_input_wire_format_with_env` directly without mutating process-wide env.
    assert!(
        resolve_input_wire_format_with_env(&[], Some("xml"), "order.cbor", WireFormat::Cbor)
            .is_err()
    );
    assert_eq!(
        resolve_input_wire_format_with_env(&[], Some("json"), "order.cbor", WireFormat::Cbor)
            .unwrap(),
        WireFormat::Cbor
    );
    assert!(
        resolve_input_wire_format_with_env(&[], Some("json"), "order_blob", WireFormat::Cbor)
            .is_err()
    );
    assert_eq!(
        resolve_input_wire_format_with_env(&[], Some("cbor"), "order_blob", WireFormat::Cbor)
            .unwrap(),
        WireFormat::Cbor
    );

    let key_path = dir.join("alice.json");
    keys::keygen(&[
        "keygen".into(),
        "--alg".into(),
        "es256".into(),
        "--out".into(),
        key_path.to_str().unwrap().into(),
    ])
    .unwrap();

    let order_cbor = dir.join("order.cbor");
    let order_json = dir.join("order.json");
    fs::write(&order_cbor, b"not-read-on-ext-conflict").unwrap();
    fs::write(&order_json, b"{}").unwrap();

    let err_cbor_vs_json = threshold::run(
        &[
            "threshold".into(),
            "order".into(),
            "--format".into(),
            "json".into(),
            "--cbor-file".into(),
            order_cbor.to_str().unwrap().into(),
            "--url".into(),
            "http://127.0.0.1:9".into(),
        ],
        "http://127.0.0.1:9",
    )
    .unwrap_err();
    assert!(err_cbor_vs_json.contains("conflicts"), "{err_cbor_vs_json}");

    let err_json_vs_cbor = threshold::run(
        &[
            "threshold".into(),
            "order".into(),
            "--cbor".into(),
            "--file".into(),
            order_json.to_str().unwrap().into(),
            "--url".into(),
            "http://127.0.0.1:9".into(),
        ],
        "http://127.0.0.1:9",
    )
    .unwrap_err();
    assert!(err_json_vs_cbor.contains("conflicts"), "{err_json_vs_cbor}");

    // Staged `tx replenish-tkd` must also reject format conflicts before fetching account nonce.
    let pool_payload = SystemPrimitivePayload::ReplenishTkdPerturbationPool {
        epoch: 1,
        new_capacity: 16,
        new_share_commitments: BTreeMap::new(),
        votes: BTreeMap::new(),
    };
    let pool_blob = dir.join("pool_no_ext");
    fs::write(&pool_blob, WireFormat::Cbor.encode(&pool_payload).unwrap()).unwrap();
    let err_tx_mix = chain::tx(
        &[
            "tx".into(),
            "replenish-tkd".into(),
            "--key".into(),
            key_path.to_str().unwrap().into(),
            "--file".into(),
            pool_blob.to_str().unwrap().into(),
            "--format".into(),
            "json".into(),
        ],
        "http://127.0.0.1:9",
    )
    .unwrap_err();
    assert!(err_tx_mix.contains("conflicts"), "{err_tx_mix}");

    let _ = fs::remove_dir_all(&dir);
}
