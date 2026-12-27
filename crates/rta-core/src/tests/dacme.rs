use super::*;

/// dACME attestors corroborate domain control under their OWN quorum and never pick the
/// signers: shrinking the attestor set to 7 lowers the per-SAN quorum to 5 while the 9-of-13
/// ICA committee still signs, and two SANs no longer need a common attestor subset.
#[test]
fn test_dacme_attestor_quorum_is_independent_of_the_ica_signing_committee() {
    use crate::chain_kernel::{bft_quorum, QueuedThresholdSyscall};

    // `n - floor((n - 1) / 3)`: `2f + 1` for `n = 3f + 1`; an empty set fails closed.
    for (n, q) in [(0, 1), (1, 1), (3, 3), (4, 3), (7, 5), (13, 9), (14, 10), (16, 11), (64, 43)] {
        assert_eq!(bft_quorum(n), q, "bft_quorum({n})");
        if n > 0 {
            let f = (n - 1) / 3;
            assert!(2 * q >= n + f + 1, "n = {n}: two quorums must share f + 1 members");
            assert!(q + f <= n, "n = {n}: a quorum must survive f silent members");
        }
    }

    let mut rng = ChaCha20Rng::seed_from_u64(0xDAC3_0001);
    let (mut chain, attestor_sks) = boot_test_sovereign_chain();
    assert_eq!((chain.dacme_quorum(), chain.ica_transcript.threshold), (9, 9));
    chain.dacme_attestor_pks.retain(|id, _| *id <= 7);
    assert_eq!((chain.dacme_quorum(), chain.ica_transcript.threshold), (5, 9));

    let proposer = AccountId::GATEWAY_PROPOSER;
    let (alice, alice_sk) = open_test_staker(&mut chain, &mut rng, "a1", 0);
    chain
        .faucet_credit_devnet(alice, None, 0, 500 * MICRO_QTN, 2_000)
        .unwrap();
    let (sub_pk, _) = keygen_ml_dsa_65(&mut rng);
    let sub_pk_b = sub_pk.into_bytes();
    let spki_h: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&sub_pk_b)).into();
    let at = chain.height;
    let attest = |domain: &str, ids: &[u32], tag: u64| -> Vec<DAcmeReplicaAttestation> {
        ids.iter()
            .map(|&id| {
                DAcmeReplicaAttestation::sign_bound(
                    id,
                    domain.into(),
                    true,
                    true,
                    spki_h,
                    alice,
                    at,
                    at + 100,
                    tag * 100 + u64::from(id),
                    &attestor_sks[&id],
                )
            })
            .collect()
    };
    let request = |atts: Vec<DAcmeReplicaAttestation>| {
        sign_passkey_tx(
            alice,
            "a1",
            1,
            SystemPrimitivePayload::RequestThresholdX509Cert {
                org_claim_ref: None,
                validity_days_override: None,
                profile: crate::x509::CertProfile::EndEntityTlsServer,
                uri_sans: vec![],
                email_sans: vec![],
                common_name: "a.dmsg.net".into(),
                dns_sans: vec!["a.dmsg.net".into(), "b.dmsg.net".into()],
                subject_pk: sub_pk_b.into(),
                dacme_attestations: atts,
                shortlived: false,
            },
            Some(&alice_sk),
            None,
        )
    };

    // 4 member attestors for one SAN fall short of 5; ex-attestors 8 and 9 do not count.
    let mut short = attest("a.dmsg.net", &[1, 2, 3, 4, 8, 9], 1);
    short.extend(attest("b.dmsg.net", &[3, 4, 5, 6, 7], 2));
    let err = chain
        .produce_and_finalize_block(proposer, vec![request(short)])
        .unwrap_err();
    assert!(err.contains("DACME_QUORUM_REQUIRED") && err.contains("4/5"), "{err}");

    // 5 attestors per SAN suffice although only {3, 4, 5} vouched for both SANs, and the
    // queued signing quorum is the ICA committee's own, not a subset of the attestors.
    let mut ok = attest("a.dmsg.net", &[1, 2, 3, 4, 5], 3);
    ok.extend(attest("b.dmsg.net", &[3, 4, 5, 6, 7], 4));
    chain.produce_and_finalize_block(proposer, vec![request(ok)]).unwrap();
    match chain.pending_syscalls.last() {
        Some(QueuedThresholdSyscall::ThresholdX509Sign { signer_quorum, .. }) => {
            assert_eq!(*signer_quorum, (1..=9).collect::<Vec<NodeId>>());
        }
        other => panic!("expected a queued ThresholdX509Sign, got {other:?}"),
    }

    // Stage 2: the 9-of-13 ICA replicas sign the certificate.
    chain.produce_and_finalize_block(proposer, vec![]).unwrap();
    assert!(chain.pending_syscalls.is_empty());
    assert!(chain
        .completed_receipts
        .values()
        .any(|r| matches!(r, ThresholdSyscallReceipt::X509CertificateIssued { .. })));
}

/// HTTP ACME `dACME` validation & finalize must strictly enforce `dacme_attestor_pks`:
/// - an empty `dacme_attestor_pks` fails closed (`0/1`) instead of accepting all 13 replicas;
/// - shrinking `dacme_attestor_pks` to `1..=7` counts only members (never `8..=13`);
/// - rotating `dacme_attestor_pks` away from the attestors stored on an already-valid authz
///   blocks `/acme/finalize` (`0/5`).
#[test]
fn test_http_acme_dacme_filters_by_dacme_attestor_pks_and_fails_closed() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use fips204::traits::Signer as _;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    // Loopback HTTP-01 responder answering `200 OK` with whatever keyAuthorization is staged.
    let http01_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let http01_port = http01_listener.local_addr().unwrap().port();
    http01_listener.set_nonblocking(true).unwrap();
    let staged_ka = Arc::new(Mutex::new(String::new()));
    let stop = Arc::new(AtomicBool::new(false));
    {
        let staged_ka = Arc::clone(&staged_ka);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match http01_listener.accept() {
                    Ok((mut conn, _)) => {
                        // macOS sockets inherit the listener's non-blocking mode. Without this the
                        // reply can precede the request and the close resets the connection.
                        conn.set_nonblocking(false).unwrap();
                        let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 1024];
                        let _ = conn.read(&mut buf);
                        let body = staged_ka.lock().unwrap().clone();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = conn.write_all(resp.as_bytes());
                        let _ = conn.flush();
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
    }

    let (gw_addr, shared_st) =
        start_cached_test_qtn_acme_cluster("127.0.0.1:0", http01_port, 0, false);
    let base_url = format!("http://{}", gw_addr);
    // Disable CAA lookups in this unit test so no external DNS is touched.
    shared_st.lock().unwrap().config.dns_resolver = None;

    let http_req = |method: &str, path: &str, body: &[u8]| -> (u16, String, String) {
        let mut s = TcpStream::connect(gw_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/jose+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            method, path, gw_addr, body.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        s.write_all(body).unwrap();
        s.flush().unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (hdrs, resp_body) = text.split_once("\r\n\r\n").unwrap();
        let code: u16 = hdrs
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (code, hdrs.to_string(), resp_body.to_string())
    };
    let get_nonce = || -> String {
        let (code, hdrs, _) = http_req("HEAD", "/acme/new-nonce", b"");
        assert!(code == 200 || code == 204, "new-nonce status {code}");
        hdrs.lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("replay-nonce").then(|| v.trim().to_string())
            })
            .expect("Replay-Nonce header")
    };

    let mut rng = ChaCha20Rng::seed_from_u64(0xAC3E_0001);
    let (acct_pk, acct_sk) = keygen_ml_dsa_65(&mut rng);
    let pub_b64 = URL_SAFE_NO_PAD.encode(acct_pk.into_bytes());
    let jwk = serde_json::json!({ "kty": "AKP", "alg": "ML-DSA-65", "pub": pub_b64 });
    let sign_jws = |path: &str, kid: Option<&str>, payload_json: Option<&str>| -> Vec<u8> {
        let nonce = get_nonce();
        let url = format!("{}{}", base_url, path);
        let prot = match kid {
            Some(k) => serde_json::json!({ "alg": "ML-DSA-65", "kid": k, "nonce": nonce, "url": url }),
            None => serde_json::json!({ "alg": "ML-DSA-65", "jwk": jwk, "nonce": nonce, "url": url }),
        };
        let prot_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&prot).unwrap());
        let pay_b64 = match payload_json {
            Some(p) => URL_SAFE_NO_PAD.encode(p.as_bytes()),
            None => String::new(),
        };
        let input = format!("{}.{}", prot_b64, pay_b64);
        let sig = acct_sk.try_sign(input.as_bytes(), b"").unwrap();
        serde_json::to_vec(&serde_json::json!({
            "protected": prot_b64,
            "payload": pay_b64,
            "signature": URL_SAFE_NO_PAD.encode(sig),
        }))
        .unwrap()
    };

    // Open an ACME account.
    let (code, hdrs, body) = http_req(
        "POST",
        "/acme/new-account",
        &sign_jws("/acme/new-account", None, Some(r#"{"termsOfServiceAgreed":true}"#)),
    );
    assert!(code == 200 || code == 201, "new-account {code}: {body}");
    let kid = hdrs
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("location").then(|| v.trim().to_string())
        })
        .expect("account Location header");
    let thumbprint = {
        let st = shared_st.lock().unwrap();
        st.accounts.values().next().unwrap().thumbprint.clone()
    };
    let all_pks = shared_st.lock().unwrap().chain.dacme_attestor_pks.clone();
    assert_eq!(all_pks.len(), 13);

    let new_order_chall = |domain: &str| -> (String, String, String) {
        let payload = format!(r#"{{"identifiers":[{{"type":"dns","value":"{}"}}]}}"#, domain);
        let (c, _, b) = http_req("POST", "/acme/new-order", &sign_jws("/acme/new-order", Some(&kid), Some(&payload)));
        assert_eq!(c, 201, "new-order {c}: {b}");
        let v: serde_json::Value = serde_json::from_str(&b).unwrap();
        let authz_path = v["authorizations"][0].as_str().unwrap().strip_prefix(&base_url).unwrap().to_string();
        let finalize_path = v["finalize"].as_str().unwrap().strip_prefix(&base_url).unwrap().to_string();
        let (c2, _, b2) = http_req("POST", &authz_path, &sign_jws(&authz_path, Some(&kid), None));
        assert_eq!(c2, 200, "authz {c2}: {b2}");
        let av: serde_json::Value = serde_json::from_str(&b2).unwrap();
        let chall = av["challenges"].as_array().unwrap().iter().find(|x| x["type"] == "http-01").unwrap();
        let chall_path = chall["url"].as_str().unwrap().strip_prefix(&base_url).unwrap().to_string();
        let token = chall["token"].as_str().unwrap().to_string();
        (chall_path, token, finalize_path)
    };

    // 1. Empty `dacme_attestor_pks` -> `dacme_quorum() == 1` MUST fail closed (`0/1`), NOT fail open!
    shared_st.lock().unwrap().chain.dacme_attestor_pks.clear();
    let (chall_empty, tok_empty, _) = new_order_chall("empty.dmsg.net");
    *staged_ka.lock().unwrap() = format!("{}.{}", tok_empty, thumbprint);
    let (c, _, b) = http_req("POST", &chall_empty, &sign_jws(&chall_empty, Some(&kid), Some("{}")));
    assert_eq!(c, 403, "empty attestor set must fail closed: {b}");
    assert!(b.contains("0/1 attestors verified"), "{b}");

    // 2. Shrink `dacme_attestor_pks` to 1..=7 (quorum = 5): only those 7 attestors are counted.
    shared_st.lock().unwrap().chain.dacme_attestor_pks =
        all_pks.iter().filter(|(&id, _)| id <= 7).map(|(&id, &pk)| (id, pk)).collect();
    let (chall_sub, tok_sub, finalize_sub) = new_order_chall("sub.dmsg.net");
    *staged_ka.lock().unwrap() = format!("{}.{}", tok_sub, thumbprint);
    let (c, _, b) = http_req("POST", &chall_sub, &sign_jws(&chall_sub, Some(&kid), Some("{}")));
    assert_eq!(c, 200, "7-attestor challenge should succeed: {b}");
    let cv: serde_json::Value = serde_json::from_str(&b).unwrap();
    assert_eq!(cv["qtnDacmeVerifiedNodes"].as_u64(), Some(7), "ex-attestors 8..=13 must not count: {b}");

    // 3. Rotate `dacme_attestor_pks` to 8..=13 (quorum = 5): finalize must reject stored 1..=7 attestations!
    shared_st.lock().unwrap().chain.dacme_attestor_pks =
        all_pks.iter().filter(|(&id, _)| id >= 8).map(|(&id, &pk)| (id, pk)).collect();
    let der_tlv = |tag: u8, content: &[u8]| -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.extend_from_slice(&[0x81, len as u8]);
        } else {
            out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
        }
        out.extend_from_slice(content);
        out
    };
    let (leaf_pk, leaf_sk) = keygen_ml_dsa_65(&mut rng);
    let spki = encode_spki_ml_dsa_65(&leaf_pk.into_bytes());
    // CN = sub.dmsg.net (OID 2.5.4.3 = 06 03 55 04 03)
    let mut atv = vec![0x06, 0x03, 0x55, 0x04, 0x03];
    atv.extend_from_slice(&der_tlv(0x0c, b"sub.dmsg.net"));
    let subject = der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &atv)));
    let mut cri_body = vec![0x02, 0x01, 0x00];
    cri_body.extend_from_slice(&subject);
    cri_body.extend_from_slice(&spki);
    // PKCS#9 extensionRequest (1.2.840.113549.1.9.14) with subjectAltName (2.5.29.17) dNSName.
    let san_val = der_tlv(0x30, &der_tlv(0x82, b"sub.dmsg.net"));
    let mut ext = vec![0x06, 0x03, 0x55, 0x1d, 0x11];
    ext.extend_from_slice(&der_tlv(0x04, &san_val));
    let exts = der_tlv(0x30, &der_tlv(0x30, &ext));
    let mut attr = vec![0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];
    attr.extend_from_slice(&der_tlv(0x31, &exts));
    cri_body.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x30, &attr)));
    let cri = der_tlv(0x30, &cri_body);
    let csr_sig = leaf_sk.try_sign(&cri, b"").unwrap();
    let mut sig_bs = Vec::with_capacity(1 + SIG_BYTES);
    sig_bs.push(0x00);
    sig_bs.extend_from_slice(&csr_sig);
    let mut csr_body = cri;
    // ML-DSA-65 AlgorithmIdentifier (OID 2.16.840.1.101.3.4.3.18)
    csr_body.extend_from_slice(&[0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]);
    csr_body.extend_from_slice(&der_tlv(0x03, &sig_bs));
    let csr_der = der_tlv(0x30, &csr_body);
    assert!(crate::csr::parse_and_verify_mldsa65_csr(&csr_der).is_ok());
    let fin_payload = format!(r#"{{"csr":"{}"}}"#, URL_SAFE_NO_PAD.encode(&csr_der));
    let (c, _, b) = http_req("POST", &finalize_sub, &sign_jws(&finalize_sub, Some(&kid), Some(&fin_payload)));
    assert_eq!(c, 403, "rotated attestor set must block finalize: {b}");
    assert!(b.contains("0/5 dACME attestor confirmations"), "{b}");

    // 4. Gateway `/pki/vetkd/derive` supports `Idempotency-Key` (`0` duplicate Gas on retry,
    //    `409` on parameter mismatch) and `Prefer: respond-async` (`202 -> GET -> 200`), and
    //    rejects `next_vetkd_session >= VETKD_BASE_SESSION_LIMIT`.
    let http_req_headers =
        |method: &str, path: &str, extra: &[(&str, &str)], body: &[u8]| -> (u16, String, String) {
            let mut s = TcpStream::connect(gw_addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(120))).unwrap();
            let mut req = format!(
                "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/jose+json\r\nContent-Length: {}\r\nConnection: close\r\n",
                method, path, gw_addr, body.len()
            );
            for (hk, hv) in extra {
                req.push_str(&format!("{hk}: {hv}\r\n"));
            }
            req.push_str("\r\n");
            s.write_all(req.as_bytes()).unwrap();
            s.write_all(body).unwrap();
            s.flush().unwrap();
            let mut raw = Vec::new();
            s.read_to_end(&mut raw).unwrap();
            let text = String::from_utf8_lossy(&raw).into_owned();
            let (hdrs, resp_body) = text.split_once("\r\n\r\n").unwrap();
            let code: u16 = hdrs
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            (code, hdrs.to_string(), resp_body.to_string())
        };
    {
        let mut st = shared_st.lock().unwrap();
        let aid = *st.accounts.keys().next().unwrap();
        st.chain.faucet_credit_devnet(aid, None, 0, 500 * MICRO_QTN, 2_000).unwrap();
    }
    let mpk = shared_st.lock().unwrap().chain.vetkd_mpk.clone();
    let aid = *shared_st.lock().unwrap().accounts.keys().next().unwrap();

    // An unusable `Accept` is refused before ICCSA registration or revocation settles a block.
    let uri = format!("rta://{aid}/agent");
    for (path, payload) in [
        (
            "/pki/iccsa/register",
            serde_json::json!({ "identity_uri": uri, "spki_sha256_hex": "ab".repeat(32) }),
        ),
        ("/pki/iccsa/revoke", serde_json::json!({ "identity_uri": uri, "reason_code": 1 })),
    ] {
        let payload = payload.to_string();
        let tip = || {
            let st = shared_st.lock().unwrap();
            (st.chain.height, st.chain.accounts[&aid].total_gas())
        };
        let before = tip();
        let refused = http_req_headers(
            "POST",
            path,
            &[("Accept", "text/plain")],
            &sign_jws(path, Some(&kid), Some(&payload)),
        );
        assert_eq!(refused.0, 406, "{path}: {}", refused.2);
        assert_eq!(tip(), before, "{path} settled a refused request");
        let ok = http_req_headers("POST", path, &[], &sign_jws(path, Some(&kid), Some(&payload)));
        assert_eq!(ok.0, 200, "{path}: {}", ok.2);
        assert!(tip().0 > before.0);
    }
    let chain_id = shared_st.lock().unwrap().chain.chain_id.clone();
    let scope = crate::pq_vetkd::vetkd_bind_chain_scope(&chain_id, "sys:vetkd::acme-gateway").unwrap();
    let ct = pq_vetkd_encrypt(&mpk, &scope, &format!("{}:k1", aid), b"hi", &mut rng);
    let (tpk, _) = generate_transport_keypair(&mut rng);
    let vbody = serde_json::to_string(&serde_json::json!({
        "identity_suffix": "k1",
        "ciphertext": ct,
        "transport_public_key": tpk,
    }))
    .unwrap();
    let gas_before = shared_st.lock().unwrap().chain.accounts[&aid].total_gas();

    // Async `Prefer: respond-async` returns `202 Accepted` immediately and resolves to `200 OK` on poll.
    let (c1, h1, b1_init) = http_req_headers(
        "POST",
        "/pki/vetkd/derive",
        &[("Prefer", "respond-async"), ("Idempotency-Key", "idem-k1-001")],
        &sign_jws("/pki/vetkd/derive", Some(&kid), Some(&vbody)),
    );
    assert!(c1 == 202 || c1 == 200, "async derive must be accepted: {c1} {b1_init}");
    let poll_loc = h1
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("location").then(|| v.trim().to_string())
        })
        .expect("Location header on /pki/vetkd/derive");

    let mut completed_body = (c1 == 200).then_some(b1_init);
    let poll_started = std::time::Instant::now();
    // Match `wait_for_inflight_vetkd_job` (`240 s`) so 9-replica SampleG under CI CPU contention
    // cannot outrun a tighter test-local poll cutoff.
    let deadline = poll_started + Duration::from_secs(240);
    while completed_body.is_none() && std::time::Instant::now() < deadline {
        let (cg, _, bg) = http_req_headers("GET", &poll_loc, &[], b"");
        if cg == 200 {
            completed_body = Some(bg);
            break;
        }
        assert_eq!(cg, 202, "expected 202 while pending: {bg}");
        std::thread::sleep(Duration::from_millis(100));
    }
    let b1 = completed_body.unwrap_or_else(|| {
        panic!(
            "async /pki/vetkd/derive job did not resolve to 200 OK within {:?}",
            poll_started.elapsed()
        )
    });
    let gas_after_first = shared_st.lock().unwrap().chain.accounts[&aid].total_gas();
    assert_eq!(
        gas_before - gas_after_first,
        crate::chain_kernel::GAS_COST_PQ_VETKD
    );

    // Synchronous retry with fresh ACME nonce + identical Idempotency-Key & payload -> 200 OK, 0 extra Gas!
    let (c2, h2, b2) = http_req_headers(
        "POST",
        "/pki/vetkd/derive",
        &[("Idempotency-Key", "idem-k1-001")],
        &sign_jws("/pki/vetkd/derive", Some(&kid), Some(&vbody)),
    );
    assert_eq!(c2, 200, "idempotent replay must succeed: {b2}");
    assert_eq!(b1, b2, "idempotent replay must return exact cached share");
    assert!(
        h2.to_ascii_lowercase()
            .contains("x-vetkd-idempotent-replay: true"),
        "expected X-VetKd-Idempotent-Replay header: {h2}"
    );
    assert_eq!(
        shared_st.lock().unwrap().chain.accounts[&aid].total_gas(),
        gas_after_first,
        "idempotent replay must charge 0 additional Gas"
    );

    // Reusing the same Idempotency-Key with a different payload MUST return 409 Conflict!
    let vbody_conflict = serde_json::to_string(&serde_json::json!({
        "identity_suffix": "k2-different",
        "transport_public_key": tpk,
    }))
    .unwrap();
    let (cc, _, bc) = http_req_headers(
        "POST",
        "/pki/vetkd/derive",
        &[("Idempotency-Key", "idem-k1-001")],
        &sign_jws("/pki/vetkd/derive", Some(&kid), Some(&vbody_conflict)),
    );
    assert_eq!(cc, 409, "mismatched Idempotency-Key reuse must fail 409: {bc}");
    assert!(bc.contains("VETKD_IDEMPOTENCY_KEY_CONFLICT"), "{bc}");

    // Public `GET /pki/vetkd/derive/{requestId}` polling of a `Failed` job MUST return static
    // `application/problem+json` without issuing/evicting any global ACME `Replay-Nonce`.
    let failed_req_id = "f".repeat(64);
    let (nonces_before, order_before) = {
        let mut st = shared_st.lock().unwrap();
        st.vetkd_http_jobs.entries.insert(
            failed_req_id.clone(),
            crate::acme_server::VetKdHttpJobEntry {
                account_id: aid,
                fingerprint: [0xAB; 32],
                status: crate::acme_server::VetKdHttpJobStatus::Failed {
                    code: 503,
                    kind: "urn:ietf:params:acme:error:serverInternal",
                    detail: "VETKD_CLUSTER_TIMEOUT: simulated background worker failure".into(),
                },
            },
        );
        (st.active_nonces.clone(), st.nonce_order.clone())
    };
    let failed_poll_path = format!("/pki/vetkd/derive/{failed_req_id}");
    let (cf, hf, bf) = http_req_headers("GET", &failed_poll_path, &[], b"");
    assert_eq!(cf, 503, "failed job poll must return recorded problem code: {bf}");
    assert!(bf.contains("VETKD_CLUSTER_TIMEOUT"), "{bf}");
    let hf_lower = hf.to_ascii_lowercase();
    assert!(
        !hf_lower.contains("replay-nonce:"),
        "public GET poll of Failed job must NOT mint Replay-Nonce: {hf}"
    );
    assert!(hf_lower.contains("cache-control: no-store"), "{hf}");
    assert!(hf_lower.contains(&format!("location: {failed_poll_path}")), "{hf}");
    {
        let st = shared_st.lock().unwrap();
        assert_eq!(st.active_nonces, nonces_before);
        assert_eq!(st.nonce_order, order_before);
    }

    // Reusing the `Idempotency-Key` of a `Failed` job with DIFFERENT derivation parameters MUST
    // return `409 VETKD_IDEMPOTENCY_KEY_CONFLICT` without wiping the recorded `Failed` poll entry!
    let failed_idem_key = "idem-failed-conflict-001";
    let failed_idem_req_id = {
        use sha3::Digest;
        let mut h = sha3::Sha3_256::new();
        h.update(b"QTN-VETKD-HTTP-IDEMKEY-V1|");
        h.update(aid.as_bytes());
        h.update((failed_idem_key.len() as u64).to_le_bytes());
        h.update(failed_idem_key.as_bytes());
        let d: [u8; 32] = h.finalize().into();
        hex::encode(d)
    };
    {
        let mut st = shared_st.lock().unwrap();
        st.vetkd_http_jobs.entries.insert(
            failed_idem_req_id.clone(),
            crate::acme_server::VetKdHttpJobEntry {
                account_id: aid,
                fingerprint: [0xCD; 32],
                status: crate::acme_server::VetKdHttpJobStatus::Failed {
                    code: 503,
                    kind: "urn:ietf:params:acme:error:serverInternal",
                    detail: "VETKD_CLUSTER_TIMEOUT: prior failed attempt".into(),
                },
            },
        );
    }
    let (cf_conf, _, bf_conf) = http_req_headers(
        "POST",
        "/pki/vetkd/derive",
        &[("Idempotency-Key", failed_idem_key)],
        &sign_jws("/pki/vetkd/derive", Some(&kid), Some(&vbody_conflict)),
    );
    assert_eq!(
        cf_conf, 409,
        "conflicting reuse of Failed Idempotency-Key must fail 409: {bf_conf}"
    );
    assert!(bf_conf.contains("VETKD_IDEMPOTENCY_KEY_CONFLICT"), "{bf_conf}");
    let (cf_still, _, bf_still) = http_req_headers(
        "GET",
        &format!("/pki/vetkd/derive/{failed_idem_req_id}"),
        &[],
        b"",
    );
    assert_eq!(cf_still, 503, "Failed entry must survive conflicting POST: {bf_still}");
    assert!(bf_still.contains("prior failed attempt"), "{bf_still}");

    {
        let mut st = shared_st.lock().unwrap();
        st.next_vetkd_session = crate::p2p_node::VETKD_BASE_SESSION_LIMIT;
    }
    let (tpk_lim, _) = generate_transport_keypair(&mut rng);
    let vbody_lim = serde_json::to_string(&serde_json::json!({
        "identity_suffix": "k4-limit",
        "transport_public_key": tpk_lim,
    }))
    .unwrap();
    let (c, _, b) = http_req(
        "POST",
        "/pki/vetkd/derive",
        &sign_jws("/pki/vetkd/derive", Some(&kid), Some(&vbody_lim)),
    );
    assert_eq!(c, 500, "expected session overflow rejection: {b}");
    assert!(b.contains("VETKD_SESSION_SPACE_EXHAUSTED"), "{b}");
    assert!(shared_st.lock().unwrap().inflight_vetkd_gas.values().all(|&g| g == 0));

    stop.store(true, Ordering::Relaxed);
}
