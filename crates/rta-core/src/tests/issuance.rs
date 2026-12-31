use super::*;

fn keygen_ml_dsa_44(
    rng: &mut impl rand::Rng,
) -> (fips204::ml_dsa_44::PublicKey, fips204::ml_dsa_44::PrivateKey) {
    use fips204::traits::KeyGen;
    let mut seed = [0u8; 32];
    rng.fill(&mut seed);
    fips204::ml_dsa_44::KG::keygen_from_seed(&seed)
}

#[test]
fn test_wave4_tkd_identity_scopes_and_block_replay() {
    use crate::pq_tkd::{
        client_recover_scoped_identity_key, tkd_ibe_decrypt, tkd_ibe_encrypt_scoped,
        TkdIdentityScope,
    };
    let mut rng = ChaCha20Rng::seed_from_u64(0x5741_5645_3401);
    let (mut chain, attestor_sks) = boot_test_sovereign_chain();
    let proposer = AccountId::GATEWAY_PROPOSER;
    let (alice, alice_sk) = open_test_staker(&mut chain, &mut rng, "alice-w4", 10 * MICRO_RTA);
    let (bob, bob_sk) = open_test_staker(&mut chain, &mut rng, "bob-w4", 10 * MICRO_RTA);
    let genesis_snap = chain.export_ledger_snapshot();
    let mut blocks = Vec::new();
    blocks.push(chain.produce_and_finalize_block(proposer, vec![]).unwrap());
    chain
        .apply_system_op(crate::system_ops::SystemOp::FaucetCredit {
            account: alice,
            opening: None,
            add_bond_urta: 0,
            add_liquid_urta: 100 * MICRO_RTA,
            add_gas: 500,
        })
        .unwrap();
    chain
        .apply_system_op(crate::system_ops::SystemOp::FaucetCredit {
            account: bob,
            opening: None,
            add_bond_urta: 0,
            add_liquid_urta: 100 * MICRO_RTA,
            add_gas: 500,
        })
        .unwrap();
    blocks.push(chain.produce_and_finalize_block(proposer, vec![]).unwrap());

    let (tpk_a, tsk_a) = generate_transport_keypair(&mut rng);
    // Sender encrypts 100% offline BEFORE any on-chain extraction transaction!
    let scope_priv = TkdIdentityScope::AccountPrivate { owner: alice };
    let ct_priv = tkd_ibe_encrypt_scoped(
        &chain.tkd_mpk,
        &scope_priv,
        "inbox/2026-Q4",
        b"Offline-Module-MP12-Secret-1",
        &mut rng,
    );

    // Bob MUST NOT extract Alice's AccountPrivate key!
    let bad_priv_tx = sign_passkey_tx(
        bob,
        "bob-w4",
        1,
        SystemPrimitivePayload::DeriveTkdIdentityKey {
            app_read_deps: vec![],
            scope: scope_priv.clone(),
            sub_identity: "inbox/2026-Q4".into(),
            tpk: tpk_a.clone(),
            dacme_attestations: vec![],
        },
        Some(&bob_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(proposer, vec![bad_priv_tx])
        .unwrap_err()
        .contains("TKD_UNAUTHORIZED_ACCOUNT_SCOPE"));

    // Alice extracts her AccountPrivate key with ZERO ciphertext on-chain!
    let ok_priv_tx = sign_passkey_tx(
        alice,
        "alice-w4",
        1,
        SystemPrimitivePayload::DeriveTkdIdentityKey {
            app_read_deps: vec![],
            scope: scope_priv.clone(),
            sub_identity: "inbox/2026-Q4".into(),
            tpk: tpk_a.clone(),
            dacme_attestations: vec![],
        },
        Some(&alice_sk),
        None,
    );
    blocks.push(chain.produce_and_finalize_block(proposer, vec![ok_priv_tx]).unwrap());
    let b_priv_rcpt = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
    let ThresholdSyscallReceipt::TkdDerived {
        aggregated_share: agg_priv,
        ..
    } = &b_priv_rcpt.delivered_receipts[0]
    else {
        panic!("expected AccountPrivate TkdDerived receipt");
    };
    let sk_priv = client_recover_scoped_identity_key(
        &chain.tkd_mpk,
        &tsk_a,
        &scope_priv,
        "inbox/2026-Q4",
        agg_priv,
    )
    .unwrap();
    blocks.push(b_priv_rcpt);
    assert_eq!(
        tkd_ibe_decrypt(&chain.tkd_mpk, &sk_priv, &ct_priv).unwrap(),
        b"Offline-Module-MP12-Secret-1"
    );

    // VerifiedDomain scope: unauthorized domain claim rejected; tpk-bound dACME quorum accepted!
    let scope_dom = TkdIdentityScope::VerifiedDomain {
        identity_uri: "https://vault.rta.example/api".into(),
    };
    let ct_dom = tkd_ibe_encrypt_scoped(
        &chain.tkd_mpk,
        &scope_dom,
        "v1",
        b"Domain-Bound-Offline-Secret",
        &mut rng,
    );
    let bad_dom_tx = sign_passkey_tx(
        alice,
        "alice-w4",
        2,
        SystemPrimitivePayload::DeriveTkdIdentityKey {
            app_read_deps: vec![],
            scope: scope_dom.clone(),
            sub_identity: "v1".into(),
            tpk: tpk_a.clone(),
            dacme_attestations: vec![],
        },
        Some(&alice_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(proposer, vec![bad_dom_tx])
        .unwrap_err()
        .contains("DACME_QUORUM_REQUIRED"));

    let tpk_sha: [u8; 32] =
        Sha256::digest(cbor2::to_canonical_vec(&tpk_a).unwrap()).into();
    let dom_atts: Vec<_> = (1..=9u32)
        .map(|id| {
            DAcmeReplicaAttestation::sign_bound(
                id,
                "vault.rta.example".into(),
                true,
                true,
                tpk_sha,
                alice,
                chain.height,
                chain.height + 50,
                901,
                &attestor_sks[&id],
            )
        })
        .collect();
    let ok_dom_tx = sign_passkey_tx(
        alice,
        "alice-w4",
        2,
        SystemPrimitivePayload::DeriveTkdIdentityKey {
            app_read_deps: vec![],
            scope: scope_dom.clone(),
            sub_identity: "v1".into(),
            tpk: tpk_a.clone(),
            dacme_attestations: dom_atts,
        },
        Some(&alice_sk),
        None,
    );
    blocks.push(chain.produce_and_finalize_block(proposer, vec![ok_dom_tx]).unwrap());
    let b_dom_rcpt = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
    let ThresholdSyscallReceipt::TkdDerived {
        aggregated_share: agg_dom,
        ..
    } = &b_dom_rcpt.delivered_receipts[0]
    else {
        panic!("expected VerifiedDomain TkdDerived receipt");
    };
    let sk_dom =
        client_recover_scoped_identity_key(&chain.tkd_mpk, &tsk_a, &scope_dom, "v1", agg_dom)
            .unwrap();
    blocks.push(b_dom_rcpt);
    assert_eq!(
        tkd_ibe_decrypt(&chain.tkd_mpk, &sk_dom, &ct_dom).unwrap(),
        b"Domain-Bound-Offline-Secret"
    );

    // TimeLock scope: rejected before unlock_height, succeeds at unlock_height!
    let unlock_h = chain.height + 2;
    let scope_tl = TkdIdentityScope::TimeLock {
        unlock_height: unlock_h,
    };
    let ct_tl = tkd_ibe_encrypt_scoped(
        &chain.tkd_mpk,
        &scope_tl,
        "auction-lot-7",
        b"Timelock-Sealed-Bid-Winner",
        &mut rng,
    );
    let early_tl_tx = sign_passkey_tx(
        bob,
        "bob-w4",
        1,
        SystemPrimitivePayload::DeriveTkdIdentityKey {
            app_read_deps: vec![],
            scope: scope_tl.clone(),
            sub_identity: "auction-lot-7".into(),
            tpk: tpk_a.clone(),
            dacme_attestations: vec![],
        },
        Some(&bob_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(proposer, vec![early_tl_tx.clone()])
        .unwrap_err()
        .contains("TIMELOCK_LOCKED"));
    blocks.push(chain.produce_and_finalize_block(proposer, vec![]).unwrap());
    blocks.push(chain.produce_and_finalize_block(proposer, vec![early_tl_tx]).unwrap());
    let b_tl_rcpt = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
    let ThresholdSyscallReceipt::TkdDerived {
        aggregated_share: agg_tl,
        ..
    } = &b_tl_rcpt.delivered_receipts[0]
    else {
        panic!("expected TimeLock TkdDerived receipt");
    };
    let sk_tl = client_recover_scoped_identity_key(
        &chain.tkd_mpk,
        &tsk_a,
        &scope_tl,
        "auction-lot-7",
        agg_tl,
    )
    .unwrap();
    blocks.push(b_tl_rcpt);
    assert_eq!(
        tkd_ibe_decrypt(&chain.tkd_mpk, &sk_tl, &ct_tl).unwrap(),
        b"Timelock-Sealed-Bid-Winner"
    );

    // Full deterministic block replay reproduces every state_root and ct_mmb_root!
    let mut replica = boot_headless_replica_from(&chain);
    replica.ica_ski = chain.ica_ski;
    replica.ica_dn = chain.ica_dn.clone();
    replica.ica_transcript = chain.ica_transcript.clone();
    replica.restore_ledger_snapshot(genesis_snap).unwrap();
    for blk in &blocks {
        replica.replay_block(blk, &chain.fast_consensus.pk).unwrap();
    }
    assert_eq!(replica.v8_state_root(), chain.v8_state_root());
    assert_eq!(replica.cert_registry.root(), chain.cert_registry.root());
}

#[test]
fn test_wave4_acme_mtc_standalone_202_landmark_200_mirror_pull_and_free_revoke() {
    use crate::acme_server::MtcHttpMirrorCosignerClient;
    use crate::mtc_plants::{
        verify_mtc_certificate, MtcAuthMode, MtcCaTrack, MtcCosignerPolicy, MtcVerifierContext,
        MtcVerifyError, TrustAnchorId, RTA_DEFAULT_PEN,
    };
    use crate::time_util::unix_now_secs;
    use crate::x509::from_pem;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use fips204::traits::Signer;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    let http01_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    http01_listener.set_nonblocking(true).unwrap();
    let http01_port = http01_listener.local_addr().unwrap().port();
    let staged_ka = Arc::new(Mutex::new(String::new()));
    let stop = Arc::new(AtomicBool::new(false));
    {
        let staged_ka = Arc::clone(&staged_ka);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match http01_listener.accept() {
                    Ok((mut conn, _)) => {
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
        start_cached_test_rta_acme_cluster("127.0.0.1:0", http01_port, 0, false);
    let base_url = format!("http://{}", gw_addr);
    shared_st.lock().unwrap().config.dns_resolver = None;

    let http_req_hdr =
        |method: &str, path: &str, ctype: &str, extra_hdr: Option<&str>, body: &[u8]| -> (u16, String, Vec<u8>) {
            let mut s = TcpStream::connect(gw_addr).unwrap();
            // Match `P2P_CEREMONY_RPC_READ_TIMEOUT` (`240 s`) so on-demand threshold CRL signing
            // under heavy CI CPU contention cannot hit a tighter test-client read cutoff.
            s.set_read_timeout(Some(Duration::from_secs(240))).unwrap();
            let extra = extra_hdr
                .map(|h| format!("{h}\r\n"))
                .unwrap_or_default();
            let req = format!(
                "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: {}\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n",
                method, path, gw_addr, ctype, extra, body.len()
            );
            s.write_all(req.as_bytes()).unwrap();
            s.write_all(body).unwrap();
            s.flush().unwrap();
            let mut raw = Vec::new();
            s.read_to_end(&mut raw).unwrap();
            let split_idx = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let hdrs = String::from_utf8_lossy(&raw[..split_idx]).into_owned();
            let resp_body = raw[split_idx + 4..].to_vec();
            let code: u16 = hdrs
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            (code, hdrs, resp_body)
        };
    let http_req = |method: &str, path: &str, ctype: &str, body: &[u8]| -> (u16, String, Vec<u8>) {
        http_req_hdr(method, path, ctype, None, body)
    };
    let get_nonce = || -> String {
        let (code, hdrs, _) = http_req("HEAD", "/acme/new-nonce", "text/plain", b"");
        assert!(code == 200 || code == 204);
        hdrs.lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("replay-nonce").then(|| v.trim().to_string())
            })
            .unwrap()
    };

    let mut rng = ChaCha20Rng::seed_from_u64(0x5741_5645_3402);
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
        let pay_b64 = payload_json
            .map(|p| URL_SAFE_NO_PAD.encode(p.as_bytes()))
            .unwrap_or_default();
        let input = format!("{}.{}", prot_b64, pay_b64);
        let sig = acct_sk.try_sign(input.as_bytes(), b"").unwrap();
        serde_json::to_vec(&serde_json::json!({
            "protected": prot_b64,
            "payload": pay_b64,
            "signature": URL_SAFE_NO_PAD.encode(sig),
        }))
        .unwrap()
    };

    // 1. Open ACME account
    let (code, hdrs, _) = http_req(
        "POST",
        "/acme/new-account",
        "application/jose+json",
        &sign_jws("/acme/new-account", None, Some(r#"{"termsOfServiceAgreed":true}"#)),
    );
    assert_eq!(code, 201);
    let kid = hdrs
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("location").then(|| v.trim().to_string())
        })
        .unwrap();
    let thumbprint = shared_st
        .lock()
        .unwrap()
        .accounts
        .values()
        .next()
        .unwrap()
        .thumbprint
        .clone();

    // 2. Create `profile: "mtc"` order & complete HTTP-01 challenge
    let ord_payload = r#"{"profile":"mtc","identifiers":[{"type":"dns","value":"mtc.rta.example"}]}"#;
    let (code, _, ord_body) = http_req(
        "POST",
        "/acme/new-order",
        "application/jose+json",
        &sign_jws("/acme/new-order", Some(&kid), Some(ord_payload)),
    );
    assert_eq!(code, 201);
    let ord_v: serde_json::Value = serde_json::from_slice(&ord_body).unwrap();
    let authz_path = ord_v["authorizations"][0]
        .as_str()
        .unwrap()
        .strip_prefix(&base_url)
        .unwrap()
        .to_string();
    let finalize_path = ord_v["finalize"]
        .as_str()
        .unwrap()
        .strip_prefix(&base_url)
        .unwrap()
        .to_string();

    let (_, _, az_body) = http_req(
        "POST",
        &authz_path,
        "application/jose+json",
        &sign_jws(&authz_path, Some(&kid), None),
    );
    let az_v: serde_json::Value = serde_json::from_slice(&az_body).unwrap();
    let chall = az_v["challenges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["type"] == "http-01")
        .unwrap();
    let chall_path = chall["url"]
        .as_str()
        .unwrap()
        .strip_prefix(&base_url)
        .unwrap()
        .to_string();
    let token = chall["token"].as_str().unwrap();
    *staged_ka.lock().unwrap() = format!("{}.{}", token, thumbprint);
    let (c_ch, _, _) = http_req(
        "POST",
        &chall_path,
        "application/jose+json",
        &sign_jws(&chall_path, Some(&kid), Some("{}")),
    );
    assert_eq!(c_ch, 200);

    // 3. Verify ML-DSA-65 CSR is rejected on MTC profiles (`badCSR`), then finalize with ML-DSA-44 CSR!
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
    let build_mtc_csr_65 = |rng: &mut ChaCha20Rng| -> Vec<u8> {
        let (pk65, sk65) = keygen_ml_dsa_65(rng);
        let spki65 = encode_spki_ml_dsa_65(&pk65.into_bytes());
        let mut atv = vec![0x06, 0x03, 0x55, 0x04, 0x03];
        atv.extend_from_slice(&der_tlv(0x0c, b"mtc.rta.example"));
        let subject = der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &atv)));
        let mut cri_body = vec![0x02, 0x01, 0x00];
        cri_body.extend_from_slice(&subject);
        cri_body.extend_from_slice(&spki65);
        let san_val = der_tlv(0x30, &der_tlv(0x82, b"mtc.rta.example"));
        let mut ext = vec![0x06, 0x03, 0x55, 0x1d, 0x11];
        ext.extend_from_slice(&der_tlv(0x04, &san_val));
        let exts = der_tlv(0x30, &der_tlv(0x30, &ext));
        let mut attr = vec![0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];
        attr.extend_from_slice(&der_tlv(0x31, &exts));
        cri_body.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x30, &attr)));
        let cri = der_tlv(0x30, &cri_body);
        let sig = sk65.try_sign(&cri, b"").unwrap();
        let mut sig_bs = vec![0x00];
        sig_bs.extend_from_slice(&sig);
        let mut csr_body = cri;
        csr_body.extend_from_slice(&crate::mtc_plants::DER_ALG_ID_ML_DSA_65);
        csr_body.extend_from_slice(&der_tlv(0x03, &sig_bs));
        der_tlv(0x30, &csr_body)
    };
    let wrong_csr_payload = format!(
        r#"{{"csr":"{}"}}"#,
        URL_SAFE_NO_PAD.encode(&build_mtc_csr_65(&mut rng))
    );
    let (c_wrong, _, wrong_body) = http_req(
        "POST",
        &finalize_path,
        "application/jose+json",
        &sign_jws(&finalize_path, Some(&kid), Some(&wrong_csr_payload)),
    );
    assert_eq!(c_wrong, 403, "ML-DSA-65 CSR must be rejected on MTC profile: {}", String::from_utf8_lossy(&wrong_body));
    assert!(String::from_utf8_lossy(&wrong_body).contains("ML-DSA-44"));

    // Verify read-only CORS headers & OPTIONS preflight on public MTC/directory routes
    let (c_opt, opt_hdrs, _) = http_req("OPTIONS", "/pki/mtc/tree-head", "text/plain", b"");
    assert_eq!(c_opt, 204);
    assert!(opt_hdrs.to_ascii_lowercase().contains("access-control-allow-origin: *"));
    let (c_dir, dir_hdrs, dir_body) = http_req("GET", "/acme/directory", "application/json", b"");
    assert_eq!(c_dir, 200);
    assert!(dir_hdrs.to_ascii_lowercase().contains("access-control-allow-origin: *"));
    assert!(String::from_utf8_lossy(&dir_body).contains("ML-DSA-44"));

    let (leaf_pk, leaf_sk) = keygen_ml_dsa_44(&mut rng);
    let leaf_pk = leaf_pk.into_bytes();
    let spki = crate::x509::encode_spki_ml_dsa_44(&leaf_pk);
    let mut atv = vec![0x06, 0x03, 0x55, 0x04, 0x03];
    atv.extend_from_slice(&der_tlv(0x0c, b"mtc.rta.example"));
    let subject = der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &atv)));
    let mut cri_body = vec![0x02, 0x01, 0x00];
    cri_body.extend_from_slice(&subject);
    cri_body.extend_from_slice(&spki);
    let san_val = der_tlv(0x30, &der_tlv(0x82, b"mtc.rta.example"));
    let mut ext = vec![0x06, 0x03, 0x55, 0x1d, 0x11];
    ext.extend_from_slice(&der_tlv(0x04, &san_val));
    let exts = der_tlv(0x30, &der_tlv(0x30, &ext));
    let mut attr = vec![0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];
    attr.extend_from_slice(&der_tlv(0x31, &exts));
    cri_body.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x30, &attr)));
    let cri = der_tlv(0x30, &cri_body);
    let csr_sig = leaf_sk.try_sign(&cri, b"").unwrap();
    let mut sig_bs = vec![0x00];
    sig_bs.extend_from_slice(&csr_sig);
    let mut csr_body = cri;
    csr_body.extend_from_slice(&crate::mtc_plants::DER_ALG_ID_ML_DSA_44);
    csr_body.extend_from_slice(&der_tlv(0x03, &sig_bs));
    let csr_der = der_tlv(0x30, &csr_body);

    let fin_payload = format!(r#"{{"csr":"{}"}}"#, URL_SAFE_NO_PAD.encode(&csr_der));
    let (c_fin, _, fin_body) = http_req(
        "POST",
        &finalize_path,
        "application/jose+json",
        &sign_jws(&finalize_path, Some(&kid), Some(&fin_payload)),
    );
    assert_eq!(c_fin, 200, "finalize failed: {}", String::from_utf8_lossy(&fin_body));
    let fin_v: serde_json::Value = serde_json::from_slice(&fin_body).unwrap();
    let cert_path = fin_v["certificate"]
        .as_str()
        .unwrap()
        .strip_prefix(&base_url)
        .unwrap()
        .to_string();

    // 4. Fetch Standalone MTC -> verify Link: rel="acme-optional-alternate" & 12-step Standalone verification!
    let (c_cert, cert_hdrs, cert_pem_bytes) = http_req(
        "POST",
        &cert_path,
        "application/jose+json",
        &sign_jws(&cert_path, Some(&kid), None),
    );
    assert_eq!(c_cert, 200);
    let link_hdr = cert_hdrs
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("link").then(|| v.trim().to_string())
        })
        .expect("Standalone MTC MUST include Link: rel=\"acme-optional-alternate\"");
    assert!(link_hdr.contains("rel=\"acme-optional-alternate\""));
    let lm_path = format!("{}/landmark", cert_path);
    assert!(link_hdr.contains(&lm_path));

    let (_, standalone_der) =
        from_pem(&String::from_utf8(cert_pem_bytes).unwrap()).unwrap();
    let (c_ca, _, ca_pem_bytes) = http_req("GET", "/pki/mtc/track-a/ca.pem", "text/plain", b"");
    assert_eq!(c_ca, 200);
    let (_, ca_der) = from_pem(&String::from_utf8(ca_pem_bytes).unwrap()).unwrap();
    let now_unix = unix_now_secs();
    let ctx_sa = shared_st
        .lock()
        .unwrap()
        .build_mtc_verifier_context(MtcCaTrack::TrackAPublicWebPki, now_unix)
        .unwrap();
    let v_sa = verify_mtc_certificate(&standalone_der, &ctx_sa, now_unix).unwrap();
    assert!(matches!(v_sa.auth_mode, MtcAuthMode::StandaloneCosigned { .. }));

    // 5. Before Landmark allocation, `/acme/cert/{id}/landmark` MUST return HTTP 202 + Retry-After!
    let (c_lm_pre, lm_pre_hdrs, _) = http_req(
        "POST",
        &lm_path,
        "application/jose+json",
        &sign_jws(&lm_path, Some(&kid), None),
    );
    assert_eq!(c_lm_pre, 202);
    assert!(lm_pre_hdrs
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("retry-after:")));

    // 6. Two independent pull-based HTTP Mirror Cosigners pull `/mtc/track-a/1/{checkpoint,landmarks,tile/*}`
    //    and verify partial tile `Cache-Control: no-store`!
    let (c_tile, tile_hdrs, _) = http_req(
        "GET",
        "/mtc/track-a/1/tile/0/000.p/1",
        "application/octet-stream",
        b"",
    );
    assert_eq!(c_tile, 200);
    assert!(tile_hdrs
        .lines()
        .any(|l| l.to_ascii_lowercase().contains("cache-control: no-store")));

    let mut ext_mirror_1 = MtcHttpMirrorCosignerClient::from_seed(
        &[0x41; 32],
        TrustAnchorId::from_arc_list(&[56_558, 1]).unwrap(),
        "ap-mirror-1.example",
        MtcCaTrack::TrackAPublicWebPki,
        RTA_DEFAULT_PEN,
    );
    // MT-05 regression: unpinned mirror client MUST fail closed (no TOFU over plaintext HTTP)!
    let unpinned_err = ext_mirror_1
        .pull_audit_and_cosign_over_http(gw_addr, 1, now_unix)
        .unwrap_err();
    assert!(
        unpinned_err.contains("MIRROR_CA_PK_NOT_PINNED"),
        "got: {unpinned_err}"
    );
    let (pinned_track_a_ca_pk, mirror_rpc_addr) = {
        let st = shared_st.lock().unwrap();
        (st.mtc_track_a_ca_pk, st.mtc_mirrors[0].rpc_addr)
    };
    // MT-06 regression: oversized Content-Length (> 16 KiB) to MtcMirrorCosignerDaemon MUST return 413 without OOM!
    {
        let mut m_sock = std::net::TcpStream::connect(mirror_rpc_addr).unwrap();
        m_sock
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let bogus = format!(
            "POST /cosign HTTP/1.1\r\nHost: {mirror_rpc_addr}\r\nContent-Type: application/cbor\r\nContent-Length: 104857600\r\nConnection: close\r\n\r\n"
        );
        m_sock.write_all(bogus.as_bytes()).unwrap();
        let mut resp_buf = String::new();
        m_sock.read_to_string(&mut resp_buf).unwrap();
        assert!(
            resp_buf.starts_with("HTTP/1.1 413"),
            "expected 413 Payload Too Large, got: {resp_buf}"
        );
    }
    // MT-05 regression: unauthenticated / tampered `/cosign` CBOR payload MUST return 401/400!
    {
        let mut m_sock = std::net::TcpStream::connect(mirror_rpc_addr).unwrap();
        m_sock
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let fake_cbor = [0xa5, 0x01, 0x01, 0x02, 0x01, 0x03, 0x1a, 0x6a, 0x00, 0x00, 0x00, 0x04, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x05, 0x44, 1, 2, 3, 4];
        let hdr = format!(
            "POST /cosign HTTP/1.1\r\nHost: {mirror_rpc_addr}\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            fake_cbor.len()
        );
        m_sock.write_all(hdr.as_bytes()).unwrap();
        m_sock.write_all(&fake_cbor).unwrap();
        let mut resp_buf = String::new();
        m_sock.read_to_string(&mut resp_buf).unwrap();
        assert!(
            resp_buf.starts_with("HTTP/1.1 401") || resp_buf.starts_with("HTTP/1.1 400"),
            "expected 401/400 on unauthenticated /cosign, got: {resp_buf}"
        );
    }

    ext_mirror_1.pin_ca_public_key(MtcCaTrack::TrackAPublicWebPki, pinned_track_a_ca_pk);
    let mut ext_mirror_2 = MtcHttpMirrorCosignerClient::from_seed(
        &[0x42; 32],
        TrustAnchorId::from_arc_list(&[56_559, 1]).unwrap(),
        "latam-mirror-1.example",
        MtcCaTrack::TrackAPublicWebPki,
        RTA_DEFAULT_PEN,
    );
    ext_mirror_2.pin_ca_public_key(MtcCaTrack::TrackAPublicWebPki, pinned_track_a_ca_pk);
    let (pulled_cp, cosig_1) = ext_mirror_1
        .pull_audit_and_cosign_over_http(gw_addr, 1, now_unix)
        .unwrap();
    let (_, cosig_2) = ext_mirror_2
        .pull_audit_and_cosign_over_http(gw_addr, 1, now_unix)
        .unwrap();
    assert_eq!(pulled_cp.tree_size, 1);
    assert_ne!(cosig_1.cosigner_id, cosig_2.cosigner_id);

    // 7. Advance Landmark via `POST /pki/mtc/track-a/advance-landmark`:
    //    unauthenticated request MUST return 401 (`M06`), authenticated returns 200 and promotes `202` -> `200`!
    let (c_adv_unauth, _, _) =
        http_req("POST", "/pki/mtc/track-a/advance-landmark", "application/json", b"{}");
    assert_eq!(c_adv_unauth, 401);
    let (c_adv, _, adv_body) = http_req_hdr(
        "POST",
        "/pki/mtc/track-a/advance-landmark",
        "application/json",
        Some(&format!(
            "X-RTA-Operator-Token: {}",
            crate::acme_server::DEFAULT_DEVNET_OPERATOR_TOKEN
        )),
        b"{}",
    );
    assert_eq!(c_adv, 200, "{}", String::from_utf8_lossy(&adv_body));
    let (c_lm_post, lm_post_hdrs, lm_pem_bytes) = http_req(
        "POST",
        &lm_path,
        "application/jose+json",
        &sign_jws(&lm_path, Some(&kid), None),
    );
    assert_eq!(c_lm_post, 200);
    assert!(lm_post_hdrs
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("x-mtc-landmark-number: 1")));
    let (_, lm_der) = from_pem(&String::from_utf8(lm_pem_bytes).unwrap()).unwrap();
    // 0-signature Landmark-Relative MTC is > 7.2 KB smaller than 3-signature ML-DSA-44 Standalone MTC (`MT-08`)!
    assert!(lm_der.len() + 7_200 < standalone_der.len());

    // 7b. Standard RFC 9773 ARI `certID` extracted directly from the actual X.509 DER `AKI`
    //     (`ca_id` octets) and minimal-DER MTC serial (`7 B` on Track A) MUST return HTTP 200 (`M09`)!
    let (der_aki_octets, der_serial_content) =
        crate::mtc_plants::extract_x509_aki_and_der_serial_content(&standalone_der).unwrap();
    assert_eq!(
        der_aki_octets,
        MtcCaTrack::TrackAPublicWebPki.ca_id(RTA_DEFAULT_PEN).as_bytes(),
        "MTC X.509 AKI must match MTC CA SKI (ca_id RELATIVE-OID octets)"
    );
    assert_eq!(
        der_serial_content.len(),
        7,
        "Track A log=1 idx=0 minimal DER serial must be 7 bytes"
    );
    let ari_cert_id = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(&der_aki_octets),
        URL_SAFE_NO_PAD.encode(&der_serial_content)
    );
    assert_eq!(fin_v["rtaAriCertId"].as_str().unwrap(), ari_cert_id);
    let (c_ari, _, ari_body) = http_req(
        "GET",
        &format!("/acme/renewal-info/{ari_cert_id}"),
        "application/json",
        b"",
    );
    assert_eq!(c_ari, 200, "RFC 9773 ARI lookup failed: {}", String::from_utf8_lossy(&ari_body));

    let now_lm = unix_now_secs();
    let active_lms = shared_st
        .lock()
        .unwrap()
        .chain
        .cert_registry
        .mtc_logs
        .current_log(MtcCaTrack::TrackAPublicWebPki)
        .landmarks
        .active_trusted_subtrees(now_lm);
    let rp_ctx = MtcVerifierContext::from_ca_certificate_der(
        &ca_der,
        MtcCaTrack::TrackAPublicWebPki,
        MtcCosignerPolicy::track_a_cqrp(),
        MtcCaTrack::TrackAPublicWebPki.default_max_lifetime_secs(),
        vec![
            ext_mirror_1.trusted_cosigner_key(),
            ext_mirror_2.trusted_cosigner_key(),
        ],
        active_lms,
        Vec::new(),
    )
    .unwrap();
    let v_lm = verify_mtc_certificate(&lm_der, &rp_ctx, now_lm).unwrap();
    assert_eq!(
        v_lm.auth_mode,
        MtcAuthMode::LandmarkRelative { landmark_number: 1 }
    );

    // 8. Free 0-Gas revocation on `/acme/revoke-cert` immediately marks the MTC serial revoked
    //    in CA-signed `/pki/mtc/track-a/cosigners.json` (`M04`) while keeping ICA `/pki/crl.pem`
    //    strictly isolated from MTC serials (`M10`)!
    let rev_payload = serde_json::to_string(&serde_json::json!({
        "certificate": URL_SAFE_NO_PAD.encode(&standalone_der),
        "reason": 1,
    }))
    .unwrap();
    // Exercise the browser's certificate-key JWS. Account-key revocation is covered in stages 1 and 2.
    let protected = serde_json::json!({
        "alg": "ML-DSA-44", "nonce": get_nonce(), "url": format!("{base_url}/acme/revoke-cert"),
        "jwk": { "kty": "AKP", "alg": "ML-DSA-44", "pub": URL_SAFE_NO_PAD.encode(leaf_pk) }
    });
    let protected = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&protected).unwrap());
    let payload = URL_SAFE_NO_PAD.encode(rev_payload);
    let signature = leaf_sk.try_sign(format!("{protected}.{payload}").as_bytes(), b"").unwrap();
    let rev_jws = serde_json::to_vec(&serde_json::json!({
        "protected": protected, "payload": payload, "signature": URL_SAFE_NO_PAD.encode(signature)
    }))
    .unwrap();
    let (c_rev, _, rev_body) = http_req(
        "POST",
        "/acme/revoke-cert",
        "application/jose+json",
        &rev_jws,
    );
    assert_eq!(c_rev, 200, "revoke MTC failed: {}", String::from_utf8_lossy(&rev_body));
    let now_rev = unix_now_secs();
    let ctx_after_rev = shared_st
        .lock()
        .unwrap()
        .build_mtc_verifier_context(MtcCaTrack::TrackAPublicWebPki, now_rev)
        .unwrap();
    assert!(matches!(
        verify_mtc_certificate(&lm_der, &ctx_after_rev, now_rev),
        Err(MtcVerifyError::SerialRevoked(_))
    ));

    let (c_cos, _, cos_body) = http_req("GET", "/pki/mtc/track-a/cosigners.json", "application/json", b"");
    assert_eq!(c_cos, 200);
    let cos_json: serde_json::Value = serde_json::from_slice(&cos_body).unwrap();
    let rev_list: Vec<u64> = cos_json["revokedSerials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap())
        .collect();
    assert!(rev_list.contains(&v_sa.serial_number));
    let status_issued = cos_json["statusIssuedAtUnix"].as_u64().unwrap();
    let status_expires = cos_json["statusExpiresAtUnix"].as_u64().unwrap();
    let cur_log_no = cos_json["currentLogNumber"].as_u64().unwrap() as u16;
    let status_sig = hex::decode(cos_json["statusSignatureHex"].as_str().unwrap()).unwrap();
    let status_landmarks =
        crate::mtc_plants::TrustedLandmarkSubtree::vec_from_json(&cos_json).unwrap();
    assert!(
        !status_landmarks.is_empty(),
        "activeLandmarkSubtrees must include promoted landmark"
    );
    let ca_parsed = crate::mtc_plants::parse_unsigned_mtc_ca_certificate_der(&ca_der).unwrap();
    crate::mtc_plants::verify_mtc_revocation_status_signature(
        &ca_parsed.ca_id,
        ca_parsed.cosigner_alg,
        &ca_parsed.cosigner_public_key,
        status_issued,
        status_expires,
        cur_log_no,
        &rev_list,
        &[],
        &status_landmarks,
        &status_sig,
        now_rev,
    )
    .expect("CA-signed MTC revocation status feed must verify");

    // `S1` regression: tampering with `expiryUnix` or injecting an unauthenticated subtree into
    // `activeLandmarkSubtrees` MUST invalidate the CA revocation-status signature!
    let mut forged_expiry_lms = status_landmarks.clone();
    forged_expiry_lms[0].expiry_unix = forged_expiry_lms[0].expiry_unix.saturating_add(86_400);
    assert!(
        crate::mtc_plants::verify_mtc_revocation_status_signature(
            &ca_parsed.ca_id,
            ca_parsed.cosigner_alg,
            &ca_parsed.cosigner_public_key,
            status_issued,
            status_expires,
            cur_log_no,
            &rev_list,
            &[],
            &forged_expiry_lms,
            &status_sig,
            now_rev,
        )
        .is_err(),
        "forged landmark expiryUnix must fail CA signature check (`S1`)"
    );
    let mut injected_lms = status_landmarks.clone();
    injected_lms.push(crate::mtc_plants::TrustedLandmarkSubtree {
        log_number: cur_log_no,
        landmark_number: 99,
        start: 0,
        end: 1,
        subtree_hash: [0xAB; 32],
        expiry_unix: status_expires + 10_000,
    });
    assert!(
        crate::mtc_plants::verify_mtc_revocation_status_signature(
            &ca_parsed.ca_id,
            ca_parsed.cosigner_alg,
            &ca_parsed.cosigner_public_key,
            status_issued,
            status_expires,
            cur_log_no,
            &rev_list,
            &[],
            &injected_lms,
            &status_sig,
            now_rev,
        )
        .is_err(),
        "injected non-landmark subtree must fail CA signature check (`S1`)"
    );
    let mut ctx_require_rev = crate::mtc_plants::MtcVerifierContext::from_ca_certificate_der(
        &ca_der,
        MtcCaTrack::TrackAPublicWebPki,
        crate::mtc_plants::MtcCosignerPolicy::track_a_cqrp(),
        MtcCaTrack::TrackAPublicWebPki.default_max_lifetime_secs(),
        crate::mtc_plants::TrustedCosignerKey::mirrors_from_json(&cos_json).unwrap(),
        status_landmarks,
        vec![],
    )
    .unwrap();
    ctx_require_rev.set_require_fresh_revocation_status(true);
    assert_eq!(
        verify_mtc_certificate(&lm_der, &ctx_require_rev, now_rev),
        Err(MtcVerifyError::RevocationStatusMissing)
    );

    let (c_crl, _, crl_pem_bytes) = http_req("GET", "/pki/crl.pem", "application/x-pem-file", b"");
    assert_eq!(c_crl, 200);
    {
        let st = shared_st.lock().unwrap();
        assert!(st.crl_this_update_unix > 0, "GET /pki/crl.pem must refresh the ICA CRL");
        assert_eq!(
            st.root_crl_this_update_unix, 0,
            "GET /pki/crl.pem must not trigger an unrelated Root CRL threshold signing ceremony"
        );
    }
    let (_, crl_der) = from_pem(&String::from_utf8(crl_pem_bytes).unwrap()).unwrap();
    assert!(
        !crl_der
            .windows(der_serial_content.len())
            .any(|w| w == der_serial_content.as_slice()),
        "ICA CRL must NOT contain 8-byte MTC serials (cross-issuer namespace isolation M10)"
    );

    stop.store(true, Ordering::Relaxed);
}

#[test]
fn test_mtc_dual_track_atomic_rollback_and_ledger_undo_restores_max_not_after() {
    use crate::mtc_plants::tiled_log::MtcDualTrackTiledStore;
    use crate::mtc_plants::{
        encode_mtc_serial, leaf_or_mtc_cert_smt_key, MtcCaTrack, MtcLogEntry,
        TbsCertLogEntryParams, DER_ALG_ID_ML_DSA_65, RTA_DEFAULT_PEN,
    };
    let track_a = MtcCaTrack::TrackAPublicWebPki;
    let valid_a = MtcLogEntry::new_tbs_cert(
        (TbsCertLogEntryParams {
            issuer_ca_id: track_a.ca_id(RTA_DEFAULT_PEN),
            track: track_a,
            not_before_unix: 1_750_000_000,
            not_after_unix: 1_750_500_000,
            common_name: "atomic-a.rta.example".into(),
            dns_sans: vec!["atomic-a.rta.example".into()],
            ip_sans: vec![],
            uri_sans: vec![],
            email_sans: vec![],
            spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
            spki_sha256: [0x11; 32],
            subject_key_id: None,
            authority_key_id: None,
            aia_ca_issuers_url: None,
        })
        .encode_entry()
        .unwrap(),
    );
    // Invalid Track B entry: encoded with Track A CA ID so Track B append validation rejects it!
    let invalid_b = valid_a.clone();

    let tmp = std::env::temp_dir().join(format!(
        "rta-r4-atomic-dual-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut store = MtcDualTrackTiledStore::open_or_init(&tmp, RTA_DEFAULT_PEN).unwrap();
    let root_before = store.ct_commitment_root();
    let err = store.append_dual_track_atomic(&[valid_a.clone()], &[invalid_b]);
    assert!(err.is_err(), "mismatched Track B CA ID must fail dual-track atomic append");
    assert_eq!(
        store.current_log(track_a).tree_size(),
        0,
        "Track A must roll back cleanly to 0 when Track B fails (`S02`)"
    );
    assert_eq!(store.ct_commitment_root(), root_before);
    drop(store);
    let reopened = MtcDualTrackTiledStore::open_or_init(&tmp, RTA_DEFAULT_PEN).unwrap();
    assert_eq!(reopened.current_log(track_a).tree_size(), 0);
    let _ = std::fs::remove_dir_all(&tmp);

    // Verify `truncate_to_size` / `LedgerUndo` restores `max_not_after_unix` accurately (`S03`)!
    let mut mem_store = MtcDualTrackTiledStore::new_in_memory(RTA_DEFAULT_PEN);
    let later_a = MtcLogEntry::new_tbs_cert(
        (TbsCertLogEntryParams {
            issuer_ca_id: track_a.ca_id(RTA_DEFAULT_PEN),
            track: track_a,
            not_before_unix: 1_750_000_000,
            not_after_unix: 1_750_800_000,
            common_name: "later-a.rta.example".into(),
            dns_sans: vec!["later-a.rta.example".into()],
            ip_sans: vec![],
            uri_sans: vec![],
            email_sans: vec![],
            spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
            spki_sha256: [0x22; 32],
            subject_key_id: None,
            authority_key_id: None,
            aia_ca_issuers_url: None,
        })
        .encode_entry()
        .unwrap(),
    );
    mem_store
        .current_log_mut(track_a)
        .append_entries(&[valid_a, later_a])
        .unwrap();
    assert_eq!(mem_store.current_log(track_a).max_not_after_unix, 1_750_800_000);
    mem_store.current_log_mut(track_a).truncate_to_size(1).unwrap();
    assert_eq!(
        mem_store.current_log(track_a).max_not_after_unix,
        1_750_500_000,
        "truncate_to_size(1) must recompute max_not_after_unix from surviving leaf #0 (`S03`)"
    );
    mem_store.current_log_mut(track_a).truncate_to_size(0).unwrap();
    assert_eq!(mem_store.current_log(track_a).max_not_after_unix, 0);

    let s8 = encode_mtc_serial(1, 0).unwrap().to_be_bytes();
    assert_ne!(
        leaf_or_mtc_cert_smt_key(&[0xAA; 20], RTA_DEFAULT_PEN, &s8),
        crate::mtc_plants::cert_smt_key(&[0xAA; 20], &s8),
        "8-byte MTC serials must isolate from 20B ICA SKI (`M10`)"
    );
}

#[test]
fn test_stage1_concurrent_mtc_finalize_singleflight_and_offline_mirror_revoke() {
    use crate::mtc_plants::{verify_mtc_certificate, MtcAuthMode, MtcCaTrack};
    use crate::x509::from_pem;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use fips204::traits::Signer;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Barrier, Mutex,
    };
    use std::time::{Duration, Instant};

    let http01_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let http01_port = http01_listener.local_addr().unwrap().port();
    http01_listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let token_map: Arc<Mutex<BTreeMap<String, String>>> = Arc::new(Mutex::new(BTreeMap::new()));
    {
        let stop = Arc::clone(&stop);
        let token_map = Arc::clone(&token_map);
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match http01_listener.accept() {
                    Ok((mut conn, _)) => {
                        conn.set_nonblocking(false).unwrap();
                        let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 1024];
                        let n = conn.read(&mut buf).unwrap_or(0);
                        let req_s = String::from_utf8_lossy(&buf[..n]);
                        let tok = req_s
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .and_then(|p| p.strip_prefix("/.well-known/acme-challenge/"))
                            .unwrap_or("");
                        let body = token_map
                            .lock()
                            .unwrap()
                            .get(tok)
                            .cloned()
                            .unwrap_or_default();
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
        start_cached_test_rta_acme_cluster("127.0.0.1:0", http01_port, 0, false);
    let base_url = format!("http://{}", gw_addr);
    shared_st.lock().unwrap().config.dns_resolver = None;

    let http_req = move |method: &str, path: &str, ctype: &str, body: &[u8]| -> (u16, String, Vec<u8>) {
        let mut s = TcpStream::connect(gw_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        let req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            method, path, gw_addr, ctype, body.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        s.write_all(body).unwrap();
        s.flush().unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).unwrap();
        let split_idx = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let hdrs = String::from_utf8_lossy(&raw[..split_idx]).into_owned();
        let resp_body = raw[split_idx + 4..].to_vec();
        let code: u16 = hdrs
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (code, hdrs, resp_body)
    };
    let get_nonce = move || -> String {
        let (code, hdrs, _) = http_req("HEAD", "/acme/new-nonce", "text/plain", b"");
        assert!(code == 200 || code == 204);
        hdrs.lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("replay-nonce").then(|| v.trim().to_string())
            })
            .unwrap()
    };

    let mut rng = ChaCha20Rng::seed_from_u64(0xC1_51_52_54);
    let (acct_pk, acct_sk) = keygen_ml_dsa_65(&mut rng);
    let acct_sk = Arc::new(acct_sk);
    let pub_b64 = URL_SAFE_NO_PAD.encode(acct_pk.into_bytes());
    let jwk = serde_json::json!({ "kty": "AKP", "alg": "ML-DSA-65", "pub": pub_b64 });
    let base_url_for_sign = base_url.clone();
    let acct_sk_for_sign = Arc::clone(&acct_sk);
    let sign_jws = move |path: &str, kid: Option<&str>, payload_json: Option<&str>| -> Vec<u8> {
        let nonce = get_nonce();
        let url = format!("{}{}", base_url_for_sign, path);
        let prot = match kid {
            Some(k) => serde_json::json!({ "alg": "ML-DSA-65", "kid": k, "nonce": nonce, "url": url }),
            None => serde_json::json!({ "alg": "ML-DSA-65", "jwk": jwk, "nonce": nonce, "url": url }),
        };
        let prot_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&prot).unwrap());
        let pay_b64 = payload_json
            .map(|p| URL_SAFE_NO_PAD.encode(p.as_bytes()))
            .unwrap_or_default();
        let input = format!("{}.{}", prot_b64, pay_b64);
        let sig = acct_sk_for_sign.try_sign(input.as_bytes(), b"").unwrap();
        serde_json::to_vec(&serde_json::json!({
            "protected": prot_b64,
            "payload": pay_b64,
            "signature": URL_SAFE_NO_PAD.encode(sig),
        }))
        .unwrap()
    };

    let (code, hdrs, _) = http_req(
        "POST",
        "/acme/new-account",
        "application/jose+json",
        &sign_jws("/acme/new-account", None, Some(r#"{"termsOfServiceAgreed":true}"#)),
    );
    assert_eq!(code, 201);
    let kid = hdrs
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("location").then(|| v.trim().to_string())
        })
        .unwrap();
    let thumbprint = shared_st
        .lock()
        .unwrap()
        .accounts
        .values()
        .next()
        .unwrap()
        .thumbprint
        .clone();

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

    // Prepare 4 ready MTC orders and pre-sign their finalize JWS payloads so all 4 fire simultaneously!
    let mut prepared_finalizes: Vec<(String, Vec<u8>)> = Vec::new();
    for i in 0..4 {
        let domain = format!("conc-{i}.rta.example");
        let ord_payload = format!(
            r#"{{"profile":"mtc","identifiers":[{{"type":"dns","value":"{domain}"}}]}}"#
        );
        let (c_ord, _, ord_body) = http_req(
            "POST",
            "/acme/new-order",
            "application/jose+json",
            &sign_jws("/acme/new-order", Some(&kid), Some(&ord_payload)),
        );
        assert_eq!(c_ord, 201);
        let ord_v: serde_json::Value = serde_json::from_slice(&ord_body).unwrap();
        let authz_path = ord_v["authorizations"][0]
            .as_str()
            .unwrap()
            .strip_prefix(&base_url)
            .unwrap()
            .to_string();
        let finalize_path = ord_v["finalize"]
            .as_str()
            .unwrap()
            .strip_prefix(&base_url)
            .unwrap()
            .to_string();
        let (_, _, az_body) = http_req(
            "POST",
            &authz_path,
            "application/jose+json",
            &sign_jws(&authz_path, Some(&kid), None),
        );
        let az_v: serde_json::Value = serde_json::from_slice(&az_body).unwrap();
        let chall = az_v["challenges"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["type"] == "http-01")
            .unwrap();
        let chall_path = chall["url"]
            .as_str()
            .unwrap()
            .strip_prefix(&base_url)
            .unwrap()
            .to_string();
        let token = chall["token"].as_str().unwrap().to_string();
        token_map
            .lock()
            .unwrap()
            .insert(token.clone(), format!("{token}.{thumbprint}"));
        let (c_ch, _, _) = http_req(
            "POST",
            &chall_path,
            "application/jose+json",
            &sign_jws(&chall_path, Some(&kid), Some("{}")),
        );
        assert_eq!(c_ch, 200);

        let (leaf_pk, leaf_sk) = keygen_ml_dsa_44(&mut rng);
        let spki = crate::x509::encode_spki_ml_dsa_44(&leaf_pk.into_bytes());
        let mut atv = vec![0x06, 0x03, 0x55, 0x04, 0x03];
        atv.extend_from_slice(&der_tlv(0x0c, domain.as_bytes()));
        let subject = der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &atv)));
        let mut cri_body = vec![0x02, 0x01, 0x00];
        cri_body.extend_from_slice(&subject);
        cri_body.extend_from_slice(&spki);
        let san_val = der_tlv(0x30, &der_tlv(0x82, domain.as_bytes()));
        let mut ext = vec![0x06, 0x03, 0x55, 0x1d, 0x11];
        ext.extend_from_slice(&der_tlv(0x04, &san_val));
        let exts = der_tlv(0x30, &der_tlv(0x30, &ext));
        let mut attr = vec![0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];
        attr.extend_from_slice(&der_tlv(0x31, &exts));
        cri_body.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x30, &attr)));
        let cri = der_tlv(0x30, &cri_body);
        let csr_sig = leaf_sk.try_sign(&cri, b"").unwrap();
        let mut sig_bs = vec![0x00];
        sig_bs.extend_from_slice(&csr_sig);
        let mut csr_body = cri;
        csr_body.extend_from_slice(&crate::mtc_plants::DER_ALG_ID_ML_DSA_44);
        csr_body.extend_from_slice(&der_tlv(0x03, &sig_bs));
        let csr_der = der_tlv(0x30, &csr_body);
        let fin_payload = format!(r#"{{"csr":"{}"}}"#, URL_SAFE_NO_PAD.encode(&csr_der));
        let jws_bytes = sign_jws(&finalize_path, Some(&kid), Some(&fin_payload));
        prepared_finalizes.push((finalize_path, jws_bytes));
    }

    // `C1`: Fire all 4 `POST /acme/finalize/{id}` concurrently; zero 500s allowed!
    let barrier = Arc::new(Barrier::new(prepared_finalizes.len()));
    let mut handles = Vec::new();
    for (fin_path, jws_bytes) in prepared_finalizes {
        let bar = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            bar.wait();
            http_req("POST", &fin_path, "application/jose+json", &jws_bytes)
        }));
    }
    let mut cert_paths = Vec::new();
    for h in handles {
        let (c_fin, _, fin_body) = h.join().unwrap();
        assert_eq!(
            c_fin,
            200,
            "concurrent finalize livelocked (`C1`): {}",
            String::from_utf8_lossy(&fin_body)
        );
        let v: serde_json::Value = serde_json::from_slice(&fin_body).unwrap();
        cert_paths.push(
            v["certificate"]
                .as_str()
                .unwrap()
                .strip_prefix(&base_url)
                .unwrap()
                .to_string(),
        );
    }

    // Verify all 4 issued Standalone MTCs pass 12-step verification!
    let now_unix = crate::time_util::unix_now_secs();
    let ctx = shared_st
        .lock()
        .unwrap()
        .build_mtc_verifier_context(MtcCaTrack::TrackAPublicWebPki, now_unix)
        .unwrap();
    let mut first_cert_der = Vec::new();
    for cp in &cert_paths {
        let (c_cert, _, pem_bytes) = http_req(
            "POST",
            cp,
            "application/jose+json",
            &sign_jws(cp, Some(&kid), None),
        );
        assert_eq!(c_cert, 200);
        let (_, der) = from_pem(&String::from_utf8(pem_bytes).unwrap()).unwrap();
        let verified = verify_mtc_certificate(&der, &ctx, now_unix).unwrap();
        assert!(matches!(verified.auth_mode, MtcAuthMode::StandaloneCosigned { .. }));
        if first_cert_der.is_empty() {
            first_cert_der = der;
        }
    }

    // `S4`: Unauthenticated `GET /acme/cert/{id}/landmark` MUST NOT allocate from `active_nonces`!
    let lm_path = format!("{}/landmark", cert_paths[0]);
    let nonces_before = shared_st.lock().unwrap().active_nonces.len();
    let (c_lm_get, lm_get_hdrs, _) = http_req("GET", &lm_path, "text/plain", b"");
    assert_eq!(c_lm_get, 202);
    assert!(
        !lm_get_hdrs.to_ascii_lowercase().contains("replay-nonce:"),
        "unauthenticated GET /landmark must not issue Replay-Nonce (`S4`)"
    );
    assert_eq!(shared_st.lock().unwrap().active_nonces.len(), nonces_before);

    // `R2`: Break external mirror reachability and verify `POST /acme/revoke-cert` still succeeds
    // immediately at `0 Gas` without blocking on Mirror Cosigner I/O!
    let saved_mirrors = {
        let mut st = shared_st.lock().unwrap();
        let orig = st.mtc_mirrors.clone();
        for m in &mut st.mtc_mirrors {
            m.rpc_addr = "127.0.0.1:1".parse().unwrap();
        }
        orig
    };
    let rev_payload = serde_json::to_string(&serde_json::json!({
        "certificate": URL_SAFE_NO_PAD.encode(&first_cert_der),
        "reason": 1,
    }))
    .unwrap();
    let rev_jws = sign_jws("/acme/revoke-cert", Some(&kid), Some(&rev_payload));
    let t0 = Instant::now();
    let (c_rev, _, rev_body) = http_req("POST", "/acme/revoke-cert", "application/jose+json", &rev_jws);
    let rev_elapsed = t0.elapsed();
    shared_st.lock().unwrap().mtc_mirrors = saved_mirrors;
    assert_eq!(
        c_rev,
        200,
        "revoke-cert failed while mirrors offline (`R2`): {}",
        String::from_utf8_lossy(&rev_body)
    );
    assert!(
        rev_elapsed < Duration::from_secs(2),
        "revoke-cert took {:?} despite zero mirror dependency",
        rev_elapsed
    );

    stop.store(true, Ordering::Relaxed);
}

#[test]
fn test_stage2_multi_gen_rotation_pem_with_properties_profiles_and_mirror_window() {
    use crate::acme_server::DEFAULT_DEVNET_OPERATOR_TOKEN;
    use crate::mtc_plants::{
        parse_unsigned_mtc_ca_certificate_der, verify_mtc_certificate, MtcAuthMode, MtcCaTrack,
        MTC_MAX_LOOKAHEAD_GENERATIONS, RTA_DEFAULT_PEN,
    };
    use crate::x509::from_pem;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use fips204::traits::{SerDes, Signer};
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    let chall_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let http01_port = chall_listener.local_addr().unwrap().port();
    chall_listener.set_nonblocking(true).unwrap();
    let token_map: Arc<Mutex<BTreeMap<String, String>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let tm_srv = Arc::clone(&token_map);
    let stop_srv = Arc::clone(&stop);
    std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = chall_listener.accept() {
                s.set_nonblocking(false).unwrap();
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 1024];
                if let Ok(n) = s.read(&mut buf) {
                    let req_s = String::from_utf8_lossy(&buf[..n]);
                    let first = req_s.lines().next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("");
                    let tok = path
                        .strip_prefix("/.well-known/acme-challenge/")
                        .unwrap_or("");
                    if let Some(ka) = tm_srv.lock().unwrap().get(tok).cloned() {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            ka.len(),
                            ka
                        );
                        let _ = s.write_all(resp.as_bytes());
                    }
                }
            } else {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    });

    let (gw_addr, shared_st) =
        start_cached_test_rta_acme_cluster("127.0.0.1:0", http01_port, 0, false);
    let base_url = format!("http://{}", gw_addr);
    shared_st.lock().unwrap().config.dns_resolver = None;

    let http_req_hdrs = move |method: &str,
                              path: &str,
                              ctype: &str,
                              extra_hdrs: &[(&str, &str)],
                              body: &[u8]|
          -> (u16, String, Vec<u8>) {
        let mut s = TcpStream::connect(gw_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        let mut extra = String::new();
        for (k, v) in extra_hdrs {
            extra.push_str(&format!("{k}: {v}\r\n"));
        }
        let req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n",
            method, path, gw_addr, ctype, body.len(), extra
        );
        s.write_all(req.as_bytes()).unwrap();
        s.write_all(body).unwrap();
        s.flush().unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).unwrap();
        let split_idx = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let hdrs = String::from_utf8_lossy(&raw[..split_idx]).into_owned();
        let resp_body = raw[split_idx + 4..].to_vec();
        let code: u16 = hdrs
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (code, hdrs, resp_body)
    };
    let get_nonce = move || -> String {
        let (code, hdrs, _) = http_req_hdrs("HEAD", "/acme/new-nonce", "text/plain", &[], b"");
        assert!(code == 200 || code == 204);
        hdrs.lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("replay-nonce").then(|| v.trim().to_string())
            })
            .unwrap()
    };

    let mut rng = ChaCha20Rng::seed_from_u64(0xC2_C3_C5_53);
    let (acct_pk, acct_sk) = keygen_ml_dsa_65(&mut rng);
    let acct_sk = Arc::new(acct_sk);
    let pub_b64 = URL_SAFE_NO_PAD.encode(acct_pk.into_bytes());
    let jwk = serde_json::json!({ "kty": "AKP", "alg": "ML-DSA-65", "pub": pub_b64 });
    let base_url_for_sign = base_url.clone();
    let acct_sk_for_sign = Arc::clone(&acct_sk);
    let sign_jws = move |path: &str, kid: Option<&str>, payload_json: Option<&str>| -> Vec<u8> {
        let nonce = get_nonce();
        let url = format!("{}{}", base_url_for_sign, path);
        let prot = match kid {
            Some(k) => {
                serde_json::json!({ "alg": "ML-DSA-65", "kid": k, "nonce": nonce, "url": url })
            }
            None => {
                serde_json::json!({ "alg": "ML-DSA-65", "jwk": jwk, "nonce": nonce, "url": url })
            }
        };
        let prot_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&prot).unwrap());
        let pay_b64 = payload_json
            .map(|p| URL_SAFE_NO_PAD.encode(p.as_bytes()))
            .unwrap_or_default();
        let input = format!("{}.{}", prot_b64, pay_b64);
        let sig = acct_sk_for_sign.try_sign(input.as_bytes(), b"").unwrap();
        serde_json::to_vec(&serde_json::json!({
            "protected": prot_b64,
            "payload": pay_b64,
            "signature": URL_SAFE_NO_PAD.encode(sig),
        }))
        .unwrap()
    };

    let (code, hdrs, _) = http_req_hdrs(
        "POST",
        "/acme/new-account",
        "application/jose+json",
        &[],
        &sign_jws(
            "/acme/new-account",
            None,
            Some(r#"{"termsOfServiceAgreed":true}"#),
        ),
    );
    assert_eq!(code, 201);
    let kid = hdrs
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("location").then(|| v.trim().to_string())
        })
        .unwrap();
    let (acct_id, thumbprint) = {
        let st = shared_st.lock().unwrap();
        let meta = st.accounts.values().next().unwrap();
        (meta.account_id, meta.thumbprint.clone())
    };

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

    // 1. Check initial rolling CA serial bounds (`S3`): log 1 -> max log `1 + 4 = 5`!
    {
        let st = shared_st.lock().unwrap();
        let ca_parsed = parse_unsigned_mtc_ca_certificate_der(&st.mtc_track_a_ca_der).unwrap();
        assert_eq!(ca_parsed.min_serial, 1u64 << 48);
        assert_eq!(
            ca_parsed.max_serial,
            ((1 + MTC_MAX_LOOKAHEAD_GENERATIONS as u64) << 48) | 0x0000_FFFF_FFFF_FFFF
        );
    }

    // 2. Issue a 45-day `mtcServer` Track A order (`C5`):
    let domain = "stage2-srv.rta.example";
    let ord_payload = format!(
        r#"{{"profile":"mtcServer","identifiers":[{{"type":"dns","value":"{domain}"}}]}}"#
    );
    let (c_ord, _, ord_body) = http_req_hdrs(
        "POST",
        "/acme/new-order",
        "application/jose+json",
        &[],
        &sign_jws("/acme/new-order", Some(&kid), Some(&ord_payload)),
    );
    assert_eq!(c_ord, 201);
    let ord_v: serde_json::Value = serde_json::from_slice(&ord_body).unwrap();
    let authz_path = ord_v["authorizations"][0]
        .as_str()
        .unwrap()
        .strip_prefix(&base_url)
        .unwrap()
        .to_string();
    let finalize_path = ord_v["finalize"]
        .as_str()
        .unwrap()
        .strip_prefix(&base_url)
        .unwrap()
        .to_string();
    let (_, _, az_body) = http_req_hdrs(
        "POST",
        &authz_path,
        "application/jose+json",
        &[],
        &sign_jws(&authz_path, Some(&kid), None),
    );
    let az_v: serde_json::Value = serde_json::from_slice(&az_body).unwrap();
    let chall = az_v["challenges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["type"] == "http-01")
        .unwrap();
    let chall_path = chall["url"]
        .as_str()
        .unwrap()
        .strip_prefix(&base_url)
        .unwrap()
        .to_string();
    let token = chall["token"].as_str().unwrap().to_string();
    token_map
        .lock()
        .unwrap()
        .insert(token.clone(), format!("{token}.{thumbprint}"));
    let (c_ch, _, _) = http_req_hdrs(
        "POST",
        &chall_path,
        "application/jose+json",
        &[],
        &sign_jws(&chall_path, Some(&kid), Some("{}")),
    );
    assert_eq!(c_ch, 200);

    let build_csr = |cn_opt: Option<&str>, dns_opt: Option<&str>, uri_opt: Option<&str>, rng: &mut ChaCha20Rng| -> Vec<u8> {
        let (leaf_pk, leaf_sk) = keygen_ml_dsa_44(rng);
        let spki = crate::x509::encode_spki_ml_dsa_44(&leaf_pk.into_bytes());
        let subject = if let Some(cn) = cn_opt {
            let mut atv = vec![0x06, 0x03, 0x55, 0x04, 0x03];
            atv.extend_from_slice(&der_tlv(0x0c, cn.as_bytes()));
            der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &atv)))
        } else {
            vec![0x30, 0x00]
        };
        let mut cri_body = vec![0x02, 0x01, 0x00];
        cri_body.extend_from_slice(&subject);
        cri_body.extend_from_slice(&spki);
        let mut san_items = Vec::new();
        if let Some(d) = dns_opt {
            san_items.extend_from_slice(&der_tlv(0x82, d.as_bytes()));
        }
        if let Some(u) = uri_opt {
            san_items.extend_from_slice(&der_tlv(0x86, u.as_bytes()));
        }
        let san_val = der_tlv(0x30, &san_items);
        let mut ext = vec![0x06, 0x03, 0x55, 0x1d, 0x11];
        ext.extend_from_slice(&der_tlv(0x04, &san_val));
        let exts = der_tlv(0x30, &der_tlv(0x30, &ext));
        let mut attr = vec![0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];
        attr.extend_from_slice(&der_tlv(0x31, &exts));
        cri_body.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x30, &attr)));
        let cri = der_tlv(0x30, &cri_body);
        let csr_sig = leaf_sk.try_sign(&cri, b"").unwrap();
        let mut sig_bs = vec![0x00];
        sig_bs.extend_from_slice(&csr_sig);
        let mut csr_body = cri;
        csr_body.extend_from_slice(&crate::mtc_plants::DER_ALG_ID_ML_DSA_44);
        csr_body.extend_from_slice(&der_tlv(0x03, &sig_bs));
        der_tlv(0x30, &csr_body)
    };

    let srv_csr = build_csr(Some(domain), Some(domain), None, &mut rng);
    let fin_payload = format!(r#"{{"csr":"{}"}}"#, URL_SAFE_NO_PAD.encode(&srv_csr));
    let (c_fin, _, fin_body) = http_req_hdrs(
        "POST",
        &finalize_path,
        "application/jose+json",
        &[],
        &sign_jws(&finalize_path, Some(&kid), Some(&fin_payload)),
    );
    assert_eq!(c_fin, 200, "{}", String::from_utf8_lossy(&fin_body));
    let fin_v: serde_json::Value = serde_json::from_slice(&fin_body).unwrap();
    assert_eq!(fin_v["rtaFeeReceipt"]["gas_consumed"], 5);
    assert!(fin_v["rtaMtcLandmarkCertificate"].as_str().is_some());
    let cert_path = fin_v["certificate"]
        .as_str()
        .unwrap()
        .strip_prefix(&base_url)
        .unwrap()
        .to_string();
    let serial_hex = fin_v["rtaSerialHex"].as_str().unwrap().to_string();

    // 3. Issue a DNS-less pure `clientAuth` `mtcClient` Track B order with account-scoped URI SAN (`C5`):
    let agent_uri = format!("rta://{}/agent-worker-01", acct_id);
    let cli_ord_payload = format!(
        r#"{{"profile":"mtcClient","identifiers":[{{"type":"uri","value":"{agent_uri}"}}]}}"#
    );
    let (c_cli_ord, _, cli_ord_body) = http_req_hdrs(
        "POST",
        "/acme/new-order",
        "application/jose+json",
        &[],
        &sign_jws("/acme/new-order", Some(&kid), Some(&cli_ord_payload)),
    );
    assert_eq!(c_cli_ord, 201, "{}", String::from_utf8_lossy(&cli_ord_body));
    let cli_ord_v: serde_json::Value = serde_json::from_slice(&cli_ord_body).unwrap();
    assert_eq!(cli_ord_v["status"], "ready");
    let cli_fin_path = cli_ord_v["finalize"]
        .as_str()
        .unwrap()
        .strip_prefix(&base_url)
        .unwrap()
        .to_string();
    let cli_csr = build_csr(None, None, Some(&agent_uri), &mut rng);
    let cli_fin_payload = format!(r#"{{"csr":"{}"}}"#, URL_SAFE_NO_PAD.encode(&cli_csr));
    let (c_cli_fin, _, cli_fin_body) = http_req_hdrs(
        "POST",
        &cli_fin_path,
        "application/jose+json",
        &[],
        &sign_jws(&cli_fin_path, Some(&kid), Some(&cli_fin_payload)),
    );
    assert_eq!(c_cli_fin, 200, "{}", String::from_utf8_lossy(&cli_fin_body));
    let cli_fin_v: serde_json::Value = serde_json::from_slice(&cli_fin_body).unwrap();
    let cli_serial_hex = cli_fin_v["rtaSerialHex"].as_str().unwrap().to_string();
    let (c_cli_get, cli_hdrs, cli_pem_bytes) = http_req_hdrs(
        "GET",
        &format!("/pki/mtc/track-b/cert/{cli_serial_hex}"),
        "text/plain",
        &[("Accept", "application/pem-certificate-chain-with-properties")],
        b"",
    );
    assert_eq!(c_cli_get, 200);
    assert!(cli_hdrs
        .to_ascii_lowercase()
        .contains("application/pem-certificate-chain-with-properties"));
    let cli_pem_str = String::from_utf8(cli_pem_bytes).unwrap();
    assert!(cli_pem_str.starts_with(&format!("trust_anchor_id: {RTA_DEFAULT_PEN}.2\ntrust_anchor_groups: {RTA_DEFAULT_PEN}.2.2.{{0-}}.{{0-}}\n")));
    let now_unix = crate::time_util::unix_now_secs();
    let ctx_b = shared_st
        .lock()
        .unwrap()
        .build_mtc_verifier_context(MtcCaTrack::TrackBSovereignAgent, now_unix)
        .unwrap();
    let (_, cli_der) = from_pem(&cli_pem_str).unwrap();
    let verified_cli = verify_mtc_certificate(&cli_der, &ctx_b, now_unix).unwrap();
    assert_eq!(verified_cli.track, MtcCaTrack::TrackBSovereignAgent);
    assert_eq!(
        verified_cli.not_after_unix - verified_cli.not_before_unix + 1,
        90 * 86_400
    );

    // 4. Fetch Standalone Track A cert with `application/pem-certificate-chain-with-properties`,
    // promote Landmark on log 1, and fetch Landmark-Relative cert (`C5`):
    let (c_st_props, st_props_hdrs, st_props_body) = http_req_hdrs(
        "POST",
        &cert_path,
        "application/jose+json",
        &[("Accept", "application/pem-certificate-chain-with-properties")],
        &sign_jws(&cert_path, Some(&kid), None),
    );
    assert_eq!(c_st_props, 200);
    assert!(st_props_hdrs
        .to_ascii_lowercase()
        .contains("application/pem-certificate-chain-with-properties"));
    let st_props_str = String::from_utf8(st_props_body).unwrap();
    assert!(st_props_str.starts_with(&format!(
        "trust_anchor_id: {RTA_DEFAULT_PEN}.1\ntrust_anchor_groups: {RTA_DEFAULT_PEN}.1.2.{{0-}}.{{0-}}\n"
    )));
    let (_, srv_standalone_der) = from_pem(&st_props_str).unwrap();
    let ctx_a_initial = shared_st
        .lock()
        .unwrap()
        .build_mtc_verifier_context(MtcCaTrack::TrackAPublicWebPki, now_unix)
        .unwrap();
    let verified_srv = verify_mtc_certificate(&srv_standalone_der, &ctx_a_initial, now_unix).unwrap();
    assert_eq!(
        verified_srv.not_after_unix - verified_srv.not_before_unix + 1,
        45 * 86_400
    );

    let (c_adv, _, adv_body) = http_req_hdrs(
        "POST",
        "/pki/mtc/track-a/advance-landmark",
        "application/json",
        &[(
            "X-RTA-Operator-Token",
            DEFAULT_DEVNET_OPERATOR_TOKEN,
        )],
        b"{}",
    );
    assert_eq!(c_adv, 200, "{}", String::from_utf8_lossy(&adv_body));

    let (c_lm_props, lm_props_hdrs, lm_props_body) = http_req_hdrs(
        "GET",
        &format!("/pki/mtc/track-a/cert/{serial_hex}?landmark=1"),
        "text/plain",
        &[("Accept", "application/pem-certificate-chain-with-properties")],
        b"",
    );
    assert_eq!(c_lm_props, 200);
    assert!(lm_props_hdrs
        .to_ascii_lowercase()
        .contains("application/pem-certificate-chain-with-properties"));
    let lm_props_str = String::from_utf8(lm_props_body).unwrap();
    assert!(
        lm_props_str.starts_with(&format!(
            "trust_anchor_id: {RTA_DEFAULT_PEN}.1.1.1.1\ntrust_anchor_groups: {RTA_DEFAULT_PEN}.1.2.1.{{1-}}\n"
        )),
        "unexpected Landmark-Relative PEM properties: {lm_props_str}"
    );
    let (_, srv_lm_der) = from_pem(&lm_props_str).unwrap();

    // 5. Rotate Track A log (`1 -> 2`) via `POST /pki/mtc/track-a/rotate-log` (`C2`, `C3`, `S3`):
    let (c_rot, _, rot_body) = http_req_hdrs(
        "POST",
        "/pki/mtc/track-a/rotate-log",
        "application/json",
        &[(
            "X-RTA-Operator-Token",
            DEFAULT_DEVNET_OPERATOR_TOKEN,
        )],
        b"{}",
    );
    assert_eq!(c_rot, 200, "{}", String::from_utf8_lossy(&rot_body));
    let rot_v: serde_json::Value = serde_json::from_slice(&rot_body).unwrap();
    assert_eq!(rot_v["newLogNumber"], 2);

    // Rolling CA `maxSerial` MUST advance to `2 + 4 = 6`, while `minSerial` remains log 1 (`S3`)!
    {
        let st = shared_st.lock().unwrap();
        let ca_parsed = parse_unsigned_mtc_ca_certificate_der(&st.mtc_track_a_ca_der).unwrap();
        assert_eq!(ca_parsed.min_serial, 1u64 << 48);
        assert_eq!(
            ca_parsed.max_serial,
            ((2 + MTC_MAX_LOOKAHEAD_GENERATIONS as u64) << 48) | 0x0000_FFFF_FFFF_FFFF
        );
    }

    // `cosigners.json` MUST still include draining log-1 Landmark, and log-1 Landmark-Relative MTC MUST still verify (`C3`)!
    let (c_cos, _, cos_body) = http_req_hdrs("GET", "/pki/mtc/track-a/cosigners.json", "text/plain", &[], b"");
    assert_eq!(c_cos, 200);
    let cos_v: serde_json::Value = serde_json::from_slice(&cos_body).unwrap();
    assert_eq!(cos_v["currentLogNumber"], 2);
    assert_eq!(cos_v["minActiveLogNumber"], 1);
    assert_eq!(cos_v["activeGenerationsCount"], 2);
    assert!(cos_v["activeLandmarkSubtrees"]
        .as_array()
        .unwrap()
        .iter()
        .any(|lm| lm["logNumber"] == 1));
    let ctx_after_rot = shared_st
        .lock()
        .unwrap()
        .build_mtc_verifier_context(MtcCaTrack::TrackAPublicWebPki, now_unix)
        .unwrap();
    let verified_lm_draining = verify_mtc_certificate(&srv_lm_der, &ctx_after_rot, now_unix).unwrap();
    assert!(matches!(
        verified_lm_draining.auth_mode,
        MtcAuthMode::LandmarkRelative { .. }
    ));

    // 6. Mirror Cosigner MUST reject far-future `log_number = 500` (`MIRROR_LOG_NUMBER_OUTSIDE_ACTIVE_WINDOW`, `S3`)!
    {
        use crate::acme_server::MtcHttpMirrorCosignerClient;
        use crate::mtc_plants::TrustAnchorId;
        let ca_pk_a = shared_st.lock().unwrap().mtc_track_a_ca_pk;
        let mut mirror_cli = MtcHttpMirrorCosignerClient::from_seed(
            &[0x53; 32],
            TrustAnchorId::from_arcs(&[56_558, 9]).unwrap(),
            "mirror-s3-window-test",
            MtcCaTrack::TrackAPublicWebPki,
            RTA_DEFAULT_PEN,
        );
        mirror_cli.pin_ca_public_key(MtcCaTrack::TrackAPublicWebPki, ca_pk_a);
        // Log 1 has a published checkpoint, so auditing log 1 establishes `highest_seen = 1`.
        mirror_cli
            .pull_audit_and_cosign_bundle_for_track(
                gw_addr,
                MtcCaTrack::TrackAPublicWebPki,
                1,
                now_unix,
            )
            .unwrap();
        let err = mirror_cli
            .pull_audit_and_cosign_bundle_for_track(
                gw_addr,
                MtcCaTrack::TrackAPublicWebPki,
                500,
                now_unix,
            )
            .unwrap_err();
        assert!(
            err.contains("MIRROR_LOG_NUMBER_OUTSIDE_ACTIVE_WINDOW"),
            "unexpected mirror error: {err}"
        );
    }

    // 7. `0-Gas` emergency revocation of draining log-1 certificate MUST still succeed (`C3`)!
    let rev_payload = serde_json::to_string(&serde_json::json!({
        "certificate": URL_SAFE_NO_PAD.encode(&srv_lm_der),
        "reason": 1,
    }))
    .unwrap();
    let (c_rev, _, rev_body) = http_req_hdrs(
        "POST",
        "/acme/revoke-cert",
        "application/jose+json",
        &[],
        &sign_jws("/acme/revoke-cert", Some(&kid), Some(&rev_payload)),
    );
    assert_eq!(c_rev, 200, "{}", String::from_utf8_lossy(&rev_body));
    let ctx_after_rev = shared_st
        .lock()
        .unwrap()
        .build_mtc_verifier_context(MtcCaTrack::TrackAPublicWebPki, now_unix)
        .unwrap();
    assert!(verify_mtc_certificate(&srv_lm_der, &ctx_after_rev, now_unix).is_err());

    stop.store(true, Ordering::Relaxed);
}

#[test]
fn test_stage3_parallel_batch_append_intra_tile_inclusion_and_landmark_verify_speed() {
    use crate::mtc_plants::subtree::{evaluate_subtree_inclusion_proof, mtc_leaf_hash};
    use crate::mtc_plants::tiled_log::MtcTiledIssuanceLog;
    use crate::mtc_plants::{
        assemble_landmark_relative_mtc_x509_der, build_unsigned_mtc_ca_certificate_der,
        sign_cosigned_subtree_mldsa44, verify_mtc_certificate, CosignedSubtree, MtcAuthMode,
        MtcCaCertificateParams, MtcCaTrack, MtcCosignerPolicy, MtcCosignerSigAlg, MtcCosignature,
        MtcLogEntry, MtcVerifierContext, TbsCertLogEntryParams, TrustAnchorId, TrustedCosignerKey,
        DER_ALG_ID_ML_DSA_65, MTC_MIN_SERIAL, RTA_DEFAULT_PEN, TRACK_A_MAX_SERIAL,
    };
    use crate::x509::encode_spki_ml_dsa_65;
    use fips204::ml_dsa_44;
    use fips204::traits::{KeyGen, SerDes};
    use sha2::{Digest, Sha256};
    use std::sync::Arc;
    use std::time::Instant;

    let now = 1_785_000_000u64;
    let track = MtcCaTrack::TrackAPublicWebPki;
    let ca_id = track.ca_id(RTA_DEFAULT_PEN);
    let mut entries = Vec::with_capacity(1_000);
    let mut first_tbs = None;
    let mut rng = ChaCha20Rng::seed_from_u64(0x57A3_1000);
    let (leaf_pk, _) = keygen_ml_dsa_65(&mut rng);
    let spki_der = encode_spki_ml_dsa_65(&leaf_pk.into_bytes());
    let spki_sha256: [u8; 32] = Sha256::digest(&spki_der).into();

    for i in 0..1_000u64 {
        let host = format!("bench-{i}.mtc.rootance.org");
        let tbs = TbsCertLogEntryParams {
            issuer_ca_id: ca_id.clone(),
            track,
            not_before_unix: now,
            not_after_unix: now + 7 * 86_400 - 1,
            common_name: host.clone(),
            dns_sans: vec![host],
            ip_sans: vec![],
            uri_sans: vec![],
            email_sans: vec![],
            spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
            spki_sha256: if i == 0 {
                spki_sha256
            } else {
                [(i & 0xFF) as u8; 32]
            },
            subject_key_id: None,
            authority_key_id: None,
            aia_ca_issuers_url: None,
        }
        .encode_entry()
        .unwrap();
        if i == 0 {
            first_tbs = Some(tbs.clone());
        }
        entries.push(MtcLogEntry::new_tbs_cert(tbs));
    }

    let tmp_dir = std::env::temp_dir().join(format!(
        "rta-stage3-bench-{}-{}",
        std::process::id(),
        now
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let mut mem_log = MtcTiledIssuanceLog::new(ca_id.clone(), track, 1, None).unwrap();
    let t_append = Instant::now();
    let (first_idx, serials) = mem_log.append_entries(&entries).unwrap();
    let append_elapsed = t_append.elapsed();
    assert_eq!(first_idx, 0);
    assert_eq!(serials.len(), 1_000);
    if std::env::var_os("RTA_STRICT_PERF_BUDGETS").is_some_and(|v| v != "0") {
        assert!(
            append_elapsed.as_millis() <= 25,
            "1,000-entry Rayon parallel prepare_append_batch took {:?}",
            append_elapsed
        );
    }

    // Verify disk-backed 8-way ShardedTileCache zero-copy HTTP serving & intra-tile inclusion proofs (`P4`):
    let mut disk_log =
        MtcTiledIssuanceLog::new(ca_id.clone(), track, 1, Some(tmp_dir.clone())).unwrap();
    disk_log.append_entries(&entries).unwrap();
    assert_eq!(disk_log.root_hash(), mem_log.root_hash());
    for tile_idx in 0..3u64 {
        let p = format!("tile/0/{tile_idx:03}");
        let b1 = disk_log.serve_c2sp_tile_path(&p).unwrap();
        let b2 = disk_log.serve_c2sp_tile_path(&p).unwrap();
        assert_eq!(b1.len(), 8_192);
        assert!(Arc::ptr_eq(&b1, &b2));
    }
    // Single-pass intra-tile inclusion proofs across sealed (`[0, 256)`, `[256, 384)`) and tail (`[768, 1000)`) ranges:
    for (s, e, idx) in [(0u64, 256u64, 73u64), (256, 384, 311), (768, 1_000, 991), (0, 1_000, 513)] {
        let expected_sub = disk_log.subtree_hash(s, e).unwrap();
        let proof = disk_log.build_inclusion_proof(s, e, idx).unwrap();
        let wire = entries[idx as usize].encode().unwrap();
        let eval_root =
            evaluate_subtree_inclusion_proof(s, e, idx, &mtc_leaf_hash(&wire), &proof).unwrap();
        assert_eq!(eval_root, expected_sub);
    }

    // Mint checkpoint + Landmark and verify 12-step Landmark-Relative speed (`< 15 us/cert` in test profile):
    let keys: Vec<_> = [0x91u8, 0x92, 0x93]
        .into_iter()
        .map(|s| ml_dsa_44::KG::keygen_from_seed(&[s; 32]))
        .collect();
    let ids = [
        ca_id.clone(),
        TrustAnchorId::from_arc_list(&[56_558, 1]).unwrap(),
        TrustAnchorId::from_arc_list(&[56_559, 1]).unwrap(),
    ];
    let ca_der = build_unsigned_mtc_ca_certificate_der(&MtcCaCertificateParams {
        ca_id: ca_id.clone(),
        cosigner_alg: MtcCosignerSigAlg::MlDsa44,
        cosigner_public_key: keys[0].0.clone().into_bytes().to_vec(),
        serial_number: 1,
        not_before_unix: now - 3600,
        not_after_unix: now + 365 * 86_400,
        min_serial: MTC_MIN_SERIAL,
        max_serial: TRACK_A_MAX_SERIAL,
    })
    .unwrap();
    let mirrors = (1..=2)
        .map(|i| TrustedCosignerKey {
            cosigner_id: ids[i].clone(),
            operator_org_id: format!("mirror-org-{i}"),
            is_ca_cosigner: false,
            sig_alg: MtcCosignerSigAlg::MlDsa44,
            public_key_bytes: keys[i].0.clone().into_bytes().to_vec(),
        })
        .collect();
    let mut trust = MtcVerifierContext::from_ca_certificate_der(
        &ca_der,
        track,
        MtcCosignerPolicy::track_a_cqrp(),
        track.default_max_lifetime_secs(),
        mirrors,
        vec![],
        vec![],
    )
    .unwrap();
    let fsync_before_cp = disk_log.fsync_count();
    let _cp = disk_log
        .mint_checkpoint(now, |sub| {
            ids.iter()
                .zip(&keys)
                .map(|(id, (_, sk))| {
                    let subject = CosignedSubtree {
                        cosigner_id: id.clone(),
                        ..sub.clone()
                    };
                    Ok(MtcCosignature {
                        cosigner_id: id.clone(),
                        signature: sign_cosigned_subtree_mldsa44(sk, &subject)?.into(),
                    })
                })
                .collect()
        })
        .unwrap();
    let cp_fsync_delta = disk_log.fsync_count() - fsync_before_cp;
    assert!(
        cp_fsync_delta <= 4,
        "coalesced checkpoint persistence must use <= 4 fsyncs (`P2`, got {cp_fsync_delta})"
    );
    let _lm = disk_log
        .allocate_landmark(now, 47 * 86_400, &trust)
        .unwrap()
        .unwrap();
    for t_sub in disk_log.landmarks.active_trusted_subtrees(now) {
        trust.upsert_trusted_landmark_subtree(t_sub).unwrap();
    }
    let (_, cov_sub) = disk_log.landmarks.select_landmark_subtree_for_index(0).unwrap();
    let lm_inc = disk_log.build_inclusion_proof(cov_sub.start, cov_sub.end, 0).unwrap();
    let lm_der = assemble_landmark_relative_mtc_x509_der(
        &first_tbs.unwrap(),
        vec![],
        1,
        0,
        &spki_der,
        cov_sub.start,
        cov_sub.end,
        lm_inc,
    )
    .unwrap();

    let t_ver = Instant::now();
    for _ in 0..1_000 {
        let v = verify_mtc_certificate(&lm_der, &trust, now + 10).unwrap();
        assert!(matches!(v.auth_mode, MtcAuthMode::LandmarkRelative { .. }));
    }
    let ver_avg_ns = t_ver.elapsed().as_nanos() / 1_000;
    if std::env::var_os("RTA_STRICT_PERF_BUDGETS").is_some_and(|v| v != "0") {
        assert!(
            ver_avg_ns < 20_000,
            "Landmark-Relative 12-step verification averaged {} ns (> 20 us)",
            ver_avg_ns
        );
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_stage3_microbatch_finalize_keepalive_gwl2_delta_wal_and_spki_offload() {
    use crate::acme_server::{
        seed_cached_test_data_dir, start_gateway_with_config, GatewayConfig,
        DEFAULT_DEVNET_OPERATOR_TOKEN,
    };
    use crate::mtc_plants::{verify_mtc_certificate, MtcAuthMode, MtcCaTrack};
    use crate::x509::from_pem;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use fips204::traits::{SerDes, Signer};
    use std::collections::BTreeMap;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Barrier, Mutex};
    use std::time::Duration;

    let chall_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let http01_port = chall_listener.local_addr().unwrap().port();
    chall_listener.set_nonblocking(true).unwrap();
    let token_map: Arc<Mutex<BTreeMap<String, String>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let tm_srv = Arc::clone(&token_map);
    let stop_srv = Arc::clone(&stop);
    std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = chall_listener.accept() {
                s.set_nonblocking(false).unwrap();
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 1024];
                if let Ok(n) = s.read(&mut buf) {
                    let req_s = String::from_utf8_lossy(&buf[..n]);
                    let first = req_s.lines().next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("");
                    let tok = path
                        .strip_prefix("/.well-known/acme-challenge/")
                        .unwrap_or("");
                    if let Some(ka) = tm_srv.lock().unwrap().get(tok).cloned() {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            ka.len(),
                            ka
                        );
                        let _ = s.write_all(resp.as_bytes());
                    }
                }
            } else {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    });

    let data_dir = std::env::temp_dir().join(format!(
        "rta-stage3-disk-{}-{}",
        std::process::id(),
        crate::clock::unix_now_ms()
    ));
    let _ = std::fs::remove_dir_all(&data_dir);
    seed_cached_test_data_dir(&data_dir).unwrap();

    let make_cfg = |bind: &str| GatewayConfig {
        bind_addr: bind.to_string(),
        default_http01_port: http01_port,
        data_dir: Some(data_dir.clone()),
        initial_presig_bundles: 0,
        eager_initial_crls: false,
        mtc_landmark_interval_secs: 0,
        ..GatewayConfig::devnet_local()
    };
    let (gw_addr, shared_st, gw_handle) = start_gateway_with_config(make_cfg("127.0.0.1:0")).unwrap();
    let base_url = format!("http://{}", gw_addr);
    shared_st.lock().unwrap().config.dns_resolver = None;

    // 1. `P3`: Verify persistent HTTP/1.1 Keep-Alive + pipelined GETs on ONE single `TcpStream`!
    {
        let ka_sock = TcpStream::connect(gw_addr).unwrap();
        ka_sock
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut reader = BufReader::new(ka_sock);
        let read_one_ka_resp = |r: &mut BufReader<TcpStream>| -> (u16, String, Vec<u8>) {
            let mut hdr_block = String::new();
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                let n = r.read_line(&mut line).unwrap();
                assert!(n > 0, "unexpected EOF on Keep-Alive socket");
                if line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap();
                    }
                }
                hdr_block.push_str(&line);
            }
            let code: u16 = hdr_block
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            let mut body = vec![0u8; content_len];
            r.read_exact(&mut body).unwrap();
            (code, hdr_block, body)
        };

        for path in ["/acme/directory", "/pki/mtc/tree-head", "/chain/status"] {
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: {gw_addr}\r\nConnection: keep-alive\r\n\r\n"
            );
            reader.get_mut().write_all(req.as_bytes()).unwrap();
            let (code, hdrs, _) = read_one_ka_resp(&mut reader);
            assert_eq!(code, 200);
            assert!(
                hdrs.to_ascii_lowercase().contains("connection: keep-alive"),
                "expected Keep-Alive response header, got:\n{hdrs}"
            );
        }
        // Send 2 pipelined HTTP/1.1 requests in ONE `write_all` over the same socket!
        let pipelined = format!(
            "GET /pki/mtc/track-a/ca.pem HTTP/1.1\r\nHost: {gw_addr}\r\nConnection: keep-alive\r\n\r\n\
             GET /pki/mtc/track-b/ca.pem HTTP/1.1\r\nHost: {gw_addr}\r\nConnection: close\r\n\r\n"
        );
        reader.get_mut().write_all(pipelined.as_bytes()).unwrap();
        let (c1, h1, _) = read_one_ka_resp(&mut reader);
        let (c2, h2, _) = read_one_ka_resp(&mut reader);
        assert_eq!(c1, 200);
        assert!(h1.to_ascii_lowercase().contains("connection: keep-alive"));
        assert_eq!(c2, 200);
        assert!(h2.to_ascii_lowercase().contains("connection: close"));
    }

    let http_req = move |method: &str,
                         path: &str,
                         ctype: &str,
                         extra_hdrs: &[(&str, &str)],
                         body: &[u8]|
          -> (u16, String, Vec<u8>) {
        let mut s = TcpStream::connect(gw_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        let mut extra = String::new();
        for (k, v) in extra_hdrs {
            extra.push_str(&format!("{k}: {v}\r\n"));
        }
        let req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n",
            method, path, gw_addr, ctype, body.len(), extra
        );
        s.write_all(req.as_bytes()).unwrap();
        s.write_all(body).unwrap();
        s.flush().unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).unwrap();
        let split_idx = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let hdrs = String::from_utf8_lossy(&raw[..split_idx]).into_owned();
        let resp_body = raw[split_idx + 4..].to_vec();
        let code: u16 = hdrs
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (code, hdrs, resp_body)
    };
    let get_nonce = move || -> String {
        let (code, hdrs, _) = http_req("HEAD", "/acme/new-nonce", "text/plain", &[], b"");
        assert!(code == 200 || code == 204);
        hdrs.lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("replay-nonce").then(|| v.trim().to_string())
            })
            .unwrap()
    };

    let mut rng = ChaCha20Rng::seed_from_u64(0x57A3_B47C);
    let (acct_pk, acct_sk) = keygen_ml_dsa_65(&mut rng);
    let acct_sk = Arc::new(acct_sk);
    let pub_b64 = URL_SAFE_NO_PAD.encode(acct_pk.into_bytes());
    let jwk = serde_json::json!({ "kty": "AKP", "alg": "ML-DSA-65", "pub": pub_b64 });
    let base_url_for_sign = base_url.clone();
    let acct_sk_for_sign = Arc::clone(&acct_sk);
    let sign_jws = move |path: &str, kid: Option<&str>, payload_json: Option<&str>| -> Vec<u8> {
        let nonce = get_nonce();
        let url = format!("{}{}", base_url_for_sign, path);
        let prot = match kid {
            Some(k) => {
                serde_json::json!({ "alg": "ML-DSA-65", "kid": k, "nonce": nonce, "url": url })
            }
            None => {
                serde_json::json!({ "alg": "ML-DSA-65", "jwk": jwk, "nonce": nonce, "url": url })
            }
        };
        let prot_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&prot).unwrap());
        let pay_b64 = payload_json
            .map(|p| URL_SAFE_NO_PAD.encode(p.as_bytes()))
            .unwrap_or_default();
        let input = format!("{}.{}", prot_b64, pay_b64);
        let sig = acct_sk_for_sign.try_sign(input.as_bytes(), b"").unwrap();
        serde_json::to_vec(&serde_json::json!({
            "protected": prot_b64,
            "payload": pay_b64,
            "signature": URL_SAFE_NO_PAD.encode(sig),
        }))
        .unwrap()
    };

    let (code, hdrs, _) = http_req(
        "POST",
        "/acme/new-account",
        "application/jose+json",
        &[],
        &sign_jws(
            "/acme/new-account",
            None,
            Some(r#"{"termsOfServiceAgreed":true}"#),
        ),
    );
    assert_eq!(code, 201);
    let kid = hdrs
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("location").then(|| v.trim().to_string())
        })
        .unwrap();
    let thumbprint = shared_st
        .lock()
        .unwrap()
        .accounts
        .values()
        .next()
        .unwrap()
        .thumbprint
        .clone();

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

    // 2. Prepare 6 ready MTC orders and fire all 6 finalizes concurrently (`P1` Micro-Batch):
    let mut prepared_finalizes: Vec<(String, Vec<u8>)> = Vec::new();
    for i in 0..6 {
        let domain = format!("s3-batch-{i}.rta.example");
        let ord_payload = format!(
            r#"{{"profile":"mtc","identifiers":[{{"type":"dns","value":"{domain}"}}]}}"#
        );
        let (c_ord, _, ord_body) = http_req(
            "POST",
            "/acme/new-order",
            "application/jose+json",
            &[],
            &sign_jws("/acme/new-order", Some(&kid), Some(&ord_payload)),
        );
        assert_eq!(c_ord, 201);
        let ord_v: serde_json::Value = serde_json::from_slice(&ord_body).unwrap();
        let authz_path = ord_v["authorizations"][0]
            .as_str()
            .unwrap()
            .strip_prefix(&base_url)
            .unwrap()
            .to_string();
        let finalize_path = ord_v["finalize"]
            .as_str()
            .unwrap()
            .strip_prefix(&base_url)
            .unwrap()
            .to_string();
        let (_, _, az_body) = http_req(
            "POST",
            &authz_path,
            "application/jose+json",
            &[],
            &sign_jws(&authz_path, Some(&kid), None),
        );
        let az_v: serde_json::Value = serde_json::from_slice(&az_body).unwrap();
        let chall = az_v["challenges"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["type"] == "http-01")
            .unwrap();
        let chall_path = chall["url"]
            .as_str()
            .unwrap()
            .strip_prefix(&base_url)
            .unwrap()
            .to_string();
        let token = chall["token"].as_str().unwrap().to_string();
        token_map
            .lock()
            .unwrap()
            .insert(token.clone(), format!("{token}.{thumbprint}"));
        let (c_ch, _, _) = http_req(
            "POST",
            &chall_path,
            "application/jose+json",
            &[],
            &sign_jws(&chall_path, Some(&kid), Some("{}")),
        );
        assert_eq!(c_ch, 200);

        let (leaf_pk, leaf_sk) = keygen_ml_dsa_44(&mut rng);
        let spki = crate::x509::encode_spki_ml_dsa_44(&leaf_pk.into_bytes());
        let mut atv = vec![0x06, 0x03, 0x55, 0x04, 0x03];
        atv.extend_from_slice(&der_tlv(0x0c, domain.as_bytes()));
        let subject = der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &atv)));
        let mut cri_body = vec![0x02, 0x01, 0x00];
        cri_body.extend_from_slice(&subject);
        cri_body.extend_from_slice(&spki);
        let san_val = der_tlv(0x30, &der_tlv(0x82, domain.as_bytes()));
        let mut ext = vec![0x06, 0x03, 0x55, 0x1d, 0x11];
        ext.extend_from_slice(&der_tlv(0x04, &san_val));
        let exts = der_tlv(0x30, &der_tlv(0x30, &ext));
        let mut attr = vec![0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];
        attr.extend_from_slice(&der_tlv(0x31, &exts));
        cri_body.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x30, &attr)));
        let cri = der_tlv(0x30, &cri_body);
        let csr_sig = leaf_sk.try_sign(&cri, b"").unwrap();
        let mut sig_bs = vec![0x00];
        sig_bs.extend_from_slice(&csr_sig);
        let mut csr_body = cri;
        csr_body.extend_from_slice(&crate::mtc_plants::DER_ALG_ID_ML_DSA_44);
        csr_body.extend_from_slice(&der_tlv(0x03, &sig_bs));
        let csr_der = der_tlv(0x30, &csr_body);
        let fin_payload = format!(r#"{{"csr":"{}"}}"#, URL_SAFE_NO_PAD.encode(&csr_der));
        let jws_bytes = sign_jws(&finalize_path, Some(&kid), Some(&fin_payload));
        prepared_finalizes.push((finalize_path, jws_bytes));
    }

    let height_before = shared_st.lock().unwrap().chain.height;
    let barrier = Arc::new(Barrier::new(prepared_finalizes.len()));
    let mut handles = Vec::new();
    for (fin_path, jws_bytes) in prepared_finalizes {
        let bar = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let mut s = TcpStream::connect(gw_addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
            s.set_nodelay(true).unwrap();
            let mut wire = format!(
                "POST {fin_path} HTTP/1.1\r\nHost: {gw_addr}\r\nContent-Type: application/jose+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                jws_bytes.len()
            )
            .into_bytes();
            wire.extend_from_slice(&jws_bytes);
            bar.wait();
            s.write_all(&wire).unwrap();
            s.flush().unwrap();
            let mut raw = Vec::new();
            s.read_to_end(&mut raw).unwrap();
            let split_idx = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let hdrs = String::from_utf8_lossy(&raw[..split_idx]).into_owned();
            let resp_body = raw[split_idx + 4..].to_vec();
            let code: u16 = hdrs
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            (code, hdrs, resp_body)
        }));
    }
    let mut cert_paths = Vec::new();
    for h in handles {
        let (c_fin, _, fin_body) = h.join().unwrap();
        assert_eq!(
            c_fin,
            200,
            "micro-batch finalize failed: {}",
            String::from_utf8_lossy(&fin_body)
        );
        let v: serde_json::Value = serde_json::from_slice(&fin_body).unwrap();
        assert_eq!(v["rtaFeeReceipt"]["gas_consumed"], 2);
        cert_paths.push(
            v["certificate"]
                .as_str()
                .unwrap()
                .strip_prefix(&base_url)
                .unwrap()
                .to_string(),
        );
    }
    let height_after = shared_st.lock().unwrap().chain.height;
    let blocks_minted = height_after - height_before;
    assert!(
        blocks_minted < 6,
        "Group-Commit Micro-Batch (`P1`) should coalesce 6 concurrent orders into < 6 blocks (got {blocks_minted})"
    );

    // 3. `P2`: Verify `IssuedMtcCertMeta` RAM offload (`subject_pk`, `spki_der`, `standalone_cert_der` ALL empty in RAM!)
    //    AND incremental `GWL2` delta frames in `gateway.wal`!
    {
        let st = shared_st.lock().unwrap();
        assert_eq!(st.issued_mtc_certs.len(), 6);
        for meta in st.issued_mtc_certs.values() {
            assert!(meta.standalone_cert_der.is_empty());
            assert!(meta.spki_der.is_empty());
            assert!(
                meta.subject_pk.is_empty(),
                "disk-offloaded IssuedMtcCertMeta must offload 1,312 B subject_pk from RAM (`P2`)"
            );
        }
    }
    let wal_bytes = std::fs::read(data_dir.join("gateway.wal")).unwrap();
    assert!(
        wal_bytes.starts_with(b"GWL2"),
        "expected incremental GWL2 delta magic in gateway.wal"
    );
    let mut scan_pos = 0usize;
    let mut frame_count = 0usize;
    let mut min_frame_len = usize::MAX;
    let mut max_frame_len = 0usize;
    while scan_pos + 40 <= wal_bytes.len() {
        assert_eq!(&wal_bytes[scan_pos..scan_pos + 4], b"GWL2");
        let flen =
            u32::from_be_bytes(wal_bytes[scan_pos + 4..scan_pos + 8].try_into().unwrap()) as usize;
        min_frame_len = min_frame_len.min(flen);
        max_frame_len = max_frame_len.max(flen);
        frame_count += 1;
        scan_pos += 40 + flen;
    }
    assert_eq!(scan_pos, wal_bytes.len());
    assert!(
        frame_count >= 7,
        "expected incremental GWL2 delta frames across micro-batch settlement & order completions (got {frame_count})"
    );
    assert!(
        min_frame_len < 4 * 1024,
        "off-chain GWL2 metadata delta frame must remain compact O(1) (< 4 KiB, got {min_frame_len} B)"
    );
    assert!(
        max_frame_len < 96 * 1024,
        "block-carrying GWL2 delta frame (incl. 43-of-64 lattice ConsensusBlockSignature) must remain bounded O(1) (< 96 KiB, got {max_frame_len} B)"
    );

    // Promote Landmark and verify Landmark-Relative assembly reconstructs SPKI from offloaded `.der`!
    let (c_adv, _, _) = http_req(
        "POST",
        "/pki/mtc/track-a/advance-landmark",
        "application/json",
        &[("X-RTA-Operator-Token", DEFAULT_DEVNET_OPERATOR_TOKEN)],
        b"{}",
    );
    assert_eq!(c_adv, 200);
    let lm_path = format!("{}/landmark", cert_paths[0]);
    let (c_lm, _, lm_pem_bytes) = http_req("GET", &lm_path, "text/plain", &[], b"");
    assert_eq!(c_lm, 200);
    let now_unix = crate::time_util::unix_now_secs();
    let ctx = shared_st
        .lock()
        .unwrap()
        .build_mtc_verifier_context(MtcCaTrack::TrackAPublicWebPki, now_unix)
        .unwrap();
    let (_, lm_der) = from_pem(&String::from_utf8(lm_pem_bytes).unwrap()).unwrap();
    let v_lm = verify_mtc_certificate(&lm_der, &ctx, now_unix).unwrap();
    assert!(matches!(v_lm.auth_mode, MtcAuthMode::LandmarkRelative { .. }));

    // 4. Register a Track B leaf. Simulate stopping immediately after its block became
    // durable, before the later mirror checkpoint frame reached gateway.wal.
    let wal = data_dir.join("gateway.wal");
    let boundary = std::fs::metadata(&wal).unwrap().len() as usize;
    let account = shared_st
        .lock()
        .unwrap()
        .accounts
        .values()
        .next()
        .unwrap()
        .clone();
    let (key, _) = keygen_ml_dsa_44(&mut rng);
    let spki = crate::x509::encode_spki_ml_dsa_44(&key.into_bytes());
    let tx = sign_passkey_tx(
        account.account_id,
        &account.active_cred_id,
        1,
        SystemPrimitivePayload::RegisterMtcCert {
            root_track: crate::pki_chain::RootTrack::SovereignNative,
            identity_uri: format!("rta://{}/restart", account.account_id),
            spki_sha256: <[u8; 32]>::from(Sha256::digest(&spki)).into(),
            dacme_attestations: vec![],
            shortlived: false,
            spki_der: Some(spki.clone().into()),
        },
        Some(&acct_sk),
        None,
    );
    let (code, _, reply) = http_req(
        "POST",
        "/chain/tx",
        "application/cbor",
        &[],
        &cbor2::to_canonical_vec(&tx).unwrap(),
    );
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&reply));
    let expected_state_root = shared_st.lock().unwrap().chain.v8_state_root();
    let published = |st: &crate::acme_server::AcmeGatewayState| {
        let logs = &st.chain.cert_registry.mtc_logs;
        let log = logs.current_log(MtcCaTrack::TrackAPublicWebPki);
        (log.latest_checkpoint.clone(), log.landmarks.records.clone())
    };
    let expected_published = published(&shared_st.lock().unwrap());
    assert!(expected_published.0.is_some());
    assert_eq!(expected_published.1.len(), 2);
    gw_handle.stop();
    drop(shared_st);
    let bytes = std::fs::read(&wal).unwrap();
    let frame = &bytes[boundary..];
    assert_eq!(&frame[..4], b"GWL2");
    let len = u32::from_be_bytes(frame[4..8].try_into().unwrap()) as usize;
    std::fs::write(&wal, &bytes[..boundary + 40 + len]).unwrap();

    let (gw_addr2, shared_st2, gw_handle2) =
        start_gateway_with_config(make_cfg("127.0.0.1:0")).unwrap();
    assert_eq!(
        shared_st2.lock().unwrap().chain.v8_state_root(),
        expected_state_root
    );
    {
        let st = shared_st2.lock().unwrap();
        // Replay grew the log back from the older snapshot, and published it again.
        assert_eq!(published(&st), expected_published);
        assert_eq!(st.issued_mtc_certs.len(), 7);
        assert_eq!(
            st.issued_mtc_certs["onchain-8001000000000000"]
                .spki_der
                .as_slice(),
            spki
        );
    }
    assert_eq!(
        shared_st2
            .lock()
            .unwrap()
            .orders
            .values()
            .filter(|o| o.status == "valid")
            .count(),
        6
    );
    let mut s2 = TcpStream::connect(gw_addr2).unwrap();
    s2.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let get_lm2 = format!(
        "GET {lm_path} HTTP/1.1\r\nHost: {gw_addr2}\r\nConnection: close\r\n\r\n"
    );
    s2.write_all(get_lm2.as_bytes()).unwrap();
    let mut raw2 = Vec::new();
    s2.read_to_end(&mut raw2).unwrap();
    assert!(String::from_utf8_lossy(&raw2).starts_with("HTTP/1.1 200"));

    let mut s = TcpStream::connect(gw_addr2).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(s, "GET /pki/mtc/track-b/cert/8001000000000000 HTTP/1.1\r\nHost: {gw_addr2}\r\nConnection: close\r\n\r\n").unwrap();
    let mut response = String::new();
    s.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let (_, der) = from_pem(&response).unwrap();
    let ctx = shared_st2
        .lock()
        .unwrap()
        .build_mtc_verifier_context(MtcCaTrack::TrackBSovereignAgent, now_unix)
        .unwrap();
    verify_mtc_certificate(&der, &ctx, crate::time_util::unix_now_secs()).unwrap();

    gw_handle2.stop();
    stop.store(true, Ordering::Relaxed);
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[test]
fn review_mtc_stage1_to_3_regressions() {
    use crate::acme_server::{
        seed_cached_test_data_dir, start_gateway_with_config, GatewayConfig,
    };
    use crate::mtc_plants::tiled_log::MtcDualTrackTiledStore;
    use crate::mtc_plants::{MtcCaTrack, MtcCosignerSigAlg, RTA_DEFAULT_PEN};
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    let tmp_root = std::env::temp_dir().join(format!(
        "rta-review-mtc-reg-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));

    // 1. `open_and_reconcile_disk_anchor` MUST drop extra future generations on disk when rolling
    //    back to an older `state.cbor` anchor so `historical_generations_digest()` stays exact,
    //    and an in-memory anchor MUST reflect `checkpoint_note_meta` updates.
    {
        let mtc_dir = tmp_root.join("reconcile_tiles");
        let mut store = MtcDualTrackTiledStore::open_or_init(&mtc_dir, RTA_DEFAULT_PEN).unwrap();
        let anchor_at_gen1 = store.to_disk_anchor_bytes().unwrap();
        let expected_root_gen1 = store.ct_commitment_root();
        assert_eq!(store.historical_generations_digest(), [0u8; 32]);

        // Rotate `1 -> 2` on disk (simulating a rotation written ahead of an older `state.cbor`).
        assert_eq!(store.rotate_to_next_log(MtcCaTrack::TrackAPublicWebPki).unwrap(), 2);
        drop(store);

        let rolled_back = MtcDualTrackTiledStore::open_and_reconcile_disk_anchor(
            mtc_dir.clone(),
            &anchor_at_gen1,
        )
        .unwrap()
        .expect("MTDA anchor");
        assert_eq!(
            rolled_back.current_log_number(MtcCaTrack::TrackAPublicWebPki),
            1
        );
        assert_eq!(
            rolled_back
                .active_logs(MtcCaTrack::TrackAPublicWebPki)
                .count(),
            1,
            "reconciling to an older anchor must prune extra future generations on disk"
        );
        assert_eq!(rolled_back.historical_generations_digest(), [0u8; 32]);
        assert_eq!(rolled_back.ct_commitment_root(), expected_root_gen1);

        // Verify the anchor of an in-memory store changes when `checkpoint_note_meta` changes.
        let mut mem_store = MtcDualTrackTiledStore::new_in_memory(RTA_DEFAULT_PEN);
        let ca_id = MtcCaTrack::TrackAPublicWebPki.ca_id(RTA_DEFAULT_PEN);
        let cp = crate::mtc_plants::tiled_log::MtcCheckpoint {
            ca_id: ca_id.clone(),
            log_number: 1,
            timestamp_unix: 1_750_000_000,
            prev_tree_size: 0,
            tree_size: 0,
            root_hash: serde_bytes::ByteArray::new([0u8; 32]),
            left_covering: crate::mtc_plants::tiled_log::AlignedSubtreeDigest {
                start: 0,
                end: 0,
                subtree_hash: serde_bytes::ByteArray::new([0u8; 32]),
            },
            right_covering: crate::mtc_plants::tiled_log::AlignedSubtreeDigest {
                start: 0,
                end: 0,
                subtree_hash: serde_bytes::ByteArray::new([0u8; 32]),
            },
            checkpoint_signatures: Vec::new(),
            left_subtree_signatures: Vec::new(),
            right_subtree_signatures: Vec::new(),
            checkpoint_note_meta: Vec::new(),
        };
        mem_store
            .current_log_mut(MtcCaTrack::TrackAPublicWebPki)
            .record_published_checkpoint(cp);
        let fp_before = mem_store.to_disk_anchor_bytes().unwrap();
        mem_store
            .current_log_mut(MtcCaTrack::TrackAPublicWebPki)
            .latest_checkpoint
            .as_mut()
            .unwrap()
            .record_cosigner_note_meta(
                ca_id,
                MtcCosignerSigAlg::MlDsa44,
                &[0x42u8; crate::mtc_plants::ML_DSA_44_PK_BYTES],
                1_750_000_000,
            )
            .unwrap();
        let fp_after = mem_store.to_disk_anchor_bytes().unwrap();
        assert_ne!(
            fp_before, fp_after,
            "the anchor must change when checkpoint_note_meta is updated"
        );
    }

    // 2. Disk-backed gateway: `rotate-log` + `prune-expired` (even with 0 `issued_mtc_certs`)
    //    MUST compact `state.cbor` before sweeping retired dirs so cold restart succeeds;
    //    unauthenticated `GET /acme/cert/missing/landmark` MUST NOT allocate a `Replay-Nonce`;
    //    duplicate `Content-Length` headers MUST be rejected.
    let data_dir = tmp_root.join("gw");
    seed_cached_test_data_dir(&data_dir).unwrap();
    let make_cfg = || GatewayConfig {
        bind_addr: "127.0.0.1:0".into(),
        data_dir: Some(data_dir.clone()),
        initial_presig_bundles: 0,
        eager_initial_crls: false,
        mtc_landmark_interval_secs: 0,
        ..GatewayConfig::devnet_local()
    };

    let (gw_addr, shared_st, gw_handle) = start_gateway_with_config(make_cfg()).unwrap();

    // Unauthenticated `GET /acme/cert/missing/landmark` 404 must not allocate `Replay-Nonce`.
    let nonces_before = shared_st.lock().unwrap().active_nonces.len();
    {
        let mut s = TcpStream::connect(gw_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let req = format!(
            "GET /acme/cert/nonexistent/landmark HTTP/1.1\r\nHost: {gw_addr}\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(text.starts_with("HTTP/1.1 404"), "unexpected resp: {text}");
        assert!(
            !text.to_ascii_lowercase().contains("replay-nonce:"),
            "unauthenticated GET /landmark 404 must not allocate Replay-Nonce"
        );
    }
    assert_eq!(shared_st.lock().unwrap().active_nonces.len(), nonces_before);

    // Duplicate `Content-Length` headers must be rejected cleanly on persistent HTTP connections.
    {
        let mut s = TcpStream::connect(gw_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let smuggle = format!(
            "POST /acme/directory HTTP/1.1\r\nHost: {gw_addr}\r\nContent-Length: 0\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello"
        );
        s.write_all(smuggle.as_bytes()).unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).unwrap();
        assert!(
            raw.is_empty(),
            "duplicate Content-Length request must be dropped without response, got {:?}",
            String::from_utf8_lossy(&raw)
        );
    }

    // Rotate empty log 1 -> 2, then prune log 1 (with 0 issued_mtc_certs so ephemeral pruning
    // doesn't trigger compaction on its own), then cold-restart and verify boot succeeds!
    {
        let mut st = shared_st.lock().unwrap();
        // Simulate a finalize worker waiting in the queue during compaction.
        st.orders.insert(
            "queued".into(),
            crate::acme_server::AcmeOrder {
                order_id: "queued".into(),
                account_id: AccountId::GATEWAY_PROPOSER,
                domains: vec!["queued.example".into()],
                uri_sans: vec![],
                profile_name: "mtc".into(),
                status: "processing".into(),
                expires_rfc3339: "2030-01-01T00:00:00Z".into(),
                authz_ids: vec![],
                cert_id: None,
                cert_serial_hex: None,
                ari_cert_id: None,
            },
        );
        assert_eq!(
            st.rotate_mtc_log_via_block(MtcCaTrack::TrackAPublicWebPki)
                .unwrap(),
            2
        );
        let pruned = st
            .prune_expired_mtc_logs_via_block(MtcCaTrack::TrackAPublicWebPki, 1_750_000_000)
            .unwrap();
        assert_eq!(pruned, vec![1]);
    }
    let expected_root = shared_st.lock().unwrap().chain.v8_state_root();
    gw_handle.stop();
    drop(shared_st);

    let (_gw_addr2, shared_st2, gw_handle2) = start_gateway_with_config(make_cfg()).unwrap();
    {
        let st2 = shared_st2.lock().unwrap();
        assert_eq!(st2.chain.v8_state_root(), expected_root);
        assert_eq!(st2.orders["queued"].status, "ready");
        assert_eq!(
            st2.chain
                .cert_registry
                .mtc_logs
                .current_log_number(MtcCaTrack::TrackAPublicWebPki),
            2
        );
        assert!(st2
            .chain
            .cert_registry
            .mtc_logs
            .log(MtcCaTrack::TrackAPublicWebPki, 1)
            .is_none());
    }
    gw_handle2.stop();
    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[test]
fn review_mtc_landmark_scheduler_and_operator_route_regressions() {
    use crate::acme_server::{
        seed_cached_test_data_dir, start_gateway_with_config, GatewayConfig,
        DEFAULT_DEVNET_OPERATOR_TOKEN,
    };
    use crate::mtc_plants::{MtcCaTrack, MtcLogEntry};
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    let data_dir = std::env::temp_dir().join(format!(
        "rta-review-mtc-drain-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    seed_cached_test_data_dir(&data_dir).unwrap();
    let (gw_addr, shared, gw_handle) = start_gateway_with_config(GatewayConfig {
        bind_addr: "127.0.0.1:0".into(),
        data_dir: Some(data_dir.clone()),
        initial_presig_bundles: 0,
        eager_initial_crls: false,
        mtc_landmark_interval_secs: 1,
        ..GatewayConfig::devnet_local()
    })
    .unwrap();
    let track = MtcCaTrack::TrackAPublicWebPki;
    let request = |method: &str, target: &str, connection: &str| -> String {
        let mut s = TcpStream::connect(gw_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        let req = format!(
            "{method} {target} HTTP/1.1\r\nHost: {gw_addr}\r\nAuthorization: Bearer {DEFAULT_DEVNET_OPERATOR_TOKEN}\r\nContent-Length: 0\r\nConnection: {connection}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).unwrap();
        String::from_utf8_lossy(&raw).into_owned()
    };

    // A Landmark request must return even while new leaves arrive during mirror I/O.
    let append = {
        let shared = Arc::clone(&shared);
        move || {
            let mut st = shared.lock().unwrap();
            st.chain
                .cert_registry
                .mtc_logs
                .append_to_current_log(track, &[MtcLogEntry::null_entry()])
                .unwrap();
            st.sync_mtc_http_view();
        }
    };
    append();
    let stop = Arc::new(AtomicBool::new(false));
    let appender = std::thread::spawn({
        let stop = Arc::clone(&stop);
        move || {
            while !stop.load(Ordering::Relaxed) {
                append();
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    });
    let advanced = request("POST", "/pki/mtc/track-a/advance-landmark", "close");
    stop.store(true, Ordering::Relaxed);
    appender.join().unwrap();
    assert!(advanced.starts_with("HTTP/1.1 200"), "{advanced}");

    // Leaves left behind by a rotation must still receive a Landmark automatically.
    let drained_size = {
        let mut st = shared.lock().unwrap();
        let logs = &mut st.chain.cert_registry.mtc_logs;
        logs.append_to_current_log(track, &[MtcLogEntry::null_entry()])
            .unwrap();
        // Keep the generation unexpired so it is drained instead of pruned.
        logs.current_log_mut(track).max_not_after_unix = crate::time_util::unix_now_secs() + 86_400;
        let size = logs.current_log(track).tree_size();
        assert_eq!(st.rotate_mtc_log_via_block(track).unwrap(), 2);
        size
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let covered = shared
            .lock()
            .unwrap()
            .chain
            .cert_registry
            .mtc_logs
            .log(track, 1)
            .unwrap()
            .landmarks
            .latest_tree_size();
        if covered >= drained_size {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "draining generation never received a Landmark: {covered} < {drained_size}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    // A future cutoff must not retire a generation that has not expired yet.
    let pruned = request(
        "POST",
        "/pki/mtc/track-a/prune-expired?cutoff_unix=18000000000",
        "close",
    );
    assert!(pruned.starts_with("HTTP/1.1 200"), "{pruned}");
    assert!(pruned.contains("\"prunedLogNumbers\": []"), "{pruned}");

    // A HEAD reply carries a body here, so the connection must not be reused.
    let head = request("HEAD", "/acme/directory", "keep-alive");
    assert!(
        head.to_ascii_lowercase().contains("connection: close"),
        "{head}"
    );

    gw_handle.stop();
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[test]
fn review_mtc_post_17da62d_regressions() {
    use crate::acme_server::{
        seed_cached_test_data_dir, start_gateway_with_config, GatewayConfig,
        DEFAULT_DEVNET_OPERATOR_TOKEN,
    };
    use crate::chain_kernel::{
        derive_account_id, sign_passkey_tx, AccountId, CosePasskeyAlg, PasskeyCredential,
        SystemPrimitivePayload,
    };
    use crate::mtc_plants::tiled_log::MtcDualTrackTiledStore;
    use crate::mtc_plants::{
        cert_smt_key, encode_mtc_serial, mtc_issuer_ski_20, CertLifecycleStatus, CtCertRecord,
        MtcCaTrack, MtcLogEntry, RTA_DEFAULT_PEN,
    };
    use crate::system_ops::SystemOp;
    use crate::x509::from_pem;
    use rand::rngs::StdRng;
    use rand::SeedableRng;
    use sha2::{Digest, Sha256};
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::{Duration, Instant};

    let tmp_root = std::env::temp_dir().join(format!(
        "rta-review-mtc-post17da62d-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));

    // 1. Disk-backed `SimplexStateUndo::rollback` MUST truncate `append.wal` on surviving tracks
    //    when a delta carries BOTH `mtc_lifecycle_ops` and `appended_mtc_entries`, AND
    //    `retire_directory` + `sweep_retired_directories` MUST NOT fail or orphan directories
    //    when `<gen>.retired` already exists on disk.
    {
        let mtc_dir = tmp_root.join("undo_tiles");
        let (mut chain, _) = boot_test_sovereign_chain();
        chain.cert_registry.mtc_logs =
            MtcDualTrackTiledStore::open_or_init(&mtc_dir, RTA_DEFAULT_PEN).unwrap();
        let track_a = MtcCaTrack::TrackAPublicWebPki;
        let track_b = MtcCaTrack::TrackBSovereignAgent;
        chain
            .cert_registry
            .mtc_logs
            .append_dual_track_atomic_reversible(
                &[MtcLogEntry::null_entry(), MtcLogEntry::null_entry()],
                &[MtcLogEntry::null_entry(), MtcLogEntry::null_entry()],
            )
            .unwrap();
        let baseline_ct_root = chain.cert_registry.mtc_logs.ct_commitment_root();

        // Pre-populate a non-empty `log-2.retired` directory to exercise collision-free retirement.
        let preexisting_retired = mtc_dir.join("track-a").join("log-2.retired");
        std::fs::create_dir_all(&preexisting_retired).unwrap();
        std::fs::write(preexisting_retired.join("stale.bin"), b"leftover").unwrap();

        let mut rng = StdRng::seed_from_u64(0x55AA);
        let (alice_pk, _) = keygen_ml_dsa_65(&mut rng);
        let alice_pk_bytes = alice_pk.into_bytes().to_vec();
        let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &alice_pk_bytes, 0);
        let proposer = AccountId::GATEWAY_PROPOSER;
        let h1 = chain.height + 1;
        let ts1 = chain.last_block_timestamp_ms + 2_000;
        let reg_blk = chain
            .execute_simplex_block(
                proposer,
                h1,
                ts1,
                1,
                [0x11; 32],
                vec![SystemOp::RegisterAccount {
                    account: alice,
                    add_bond_urta: 0,
                    add_liquid_urta: 1_000_000,
                    credential: PasskeyCredential {
                        webauthn_rp_id_sha256: None,
                        cred_id: "alice".into(),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: alice_pk_bytes.into(),
                    },
                    derivation_nonce: 0,
                    pq_lock: true,
                }],
                vec![],
            )
            .unwrap();
        assert_eq!(reg_blk.height, h1);

        let h2 = chain.height + 1;
        let ts2 = chain.last_block_timestamp_ms + 2_000;
        let mk_wire = |tr: MtcCaTrack, host: &str, tag: u8| {
            MtcLogEntry::new_tbs_cert(
                (crate::mtc_plants::TbsCertLogEntryParams {
                    issuer_ca_id: tr.ca_id(RTA_DEFAULT_PEN),
                    track: tr,
                    not_before_unix: 1_750_000_000,
                    not_after_unix: 1_750_099_999,
                    common_name: host.into(),
                    dns_sans: vec![host.into()],
                    ip_sans: vec![],
                    uri_sans: vec![],
                    email_sans: vec![],
                    spki_alg_tlv: crate::mtc_plants::DER_ALG_ID_ML_DSA_65.to_vec(),
                    spki_sha256: [tag; 32],
                    subject_key_id: None,
                    authority_key_id: None,
                    aia_ca_issuers_url: None,
                })
                .encode_entry()
                .unwrap(),
            )
            .encode()
            .unwrap()
        };
        let wire_a = mk_wire(track_a, "rot-a.example", 0xA1);
        let wire_b = mk_wire(track_b, "surviving-b.example", 0xB1);
        let sa = encode_mtc_serial(2, 0).unwrap().to_be_bytes().to_vec();
        let ka = cert_smt_key(&mtc_issuer_ski_20(&track_a.ca_id(RTA_DEFAULT_PEN)), &sa);
        let sb = encode_mtc_serial(0x8001, 2).unwrap().to_be_bytes().to_vec();
        let kb = cert_smt_key(&mtc_issuer_ski_20(&track_b.ca_id(RTA_DEFAULT_PEN)), &sb);

        // 1a. Verify `LedgerUndo::restore` on disk-backed `chain` when `RotateMtcLog` + `AppendMtcLogEntry`
        //     are followed by an invalid trailing `SystemOp`:
        assert!(chain
            .prepare_simplex_block(
                proposer,
                h2,
                ts2,
                2,
                [0x21; 32],
                vec![
                    SystemOp::RotateMtcLog {
                        track: track_a,
                        expected_new_log_number: 2,
                        height: h2,
                    },
                    SystemOp::AppendMtcLogEntry {
                        track: track_b,
                        expected_log_number: 0x8001,
                        expected_index: 2,
                        entry_tls: wire_b.clone().into(),
                        record_key: kb.into(),
                        height: h2,
                        record: CtCertRecord {
                            serial_bytes: sb.clone().into(),
                            subject_dn: "CN=surviving-b.example".into(),
                            spki_sha256: [0xB1; 32].into(),
                            logged_at_height: h2,
                            updated_at_height: h2,
                            expires_at_height: h2 + 50_000,
                            status: CertLifecycleStatus::Active,
                            expires_at_unix_secs: 1_750_099_999,
                        },
                        owner: alice,
                    },
                    // Invalid trailing op forces `LedgerUndo::restore`!
                    SystemOp::RotateMtcLog {
                        track: track_a,
                        expected_new_log_number: 99,
                        height: h2,
                    },
                ],
                vec![],
            )
            .is_err());
        assert_eq!(chain.cert_registry.mtc_logs.current_log_number(track_a), 1);
        assert_eq!(
            chain.cert_registry.mtc_logs.current_log(track_b).tree_size(),
            2
        );
        assert!(!mtc_dir.join("track-a").join("log-2").exists());

        // 1b. Build `StateDelta` on an in-memory proposer clone, then apply & roll back
        //     `SimplexStateUndo` on the disk-backed `chain` (with `log-2.retired` pre-existing again):
        std::fs::create_dir_all(&preexisting_retired).unwrap();
        std::fs::write(preexisting_retired.join("stale2.bin"), b"leftover2").unwrap();
        let frontier_logs = chain.cert_registry.mtc_logs.to_frontier_only_clone();
        let disk_logs = std::mem::replace(&mut chain.cert_registry.mtc_logs, frontier_logs);
        let snap = chain.export_ledger_snapshot();
        chain.cert_registry.mtc_logs = disk_logs;
        let (mut proposer_chain, _) = boot_test_sovereign_chain();
        proposer_chain
            .restore_ledger_snapshot_with_mtc_dir(snap, None)
            .unwrap();
        let prep = proposer_chain
            .prepare_simplex_block(
                proposer,
                h2,
                ts2,
                2,
                [0x22; 32],
                vec![
                    SystemOp::RotateMtcLog {
                        track: track_a,
                        expected_new_log_number: 2,
                        height: h2,
                    },
                    SystemOp::AppendMtcLogEntry {
                        track: track_a,
                        expected_log_number: 2,
                        expected_index: 0,
                        entry_tls: wire_a.into(),
                        record_key: ka.into(),
                        height: h2,
                        record: CtCertRecord {
                            serial_bytes: sa.into(),
                            subject_dn: "CN=rot-a.example".into(),
                            spki_sha256: [0xA1; 32].into(),
                            logged_at_height: h2,
                            updated_at_height: h2,
                            expires_at_height: h2 + 50_000,
                            status: CertLifecycleStatus::Active,
                            expires_at_unix_secs: 1_750_099_999,
                        },
                        owner: alice,
                    },
                    SystemOp::AppendMtcLogEntry {
                        track: track_b,
                        expected_log_number: 0x8001,
                        expected_index: 2,
                        entry_tls: wire_b.into(),
                        record_key: kb.into(),
                        height: h2,
                        record: CtCertRecord {
                            serial_bytes: sb.into(),
                            subject_dn: "CN=surviving-b.example".into(),
                            spki_sha256: [0xB1; 32].into(),
                            logged_at_height: h2,
                            updated_at_height: h2,
                            expires_at_height: h2 + 50_000,
                            status: CertLifecycleStatus::Active,
                            expires_at_unix_secs: 1_750_099_999,
                        },
                        owner: alice,
                    },
                ],
                vec![],
            )
            .unwrap();
        let undo = chain
            .apply_state_delta_reversible(prep.state_delta(), [0x33; 32], None)
            .unwrap();
        assert_eq!(chain.cert_registry.mtc_logs.current_log_number(track_a), 2);
        assert_eq!(
            chain.cert_registry.mtc_logs.current_log(track_b).tree_size(),
            3
        );
        undo.rollback(&mut chain).unwrap();

        assert_eq!(chain.cert_registry.mtc_logs.current_log_number(track_a), 1);
        assert_eq!(
            chain.cert_registry.mtc_logs.current_log(track_b).tree_size(),
            2
        );
        assert_eq!(
            chain.cert_registry.mtc_logs.ct_commitment_root(),
            baseline_ct_root
        );
        assert!(
            !mtc_dir.join("track-a").join("log-2").exists(),
            "rolled-back log-2 must be retired even when log-2.retired pre-existed"
        );

        // Append a real 3rd leaf on Track B and cold-reopen from disk to prove `append.wal` had no duplicate index 2!
        chain
            .cert_registry
            .mtc_logs
            .append_to_current_log(track_b, &[MtcLogEntry::null_entry()])
            .unwrap();
        let expected_after_b3 = chain.cert_registry.mtc_logs.ct_commitment_root();
        chain.cert_registry.mtc_logs.sweep_retired_directories();
        let sweep_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let any_retired = std::fs::read_dir(mtc_dir.join("track-a"))
                .unwrap()
                .flatten()
                .any(|e| e.file_name().to_string_lossy().contains(".retired"));
            if !any_retired {
                break;
            }
            assert!(
                Instant::now() < sweep_deadline,
                "sweep_retired_directories must clean up lingering *.retired* dirs"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        drop(chain);

        let reopened = MtcDualTrackTiledStore::open_or_init(&mtc_dir, RTA_DEFAULT_PEN).unwrap();
        assert_eq!(reopened.current_log_number(track_a), 1);
        assert_eq!(reopened.current_log(track_b).tree_size(), 3);
        assert_eq!(reopened.ct_commitment_root(), expected_after_b3);
    }

    // 2. Gateway regressions:
    //    - `promote_checkpointed_mtc_landmark_for_log` MUST NOT invoke mirror RPCs under lock when `cp_sz == lm_sz < tree_size`.
    //    - Draining scheduler MUST NOT bump `mtc_last_landmark_unix` when `current_log` is empty and draining fails transiently.
    //    - `GET /pki/mtc/{track}/cert/{serial_hex}` fallback assembly MUST persist the minted checkpoint to `gateway.wal`.
    let data_dir = tmp_root.join("gw");
    seed_cached_test_data_dir(&data_dir).unwrap();
    let make_cfg = |interval_secs: u64| GatewayConfig {
        bind_addr: "127.0.0.1:0".into(),
        data_dir: Some(data_dir.clone()),
        initial_presig_bundles: 0,
        eager_initial_crls: false,
        mtc_landmark_interval_secs: interval_secs,
        ..GatewayConfig::devnet_local()
    };

    let (gw_addr, shared, gw_handle) = start_gateway_with_config(make_cfg(3600)).unwrap();
    let track_a = MtcCaTrack::TrackAPublicWebPki;
    let track_b = MtcCaTrack::TrackBSovereignAgent;

    let http_req = |addr: std::net::SocketAddr,
                    method: &str,
                    target: &str,
                    ctype: &str,
                    extra: &[(&str, &str)],
                    body: &[u8]|
     -> (u16, Vec<u8>) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let mut req = format!(
            "{method} {target} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (k, v) in extra {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes()).unwrap();
        if !body.is_empty() {
            s.write_all(body).unwrap();
        }
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).unwrap();
        let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&raw[..sep]);
        let code: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (code, raw[sep + 4..].to_vec())
    };

    // Append 1 entry to Track A log 1, promote landmark #1 (`cp_sz = 1, lm_sz = 1`), then append
    // leaf #1 (`tree_size = 2`) and take mirrors offline: `promote_checkpointed_mtc_landmark_for_log`
    // must return `Ok(None)` immediately without attempting mirror RPCs!
    {
        let mut st = shared.lock().unwrap();
        st.chain
            .cert_registry
            .mtc_logs
            .append_to_current_log(track_a, &[MtcLogEntry::null_entry()])
            .unwrap();
        st.sync_mtc_http_view();
    }
    let auth_hdr = format!("Bearer {DEFAULT_DEVNET_OPERATOR_TOKEN}");
    let (code, _) = http_req(
        gw_addr,
        "POST",
        "/pki/mtc/track-a/advance-landmark",
        "application/json",
        &[("Authorization", &auth_hdr)],
        b"",
    );
    assert_eq!(code, 200);
    for m in gw_handle.local_mirror_handles() {
        m.set_online(false);
    }
    {
        let mut st = shared.lock().unwrap();
        st.chain
            .cert_registry
            .mtc_logs
            .append_to_current_log(track_a, &[MtcLogEntry::null_entry()])
            .unwrap();
        st.chain
            .cert_registry
            .mtc_logs
            .current_log_mut(track_a)
            .max_not_after_unix = crate::time_util::unix_now_secs() + 86_400;
        assert_eq!(
            st.promote_checkpointed_mtc_landmark_for_log(
                track_a,
                1,
                crate::time_util::unix_now_secs(),
            )
            .unwrap(),
            None,
            "promote_checkpointed_mtc_landmark_for_log must not perform mirror I/O when cp_sz <= lm_sz"
        );
        // Rotate `1 -> 2` while `log 1` still has unlandmarked leaf #1 (`tree_size = 2 > lm_sz = 1`)
        // and reset `mtc_last_landmark_unix` to `0` while mirrors remain offline!
        assert_eq!(st.rotate_mtc_log_via_block(track_a).unwrap(), 2);
        st.mtc_last_landmark_unix.insert(track_a, 0);
    }
    // Wait > 1.2s (`poll_ms <= 1_000 ms`) while mirrors are offline: `mtc_last_landmark_unix` must stay `0`!
    std::thread::sleep(Duration::from_millis(1_300));
    assert_eq!(
        shared
            .lock()
            .unwrap()
            .mtc_last_landmark_unix
            .get(&track_a)
            .copied()
            .unwrap_or(0),
        0,
        "failed draining tick with empty current_log must not bump mtc_last_landmark_unix by 1h"
    );
    // Bring mirrors back online: draining `log 1` must receive its Landmark on the very next poll tick (`<< 3600s`)!
    for m in gw_handle.local_mirror_handles() {
        m.set_online(true);
    }
    let drain_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let covered = shared
            .lock()
            .unwrap()
            .chain
            .cert_registry
            .mtc_logs
            .log(track_a, 1)
            .unwrap()
            .landmarks
            .latest_tree_size();
        if covered >= 2 {
            break;
        }
        assert!(
            Instant::now() < drain_deadline,
            "draining log 1 did not retry promptly after mirrors recovered: {covered} < 2"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    // Open a funded account via devnet faucet, submit an on-chain Track B `RegisterMtcCert`,
    // truncate the post-checkpoint WAL frame, restart, fetch `/pki/mtc/track-b/cert/8001000000000000`,
    // and verify the fallback-minted checkpoint is persisted to `gateway.wal` across a 3rd restart!
    let mut rng = StdRng::seed_from_u64(0x7788);
    let (acct_pk, acct_sk) = keygen_ml_dsa_65(&mut rng);
    let acct_pk_bytes = acct_pk.into_bytes().to_vec();
    let acct_id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &acct_pk_bytes, 0);
    let gw_chain_id = shared.lock().unwrap().chain.chain_id.clone();
    let pop = crate::chain_kernel::sign_account_registration_pop(
        &gw_chain_id,
        acct_id,
        0,
        "k1",
        true,
        Some(&acct_sk),
        None,
    );
    let faucet_body = serde_json::to_vec(&serde_json::json!({
        "account_id": acct_id.to_base64url(),
        "derivation_nonce": "0",
        "cred_id": "k1",
        "alg": "ML-DSA-65",
        "public_key_hex": hex::encode(&acct_pk_bytes),
        "pq_lock": true,
        "pop_hex": hex::encode(pop),
        "add_liquid_urta": 100 * MICRO_RTA,
        "add_gas": 50,
    }))
    .unwrap();
    let (fcode, fresp) = http_req(
        gw_addr,
        "POST",
        "/chain/faucet",
        "application/json",
        &[],
        &faucet_body,
    );
    assert_eq!(fcode, 200, "{}", String::from_utf8_lossy(&fresp));
    {
        let mut st = shared.lock().unwrap();
        if !st.chain.pending_system_ops.is_empty() {
            let _ = st
                .chain
                .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
                .unwrap();
        }
        st.persist_full_compacted_snapshot();
    }

    let wal_path = data_dir.join("gateway.wal");
    let wal_before_tx = std::fs::metadata(&wal_path).unwrap().len() as usize;
    let (leaf_pk, _) = keygen_ml_dsa_44(&mut rng);
    let spki = crate::x509::encode_spki_ml_dsa_44(&leaf_pk.into_bytes());
    let tx = sign_passkey_tx(
        acct_id,
        "k1",
        1,
        SystemPrimitivePayload::RegisterMtcCert {
            root_track: crate::pki_chain::RootTrack::SovereignNative,
            identity_uri: format!("rta://{acct_id}/persist-cp"),
            spki_sha256: <[u8; 32]>::from(Sha256::digest(&spki)).into(),
            dacme_attestations: vec![],
            shortlived: false,
            spki_der: Some(spki.into()),
        },
        Some(&acct_sk),
        None,
    );
    let (tx_code, tx_resp) = http_req(
        gw_addr,
        "POST",
        "/chain/tx",
        "application/cbor",
        &[],
        &cbor2::to_canonical_vec(&tx).unwrap(),
    );
    assert_eq!(tx_code, 200, "{}", String::from_utf8_lossy(&tx_resp));
    gw_handle.stop();
    drop(shared);

    // Truncate `gateway.wal` right after the registration block frame (dropping the post-checkpoint frame).
    let wal_bytes = std::fs::read(&wal_path).unwrap();
    let first_frame = &wal_bytes[wal_before_tx..];
    assert_eq!(&first_frame[..4], b"GWL2");
    let first_len = u32::from_be_bytes(first_frame[4..8].try_into().unwrap()) as usize;
    std::fs::write(&wal_path, &wal_bytes[..wal_before_tx + 40 + first_len]).unwrap();

    let (gw_addr2, shared2, gw_handle2) = start_gateway_with_config(make_cfg(0)).unwrap();
    // Temporarily clear `latest_checkpoint` if startup `roll_mtc_tree_head` minted one, then compact
    // so `GET /pki/mtc/track-b/cert/8001000000000000` exercises the exact on-demand mint + WAL persist path!
    {
        let mut st2 = shared2.lock().unwrap();
        let log_b = st2.chain.cert_registry.mtc_logs.current_log_mut(track_b);
        log_b.latest_checkpoint = None;
        log_b.recent_checkpoints.clear();
        st2.sync_mtc_http_view();
        st2.persist_full_compacted_snapshot();
    }
    assert_eq!(std::fs::metadata(&wal_path).unwrap().len(), 0);
    let (cert_code, cert_pem_bytes) = http_req(
        gw_addr2,
        "GET",
        "/pki/mtc/track-b/cert/8001000000000000",
        "text/plain",
        &[],
        b"",
    );
    assert_eq!(cert_code, 200);
    let (_, _der) = from_pem(&String::from_utf8_lossy(&cert_pem_bytes)).unwrap();
    assert!(
        std::fs::metadata(&wal_path).unwrap().len() > 0,
        "GET /pki/mtc/track-b/cert/{{serial}} on-demand checkpoint assembly must flush gateway.wal"
    );
    gw_handle2.stop();
    drop(shared2);

    // Cold-restart with unreachable external mirrors so startup `roll_mtc_tree_head` cannot mint a new
    // checkpoint: verify the checkpoint persisted by `GET /pki/mtc/track-b/cert/...` survived via `gateway.wal`!
    let mut dead_mirror_cfg = make_cfg(0);
    dead_mirror_cfg.external_mtc_mirrors = vec![crate::acme_server::ExternalMirrorCosignerEndpoint {
        cosigner_id: crate::mtc_plants::TrustAnchorId::from_arc_list(&[56_556, 1]).unwrap(),
        operator_org: "offline-mirror.example".into(),
        rpc_addr: "127.0.0.1:9".parse().unwrap(),
        pk_bytes: [0x11u8; crate::mtc_plants::ML_DSA_44_PK_BYTES],
    }];
    let (_gw_addr3, shared3, gw_handle3) = start_gateway_with_config(dead_mirror_cfg).unwrap();
    assert!(
        shared3
            .lock()
            .unwrap()
            .chain
            .cert_registry
            .mtc_logs
            .current_log(track_b)
            .latest_checkpoint
            .is_some(),
        "persisted checkpoint from GET /pki/mtc/track-b/cert/... must survive restart without re-minting"
    );
    gw_handle3.stop();
    let _ = std::fs::remove_dir_all(&tmp_root);
}
