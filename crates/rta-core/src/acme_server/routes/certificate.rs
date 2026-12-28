use super::*;

pub(in crate::acme_server) fn renewal_info(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let cert_id_param = req.path.strip_prefix("/acme/renewal-info/").unwrap_or("");
    let st = shared_state.lock().unwrap();
    let meta_opt = st.cert_ari_by_id.get(cert_id_param).cloned().or_else(|| {
        hex::decode(cert_id_param)
            .ok()
            .and_then(|s| st.cert_ari_by_serial.get(&s))
            .and_then(|aid| st.cert_ari_by_id.get(aid))
            .cloned()
    });
    let Some(meta) = meta_opt else {
        let body = serde_json::to_vec_pretty(&json!({
            "type": "urn:ietf:params:acme:error:malformed",
            "detail": format!("unknown ARI certID '{}'", cert_id_param),
            "status": 404,
        }))
        .unwrap();
        write_http_response(
            stream,
            404,
            "Not Found",
            "application/problem+json",
            &[],
            &body,
        );
        return;
    };
    let (start, end) =
        compute_ari_window_rfc3339(meta.not_before_unix, meta.not_after_unix, meta.revoked);
    let body = serde_json::to_vec_pretty(&json!({
        "suggestedWindow": {
            "start": start,
            "end": end,
        },
        "explanationURL": if meta.revoked {
            "https://rootance.org/docs/ari#revoked-immediate-renewal"
        } else {
            "https://rootance.org/docs/ari#scheduled-renewal"
        },
        "rtaRevoked": meta.revoked,
        "rtaProfile": meta.profile_name,
    }))
    .unwrap();
    write_http_response(
        stream,
        200,
        "OK",
        "application/json",
        &[("Retry-After", "21600".to_string())],
        &body,
    );
}

pub(in crate::acme_server) fn fetch(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
    cert_rest: &str,
) {
    let mut st = shared_state.lock().unwrap();
    let is_landmark_req = cert_rest.ends_with("/landmark");
    let cert_id = cert_rest.strip_suffix("/landmark").unwrap_or(cert_rest);

    if !(is_landmark_req && req.method == "GET") {
        let (caller, _) = match verify_acme_jws(&mut st, &req.path, &req.body, false) {
            Ok(v) => v,
            Err((c, t, d)) => {
                send_acme_problem(stream, &mut st, c, &t, &d);
                return;
            }
        };
        let VerifiedJwsCaller::ExistingAccount(acct) = caller else {
            return;
        };
        if st.cert_id_to_account.get(cert_id) != Some(&acct.account_id) {
            send_acme_problem(
                stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:unauthorized",
                "wrong account",
            );
            return;
        }
    }

    if is_landmark_req {
        let send_landmark_problem =
            |stream: &mut ResponseBuf,
             st: &mut AcmeGatewayState,
             status: u16,
             err_type: &str,
             detail: &str| {
                if req.method == "GET" {
                    let body = serde_json::to_vec_pretty(&json!({
                        "type": err_type,
                        "detail": detail,
                        "status": status,
                    }))
                    .unwrap();
                    write_http_response(
                        stream,
                        status,
                        "Error",
                        "application/problem+json",
                        &[],
                        &body,
                    );
                } else {
                    send_acme_problem(stream, st, status, err_type, detail);
                }
            };
        let Some(meta) = st.issued_mtc_certs.get(cert_id).cloned() else {
            send_landmark_problem(
                stream,
                &mut st,
                404,
                "urn:ietf:params:acme:error:malformed",
                "MTC cert not found",
            );
            return;
        };
        let now_unix = unix_now_secs();
        let retry_after = st.seconds_until_next_landmark(meta.track, now_unix);
        let Some(log) = st
            .chain
            .cert_registry
            .mtc_logs
            .log(meta.track, meta.log_number)
        else {
            send_landmark_problem(
                stream,
                &mut st,
                404,
                "urn:ietf:params:acme:error:malformed",
                "MTC log retired",
            );
            return;
        };
        let Some((lm_no, sub)) = log.landmarks.select_landmark_subtree_for_index(meta.index) else {
            let body = serde_json::to_vec_pretty(&json!({
                "status": "pending-landmark",
                "certId": meta.cert_id,
                "track": meta.track.slug(),
                "logNumber": meta.log_number,
                "entryIndex": meta.index,
                "retryAfterSeconds": retry_after,
            }))
            .unwrap();
            if req.method == "GET" {
                write_http_response(
                    stream,
                    202,
                    "Accepted",
                    "application/json",
                    &[("Retry-After", retry_after.to_string())],
                    &body,
                );
            } else {
                let nonce = st.issue_nonce();
                write_http_response(
                    stream,
                    202,
                    "Accepted",
                    "application/json",
                    &[
                        ("Replay-Nonce", nonce),
                        ("Retry-After", retry_after.to_string()),
                    ],
                    &body,
                );
            }
            return;
        };
        let inc_proof = match log.build_inclusion_proof(sub.start, sub.end, meta.index) {
            Ok(p) => p,
            Err(e) => {
                send_landmark_problem(
                    stream,
                    &mut st,
                    500,
                    "urn:ietf:params:acme:error:serverInternal",
                    &e,
                );
                return;
            }
        };
        // The log commits the SPKI hash. Rebuild the exact ML-DSA SPKI
        // from the retained subject key and let assembly check that hash.
        let tbs_result = if meta.tbs_entry_der.is_empty() {
            log.get_entry(meta.index)
                .and_then(|entry| match entry.payload {
                    MtcLogEntryPayload::TbsCertEntry(tbs) => Ok(tbs),
                    _ => Err("MTC_CERT_ENTRY_MISSING".into()),
                })
        } else {
            TbsCertificateLogEntry::from_full_der(&meta.tbs_entry_der)
        };
        let tbs_entry = match tbs_result {
            Ok(t) => t,
            Err(e) => {
                send_landmark_problem(
                    stream,
                    &mut st,
                    500,
                    "urn:ietf:params:acme:error:serverInternal",
                    &e,
                );
                return;
            }
        };
        let spki_der = match st.resolve_issued_mtc_spki_der(&meta) {
            Ok(s) => s,
            Err(e) => {
                send_landmark_problem(
                    stream,
                    &mut st,
                    500,
                    "urn:ietf:params:acme:error:serverInternal",
                    &e,
                );
                return;
            }
        };
        let lm_der = match assemble_landmark_relative_mtc_x509_der(
            &tbs_entry,
            Vec::new(),
            meta.log_number,
            meta.index,
            &spki_der,
            sub.start,
            sub.end,
            inc_proof,
        ) {
            Ok(d) => d,
            Err(e) => {
                send_landmark_problem(
                    stream,
                    &mut st,
                    500,
                    "urn:ietf:params:acme:error:serverInternal",
                    &e,
                );
                return;
            }
        };
        let raw_pem = to_pem("CERTIFICATE", &lm_der);
        let wants_props = req
            .headers
            .get("accept")
            .is_some_and(|a| a.contains("application/pem-certificate-chain-with-properties"));
        let (ctype, out_body) = if wants_props {
            let ca_id = meta.track.ca_id(RTA_DEFAULT_PEN);
            match format_mtc_pem_with_properties(&raw_pem, &ca_id, meta.log_number, Some(lm_no)) {
                Ok(with_props) => (
                    "application/pem-certificate-chain-with-properties",
                    with_props,
                ),
                Err(_) => ("application/pem-certificate-chain", raw_pem),
            }
        } else {
            ("application/pem-certificate-chain", raw_pem)
        };
        if req.method == "GET" {
            write_http_response(
                stream,
                200,
                "OK",
                ctype,
                &[("X-MTC-Landmark-Number", lm_no.to_string())],
                out_body.as_bytes(),
            );
        } else {
            let nonce = st.issue_nonce();
            write_http_response(
                stream,
                200,
                "OK",
                ctype,
                &[
                    ("Replay-Nonce", nonce),
                    ("X-MTC-Landmark-Number", lm_no.to_string()),
                ],
                out_body.as_bytes(),
            );
        }
        return;
    }

    let Some(pem) = st.load_issued_cert_pem_chain(cert_id) else {
        send_acme_problem(
            stream,
            &mut st,
            404,
            "urn:ietf:params:acme:error:malformed",
            "cert not found",
        );
        return;
    };
    let mtc_meta_opt = st.issued_mtc_certs.get(cert_id).cloned();
    let base_url = st.base_url.clone();
    let nonce = st.issue_nonce();
    if let Some(meta) = mtc_meta_opt {
        let link = format!(
            "<{}/acme/cert/{}/landmark>; rel=\"acme-optional-alternate\"",
            base_url, cert_id
        );
        let wants_props = req
            .headers
            .get("accept")
            .is_some_and(|a| a.contains("application/pem-certificate-chain-with-properties"));
        let (ctype, out_body) = if wants_props {
            let ca_id = meta.track.ca_id(RTA_DEFAULT_PEN);
            match format_mtc_pem_with_properties(&pem, &ca_id, meta.log_number, None) {
                Ok(with_props) => (
                    "application/pem-certificate-chain-with-properties",
                    with_props,
                ),
                Err(_) => ("application/pem-certificate-chain", pem),
            }
        } else {
            ("application/pem-certificate-chain", pem)
        };
        write_http_response(
            stream,
            200,
            "OK",
            ctype,
            &[("Replay-Nonce", nonce), ("Link", link)],
            out_body.as_bytes(),
        );
    } else {
        write_http_response(
            stream,
            200,
            "OK",
            "application/pem-certificate-chain",
            &[("Replay-Nonce", nonce)],
            pem.as_bytes(),
        );
    }
}

pub(in crate::acme_server) fn revoke(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let mut st = shared_state.lock().unwrap();
    let (caller, payload) = match verify_acme_jws_with_cert_keys(&mut st, &req.path, &req.body) {
        Ok(v) => v,
        Err((c, t, d)) => {
            send_acme_problem(stream, &mut st, c, &t, &d);
            return;
        }
    };
    let body_val: Value = serde_json::from_slice(&payload).unwrap_or_else(|_| json!({}));
    let Some(cert_b64) = body_val["certificate"].as_str() else {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:malformed",
            "missing certificate field",
        );
        return;
    };
    // CA/B BR §7.2.2: subscribers may only use reasons 0, 1, 3, 4, 5 and 9 (no
    // cACompromise, certificateHold, removeFromCRL or aACompromise). Non-integer / negative
    // values are rejected instead of being silently coerced to 0 (`unspecified`).
    let reason_u64 = match body_val.get("reason") {
        None | Some(Value::Null) => 0u64,
        Some(v) => match v.as_u64() {
            Some(n) => n,
            None => {
                send_acme_problem(
                    stream,
                    &mut st,
                    400,
                    "urn:ietf:params:acme:error:badRevocationReason",
                    "INVALID_REVOCATION_REASON: 'reason' must be a non-negative integer",
                );
                return;
            }
        },
    };
    let reason_code = match u8::try_from(reason_u64)
        .map_err(|_| {
            format!(
                "INVALID_REVOCATION_REASON: reasonCode {} out of range",
                reason_u64
            )
        })
        .and_then(|r| validate_subscriber_revocation_reason(r).map(|()| r))
    {
        Ok(r) => r,
        Err(e) => {
            send_acme_problem(
                stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:badRevocationReason",
                &e,
            );
            return;
        }
    };
    let Ok(cert_der) = URL_SAFE_NO_PAD.decode(cert_b64) else {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:malformed",
            "invalid base64url certificate",
        );
        return;
    };
    enum CertRevokeKey {
        MlDsa65([u8; PK_BYTES]),
        MlDsa44([u8; ML_DSA_44_PK_BYTES]),
    }

    let (serial_be, cert_pk_opt): (Vec<u8>, Option<CertRevokeKey>) =
        match verify_and_extract_x509_cert_serial_and_pk(
            &cert_der,
            &st.chain.ica_transcript.pk_bytes,
        ) {
            Ok((s, pk)) => (s, Some(CertRevokeKey::MlDsa65(pk))),
            Err(x509_err) => {
                // Also support revoking standard IETF PLANTS `id-alg-mtcProof` MTCs at `0 Gas`,
                // supporting `ML-DSA-44` (and legacy `ML-DSA-65`) leaf self-revocation keys (`C4`):
                let now_unix = unix_now_secs();
                let mut mtc_verified = None;
                if let Ok((s_u64, _spki_der)) = extract_mtc_x509_serial_and_spki(&cert_der) {
                    let opt_cert_key = extract_mtc_x509_serial_and_mldsa44_pk(&cert_der)
                        .ok()
                        .map(|(_, pk)| CertRevokeKey::MlDsa44(pk))
                        .or_else(|| {
                            extract_mtc_x509_serial_and_mldsa65_pk(&cert_der)
                                .ok()
                                .map(|(_, pk)| CertRevokeKey::MlDsa65(pk))
                        });
                    for track in [
                        MtcCaTrack::TrackAPublicWebPki,
                        MtcCaTrack::TrackBSovereignAgent,
                    ] {
                        if let Ok(ctx) = st.build_mtc_verifier_context(track, now_unix) {
                            match verify_mtc_certificate(&cert_der, &ctx, now_unix) {
                                Ok(_) => {
                                    mtc_verified = Some((s_u64.to_be_bytes().to_vec(), opt_cert_key));
                                    break;
                                }
                                Err(crate::mtc_plants::MtcVerifyError::SerialRevoked(_)) => {
                                    let sb = s_u64.to_be_bytes().to_vec();
                                    if st.unpersisted_revocations.contains(&sb) {
                                        mtc_verified = Some((sb, opt_cert_key));
                                        break;
                                    }
                                    send_acme_problem(
                                        stream,
                                        &mut st,
                                        400,
                                        "urn:ietf:params:acme:error:alreadyRevoked",
                                        "certificate has already been revoked",
                                    );
                                    return;
                                }
                                Err(_) => {}
                            }
                        }
                    }
                }
                match mtc_verified {
                    Some(v) => v,
                    None => {
                        send_acme_problem(
                            stream,
                            &mut st,
                            403,
                            "urn:ietf:params:acme:error:unauthorized",
                            &x509_err,
                        );
                        return;
                    }
                }
            }
        };

    let billing_acct: Option<AccountId> = match caller {
        VerifiedJwsCaller::NewOrJwk { decoded, .. } => {
            let matches_key = matches!(
                (cert_pk_opt, decoded),
                (Some(CertRevokeKey::MlDsa65(c_pk)), DecodedAcmeKey::MlDsa65(j_pk)) if c_pk == j_pk
            );
            if !matches_key {
                send_acme_problem(
                    stream,
                    &mut st,
                    403,
                    "urn:ietf:params:acme:error:unauthorized",
                    "JWK does not match certificate public key",
                );
                return;
            }
            // Emergency self-revocation by compromised cert key: bill owning account if known
            st.chain.cert_owners.get(&serial_be).copied()
        }
        VerifiedJwsCaller::CertKeyMlDsa44(j_pk) => {
            let matches_key = matches!(
                cert_pk_opt,
                Some(CertRevokeKey::MlDsa44(c_pk)) if c_pk == j_pk
            );
            if !matches_key {
                send_acme_problem(
                    stream,
                    &mut st,
                    403,
                    "urn:ietf:params:acme:error:unauthorized",
                    "ML-DSA-44 JWK does not match MTC certificate public key",
                );
                return;
            }
            st.chain.cert_owners.get(&serial_be).copied()
        }
        VerifiedJwsCaller::ExistingAccount(acct) => {
            if st.chain.cert_owners.get(&serial_be) != Some(&acct.account_id) {
                send_acme_problem(
                    stream,
                    &mut st,
                    403,
                    "urn:ietf:params:acme:error:unauthorized",
                    "ACME account does not own this certificate",
                );
                return;
            }
            Some(acct.account_id)
        }
    };

    let smt_key = leaf_or_mtc_cert_smt_key(&st.chain.ica_ski, RTA_DEFAULT_PEN, &serial_be);
    let is_traditional_ica_cert = smt_key == cert_smt_key(&st.chain.ica_ski, &serial_be);
    let rev_utc = x509_now_utc();
    // If a previous revocation attempt succeeded in memory but failed disk persistence (`M13`),
    // allow an idempotent retry to flush persistence instead of rejecting with `alreadyRevoked`.
    let retrying_unpersisted = st.unpersisted_revocations.contains(&serial_be);
    let mut already_applied = false;
    if retrying_unpersisted {
        already_applied = true;
    } else {
        // The revocation is applied and journaled first: it is NEVER blocked by billing or by the
        // block rate (public WebPKI rule). The blocks below seal it; if none can be produced right
        // now, the next block will.
        let target_height = st.chain.next_block_height().unwrap_or(st.chain.height + 1);
        if let Err(e) = st.chain.apply_system_op(SystemOp::RevokeCertRecord {
            record_key: ByteArray::new(smt_key),
            height: target_height,
            reason_code,
            revocation_utc: rev_utc.clone(),
        }) {
            if e.contains("already revoked") {
                send_acme_problem(
                    stream,
                    &mut st,
                    400,
                    "urn:ietf:params:acme:error:alreadyRevoked",
                    "certificate has already been revoked",
                );
            } else {
                send_acme_problem(
                    stream,
                    &mut st,
                    404,
                    "urn:ietf:params:acme:error:malformed",
                    &e,
                );
            }
            return;
        }
    }

    if !already_applied {
        // Settle the revocation fee when balance / sponsor permit; otherwise fall back to a
        // protocol-subsidized 0-Gas block (key-compromise revocation by the certificate key).
        if let Some(owner_id) = billing_acct {
            let sponsor = st
                .accounts
                .get(&owner_id)
                .and_then(|m| st.resolve_sponsor(m));
            let res = st.chain.settle_gateway_operation(
                GATEWAY_PROPOSER_ACCOUNT,
                GatewayOperation {
                    payer_account: owner_id,
                    sponsor,
                    gas_cost: GAS_COST_REVOCATION,
                    note: format!("acme-revoke:{}", hex::encode(&serial_be)),
                    ..Default::default()
                },
            );
            if res.is_err() {
                let _ = st.chain.settle_gateway_operation(
                    GATEWAY_PROPOSER_ACCOUNT,
                    GatewayOperation {
                        payer_account: owner_id,
                        note: format!("acme-emergency-revoke:{}", hex::encode(&serial_be)),
                        ..Default::default()
                    },
                );
            }
        } else {
            let _ = st
                .chain
                .produce_and_finalize_block(GATEWAY_PROPOSER_ACCOUNT, vec![]);
        }

        // Always update ARI, incremental MTC revocation index, certified state root, and MTC tree head
        // BEFORE persistence so even during a disk outage in-memory status immediately reflects revocation.
        if let Some(ari_id) = st.cert_ari_by_serial.get(&serial_be).cloned() {
            if let Some(meta) = st.cert_ari_by_id.get_mut(&ari_id) {
                meta.revoked = true;
            }
            st.mark_wal_ari(&ari_id);
        }
        st.note_revoked_cert_serial(&serial_be);
        let cur_h = st.chain.height;
        let v8_root = st.chain.v8_state_root();
        st.sync_block_header_snapshot();
        st.certify_smt_root(cur_h, v8_root);
        st.metrics_certs_revoked += 1;
    }
    let crl_res = if is_traditional_ica_cert {
        let r = st.rebuild_and_sign_crl(&rev_utc);
        if r.is_err() {
            st.crl_this_update_unix = 0; // force retry on next GET /pki/crl.pem
        }
        r
    } else {
        Ok(())
    };
    if let Err(persist_err) = st.try_persist_snapshot() {
        // Keep the revocation active in memory (`M13`), mark serial for idempotent retry, and
        // surface HTTP 503 instead of falsely confirming durability with HTTP 200!
        st.unpersisted_revocations.insert(serial_be);
        send_acme_problem(
            stream,
            &mut st,
            503,
            "urn:ietf:params:acme:error:serverInternal",
            &format!("REVOCATION_PERSISTENCE_FAILED: {persist_err}"),
        );
        return;
    }
    if let Err(e) = crl_res {
        st.unpersisted_revocations.insert(serial_be);
        send_acme_problem(
            stream,
            &mut st,
            500,
            "urn:ietf:params:acme:error:serverInternal",
            &e,
        );
        return;
    }
    st.unpersisted_revocations.remove(&serial_be);

    let nonce = st.issue_nonce();
    write_http_response(
        stream,
        200,
        "OK",
        "application/json",
        &[("Replay-Nonce", nonce)],
        b"",
    );
}
