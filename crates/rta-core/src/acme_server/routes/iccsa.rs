use super::*;

pub(in crate::acme_server) fn credential(
    stream: &mut TcpStream,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let hex_uri = req.path.strip_prefix("/pki/iccsa/credential/").unwrap();
    let Ok(uri_bytes) = hex::decode(hex_uri) else {
        write_http_response(
            stream,
            400,
            "Bad Request",
            "text/plain",
            &[],
            b"bad hex uri",
        );
        return;
    };
    let Ok(uri_str) = String::from_utf8(uri_bytes) else {
        write_http_response(
            stream,
            400,
            "Bad Request",
            "text/plain",
            &[],
            b"bad utf8 uri",
        );
        return;
    };
    let mut st = shared_state.lock().unwrap();
    let Some(smt_key) = st
        .chain
        .identity_registry
        .get(&uri_str)
        .map(|r| *r.record_key)
    else {
        write_http_response(stream, 404, "Not Found", "text/plain", &[], b"not found");
        return;
    };
    let Some(rec) = st.chain.cert_registry.records.get(&smt_key).cloned() else {
        write_http_response(
            stream,
            404,
            "Not Found",
            "text/plain",
            &[],
            b"missing record",
        );
        return;
    };
    match st.build_iccsa_credential(uri_str, &smt_key, &rec) {
        Ok(cred) => {
            if wants_cbor(req) {
                let cbor = cbor2::to_canonical_vec(&cred).unwrap();
                write_http_response(stream, 200, "OK", "application/cbor", &[], &cbor);
            } else {
                let body = serde_json::to_vec(&cred).unwrap();
                write_http_response(stream, 200, "OK", "application/json", &[], &body);
            }
        }
        Err(e) => {
            write_http_response(stream, 500, "Error", "text/plain", &[], e.as_bytes());
        }
    }
}

pub(in crate::acme_server) fn register(
    stream: &mut TcpStream,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let is_rotate = req.path == "/pki/iccsa/rotate";
    let mut st = shared_state.lock().unwrap();
    let (caller, payload) = match verify_acme_jws(&mut st, &req.path, &req.body, false) {
        Ok(v) => v,
        Err((c, t, d)) => {
            send_acme_problem(stream, &mut st, c, &t, &d);
            return;
        }
    };
    let VerifiedJwsCaller::ExistingAccount(acct) = caller else {
        return;
    };
    let Ok(reg_req) = serde_json::from_slice::<IccsaRegisterRequest>(&payload) else {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:malformed",
            "bad iccsa register json",
        );
        return;
    };
    // Identity registry rules (see `crate::identity`): DNS-authority URIs need a CURRENT
    // valid ACME authorization for the host held by this account; opaque URIs are owner-only;
    // `rta://<AccountId>/` belongs to that account.
    let now_rfc3339 = format_rfc3339_from_unix(unix_now_secs());
    if let Err(e) = authorize_identity_claim(
        &st.chain.identity_registry,
        &reg_req.identity_uri,
        acct.account_id,
        |host| st.account_dns_authorization(acct.account_id, host, &now_rfc3339),
    ) {
        send_acme_problem(
            stream,
            &mut st,
            403,
            "urn:ietf:params:acme:error:unauthorized",
            &e,
        );
        return;
    }
    let existing_owner = st
        .chain
        .identity_registry
        .get(&reg_req.identity_uri)
        .map(|r| r.owner);
    if is_rotate && existing_owner != Some(acct.account_id) {
        send_acme_problem(
            stream,
            &mut st,
            404,
            "urn:ietf:params:acme:error:malformed",
            "cannot rotate an identity_uri this account has not registered",
        );
        return;
    }
    let Ok(spki_vec) = hex::decode(&reg_req.spki_sha256_hex) else {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:malformed",
            "bad spki hex",
        );
        return;
    };
    let Ok(spki_sha256): Result<Hash256, _> = spki_vec.as_slice().try_into() else {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:malformed",
            "need 32B spki hash",
        );
        return;
    };

    let sponsor = st.resolve_sponsor(&acct);
    let serial_be = generate_random_serial_16(&mut st.rng);
    let smt_key = cert_smt_key(&st.chain.ica_ski, &serial_be);
    let target_height = match st.chain.next_block_height() {
        Ok(h) => h,
        Err(e) => {
            send_acme_problem(
                stream,
                &mut st,
                429,
                "urn:ietf:params:acme:error:rateLimited",
                &e,
            );
            return;
        }
    };
    let expires_at = target_height + DEFAULT_LEAF_VALIDITY_BLOCKS;
    let now_bft_secs = (st.chain.last_block_timestamp_ms / 1_000).max(unix_now_secs());
    let expires_at_unix_secs = now_bft_secs.saturating_add(DEFAULT_LEAF_VALIDITY_BLOCKS * 2 - 1);
    let rec = CtCertRecord {
        serial_bytes: ByteBuf::from(serial_be.clone()),
        subject_dn: reg_req.identity_uri.clone(),
        spki_sha256: ByteArray::new(spki_sha256),
        logged_at_height: target_height,
        updated_at_height: target_height,
        expires_at_height: expires_at,
        status: CertLifecycleStatus::Active,
        expires_at_unix_secs,
    };
    let note = if is_rotate {
        format!("iccsa-rotate:{}", reg_req.identity_uri)
    } else {
        format!("iccsa-register:{}", reg_req.identity_uri)
    };
    let superseded_serial_opt = st
        .chain
        .identity_registry
        .get(&reg_req.identity_uri)
        .and_then(|reg| st.chain.cert_registry.records.get(&*reg.record_key))
        .map(|r| r.serial_bytes.to_vec());
    // Rotation / DNS-proven transfer: the previous identity record is superseded (reason 4)
    // in the same block, so its old offline credentials stop verifying against fresh roots.
    let ops = vec![
        SystemOp::SupersedeIdentity {
            height: target_height,
            revocation_utc: x509_now_utc(),
            identity_uri: reg_req.identity_uri.clone(),
        },
        SystemOp::UpsertCertRecord {
            record_key: ByteArray::new(smt_key),
            height: target_height,
            record: rec,
        },
        SystemOp::BindIdentity {
            record_key: ByteArray::new(smt_key),
            height: target_height,
            owner: acct.account_id,
            identity_uri: reg_req.identity_uri.clone(),
        },
        SystemOp::SetCertOwner {
            serial_be: ByteBuf::from(serial_be.clone()),
            owner: acct.account_id,
        },
    ];
    if let Err(e) = st.chain.settle_gateway_operation(
        GATEWAY_PROPOSER_ACCOUNT,
        GatewayOperation {
            payer_account: acct.account_id,
            sponsor,
            gas_cost: GAS_COST_MTC_ENTRY,
            note,
            ops,
            at_height: Some(target_height),
        },
    ) {
        let (code, kind) = gateway_op_problem(&e);
        send_acme_problem(stream, &mut st, code, kind, &e);
        return;
    }
    if let Some(old_s) = superseded_serial_opt {
        st.note_revoked_cert_serial(&old_s);
    }
    st.sync_block_header_snapshot();
    st.roll_mtc_tree_head();
    let Some(committed_rec) = st.chain.cert_registry.records.get(&smt_key).cloned() else {
        send_acme_problem(
            stream,
            &mut st,
            500,
            "urn:ietf:params:acme:error:serverInternal",
            "missing committed ICCSA record",
        );
        return;
    };
    let cred = match st.build_iccsa_credential(reg_req.identity_uri, &smt_key, &committed_rec) {
        Ok(c) => c,
        Err(e) => {
            send_acme_problem(
                stream,
                &mut st,
                500,
                "urn:ietf:params:acme:error:serverInternal",
                &e,
            );
            return;
        }
    };
    st.persist_snapshot();
    let nonce = st.issue_nonce();
    if wants_cbor(req) {
        let cbor = cbor2::to_canonical_vec(&cred).unwrap();
        write_http_response(
            stream,
            200,
            "OK",
            "application/cbor",
            &[("Replay-Nonce", nonce)],
            &cbor,
        );
    } else {
        let body = serde_json::to_vec(&cred).unwrap();
        write_http_response(
            stream,
            200,
            "OK",
            "application/json",
            &[("Replay-Nonce", nonce)],
            &body,
        );
    }
}

pub(in crate::acme_server) fn revoke(
    stream: &mut TcpStream,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let mut st = shared_state.lock().unwrap();
    let (caller, payload) = match verify_acme_jws(&mut st, &req.path, &req.body, false) {
        Ok(v) => v,
        Err((c, t, d)) => {
            send_acme_problem(stream, &mut st, c, &t, &d);
            return;
        }
    };
    let VerifiedJwsCaller::ExistingAccount(acct) = caller else {
        return;
    };
    let Ok(rreq) = serde_json::from_slice::<IccsaRevokeRequest>(&payload) else {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:malformed",
            "bad iccsa revoke json",
        );
        return;
    };
    let Some(reg) = st.chain.identity_registry.get(&rreq.identity_uri).cloned() else {
        send_acme_problem(
            stream,
            &mut st,
            404,
            "urn:ietf:params:acme:error:malformed",
            "identity_uri not found",
        );
        return;
    };
    if reg.owner != acct.account_id {
        send_acme_problem(
            stream,
            &mut st,
            403,
            "urn:ietf:params:acme:error:unauthorized",
            "account does not own this identity_uri",
        );
        return;
    }
    if let Err(e) = validate_subscriber_revocation_reason(rreq.reason_code) {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:badRevocationReason",
            &e,
        );
        return;
    }
    let smt_key: Hash256 = *reg.record_key;
    let rev_utc = x509_now_utc();
    let target_height = st.chain.next_block_height().unwrap_or(st.chain.height + 1);
    if let Err(e) = st.chain.apply_system_op(SystemOp::RevokeCertRecord {
        record_key: ByteArray::new(smt_key),
        height: target_height,
        reason_code: rreq.reason_code,
        revocation_utc: rev_utc.clone(),
    }) {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:alreadyRevoked",
            &e,
        );
        return;
    }
    let sponsor = st.resolve_sponsor(&acct);
    let fee_rcpt = st
        .chain
        .settle_gateway_operation(
            GATEWAY_PROPOSER_ACCOUNT,
            GatewayOperation {
                payer_account: acct.account_id,
                sponsor,
                gas_cost: GAS_COST_REVOCATION,
                note: format!("iccsa-revoke:{}", rreq.identity_uri),
                ..Default::default()
            },
        )
        .ok()
        .map(|(_, r)| r);
    if let Some(rec) = st.chain.cert_registry.records.get(&smt_key) {
        let s_be = rec.serial_bytes.to_vec();
        st.note_revoked_cert_serial(&s_be);
    }
    let cur_h = st.chain.height;
    let v8_root = st.chain.v8_state_root();
    st.sync_block_header_snapshot();
    st.certify_smt_root(cur_h, v8_root);
    st.roll_mtc_tree_head();
    if let Err(persist_err) = st.try_persist_snapshot() {
        send_acme_problem(
            stream,
            &mut st,
            503,
            "urn:ietf:params:acme:error:serverInternal",
            &format!("REVOCATION_PERSISTENCE_FAILED: {persist_err}"),
        );
        return;
    }
    let nonce = st.issue_nonce();
    let body = serde_json::to_vec_pretty(&json!({
        "status": "revoked",
        "identityUri": rreq.identity_uri,
        "revokedAtUtc": rev_utc,
        "blockHeight": target_height,
        "feeReceipt": fee_rcpt,
    }))
    .unwrap();
    write_http_response(
        stream,
        200,
        "OK",
        "application/json",
        &[("Replay-Nonce", nonce)],
        &body,
    );
}
