use super::*;

pub(in crate::acme_server) fn lookup(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let raw_hex = req.path.strip_prefix("/pki/tsa/timestamp/").unwrap_or("");
    let Ok(digest) = hex::decode(raw_hex.trim())
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or(())
    else {
        let body = serde_json::to_vec_pretty(&json!({
            "error": "digestHex must be 32 bytes (64 hex chars)"
        }))
        .unwrap();
        write_http_response(stream, 400, "Bad Request", "application/json", &[], &body);
        return;
    };
    let tsa_key = crate::state_delta::tsa_digest_state_key(&digest);
    let fetched = {
        let st = shared_state.lock().unwrap();
        match st.chain.beacon_entries.get(&tsa_key) {
            Some(crate::state_delta::BeaconNamespaceEntry::TimestampAnchor {
                timestamp_anchor,
            }) => Ok((timestamp_anchor.clone(), st.get_or_build_v8_proof_index())),
            _ => Err(()),
        }
    };
    let (anchor, idx_res) = match fetched {
        Ok(v) => v,
        Err(()) => {
            let body = serde_json::to_vec_pretty(&json!({
                "error": "TSA_DIGEST_NOT_FOUND: digest has not been timestamped on-chain"
            }))
            .unwrap();
            write_http_response(stream, 404, "Not Found", "application/json", &[], &body);
            return;
        }
    };
    let (code, reason, body) =
        match idx_res.and_then(|idx| state_proof_json_from_index(&idx, &tsa_key)) {
            Ok(mut token) => {
                token["status"] = json!("anchored");
                token["digestHex"] = json!(hex::encode(*anchor.digest));
                token["submitter"] = json!(anchor.submitter.to_string());
                token["anchoredHeight"] = json!(anchor.anchored_height);
                token["anchoredTimestampUnixMs"] = json!(anchor.timestamp_unix_ms);
                token["fastBeaconHex"] = json!(hex::encode(*anchor.fast_beacon));
                token["latestStrongBeaconHex"] = json!(hex::encode(*anchor.latest_strong_beacon));
                (200, "OK", token)
            }
            Err((409, e)) => (409, "Conflict", json!({ "error": e })),
            Err((c, e)) => (c, "Internal Server Error", json!({ "error": e })),
        };
    let bytes = serde_json::to_vec_pretty(&body).unwrap();
    write_http_response(stream, code, reason, "application/json", &[], &bytes);
}

pub(in crate::acme_server) fn timestamp(
    stream: &mut ResponseBuf,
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
    let Ok(p_json) = serde_json::from_slice::<Value>(&payload) else {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:malformed",
            "bad /pki/tsa/timestamp JSON payload",
        );
        return;
    };
    let raw_hex = p_json
        .get("digestHex")
        .or_else(|| p_json.get("digest_hex"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let Ok(digest) = hex::decode(raw_hex.trim())
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or(())
    else {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:malformed",
            "digestHex must be 32 bytes (64 hex chars)",
        );
        return;
    };
    let tsa_key = crate::state_delta::tsa_digest_state_key(&digest);
    // A public digest has one authoritative first anchor, regardless of the retrying account.
    if let Some(crate::state_delta::BeaconNamespaceEntry::TimestampAnchor { timestamp_anchor }) =
        st.chain.beacon_entries.get(&tsa_key).cloned()
    {
        if let Err(e) = st.try_persist_snapshot() {
            send_acme_problem(
                stream,
                &mut st,
                503,
                "urn:ietf:params:acme:error:serverInternal",
                &format!("TSA_PERSISTENCE_FAILED: {e}"),
            );
            return;
        }
        let idx = match st.get_or_build_v8_proof_index() {
            Ok(v) => v,
            Err((c, e)) => {
                send_acme_problem(
                    stream,
                    &mut st,
                    c,
                    "urn:ietf:params:acme:error:serverInternal",
                    &e,
                );
                return;
            }
        };
        let nonce = st.issue_nonce();
        drop(st);
        let mut token = match state_proof_json_from_index(&idx, &tsa_key) {
            Ok(v) => v,
            Err((c, e)) => {
                let mut st = shared_state.lock().unwrap();
                send_acme_problem(
                    stream,
                    &mut st,
                    c,
                    "urn:ietf:params:acme:error:serverInternal",
                    &e,
                );
                return;
            }
        };
        token["status"] = json!("anchored");
        token["idempotentRetry"] = json!(true);
        token["alreadyAnchored"] = json!(true);
        token["digestHex"] = json!(hex::encode(*timestamp_anchor.digest));
        token["submitter"] = json!(timestamp_anchor.submitter.to_string());
        token["anchoredHeight"] = json!(timestamp_anchor.anchored_height);
        token["anchoredTimestampUnixMs"] = json!(timestamp_anchor.timestamp_unix_ms);
        token["fastBeaconHex"] = json!(hex::encode(*timestamp_anchor.fast_beacon));
        token["latestStrongBeaconHex"] = json!(hex::encode(*timestamp_anchor.latest_strong_beacon));
        let body = serde_json::to_vec_pretty(&token).unwrap();
        write_http_response(
            stream,
            200,
            "OK",
            "application/json",
            &[("Replay-Nonce", nonce)],
            &body,
        );
        return;
    }
    let target_height = match st.chain.next_block_height() {
        Ok(h) => h,
        Err(e) => {
            let (code, kind) = gateway_op_problem(&e);
            send_acme_problem(stream, &mut st, code, kind, &e);
            return;
        }
    };
    let sponsor = st.resolve_sponsor(&acct);
    // `B09` / `R2-TB-06`: `execute_fee_block` stamps the exact sealed block's `(height, timestamp_unix_ms, fast_beacon)`.
    if let Err(e) = st.chain.settle_gateway_operation(
        GATEWAY_PROPOSER_ACCOUNT,
        GatewayOperation {
            payer_account: acct.account_id,
            sponsor,
            gas_cost: GAS_COST_LIGHT_STATE,
            note: format!("tsa-anchor:{}", &hex::encode(digest)[..16]),
            ops: vec![SystemOp::AnchorTimestampDigest {
                digest: ByteArray::new(digest),
                height: target_height,
                timestamp_unix_ms: 0,
                owner: acct.account_id,
            }],
            at_height: Some(target_height),
        },
    ) {
        let (code, kind) = gateway_op_problem(&e);
        send_acme_problem(stream, &mut st, code, kind, &e);
        return;
    }
    let ch = st.chain.height;
    let cr = st.chain.v8_state_root();
    st.certify_smt_root(ch, cr);
    st.sync_block_header_snapshot();
    if let Err(e) = st.try_persist_snapshot() {
        send_acme_problem(
            stream,
            &mut st,
            503,
            "urn:ietf:params:acme:error:serverInternal",
            &format!("TSA_PERSISTENCE_FAILED: {e}"),
        );
        return;
    }
    let Some(crate::state_delta::BeaconNamespaceEntry::TimestampAnchor { timestamp_anchor }) =
        st.chain.beacon_entries.get(&tsa_key).cloned()
    else {
        send_acme_problem(
            stream,
            &mut st,
            500,
            "urn:ietf:params:acme:error:serverInternal",
            "TSA_ANCHOR_MISSING_AFTER_SETTLEMENT",
        );
        return;
    };
    let idx = match st.get_or_build_v8_proof_index() {
        Ok(v) => v,
        Err((c, e)) => {
            send_acme_problem(
                stream,
                &mut st,
                c,
                "urn:ietf:params:acme:error:serverInternal",
                &e,
            );
            return;
        }
    };
    let nonce = st.issue_nonce();
    drop(st);
    let mut token = match state_proof_json_from_index(&idx, &tsa_key) {
        Ok(v) => v,
        Err((c, e)) => {
            let mut st = shared_state.lock().unwrap();
            send_acme_problem(
                stream,
                &mut st,
                c,
                "urn:ietf:params:acme:error:serverInternal",
                &e,
            );
            return;
        }
    };
    token["status"] = json!("anchored");
    token["digestHex"] = json!(hex::encode(*timestamp_anchor.digest));
    token["submitter"] = json!(timestamp_anchor.submitter.to_string());
    token["anchoredHeight"] = json!(timestamp_anchor.anchored_height);
    token["anchoredTimestampUnixMs"] = json!(timestamp_anchor.timestamp_unix_ms);
    token["fastBeaconHex"] = json!(hex::encode(*timestamp_anchor.fast_beacon));
    token["latestStrongBeaconHex"] = json!(hex::encode(*timestamp_anchor.latest_strong_beacon));
    let body = serde_json::to_vec_pretty(&token).unwrap();
    write_http_response(
        stream,
        200,
        "OK",
        "application/json",
        &[("Replay-Nonce", nonce)],
        &body,
    );
}
