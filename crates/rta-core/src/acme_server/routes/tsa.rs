use super::*;
use crate::light_client::{StandaloneTsaToken, TimestampTokenEnvelope};
use crate::wire_codec::ApiError;

pub(in crate::acme_server) fn lookup(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let raw_hex = req.path.strip_prefix("/pki/tsa/timestamp/").unwrap_or("");
    let Ok(digest) = hex::decode(raw_hex.trim())
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or(())
    else {
        write_wire_error(
            stream,
            fmt,
            400,
            "Bad Request",
            &[],
            &ApiError::new("digestHex must be 32 bytes (64 hex chars)"),
        );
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
            write_wire_error(
                stream,
                fmt,
                404,
                "Not Found",
                &[],
                &ApiError::new("TSA_DIGEST_NOT_FOUND: digest has not been timestamped on-chain"),
            );
            return;
        }
    };
    match idx_res {
        Ok(idx) => {
            let env = TimestampTokenEnvelope::Standalone(StandaloneTsaToken {
                digest: anchor.digest,
                submitter: anchor.submitter,
                anchored_height: anchor.anchored_height,
                anchored_timestamp_unix_ms: anchor.timestamp_unix_ms,
                fast_beacon: anchor.fast_beacon,
                latest_strong_beacon: anchor.latest_strong_beacon,
                idempotent_retry: false,
                already_anchored: false,
                state_proof: standalone_state_proof_from_index(&idx, &tsa_key),
            });
            write_wire_response(stream, fmt, 200, "OK", &[], &env);
        }
        Err((409, e)) => {
            write_wire_error(stream, fmt, 409, "Conflict", &[], &ApiError::new(e));
        }
        Err((c, e)) => {
            write_wire_error(
                stream,
                fmt,
                c,
                "Internal Server Error",
                &[],
                &ApiError::new(e),
            );
        }
    }
}

pub(in crate::acme_server) fn timestamp(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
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
        .or_else(|| p_json.get("digest"))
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
        let env = TimestampTokenEnvelope::Standalone(StandaloneTsaToken {
            digest: timestamp_anchor.digest,
            submitter: timestamp_anchor.submitter,
            anchored_height: timestamp_anchor.anchored_height,
            anchored_timestamp_unix_ms: timestamp_anchor.timestamp_unix_ms,
            fast_beacon: timestamp_anchor.fast_beacon,
            latest_strong_beacon: timestamp_anchor.latest_strong_beacon,
            idempotent_retry: true,
            already_anchored: true,
            state_proof: standalone_state_proof_from_index(&idx, &tsa_key),
        });
        write_wire_response(
            stream,
            fmt,
            200,
            "OK",
            &[("Replay-Nonce", nonce)],
            &env,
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
    let env = TimestampTokenEnvelope::Standalone(StandaloneTsaToken {
        digest: timestamp_anchor.digest,
        submitter: timestamp_anchor.submitter,
        anchored_height: timestamp_anchor.anchored_height,
        anchored_timestamp_unix_ms: timestamp_anchor.timestamp_unix_ms,
        fast_beacon: timestamp_anchor.fast_beacon,
        latest_strong_beacon: timestamp_anchor.latest_strong_beacon,
        idempotent_retry: false,
        already_anchored: false,
        state_proof: standalone_state_proof_from_index(&idx, &tsa_key),
    });
    write_wire_response(
        stream,
        fmt,
        200,
        "OK",
        &[("Replay-Nonce", nonce)],
        &env,
    );
}
