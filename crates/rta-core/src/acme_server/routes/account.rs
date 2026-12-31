use super::*;

pub(in crate::acme_server) fn new_nonce(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let nonce = shared_state.lock().unwrap().issue_nonce();
    let (code, msg) = if req.method == "HEAD" {
        (200, "OK")
    } else {
        (204, "No Content")
    };
    write_http_response(
        stream,
        code,
        msg,
        "text/plain",
        &[("Replay-Nonce", nonce)],
        &[],
    );
}

pub(in crate::acme_server) fn new_account(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let mut st = shared_state.lock().unwrap();
    let (caller, payload) = match verify_acme_jws(&mut st, &req.path, &req.body, true) {
        Ok(v) => v,
        Err((c, t, d)) => {
            send_acme_problem(stream, &mut st, c, &t, &d);
            return;
        }
    };
    let VerifiedJwsCaller::NewOrJwk { jwk, decoded } = caller else {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:malformed",
            "new-account requires jwk",
        );
        return;
    };
    let req_json: Value = serde_json::from_slice(&payload).unwrap_or_else(|_| json!({}));
    let contacts: Vec<String> = req_json["contact"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let only_return_existing = req_json["onlyReturnExisting"].as_bool().unwrap_or(false);

    let explicit_nonce: Option<u128> = match req_json.get("accountNonce") {
        Some(Value::Null) | None => None,
        Some(Value::String(ns)) => match parse_u128_nonce_str(ns) {
            Ok(n) => Some(n),
            Err(e) => {
                send_acme_problem(
                    stream,
                    &mut st,
                    400,
                    "urn:ietf:params:acme:error:malformed",
                    &format!("invalid accountNonce: {}", e),
                );
                return;
            }
        },
        Some(_) => {
            send_acme_problem(
                stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:malformed",
                "accountNonce must be a canonical unsigned base-10 string",
            );
            return;
        }
    };
    let explicit_expected_id: Option<AccountId> = match req_json.get("accountId") {
        Some(Value::Null) | None => None,
        Some(Value::String(s)) => match AccountId::from_base64url(s) {
            Ok(id) => Some(id),
            Err(e) => {
                send_acme_problem(
                    stream,
                    &mut st,
                    400,
                    "urn:ietf:params:acme:error:malformed",
                    &format!("invalid accountId: {}", e),
                );
                return;
            }
        },
        Some(_) => {
            send_acme_problem(
                stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:malformed",
                "accountId must be a 22-char canonical base64url string",
            );
            return;
        }
    };

    let thumbprint = jwk.rfc7638_thumbprint();
    if explicit_nonce.is_none() {
        if let Some(existing) = st
            .accounts
            .values()
            .find(|a| a.thumbprint == thumbprint)
            .cloned()
        {
            if let Some(exp) = explicit_expected_id {
                if exp != existing.account_id {
                    send_acme_problem(
                        stream,
                        &mut st,
                        409,
                        "urn:ietf:params:acme:error:conflict",
                        "accountId does not match existing ACME account for this JWK",
                    );
                    return;
                }
            }
            let loc = format!("{}/acme/acct/{}", st.base_url, existing.account_id);
            let resp =
                serde_json::to_vec_pretty(&format_account_json(&st.base_url, &existing, &st.chain))
                    .unwrap();
            let nonce = st.issue_nonce();
            write_http_response(
                stream,
                200,
                "OK",
                "application/json",
                &[("Replay-Nonce", nonce), ("Location", loc)],
                &resp,
            );
            return;
        }
    }

    let derivation_nonce = explicit_nonce.unwrap_or(0);
    let acct_id = derive_account_id(decoded.cose_alg(), decoded.as_bytes(), derivation_nonce);
    if let Some(exp) = explicit_expected_id {
        if exp != acct_id {
            send_acme_problem(
                stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:malformed",
                &format!(
                    "ACCOUNT_ID_DERIVATION_MISMATCH: expected {}, derived {}",
                    exp, acct_id
                ),
            );
            return;
        }
    }
    if let Err(e) = acct_id.ensure_registrable() {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:malformed",
            &e.to_string(),
        );
        return;
    }

    if let Some(existing) = st.accounts.get(&acct_id).cloned() {
        if existing.thumbprint != thumbprint {
            send_acme_problem(
                stream,
                &mut st,
                409,
                "urn:ietf:params:acme:error:conflict",
                "ACCOUNT_ID_ALREADY_EXISTS: ACME account exists with a different JWK",
            );
            return;
        }
        let loc = format!("{}/acme/acct/{}", st.base_url, existing.account_id);
        let resp =
            serde_json::to_vec_pretty(&format_account_json(&st.base_url, &existing, &st.chain))
                .unwrap();
        let nonce = st.issue_nonce();
        write_http_response(
            stream,
            200,
            "OK",
            "application/json",
            &[("Replay-Nonce", nonce), ("Location", loc)],
            &resp,
        );
        return;
    }
    if only_return_existing {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:accountDoesNotExist",
            "account does not exist",
        );
        return;
    }
    if st.accounts.values().any(|a| a.thumbprint == thumbprint) {
        send_acme_problem(
            stream,
            &mut st,
            409,
            "urn:ietf:params:acme:error:conflict",
            "JWK is already bound to another ACME account",
        );
        return;
    }

    // Optional RFC 8555 §7.3.4 External Account Binding (HS256 Sponsor binding!)
    let sponsor_id = if let Some(eab_val) = req_json.get("externalAccountBinding") {
        let expected_url = format!("{}/acme/new-account", st.base_url);
        match verify_eab_hs256(eab_val, &expected_url, &jwk, &st.config.sponsor_eab_keys) {
            Ok(kid) => Some(kid),
            Err(e) => {
                send_acme_problem(
                    stream,
                    &mut st,
                    403,
                    "urn:ietf:params:acme:error:unauthorized",
                    &e,
                );
                return;
            }
        }
    } else {
        None
    };

    // A pre-funded counterfactual account has no credential yet: open it like a new one.
    let active_cred_id = if let Some(chain_acct) = st
        .chain
        .accounts
        .get(&acct_id)
        .filter(|a| !a.is_unactivated_counterfactual())
    {
        if let Some(matched) = chain_acct.credentials.values().find(|c| {
            c.webauthn_rp_id_sha256.is_none()
                && c.alg == decoded.cose_alg()
                && c.public_key_bytes.as_ref() == decoded.as_bytes()
        }) {
            if chain_acct.pq_lock && matched.alg == CosePasskeyAlg::Es256Classical {
                send_acme_problem(
                    stream,
                    &mut st,
                    403,
                    "urn:ietf:params:acme:error:unauthorized",
                    "QUANTUM_RATCHET_REJECTED: pq_lock active on chain; classical ES256 barred",
                );
                return;
            }
            matched.cred_id.clone()
        } else {
            send_acme_problem(
                stream,
                &mut st,
                409,
                "urn:ietf:params:acme:error:conflict",
                "chain account exists with a different credential set",
            );
            return;
        }
    } else {
        let auto_fund = sponsor_id.is_none() && st.config.auto_fund_devnet_acme;
        let welcome_gas = 1_000u64;
        let projected_rate = st.chain.projected_gas_rate();
        let do_welcome_burn =
            auto_fund && projected_rate.remaining_mint_capacity() >= welcome_gas;
        let gas_burn_seed = if do_welcome_burn {
            projected_rate.quote_burn_urta(welcome_gas).unwrap_or(0)
        } else {
            0
        };
        let init_liquid = if auto_fund {
            (50 * MICRO_RTA).saturating_add(gas_burn_seed)
        } else {
            0
        };
        let cid = "acme-1".to_string();
        let mut ops = vec![SystemOp::RegisterAccount {
            account: acct_id,
            add_bond_urta: 0,
            add_liquid_urta: init_liquid,
            credential: PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: cid.clone(),
                alg: decoded.cose_alg(),
                public_key_bytes: ByteBuf::from(decoded.as_bytes().to_vec()),
            },
            derivation_nonce,
            pq_lock: false,
        }];
        // Devnet welcome grant: 1,000 prepaid Gas via a real 100%-burn BME conversion (only
        // seeded and burned when the current Gas window has mint capacity left).
        if do_welcome_burn {
            ops.push(SystemOp::MintGasByBurn {
                payer: acct_id,
                recipient: acct_id,
                gas_amount: welcome_gas,
                max_burn_urta: gas_burn_seed,
            });
        }
        // Seal immediately only when the wall clock has already advanced past `chain.height`;
        // during same-slot bursts, journal atomically without consuming run-ahead slots so
        // unfunded 0-Gas `new-account` traffic cannot lock the chain in `BLOCK_RATE_LIMITED`.
        let apply_res = if st.chain.can_seal_without_run_ahead() {
            st.chain
                .settle_gateway_operation(
                    GATEWAY_PROPOSER_ACCOUNT,
                    GatewayOperation {
                        payer_account: acct_id,
                        note: "acme-new-account".into(),
                        ops,
                        ..Default::default()
                    },
                )
                .map(|_| true)
        } else if st.chain.pending_system_ops.len().saturating_add(ops.len())
            > MAX_PENDING_FREE_SYSTEM_OPS
        {
            Err(format!(
                "SYSTEM_OP_BACKLOG: too many unsealed free account operations (cap {}); retry shortly",
                MAX_PENDING_FREE_SYSTEM_OPS
            ))
        } else {
            st.chain.apply_system_ops_atomic(ops).map(|()| false)
        };
        match apply_res {
            Ok(sealed) => {
                if sealed {
                    st.sync_block_header_snapshot();
                }
            }
            Err(e) => {
                let (code, kind) =
                    if e.contains("BLOCK_RATE_LIMITED") || e.contains("SYSTEM_OP_BACKLOG") {
                        gateway_op_problem(&e)
                    } else {
                        (400, "urn:ietf:params:acme:error:malformed")
                    };
                send_acme_problem(stream, &mut st, code, kind, &e);
                return;
            }
        }
        cid
    };

    let acct = AcmeAccountMeta {
        account_id: acct_id,
        active_cred_id,
        thumbprint,
        contacts,
        status: AcmeAccountStatus::Valid,
        sponsor_id,
    };
    let resp =
        serde_json::to_vec_pretty(&format_account_json(&st.base_url, &acct, &st.chain)).unwrap();
    st.accounts.insert(acct_id, acct);
    st.mark_wal_account(acct_id);
    st.persist_snapshot();
    let loc = format!("{}/acme/acct/{}", st.base_url, acct_id);
    let nonce = st.issue_nonce();
    write_http_response(
        stream,
        201,
        "Created",
        "application/json",
        &[("Replay-Nonce", nonce), ("Location", loc)],
        &resp,
    );
}

pub(in crate::acme_server) fn key_change(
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
    let Ok(inner) = serde_json::from_slice::<JwsFlattened>(&payload) else {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:malformed",
            "key-change requires nested inner JWS",
        );
        return;
    };
    let Ok(ip_bytes) = URL_SAFE_NO_PAD.decode(&inner.protected) else {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:malformed",
            "bad inner protected b64url",
        );
        return;
    };
    let Ok(ihdr) = serde_json::from_slice::<JwsProtectedHeader>(&ip_bytes) else {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:malformed",
            "bad inner protected JSON",
        );
        return;
    };
    let expected_url = format!("{}/acme/key-change", st.base_url);
    if ihdr.url != expected_url {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:malformed",
            "inner key-change url mismatch",
        );
        return;
    }
    let Some(new_jwk) = ihdr.jwk else {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:malformed",
            "inner JWS must include new jwk",
        );
        return;
    };
    let (new_decoded, new_verifier) = match new_jwk.decode_key_uncached() {
        Ok(pair) => pair,
        Err(e) => {
            send_acme_problem(
                stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:badPublicKey",
                &e,
            );
            return;
        }
    };
    if new_decoded.jws_alg_name() != ihdr.alg {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:badSignatureAlgorithm",
            "inner alg/jwk mismatch",
        );
        return;
    }
    let Ok(isig) = URL_SAFE_NO_PAD.decode(&inner.signature) else {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:malformed",
            "bad inner signature b64url",
        );
        return;
    };
    let inner_input = format!("{}.{}", inner.protected, inner.payload);
    if let Err(e) = new_verifier.verify(inner_input.as_bytes(), &isig) {
        send_acme_problem(
            stream,
            &mut st,
            403,
            "urn:ietf:params:acme:error:unauthorized",
            &e,
        );
        return;
    }
    let Ok(ipay_bytes) = URL_SAFE_NO_PAD.decode(&inner.payload) else {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:malformed",
            "bad inner payload b64url",
        );
        return;
    };
    let ipay: Value = serde_json::from_slice(&ipay_bytes).unwrap_or_else(|_| json!({}));
    let expected_kid = format!("{}/acme/acct/{}", st.base_url, acct.account_id);
    if ipay["account"].as_str() != Some(expected_kid.as_str()) {
        send_acme_problem(
            stream,
            &mut st,
            403,
            "urn:ietf:params:acme:error:unauthorized",
            "inner account kid mismatch",
        );
        return;
    }
    let Ok(old_key_jwk) = serde_json::from_value::<AcmeJwk>(ipay["oldKey"].clone()) else {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:malformed",
            "inner payload missing valid oldKey JWK",
        );
        return;
    };
    if old_key_jwk.rfc7638_thumbprint() != acct.thumbprint {
        send_acme_problem(
            stream,
            &mut st,
            403,
            "urn:ietf:params:acme:error:unauthorized",
            "oldKey does not match current account key",
        );
        return;
    }
    let req_pq_lock = ipay["pqLock"].as_bool().unwrap_or(false);
    let revoke_old_chain_key = ipay["revokeOldChainKey"].as_bool().unwrap_or(false);
    let chain_pq_lock = st
        .chain
        .accounts
        .get(&acct.account_id)
        .map(|a| a.pq_lock)
        .unwrap_or(false);
    if (chain_pq_lock || req_pq_lock)
        && new_decoded.cose_alg() != CosePasskeyAlg::MlDsa65PostQuantum
    {
        send_acme_problem(
            stream,
            &mut st,
            403,
            "urn:ietf:params:acme:error:unauthorized",
            "QUANTUM_RATCHET_REJECTED: pqLock requires ML-DSA-65 new account key",
        );
        return;
    }
    let new_tp = new_jwk.rfc7638_thumbprint();
    if st
        .accounts
        .values()
        .any(|a| a.account_id != acct.account_id && a.thumbprint == new_tp)
    {
        send_acme_problem(
            stream,
            &mut st,
            409,
            "urn:ietf:params:acme:error:conflict",
            "new key is already bound to another ACME account",
        );
        return;
    }

    let old_cred_id = acct.active_cred_id.clone();
    let new_alg = new_decoded.cose_alg();
    let new_key = new_decoded.as_bytes().to_vec();
    // Recorded as a `RotateCredential` system operation; only seals its own block when the
    // wall clock has advanced past `chain.height` (otherwise batched into the next block so
    // 0-Gas key changes cannot exhaust `MAX_RUN_AHEAD_SLOTS`).
    let rot_op = SystemOp::RotateCredential {
        account: acct.account_id,
        alg: new_alg,
        public_key_bytes: ByteBuf::from(new_key.clone()),
        enable_pq_lock: req_pq_lock,
        revoke_cred_id: revoke_old_chain_key.then(|| old_cred_id.clone()),
    };
    let rot_res = if st.chain.can_seal_without_run_ahead() {
        st.chain
            .settle_gateway_operation(
                GATEWAY_PROPOSER_ACCOUNT,
                GatewayOperation {
                    payer_account: acct.account_id,
                    note: "acme-key-change".into(),
                    ops: vec![rot_op],
                    ..Default::default()
                },
            )
            .map(|_| true)
    } else if st.chain.pending_system_ops.len() >= MAX_PENDING_FREE_SYSTEM_OPS {
        Err(format!(
            "SYSTEM_OP_BACKLOG: too many unsealed free account operations (cap {}); retry shortly",
            MAX_PENDING_FREE_SYSTEM_OPS
        ))
    } else {
        st.chain
            .apply_system_ops_atomic(vec![rot_op])
            .map(|()| false)
    };
    match rot_res {
        Ok(sealed) => {
            if sealed {
                st.sync_block_header_snapshot();
            }
        }
        Err(e) => {
            let (code, kind) = gateway_op_problem(&e);
            send_acme_problem(stream, &mut st, code, kind, &e);
            return;
        }
    }
    let Some(new_cid) = st.chain.accounts.get(&acct.account_id).and_then(|a| {
        a.credentials
            .values()
            .find(|c| {
                c.webauthn_rp_id_sha256.is_none()
                    && c.alg == new_alg
                    && c.public_key_bytes.as_slice() == new_key.as_slice()
            })
            .map(|c| c.cred_id.clone())
    }) else {
        send_acme_problem(
            stream,
            &mut st,
            500,
            "urn:ietf:params:acme:error:serverInternal",
            "rotated credential missing",
        );
        return;
    };
    let updated = {
        let entry = st.accounts.get_mut(&acct.account_id).unwrap();
        entry.active_cred_id = new_cid;
        entry.thumbprint = new_tp;
        entry.clone()
    };
    st.mark_wal_account(acct.account_id);
    st.persist_snapshot();
    let resp =
        serde_json::to_vec_pretty(&format_account_json(&st.base_url, &updated, &st.chain)).unwrap();
    let nonce = st.issue_nonce();
    write_http_response(
        stream,
        200,
        "OK",
        "application/json",
        &[("Replay-Nonce", nonce)],
        &resp,
    );
}

pub(in crate::acme_server) fn update(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
    rest: &str,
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
    if let Some(raw_acct_id) = rest.strip_suffix("/orders") {
        let Ok(path_id) = AccountId::from_base64url(raw_acct_id) else {
            send_acme_problem(
                stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:malformed",
                "invalid AccountId in path",
            );
            return;
        };
        if acct.account_id != path_id {
            send_acme_problem(
                stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:unauthorized",
                "wrong account",
            );
            return;
        }
        let list: Vec<String> = st
            .orders
            .values()
            .filter(|o| o.account_id == path_id)
            .map(|o| format!("{}/acme/order/{}", st.base_url, o.order_id))
            .collect();
        let nonce = st.issue_nonce();
        let body = serde_json::to_vec_pretty(&json!({ "orders": list })).unwrap();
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
    let Ok(path_id) = AccountId::from_base64url(rest) else {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:malformed",
            "invalid AccountId in path",
        );
        return;
    };
    if acct.account_id != path_id {
        send_acme_problem(
            stream,
            &mut st,
            403,
            "urn:ietf:params:acme:error:unauthorized",
            "wrong account",
        );
        return;
    }
    if !payload.is_empty() {
        let pval: Value = serde_json::from_slice(&payload).unwrap_or_else(|_| json!({}));
        if let Some(arr) = pval["contact"].as_array() {
            let contacts: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect();
            st.accounts.get_mut(&acct.account_id).unwrap().contacts = contacts;
        }
        if pval["status"].as_str() == Some("deactivated") {
            st.accounts.get_mut(&acct.account_id).unwrap().status = AcmeAccountStatus::Deactivated;
        }
        st.mark_wal_account(acct.account_id);
        st.persist_snapshot();
    }
    let updated = st.accounts[&acct.account_id].clone();
    let resp =
        serde_json::to_vec_pretty(&format_account_json(&st.base_url, &updated, &st.chain)).unwrap();
    let nonce = st.issue_nonce();
    write_http_response(
        stream,
        200,
        "OK",
        "application/json",
        &[("Replay-Nonce", nonce)],
        &resp,
    );
}
