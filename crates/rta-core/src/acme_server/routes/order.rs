use super::*;

pub(in crate::acme_server) fn create(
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
    let body_val: Value = serde_json::from_slice(&payload).unwrap_or_else(|_| json!({}));
    let profile_name = body_val["profile"]
        .as_str()
        .unwrap_or("tls-server")
        .to_string();
    if body_val.get("orgClaim").is_some()
        || crate::records::organization_profile(&profile_name).is_ok()
    {
        send_acme_problem(
            stream,
            &mut st,
            409,
            "urn:qtn:error:simplexOrderRequired",
            "Organization profiles require a signed Q3 Simplex order",
        );
        return;
    }
    let (_, _, _, allow_uri_sans, _) = match profile_spec(&profile_name) {
        Ok(s) => s,
        Err(e) => {
            send_acme_problem(
                stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:invalidProfile",
                &e,
            );
            return;
        }
    };

    let mut domains = Vec::new();
    let mut uri_sans = Vec::new();
    if let Some(arr) = body_val["identifiers"].as_array() {
        for ident in arr {
            match (ident["type"].as_str(), ident["value"].as_str()) {
                (Some("dns"), Some(v)) => domains.push(v.to_lowercase()),
                (Some("uri"), Some(v)) => {
                    if !allow_uri_sans {
                        send_acme_problem(
                            stream,
                            &mut st,
                            400,
                            "urn:ietf:params:acme:error:rejectedIdentifier",
                            "URI SAN identifiers are only permitted on Track B profiles ('tls-client' / 'mtls')",
                        );
                        return;
                    }
                    if !is_safe_uri_san(v) {
                        send_acme_problem(
                            stream,
                            &mut st,
                            400,
                            "urn:ietf:params:acme:error:rejectedIdentifier",
                            "invalid URI SAN identifier",
                        );
                        return;
                    }
                    uri_sans.push(v.to_string());
                }
                _ => {
                    send_acme_problem(
                        stream,
                        &mut st,
                        400,
                        "urn:ietf:params:acme:error:unsupportedIdentifier",
                        "supported identifier types: 'dns' (and 'uri' on Track B mtls/tls-client)",
                    );
                    return;
                }
            }
        }
    }

    for u in &uri_sans {
        if let Err(e) =
            authorize_identity_claim(&st.chain.identity_registry, u, acct.account_id, |host| {
                order_validates_host(&domains, host)
            })
        {
            send_acme_problem(
                stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:rejectedIdentifier",
                &e,
            );
            return;
        }
    }
    let has_pure_uri_ident = allow_uri_sans && !uri_sans.is_empty();
    if (domains.is_empty() && !has_pure_uri_ident)
        || domains.len() > 100
        || uri_sans.len() > 16
        || !domains.iter().all(|d| is_safe_acme_dns_identifier(d))
    {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:rejectedIdentifier",
            "1..=100 valid RFC 1035 dns identifiers (or Track B authorized URI identifiers) required (wildcards require dns-01)",
        );
        return;
    }
    if domains.iter().any(|d| d.starts_with("*.")) && st.config.dns_resolver.is_none() {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:rejectedIdentifier",
            "wildcard identifiers require dns-01 (start node with --dns-resolver <ip:port>)",
        );
        return;
    }

    let order_id = st.random_id("ord");
    let mut authz_ids = Vec::with_capacity(domains.len());
    for dom in &domains {
        let is_wildcard = dom.starts_with("*.");
        let authz_id = st.random_id("authz");
        let mut tok_bytes = [0u8; 24];
        st.rng.fill(&mut tok_bytes);
        let token = URL_SAFE_NO_PAD.encode(tok_bytes);

        let http_chall_id = if is_wildcard {
            None
        } else {
            let cid = st.random_id("chall");
            st.chall_to_authz
                .insert(cid.clone(), (authz_id.clone(), "http-01".into()));
            st.mark_wal_chall(&cid);
            Some(cid)
        };
        let dns_chall_id = st.random_id("dchall");
        st.chall_to_authz
            .insert(dns_chall_id.clone(), (authz_id.clone(), "dns-01".into()));
        st.mark_wal_chall(&dns_chall_id);

        st.authzs.insert(
            authz_id.clone(),
            AcmeAuthz {
                authz_id: authz_id.clone(),
                order_id: order_id.clone(),
                account_id: acct.account_id.clone(),
                domain: dom.clone(),
                wildcard: is_wildcard,
                status: "pending".into(),
                http_chall_id,
                dns_chall_id,
                token,
                caa_checked_unix: 0,
                http_chall_status: "pending".into(),
                dns_chall_status: "pending".into(),
                attestations: Vec::new(),
            },
        );
        st.mark_wal_authz(&authz_id);
        authz_ids.push(authz_id);
    }

    let initial_status = if authz_ids.is_empty() {
        "ready".into()
    } else {
        "pending".into()
    };
    let order = AcmeOrder {
        order_id: order_id.clone(),
        account_id: acct.account_id,
        domains,
        uri_sans,
        profile_name,
        status: initial_status,
        expires_rfc3339: format_rfc3339_from_unix(unix_now_secs().saturating_add(7 * 86_400)),
        authz_ids,
        cert_id: None,
        cert_serial_hex: None,
        ari_cert_id: None,
    };
    let resp_val = format_order_json(&st.base_url, &order);
    let loc = format!("{}/acme/order/{}", st.base_url, order_id);
    st.orders.insert(order_id.clone(), order);
    st.mark_wal_order(&order_id);
    st.persist_snapshot();
    let nonce = st.issue_nonce();
    write_http_response(
        stream,
        201,
        "Created",
        "application/json",
        &[("Replay-Nonce", nonce), ("Location", loc)],
        &serde_json::to_vec_pretty(&resp_val).unwrap(),
    );
}

pub(in crate::acme_server) fn authorization(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
    authz_id: &str,
) {
    let mut st = shared_state.lock().unwrap();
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
    let Some(authz) = st.authzs.get(authz_id).cloned() else {
        send_acme_problem(
            stream,
            &mut st,
            404,
            "urn:ietf:params:acme:error:malformed",
            "authz not found",
        );
        return;
    };
    if authz.account_id != acct.account_id {
        send_acme_problem(
            stream,
            &mut st,
            403,
            "urn:ietf:params:acme:error:unauthorized",
            "wrong account",
        );
        return;
    }
    let mut challenges = Vec::new();
    if let Some(ref hcid) = authz.http_chall_id {
        challenges.push(json!({
            "type": "http-01",
            "url": format!("{}/acme/chall/{}", st.base_url, hcid),
            "status": authz.http_chall_status,
            "token": authz.token,
        }));
    }
    if st.config.dns_resolver.is_some() || authz.wildcard {
        challenges.push(json!({
            "type": "dns-01",
            "url": format!("{}/acme/chall/{}", st.base_url, authz.dns_chall_id),
            "status": authz.dns_chall_status,
            "token": authz.token,
        }));
    }
    let ident_val = authz.domain.strip_prefix("*.").unwrap_or(&authz.domain);
    let mut resp = json!({
        "status": authz.status,
        "identifier": { "type": "dns", "value": ident_val },
        "challenges": challenges,
        "qtnDacmeValidations": authz.attestations.len(),
    });
    if authz.wildcard {
        resp["wildcard"] = json!(true);
    }
    let nonce = st.issue_nonce();
    write_http_response(
        stream,
        200,
        "OK",
        "application/json",
        &[("Replay-Nonce", nonce)],
        &serde_json::to_vec_pretty(&resp).unwrap(),
    );
}

pub(in crate::acme_server) fn challenge(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
    chall_id: &str,
) {
    enum ChallengeTask {
        Http01 {
            order_id: String,
            authz_id: String,
            domain: String,
            token: String,
            expected_ka: String,
            target_addr: String,
            allow_loopback: bool,
            attestor_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
        },
        Dns01 {
            order_id: String,
            authz_id: String,
            domain: String,
            token: String,
            resolver_addr: String,
            expected_txt: String,
            attestor_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
        },
    }

    let task = {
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
        let Some((aid, ctype)) = st.chall_to_authz.get(chall_id).cloned() else {
            send_acme_problem(
                stream,
                &mut st,
                404,
                "urn:ietf:params:acme:error:malformed",
                "challenge not found",
            );
            return;
        };
        let authz = st.authzs[&aid].clone();
        if authz.account_id != acct.account_id {
            send_acme_problem(
                stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:unauthorized",
                "wrong account",
            );
            return;
        }
        let now_rfc = format_rfc3339_from_unix(unix_now_secs());
        let Some(parent_order) = st.orders.get(&authz.order_id) else {
            send_acme_problem(
                stream,
                &mut st,
                404,
                "urn:ietf:params:acme:error:malformed",
                "parent order not found",
            );
            return;
        };
        if parent_order.status != "pending" || parent_order.expires_rfc3339 <= now_rfc {
            send_acme_problem(
                stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:orderNotReady",
                "order is not pending or has expired",
            );
            return;
        }
        // Validation runs outside the lock: reject starting if EITHER challenge (`http-01` or
        // `dns-01`) on this authorization is already `processing`, preventing sibling races.
        if authz.status != "pending"
            || authz.http_chall_status == "processing"
            || authz.dns_chall_status == "processing"
        {
            let detail = format!(
                "authorization is '{}' (http-01='{}', dns-01='{}'; only one pending challenge may validate at a time)",
                authz.status, authz.http_chall_status, authz.dns_chall_status
            );
            send_acme_problem(
                stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:malformed",
                &detail,
            );
            return;
        }
        let expected_account = acct.account_id;
        let expected_thumbprint = acct.thumbprint.clone();
        let ka = format!("{}.{}", authz.token, acct.thumbprint);
        let selected_ids = st
            .chain
            .dacme_subset_at(st.chain.height, &authz.domain)
            .expect("current finalized dACME sampling anchor");
        let attestor_pks: BTreeMap<NodeId, [u8; PK_BYTES]> = selected_ids
            .into_iter()
            .filter_map(|id| st.chain.dacme_attestor_pks.get(&id).map(|pk| (id, *pk)))
            .collect();
        let task = if ctype == "dns-01" {
            let Some(resolver_addr) = st.config.dns_resolver.clone() else {
                send_acme_problem(
                    stream,
                    &mut st,
                    400,
                    "urn:ietf:params:acme:error:unsupportedContact",
                    "dns-01 disabled (configure --dns-resolver <ip:port>)",
                );
                return;
            };
            let expected_txt = URL_SAFE_NO_PAD.encode(Sha256::digest(ka.as_bytes()));
            ChallengeTask::Dns01 {
                order_id: authz.order_id,
                authz_id: aid.clone(),
                domain: authz.domain,
                token: authz.token,
                resolver_addr,
                expected_txt,
                attestor_pks,
            }
        } else {
            let p_json: Value = serde_json::from_slice(&payload).unwrap_or_else(|_| json!({}));
            let (target_addr, allow_loopback) = if st.config.allow_loopback_http01 {
                let port = match p_json["http01Port"].as_u64() {
                    Some(p) if p == st.config.default_http01_port as u64 => {
                        st.config.default_http01_port
                    }
                    Some(_) => {
                        send_acme_problem(
                            stream,
                            &mut st,
                            403,
                            "urn:ietf:params:acme:error:unauthorized",
                            "SSRF defense: arbitrary http01Port overrides are rejected",
                        );
                        return;
                    }
                    None => st.config.default_http01_port,
                };
                (format!("127.0.0.1:{}", port), true)
            } else {
                if p_json.get("http01Port").is_some() {
                    send_acme_problem(
                        stream,
                        &mut st,
                        403,
                        "urn:ietf:params:acme:error:unauthorized",
                        "SSRF defense: http01Port override forbidden in public DNS mode",
                    );
                    return;
                }
                ("AUTO_DNS".to_string(), false)
            };
            ChallengeTask::Http01 {
                order_id: authz.order_id,
                authz_id: aid.clone(),
                domain: authz.domain,
                token: authz.token,
                expected_ka: ka,
                target_addr,
                allow_loopback,
                attestor_pks,
            }
        };
        if let Some(az) = st.authzs.get_mut(&aid) {
            if ctype == "dns-01" {
                az.dns_chall_status = "processing".into();
            } else {
                az.http_chall_status = "processing".into();
            }
        }
        st.mark_wal_authz(&aid);
        (
            task,
            st.caa_resolver(),
            expected_account,
            expected_thumbprint,
        )
    };
    let (task, caa_resolver, expected_account, expected_thumbprint) = task;
    // RFC 8659 CAA (network-bound, outside the lock): checked before any validator works.
    let caa_check = |domain: &str| -> Result<(), String> {
        match &caa_resolver {
            Some(r) => check_caa_issuance(r, domain, CAA_ISSUER_DOMAIN),
            None => Ok(()),
        }
    };

    let (order_id, authz_id, domain, token, ctype_str, attestor_pks, attestations) = match task {
        ChallengeTask::Http01 {
            order_id,
            authz_id,
            domain,
            token,
            expected_ka,
            target_addr,
            allow_loopback,
            attestor_pks,
        } => {
            // Network-bound (attestors fetch an attacker-controlled URL): run it WITHOUT
            // holding the gateway lock so one slow target can not stall every request.
            let cluster = Arc::clone(&shared_state.lock().unwrap().chain.p2p_cluster);
            let atts = caa_check(&domain).map(|_| {
                cluster.broadcast_verify_http01_for(
                    &attestor_pks,
                    &order_id,
                    &domain,
                    &target_addr,
                    &token,
                    &expected_ka,
                    allow_loopback,
                )
            });
            (
                order_id,
                authz_id,
                domain,
                token,
                "http-01",
                attestor_pks,
                atts,
            )
        }
        ChallengeTask::Dns01 {
            order_id,
            authz_id,
            domain,
            token,
            resolver_addr,
            expected_txt,
            attestor_pks,
        } => {
            let cluster = Arc::clone(&shared_state.lock().unwrap().chain.p2p_cluster);
            let atts = caa_check(&domain).map(|_| {
                cluster.broadcast_verify_dns01_for(
                    &attestor_pks,
                    &order_id,
                    &domain,
                    &resolver_addr,
                    &expected_txt,
                )
            });
            (
                order_id,
                authz_id,
                domain,
                token,
                "dns-01",
                attestor_pks,
                atts,
            )
        }
    };

    let mut st = shared_state.lock().unwrap();
    // Re-verify state after re-acquiring the lock so concurrent challenge completions, order
    // transitions/expiration, or mid-flight `keyChange` cannot resurrect `invalid` orders or
    // reset `valid` orders back to `ready`.
    let now_rfc = format_rfc3339_from_unix(unix_now_secs());
    let state_still_valid = st.authzs.get(&authz_id).is_some_and(|az| {
        let cs = if ctype_str == "dns-01" {
            &az.dns_chall_status
        } else {
            &az.http_chall_status
        };
        az.status == "pending" && cs == "processing"
    }) && st
        .orders
        .get(&order_id)
        .is_some_and(|o| o.status == "pending" && o.expires_rfc3339 > now_rfc)
        && st.accounts.get(&expected_account).is_some_and(|a| {
            a.status == AcmeAccountStatus::Valid && a.thumbprint == expected_thumbprint
        });
    if !state_still_valid {
        if let Some(az) = st.authzs.get_mut(&authz_id) {
            let cs = if ctype_str == "dns-01" {
                &mut az.dns_chall_status
            } else {
                &mut az.http_chall_status
            };
            if cs == "processing" {
                *cs = "invalid".into();
            }
        }
        st.mark_wal_authz(&authz_id);
        send_acme_problem(
            stream,
            &mut st,
            409,
            "urn:ietf:params:acme:error:orderNotReady",
            "authorization, order, or account key changed while validation was in flight",
        );
        return;
    }
    let (raw_attestations, caa_error) = match attestations {
        Ok(a) => (a, None),
        Err(e) => (Vec::new(), Some(e)),
    };
    // Re-check against the CURRENT `dacme_attestor_pks` & `dacme_quorum()` after re-acquiring
    // the lock so an empty set always fails closed and removed/rotated attestors never count.
    let threshold = st.chain.dacme_quorum();
    let mut seen_attestors = BTreeSet::new();
    let attestations: Vec<SignedNodeAcmeAttestation> = raw_attestations
        .into_iter()
        .filter(|a| {
            st.chain
                .dacme_attestor_pks
                .get(&a.node_id)
                .is_some_and(|cur_pk| attestor_pks.get(&a.node_id) == Some(cur_pk))
                && seen_attestors.insert(a.node_id)
        })
        .collect();
    if caa_error.is_some() || attestations.len() < threshold {
        if let Some(az) = st.authzs.get_mut(&authz_id) {
            az.status = "invalid".into();
            if ctype_str == "dns-01" {
                az.dns_chall_status = "invalid".into();
            } else {
                az.http_chall_status = "invalid".into();
            }
        }
        if let Some(ord) = st.orders.get_mut(&order_id) {
            ord.status = "invalid".into();
        }
        st.mark_wal_authz(&authz_id);
        st.mark_wal_order(&order_id);
        st.persist_snapshot();
        if let Some(e) = caa_error {
            send_acme_problem(stream, &mut st, 403, "urn:ietf:params:acme:error:caa", &e);
            return;
        }
        send_acme_problem(
            stream,
            &mut st,
            403,
            "urn:ietf:params:acme:error:unauthorized",
            &format!(
                "dACME {} consensus failed for '{}': only {}/{} attestors verified",
                ctype_str,
                domain,
                attestations.len(),
                threshold
            ),
        );
        return;
    }

    let verified_count = attestations.len();
    if let Some(az) = st.authzs.get_mut(&authz_id) {
        az.status = "valid".into();
        if ctype_str == "dns-01" {
            az.dns_chall_status = "valid".into();
        } else {
            az.http_chall_status = "valid".into();
        }
        az.attestations = attestations;
        if caa_resolver.is_some() {
            az.caa_checked_unix = unix_now_secs();
        }
    }
    let all_valid = st
        .orders
        .get(&order_id)
        .map(|o| {
            o.authz_ids
                .iter()
                .all(|id| st.authzs.get(id).is_some_and(|a| a.status == "valid"))
        })
        .unwrap_or(false);
    if all_valid {
        if let Some(ord) = st.orders.get_mut(&order_id) {
            ord.status = "ready".into();
        }
        st.mark_wal_order(&order_id);
    }
    st.mark_wal_authz(&authz_id);
    st.persist_snapshot();
    let nonce = st.issue_nonce();
    let resp = serde_json::to_vec_pretty(&json!({
        "type": ctype_str,
        "url": format!("{}/acme/chall/{}", st.base_url, chall_id),
        "status": "valid",
        "token": token,
        "qtnDacmeVerifiedNodes": verified_count,
    }))
    .unwrap();
    write_http_response(
        stream,
        200,
        "OK",
        "application/json",
        &[
            ("Replay-Nonce", nonce),
            (
                "Link",
                format!("<{}/acme/authz/{}>;rel=\"up\"", st.base_url, authz_id),
            ),
        ],
        &resp,
    );
}

pub(in crate::acme_server) fn lookup(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
    order_id: &str,
) {
    let mut st = shared_state.lock().unwrap();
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
    let Some(mut order) = st.orders.get(order_id).cloned() else {
        send_acme_problem(
            stream,
            &mut st,
            404,
            "urn:ietf:params:acme:error:malformed",
            "order not found",
        );
        return;
    };
    if order.account_id != acct.account_id {
        send_acme_problem(
            stream,
            &mut st,
            403,
            "urn:ietf:params:acme:error:unauthorized",
            "wrong account",
        );
        return;
    }
    if order.status == "processing" && st.pending_settled_mtc_orders.contains_key(order_id) {
        let now = unix_now_secs();
        let (guard, ready) =
            ensure_checkpoint(shared_state, st, CheckpointFor::Order(order_id), now);
        st = guard;
        if ready.is_ok() {
            let (guard, done) =
                complete_settled_mtc_order_parallel(shared_state, st, order_id, now);
            st = guard;
            if let Ok((completed, _)) = done {
                order = completed;
            }
        }
    }
    let resp = format_order_json(&st.base_url, &order);
    let nonce = st.issue_nonce();
    write_http_response(
        stream,
        200,
        "OK",
        "application/json",
        &[("Replay-Nonce", nonce)],
        &serde_json::to_vec_pretty(&resp).unwrap(),
    );
}
