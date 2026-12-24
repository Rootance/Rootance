use super::*;

pub(in crate::acme_server) fn keys(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let result = (|| -> Result<Value, (u16, String)> {
        let requested = req.path.strip_prefix("/pki/vetkd/keys/");
        let (idx, legacy_key, mpk, dir_opt, master_rec_opt) = {
            let st = shared_state.lock().unwrap();
            let legacy_key = hex::encode(*st.chain.threshold_accounting.master.master_key_id);
            let dir_opt = st.chain.vetkd_directory.clone();
            if let Some(req_id) = requested {
                if req_id == legacy_key {
                    (
                        st.get_or_build_v8_proof_index()?,
                        legacy_key,
                        Some(st.chain.vetkd_mpk.clone()),
                        dir_opt,
                        None,
                    )
                } else {
                    let parsed = hex::decode(req_id)
                        .ok()
                        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                        .ok_or_else(|| (404, "UNKNOWN_MASTER".to_string()))?;
                    let rec = st
                        .chain
                        .vetkd_masters
                        .get(&parsed)
                        .cloned()
                        .ok_or_else(|| (404, "UNKNOWN_MASTER".to_string()))?;
                    (
                        st.get_or_build_v8_proof_index()?,
                        legacy_key,
                        Some(rec.mpk.clone()),
                        dir_opt,
                        Some(rec),
                    )
                }
            } else {
                (
                    st.get_or_build_v8_proof_index()?,
                    legacy_key,
                    None,
                    dir_opt,
                    None,
                )
            }
        };
        let mut body = if let Some(ref rec) = master_rec_opt {
            state_proof_json_from_index(
                &idx,
                &crate::state_delta::vetkd_master_state_key(&rec.master_key_id),
            )?
        } else {
            state_proof_json_from_index(&idx, &crate::state_delta::global_state_key())?
        };
        body["legacyMasterKeyId"] = json!(legacy_key);
        body["directoryProof"] =
            state_proof_json_from_index(&idx, &crate::state_delta::vetkd_directory_state_key())?;
        if let Some(dir) = dir_opt {
            let entries: Vec<Value> = dir
                .entries
                .iter()
                .map(|e| {
                    json!({
                        "masterKeyId": hex::encode(*e.master_key_id),
                        "generation": e.generation,
                        "mpkDigestHex": hex::encode(*e.mpk_digest),
                        "activatedEpoch": e.activated_epoch,
                        "status": format!("{:?}", e.status),
                        "purpose": format!("{:?}", e.purpose),
                    })
                })
                .collect();
            body["directoryVersion"] = json!(dir.version);
            body["activeIdentityKeyId"] = json!(dir.active_identity_key.map(|k| hex::encode(*k)));
            body["masters"] = json!(entries);
        }
        if let Some(ref rec) = master_rec_opt {
            body["masterKeyId"] = json!(hex::encode(*rec.master_key_id));
            body["generation"] = json!(rec.generation);
            body["activatedEpoch"] = json!(rec.activated_epoch);
            body["status"] = json!(format!("{:?}", rec.status));
            body["purpose"] = json!(format!("{:?}", rec.purpose));
            if let Ok(b_proof) = state_proof_json_from_index(
                &idx,
                &crate::state_delta::vetkd_budget_state_key(&rec.master_key_id),
            ) {
                body["budgetProof"] = b_proof;
            }
        }
        if let Some(mpk) = mpk {
            body["mpkCborHex"] = json!(cached_mpk_cbor_hex(&mpk)?);
        }
        Ok(body)
    })();
    let (code, reason, body) = match result {
        Ok(v) => (200, "OK", v),
        Err((404, e)) => (404, "Not Found", json!({"error":e})),
        Err((409, e)) => (409, "Conflict", json!({"error":e})),
        Err((_, e)) => (500, "Internal Server Error", json!({"error":e})),
    };
    write_http_response(
        stream,
        code,
        reason,
        "application/json",
        &[("Cache-Control", "no-store".to_string())],
        &serde_json::to_vec(&body).unwrap(),
    );
}

pub(in crate::acme_server) fn mpk(
    stream: &mut ResponseBuf,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let body = {
        let st = shared_state.lock().unwrap();
        let mut mpk = st.chain.vetkd_mpk.clone();
        if let Some(state) = st
            .chain
            .committee_epochs
            .get(&crate::committee::ThresholdKeySlot::VetKd)
        {
            mpk.threshold = state.threshold;
            mpk.num_parties = state.members.len();
        }
        serde_json::to_vec(&mpk).unwrap()
    };
    write_http_response(stream, 200, "OK", "application/json", &[], &body);
}

pub(in crate::acme_server) fn derive(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let parsed = {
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
        let vreq = match serde_json::from_slice::<KeyedVetKdDeriveHttpRequest>(&payload) {
            Ok(keyed)
                if hex::decode(&keyed.master_key_id)
                    .ok()
                    .and_then(|raw| <[u8; 32]>::try_from(raw).ok())
                    .is_some_and(|key| st.chain.vetkd_masters.contains_key(&key)) =>
            {
                send_acme_problem(stream, &mut st, 409, "urn:qtn:error:simplexOrderRequired", "Submit SignedPasskeyTx(DeriveVetKdByKey) to POST /pki/vetkd/derive on the Simplex gateway. Standalone derivation accepts ACME JWS for K0 only.");
                return;
            }
            Ok(keyed) => {
                let chain_id = st.chain.chain_id.clone();
                let k0_id = *st.chain.threshold_accounting.master.master_key_id;
                let (now_coord, _) = crate::pq_vetkd::lifecycle::vetkd_limit_coordinate(
                    st.chain.genesis_unix_ms != 0,
                    st.chain.height,
                    st.chain.last_block_timestamp_ms,
                );
                let res = keyed.resolve_with(&chain_id, &k0_id, |tpk_id| {
                    let key = crate::state_delta::registered_tpk_state_key(tpk_id);
                    match st.chain.beacon_entries.get(&key) {
                        Some(crate::state_delta::BeaconNamespaceEntry::RegisteredTransportKey {
                            tpk,
                            expires_at_unix_ms,
                            ..
                        }) if *expires_at_unix_ms > now_coord => Some((**tpk).clone()),
                        _ => None,
                    }
                });
                match res {
                    Ok(req) => req,
                    Err(e) => {
                        send_acme_problem(
                            stream,
                            &mut st,
                            400,
                            "urn:ietf:params:acme:error:malformed",
                            &e,
                        );
                        return;
                    }
                }
            }
            Err(_) => {
                let Ok(legacy) = serde_json::from_slice::<VetKdDeriveHttpRequest>(&payload) else {
                    send_acme_problem(
                        stream,
                        &mut st,
                        400,
                        "urn:ietf:params:acme:error:malformed",
                        "bad vetkd derive json",
                    );
                    return;
                };
                legacy
            }
        };
        let allow_empty_tl = matches!(vreq.scope, Some(VetKdIdentityScope::TimeLockUnixSec { .. }))
            && vreq.identity_suffix.is_empty();
        if !allow_empty_tl {
            if let Err(e) = validate_vetkd_identity_suffix(&vreq.identity_suffix) {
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
        let (scope, bound_id) = match &vreq.scope {
            None => (
                crate::pq_vetkd::vetkd_bind_chain_scope(
                    &st.chain.chain_id,
                    "sys:vetkd::acme-gateway",
                )
                .unwrap_or_else(|_| "sys:vetkd::acme-gateway".to_string()),
                format!("{}:{}", acct.account_id, vreq.identity_suffix),
            ),
            Some(sc) => {
                match sc {
                    VetKdIdentityScope::AccountPrivate { owner } => {
                        if owner.is_system_reserved() || *owner != acct.account_id {
                            send_acme_problem(
                                stream,
                                &mut st,
                                403,
                                "urn:ietf:params:acme:error:unauthorized",
                                "VETKD_UNAUTHORIZED_ACCOUNT_SCOPE: owner must match caller AccountId",
                            );
                            return;
                        }
                    }
                    VetKdIdentityScope::VerifiedDomain { identity_uri } => {
                        let now_bft_secs = if st.chain.last_block_timestamp_ms > 0 {
                            st.chain.last_block_timestamp_ms / 1_000
                        } else {
                            unix_now_secs()
                        };
                        let now_rfc3339 = format_rfc3339_from_unix(now_bft_secs);
                        let check_height = st
                            .chain
                            .next_block_height()
                            .unwrap_or(st.chain.height.saturating_add(1));
                        if let Err(e) = authorize_vetkd_verified_domain_extraction_at_time(
                            &st.chain.identity_registry,
                            &st.chain.cert_registry.records,
                            identity_uri,
                            acct.account_id,
                            check_height,
                            now_bft_secs,
                            false,
                            |host| {
                                st.account_dns_authorization(acct.account_id, host, &now_rfc3339)
                            },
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
                    }
                    VetKdIdentityScope::TimeLock { unlock_height } => {
                        if st.chain.height < *unlock_height {
                            let detail = format!(
                                "TIMELOCK_LOCKED: current block #{} < required unlock_height #{}",
                                st.chain.height, unlock_height
                            );
                            send_acme_problem(
                                stream,
                                &mut st,
                                403,
                                "urn:ietf:params:acme:error:unauthorized",
                                &detail,
                            );
                            return;
                        }
                    }
                    VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs } => {
                        // `B08`: Gate single-host UTC timelock extraction strictly on finalized
                        // BFT chain timestamp (matching multi-host validator_rpc & chain kernel).
                        // On an idle `WallClock` gateway where physical wall time has already reached
                        // `unlock_unix_secs`, seal a clock-advance block first so `last_block_timestamp_ms`
                        // reflects current finalized time.
                        if matches!(st.chain.clock, ChainClock::WallClock { .. })
                            && st.chain.last_block_timestamp_ms / 1_000 < *unlock_unix_secs
                            && crate::clock::monotonic_unix_now_ms() / 1_000 >= *unlock_unix_secs
                            && st.chain.can_seal_without_run_ahead()
                        {
                            if let Ok(blk) = st
                                .chain
                                .produce_and_finalize_block(GATEWAY_PROPOSER_ACCOUNT, vec![])
                            {
                                st.certify_smt_root(blk.height, blk.state_root);
                                st.sync_block_header_snapshot();
                            }
                        }
                        let bft_ts_ms = st.chain.last_block_timestamp_ms;
                        let bft_secs = bft_ts_ms / 1_000;
                        if bft_secs < *unlock_unix_secs {
                            let retry_after = unlock_unix_secs - bft_secs;
                            let fresh_nonce = st.issue_nonce();
                            let detail = format!(
                                "TIMELOCK_LOCKED: current BFT UTC {} < required unlock_unix_secs {}",
                                bft_secs, unlock_unix_secs
                            );
                            let body = serde_json::to_vec_pretty(&json!({
                                "type": "urn:ietf:params:acme:error:unauthorized",
                                "detail": detail,
                                "status": 425,
                                "bft_timestamp_unix_ms": bft_ts_ms,
                                "unlock_unix_secs": unlock_unix_secs,
                                "retry_after_secs": retry_after,
                            }))
                            .unwrap();
                            write_http_response(
                                stream,
                                425,
                                "Too Early",
                                "application/problem+json",
                                &[
                                    ("Replay-Nonce", fresh_nonce),
                                    ("Retry-After", retry_after.to_string()),
                                ],
                                &body,
                            );
                            return;
                        }
                    }
                    VetKdIdentityScope::AppStateGuarded { .. } => {
                        send_acme_problem(
                            stream,
                            &mut st,
                            409,
                            "urn:qtn:error:simplexOrderRequired",
                            "Application extraction requires a signed Simplex order",
                        );
                        return;
                    }
                    VetKdIdentityScope::BeaconRound { .. } => {
                        send_acme_problem(
                            stream,
                            &mut st,
                            403,
                            "urn:ietf:params:acme:error:unauthorized",
                            "VETKD_RESERVED_BEACON_SCOPE: BeaconRound keys are extracted exclusively by L1 StrongBeacon consensus",
                        );
                        return;
                    }
                }
                let bound_identity =
                    crate::pq_vetkd::normalize_vetkd_sub_identity(sc, &vreq.identity_suffix)
                        .to_string();
                (
                    sc.canonical_scope_for_chain(&st.chain.chain_id),
                    bound_identity,
                )
            }
        };
        let val_res = match &vreq.ciphertext {
            Some(ct) => validate_vetkd_request(
                &st.chain.vetkd_mpk,
                &scope,
                &bound_id,
                ct,
                &vreq.transport_public_key,
            ),
            None => st
                .chain
                .vetkd_mpk
                .validate()
                .and_then(|_| vreq.transport_public_key.validate()),
        };
        if let Err(e) = val_res {
            send_acme_problem(
                stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:unauthorized",
                &e,
            );
            return;
        }
        let fingerprint = compute_vetkd_http_fingerprint(
            acct.account_id,
            &scope,
            &bound_id,
            &vreq.transport_public_key,
            vreq.ciphertext.as_ref(),
        );
        let request_id = match extract_idempotency_key_header(req) {
            Ok(Some(idem)) => compute_vetkd_http_request_id_from_key(acct.account_id, idem),
            Ok(None) => hex::encode(fingerprint),
            Err(e) => {
                send_acme_problem(
                    stream,
                    &mut st,
                    400,
                    "urn:ietf:params:acme:error:malformed",
                    &e,
                );
                return;
            }
        };
        let prefer_async = wants_async_vetkd_derive(req);
        let poll_url = format!("/pki/vetkd/derive/{request_id}");

        // A failed job stays readable by polling until the exact same request is submitted again;
        // reusing its Idempotency-Key with different parameters still returns 409 Conflict.
        if let Some(existing) = st.vetkd_http_jobs.entries.get(&request_id) {
            if existing.account_id != acct.account_id || existing.fingerprint != fingerprint {
                send_acme_problem(
                    stream,
                    &mut st,
                    409,
                    "urn:ietf:params:acme:error:malformed",
                    "VETKD_IDEMPOTENCY_KEY_CONFLICT: Idempotency-Key reused with different derivation parameters",
                );
                return;
            }
            match &existing.status {
                VetKdHttpJobStatus::Completed { response_json } => {
                    let body = response_json.clone();
                    let nonce = st.issue_nonce();
                    write_http_response(
                        stream,
                        200,
                        "OK",
                        "application/json",
                        &[
                            ("Replay-Nonce", nonce),
                            ("Location", poll_url),
                            ("X-VetKd-Idempotent-Replay", "true".to_string()),
                        ],
                        &body,
                    );
                    return;
                }
                VetKdHttpJobStatus::InFlight { waiter } => {
                    if prefer_async {
                        let nonce = st.issue_nonce();
                        let pending_body = serde_json::to_vec(&json!({
                            "status": "pending",
                            "requestId": request_id,
                            "pollUrl": poll_url,
                        }))
                        .unwrap();
                        write_http_response(
                            stream,
                            202,
                            "Accepted",
                            "application/json",
                            &[
                                ("Replay-Nonce", nonce),
                                ("Location", poll_url),
                                ("Retry-After", "1".to_string()),
                            ],
                            &pending_body,
                        );
                        return;
                    }
                    let waiter = Arc::clone(waiter);
                    drop(st);
                    let outcome = wait_for_inflight_vetkd_job(&waiter);
                    let mut st = shared_state.lock().unwrap();
                    match outcome {
                        Ok(body) => {
                            let nonce = st.issue_nonce();
                            write_http_response(
                                stream,
                                200,
                                "OK",
                                "application/json",
                                &[
                                    ("Replay-Nonce", nonce),
                                    ("Location", poll_url),
                                    ("X-VetKd-Idempotent-Replay", "true".to_string()),
                                ],
                                &body,
                            );
                        }
                        Err((code, kind, detail)) => {
                            send_acme_problem(stream, &mut st, code, kind, &detail);
                        }
                    }
                    return;
                }
                VetKdHttpJobStatus::Failed { .. } => {
                    st.vetkd_http_jobs.forget_failed(&request_id);
                }
            }
        }

        if prefer_async && st.vetkd_http_jobs.async_inflight >= MAX_ASYNC_VETKD_HTTP_JOBS {
            send_acme_problem(
                stream,
                &mut st,
                429,
                "urn:ietf:params:acme:error:rateLimited",
                "VETKD_ASYNC_QUEUE_FULL: too many concurrent async /pki/vetkd/derive jobs",
            );
            return;
        }

        let sponsor = st.resolve_sponsor(&acct);
        let billed_account = sponsor
            .as_ref()
            .map(|(sid_acct, _)| *sid_acct)
            .unwrap_or(acct.account_id);
        let already_reserved = st
            .inflight_vetkd_gas
            .get(&billed_account)
            .copied()
            .unwrap_or(0);
        let total_needed = already_reserved.saturating_add(GAS_COST_PQ_VETKD);
        if let Err(e) = st
            .chain
            .preflight_gateway_fee(acct.account_id, sponsor, total_needed)
        {
            send_acme_problem(
                stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:unauthorized",
                &e,
            );
            return;
        }
        // `R2-TB-05` & `B18`: Deduplicate public UTC timelock extractions BEFORE touching replicas
        // or reserving Gas so archived public keys cannot be re-derived or overwritten.
        let mut public_utc = None;
        if let Some(VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs }) = &vreq.scope {
            if bound_id.is_empty() || bound_id == crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY
            {
                let (pub_tpk, pub_tsk) = crate::pq_vetkd::derive_public_transport_keypair(
                    &st.chain.chain_id,
                    &scope,
                    &bound_id,
                );
                if vreq.transport_public_key == pub_tpk {
                    let tl_key = crate::state_delta::timelock_utc_state_key(*unlock_unix_secs);
                    if st.chain.beacon_entries.contains_key(&tl_key) {
                        send_acme_problem(
                            stream,
                            &mut st,
                            409,
                            "urn:ietf:params:acme:error:malformed",
                            &format!(
                                "TIMELOCK_ALREADY_ARCHIVED: public UTC timelock {} is already permanently archived; fetch GET /chain/timelock/utc/{}",
                                unlock_unix_secs, unlock_unix_secs
                            ),
                        );
                        return;
                    }
                    if st.inflight_public_timelocks.contains(unlock_unix_secs) {
                        send_acme_problem(
                            stream,
                            &mut st,
                            429,
                            "urn:ietf:params:acme:error:rateLimited",
                            &format!(
                                "TIMELOCK_DERIVATION_IN_FLIGHT: public UTC timelock {} is already being derived; retry GET /chain/timelock/utc/{}",
                                unlock_unix_secs, unlock_unix_secs
                            ),
                        );
                        return;
                    }
                    public_utc = Some((*unlock_unix_secs, pub_tsk));
                }
            }
        }
        if st.next_vetkd_session == 0 || st.next_vetkd_session >= VETKD_BASE_SESSION_LIMIT {
            send_acme_problem(
                stream,
                &mut st,
                500,
                "urn:ietf:params:acme:error:serverInternal",
                "VETKD_SESSION_SPACE_EXHAUSTED: gateway vetKD session counter overlaps retry/namespace bits",
            );
            return;
        }
        let waiter: VetKdHttpWaiter =
            Arc::new((Mutex::new(None), std::sync::Condvar::new()));
        st.vetkd_http_jobs.entries.insert(
            request_id.clone(),
            VetKdHttpJobEntry {
                account_id: acct.account_id,
                fingerprint,
                status: VetKdHttpJobStatus::InFlight {
                    waiter: Arc::clone(&waiter),
                },
            },
        );
        if prefer_async {
            st.vetkd_http_jobs.async_inflight += 1;
        }
        *st.inflight_vetkd_gas.entry(billed_account).or_insert(0) += GAS_COST_PQ_VETKD;
        if let Some((secs, _)) = &public_utc {
            st.inflight_public_timelocks.insert(*secs);
        }
        let sid = GATEWAY_VETKD_SESSION_NAMESPACE | st.next_vetkd_session;
        st.next_vetkd_session += 1;
        (
            acct,
            billed_account,
            sid,
            scope,
            bound_id,
            vreq,
            public_utc,
            request_id,
            poll_url,
            prefer_async,
            waiter,
        )
    };
    let (
        acct,
        billed_account,
        session_id,
        enforced_scope,
        enforced_identity,
        vreq,
        public_utc,
        request_id,
        poll_url,
        prefer_async,
        waiter,
    ) = parsed;

    if prefer_async {
        let public_utc_secs = public_utc.as_ref().map(|(secs, _)| *secs);
        let state_bg = Arc::clone(shared_state);
        let req_id_bg = request_id.clone();
        let spawn_res = std::thread::Builder::new()
            .name("vetkd-http-async".into())
            .spawn(move || {
                let _ = execute_standalone_vetkd_job(
                    &state_bg,
                    &req_id_bg,
                    true,
                    &waiter,
                    acct,
                    billed_account,
                    session_id,
                    enforced_scope,
                    enforced_identity,
                    vreq,
                    public_utc,
                );
            });
        let mut st = shared_state.lock().unwrap();
        match spawn_res {
            Ok(_) => {
                let nonce = st.issue_nonce();
                let pending_body = serde_json::to_vec(&json!({
                    "status": "pending",
                    "requestId": request_id,
                    "pollUrl": poll_url,
                }))
                .unwrap();
                write_http_response(
                    stream,
                    202,
                    "Accepted",
                    "application/json",
                    &[
                        ("Replay-Nonce", nonce),
                        ("Location", poll_url),
                        ("Retry-After", "1".to_string()),
                    ],
                    &pending_body,
                );
            }
            Err(e) => {
                st.vetkd_http_jobs.async_inflight =
                    st.vetkd_http_jobs.async_inflight.saturating_sub(1);
                st.vetkd_http_jobs.entries.remove(&request_id);
                if let Some(v) = st.inflight_vetkd_gas.get_mut(&billed_account) {
                    *v = v.saturating_sub(GAS_COST_PQ_VETKD);
                    if *v == 0 {
                        st.inflight_vetkd_gas.remove(&billed_account);
                    }
                }
                if let Some(secs) = public_utc_secs {
                    st.inflight_public_timelocks.remove(&secs);
                }
                send_acme_problem(
                    stream,
                    &mut st,
                    500,
                    "urn:ietf:params:acme:error:serverInternal",
                    &format!("spawn async vetkd worker: {e}"),
                );
            }
        }
        return;
    }

    let outcome = execute_standalone_vetkd_job(
        shared_state,
        &request_id,
        false,
        &waiter,
        acct,
        billed_account,
        session_id,
        enforced_scope,
        enforced_identity,
        vreq,
        public_utc,
    );
    let mut st = shared_state.lock().unwrap();
    match outcome {
        Ok(body) => {
            let nonce = st.issue_nonce();
            write_http_response(
                stream,
                200,
                "OK",
                "application/json",
                &[("Replay-Nonce", nonce), ("Location", poll_url)],
                &body,
            );
        }
        Err((code, kind, detail)) => {
            send_acme_problem(stream, &mut st, code, kind, &detail);
        }
    }
}

const MAX_COMPLETED_VETKD_HTTP_JOBS: usize = 256;
const MAX_ASYNC_VETKD_HTTP_JOBS: usize = 32;

impl VetKdHttpJobTable {
    /// Records a job's final status and evicts the oldest finished entries beyond the cap.
    fn finish(&mut self, request_id: &str, status: VetKdHttpJobStatus) {
        if let Some(entry) = self.entries.get_mut(request_id) {
            entry.status = status;
        }
        self.completed_order.push_back(request_id.to_string());
        while self.completed_order.len() > MAX_COMPLETED_VETKD_HTTP_JOBS {
            if let Some(evicted) = self.completed_order.pop_front() {
                if self
                    .entries
                    .get(&evicted)
                    .is_some_and(|e| !matches!(e.status, VetKdHttpJobStatus::InFlight { .. }))
                {
                    self.entries.remove(&evicted);
                }
            }
        }
    }

    fn forget_failed(&mut self, request_id: &str) {
        if self
            .entries
            .get(request_id)
            .is_some_and(|e| matches!(e.status, VetKdHttpJobStatus::Failed { .. }))
        {
            self.entries.remove(request_id);
            self.completed_order.retain(|id| id != request_id);
        }
    }
}

fn wants_async_vetkd_derive(req: &HttpRequest) -> bool {
    if req
        .query
        .get("async")
        .is_some_and(|v| matches!(v.as_str(), "1" | "true" | ""))
    {
        return true;
    }
    req.headers.get("prefer").is_some_and(|p| {
        p.split(',')
            .any(|tok| tok.trim().eq_ignore_ascii_case("respond-async"))
    })
}

fn extract_idempotency_key_header(req: &HttpRequest) -> Result<Option<&str>, String> {
    let Some(raw) = req
        .headers
        .get("idempotency-key")
        .or_else(|| req.headers.get("x-idempotency-key"))
    else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 128 || !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("INVALID_IDEMPOTENCY_KEY: must be 1..=128 graphic ASCII bytes".into());
    }
    Ok(Some(trimmed))
}

fn compute_vetkd_http_fingerprint(
    account_id: AccountId,
    scope: &str,
    bound_id: &str,
    tpk: &PqTransportPublicKey,
    ciphertext: Option<&PqVetKdCiphertext>,
) -> [u8; 32] {
    use sha3::Digest;
    let mut h = sha3::Sha3_256::new();
    h.update(b"QTN-VETKD-HTTP-FINGERPRINT-V1|");
    h.update(account_id.as_bytes());
    h.update((scope.len() as u64).to_le_bytes());
    h.update(scope.as_bytes());
    h.update((bound_id.len() as u64).to_le_bytes());
    h.update(bound_id.as_bytes());
    if let Ok(tpk_cbor) = cbor2::to_canonical_vec(tpk) {
        h.update((tpk_cbor.len() as u64).to_le_bytes());
        h.update(&tpk_cbor);
    }
    match ciphertext.and_then(|ct| cbor2::to_canonical_vec(ct).ok()) {
        Some(ct_cbor) => {
            h.update([1u8]);
            h.update((ct_cbor.len() as u64).to_le_bytes());
            h.update(&ct_cbor);
        }
        None => h.update([0u8]),
    }
    h.finalize().into()
}

fn compute_vetkd_http_request_id_from_key(account_id: AccountId, idem_key: &str) -> String {
    use sha3::Digest;
    let mut h = sha3::Sha3_256::new();
    h.update(b"QTN-VETKD-HTTP-IDEMKEY-V1|");
    h.update(account_id.as_bytes());
    h.update((idem_key.len() as u64).to_le_bytes());
    h.update(idem_key.as_bytes());
    let digest: [u8; 32] = h.finalize().into();
    hex::encode(digest)
}

fn wait_for_inflight_vetkd_job(
    waiter: &VetKdHttpWaiter,
) -> Result<Vec<u8>, (u16, &'static str, String)> {
    let (lock, cvar) = &**waiter;
    let guard = lock.lock().unwrap();
    let (guard, _) = cvar
        .wait_timeout_while(guard, Duration::from_secs(240), |res| res.is_none())
        .unwrap();
    guard.clone().unwrap_or_else(|| {
        Err((
            504,
            "urn:ietf:params:acme:error:serverInternal",
            "VETKD_DERIVE_TIMEOUT: in-flight derivation timed out".into(),
        ))
    })
}

#[allow(clippy::too_many_arguments)]
fn execute_standalone_vetkd_job(
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
    request_id: &str,
    counted_async: bool,
    waiter: &VetKdHttpWaiter,
    acct: AcmeAccountMeta,
    billed_account: AccountId,
    session_id: u64,
    enforced_scope: String,
    enforced_identity: String,
    vreq: VetKdDeriveHttpRequest,
    public_utc: Option<(u64, crate::pq_vetkd::PqTransportSecretKey)>,
) -> Result<Vec<u8>, (u16, &'static str, String)> {
    let public_timelock_secs = public_utc.as_ref().map(|(secs, _)| *secs);
    let mut vetkd_guard = InflightVetKdGuard {
        state: Arc::clone(shared_state),
        billed_account,
        reserved_gas: GAS_COST_PQ_VETKD,
        public_timelock_secs,
        released: false,
    };
    struct JobFinishGuard<'a> {
        state: &'a Arc<Mutex<AcmeGatewayState>>,
        request_id: &'a str,
        counted_async: bool,
        waiter: &'a VetKdHttpWaiter,
        finished: bool,
    }
    impl Drop for JobFinishGuard<'_> {
        fn drop(&mut self) {
            if !self.finished {
                let (code, kind, detail) = (
                    500,
                    "urn:ietf:params:acme:error:serverInternal",
                    "vetKD worker panicked",
                );
                if let Ok(mut st) = self.state.lock() {
                    if self.counted_async {
                        st.vetkd_http_jobs.async_inflight =
                            st.vetkd_http_jobs.async_inflight.saturating_sub(1);
                    }
                    st.vetkd_http_jobs.finish(
                        self.request_id,
                        VetKdHttpJobStatus::Failed {
                            code,
                            kind,
                            detail: detail.into(),
                        },
                    );
                }
                let (lock, cvar) = &**self.waiter;
                if let Ok(mut g) = lock.lock() {
                    *g = Some(Err((code, kind, detail.into())));
                    cvar.notify_all();
                }
            }
        }
    }
    let mut finish_guard = JobFinishGuard {
        state: shared_state,
        request_id,
        counted_async,
        waiter,
        finished: false,
    };

    let (cluster, threshold, master) = {
        let st = shared_state.lock().unwrap();
        let active_t = st
            .chain
            .committee_epochs
            .get(&crate::committee::ThresholdKeySlot::VetKd)
            .map(|s| s.threshold)
            .unwrap_or(st.chain.vetkd_mpk.threshold);
        let mut master = st.chain.vetkd_mpk.clone();
        master.threshold = active_t;
        (Arc::clone(&st.chain.p2p_cluster), active_t, master)
    };
    let public_tsk = public_utc.as_ref().map(|(_, tsk)| tsk);
    let agg_res = cluster.derive_vetkd_with_live_quorum_optional_ct_verified(
        session_id,
        &enforced_scope,
        &enforced_identity,
        threshold,
        vreq.ciphertext.as_ref(),
        &vreq.transport_public_key,
        public_tsk,
    );
    let archive = match (&agg_res, public_tsk) {
        (Ok(agg), Some(tsk)) => crate::pq_vetkd::client_recover_and_verify_identity_key(
            &master,
            tsk,
            &enforced_scope,
            &enforced_identity,
            agg,
        )
        .and_then(|key| key.to_compact_cbor_bytes())
        .map(Some),
        _ => Ok(None),
    };

    let outcome = {
        let mut st = shared_state.lock().unwrap();
        vetkd_guard.release_locked(&mut st);
        if counted_async {
            st.vetkd_http_jobs.async_inflight =
                st.vetkd_http_jobs.async_inflight.saturating_sub(1);
        }
        let res = match agg_res {
            Ok(agg) => match vetkd_archive_ops(
                public_timelock_secs,
                archive,
                || st.chain.next_block_height(),
                st.chain.last_block_timestamp_ms,
            ) {
                Ok((ops, pinned_height)) => {
                    let sponsor = st.resolve_sponsor(&acct);
                    match st.chain.settle_gateway_operation(
                        GATEWAY_PROPOSER_ACCOUNT,
                        GatewayOperation {
                            payer_account: acct.account_id,
                            sponsor,
                            gas_cost: GAS_COST_PQ_VETKD,
                            note: format!("vetkd-derive:{}", vreq.identity_suffix),
                            ops,
                            at_height: pinned_height,
                        },
                    ) {
                        Ok(_) => {
                            let ch = st.chain.height;
                            let cr = st.chain.v8_state_root();
                            st.certify_smt_root(ch, cr);
                            st.sync_block_header_snapshot();
                            st.metrics_vetkd_derived += 1;
                            st.persist_snapshot();
                            Ok(serde_json::to_vec(&agg).unwrap())
                        }
                        Err(e) => {
                            let (code, kind) = gateway_op_problem(&e);
                            Err((code, kind, e))
                        }
                    }
                }
                Err(error) => Err((500, "urn:ietf:params:acme:error:serverInternal", error)),
            },
            Err(e) => Err((403, "urn:ietf:params:acme:error:unauthorized", e)),
        };
        let status = match &res {
            Ok(body) => VetKdHttpJobStatus::Completed {
                response_json: body.clone(),
            },
            Err((code, kind, detail)) => VetKdHttpJobStatus::Failed {
                code: *code,
                kind,
                detail: detail.clone(),
            },
        };
        st.vetkd_http_jobs.finish(request_id, status);
        finish_guard.finished = true;
        res
    };

    let (lock, cvar) = &**waiter;
    *lock.lock().unwrap() = Some(outcome.clone());
    cvar.notify_all();
    outcome
}

pub(in crate::acme_server) fn derive_status(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let Some(request_id) = req
        .path
        .strip_prefix("/pki/vetkd/derive/")
        .filter(|s| !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    else {
        let body = serde_json::to_vec(&json!({ "error": "INVALID_VETKD_REQUEST_ID" })).unwrap();
        write_http_response(
            stream,
            400,
            "Bad Request",
            "application/json",
            &[("Cache-Control", "no-store".to_string())],
            &body,
        );
        return;
    };
    let poll_url = format!("/pki/vetkd/derive/{request_id}");
    let lookup = {
        let st = shared_state.lock().unwrap();
        match st.vetkd_http_jobs.entries.get(request_id) {
            Some(VetKdHttpJobEntry {
                status: VetKdHttpJobStatus::Completed { response_json },
                ..
            }) => Some(Ok(response_json.clone())),
            Some(VetKdHttpJobEntry {
                status: VetKdHttpJobStatus::InFlight { .. },
                ..
            }) => Some(Err(None)),
            Some(VetKdHttpJobEntry {
                status: VetKdHttpJobStatus::Failed { code, kind, detail },
                ..
            }) => Some(Err(Some((*code, *kind, detail.clone())))),
            None => None,
        }
    };
    match lookup {
        Some(Ok(body)) => {
            write_http_response(
                stream,
                200,
                "OK",
                "application/json",
                &[
                    ("Cache-Control", "no-store".to_string()),
                    ("Location", poll_url),
                ],
                &body,
            );
        }
        Some(Err(Some((code, kind, detail)))) => {
            let problem = serde_json::to_vec_pretty(&json!({
                "type": kind,
                "detail": detail,
                "status": code,
            }))
            .unwrap();
            write_http_response(
                stream,
                code,
                "Error",
                "application/problem+json",
                &[
                    ("Cache-Control", "no-store".to_string()),
                    ("Location", poll_url),
                ],
                &problem,
            );
        }
        Some(Err(None)) => {
            let pending = serde_json::to_vec(&json!({
                "status": "pending",
                "requestId": request_id,
                "pollUrl": poll_url,
            }))
            .unwrap();
            write_http_response(
                stream,
                202,
                "Accepted",
                "application/json",
                &[
                    ("Cache-Control", "no-store".to_string()),
                    ("Location", poll_url),
                    ("Retry-After", "1".to_string()),
                ],
                &pending,
            );
        }
        None => {
            let body =
                serde_json::to_vec(&json!({ "error": "UNKNOWN_VETKD_REQUEST" })).unwrap();
            write_http_response(
                stream,
                404,
                "Not Found",
                "application/json",
                &[("Cache-Control", "no-store".to_string())],
                &body,
            );
        }
    }
}
