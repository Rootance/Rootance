use super::*;

pub(in crate::acme_server) fn keys(
    stream: &mut TcpStream,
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
    stream: &mut TcpStream,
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
    stream: &mut TcpStream,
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
            Ok(keyed) => match keyed.resolve(
                &st.chain.chain_id,
                &st.chain.threshold_accounting.master.master_key_id,
            ) {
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
            },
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
        *st.inflight_vetkd_gas.entry(billed_account).or_insert(0) += GAS_COST_PQ_VETKD;
        if let Some((secs, _)) = &public_utc {
            st.inflight_public_timelocks.insert(*secs);
        }
        let sid = GATEWAY_VETKD_SESSION_NAMESPACE | st.next_vetkd_session;
        st.next_vetkd_session += 1;
        (acct, billed_account, sid, scope, bound_id, vreq, public_utc)
    };
    let (acct, billed_account, session_id, enforced_scope, enforced_identity, vreq, public_utc) =
        parsed;
    let public_timelock_secs = public_utc.as_ref().map(|(secs, _)| *secs);
    let mut vetkd_guard = InflightVetKdGuard {
        state: Arc::clone(shared_state),
        billed_account,
        reserved_gas: GAS_COST_PQ_VETKD,
        public_timelock_secs,
        released: false,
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
    // The admission guard already proved the deterministic public transport identity.
    // Recover and encode outside the gateway mutex. A failed archive must never fall
    // through to an empty paid operation.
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
    let mut st = shared_state.lock().unwrap();
    vetkd_guard.release_locked(&mut st);
    match agg_res {
        Ok(agg) => {
            let (ops, pinned_height) = match vetkd_archive_ops(
                public_timelock_secs,
                archive,
                || st.chain.next_block_height(),
                st.chain.last_block_timestamp_ms,
            ) {
                Ok(prepared) => prepared,
                Err(error) => {
                    send_acme_problem(
                        stream,
                        &mut st,
                        500,
                        "urn:ietf:params:acme:error:serverInternal",
                        &error,
                    );
                    return;
                }
            };
            let sponsor = st.resolve_sponsor(&acct);
            if let Err(e) = st.chain.settle_gateway_operation(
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
                let (code, kind) = gateway_op_problem(&e);
                send_acme_problem(stream, &mut st, code, kind, &e);
                return;
            }
            let ch = st.chain.height;
            let cr = st.chain.v8_state_root();
            st.certify_smt_root(ch, cr);
            st.sync_block_header_snapshot();
            st.metrics_vetkd_derived += 1;
            st.persist_snapshot();
            let nonce = st.issue_nonce();
            let body = serde_json::to_vec(&agg).unwrap();
            write_http_response(
                stream,
                200,
                "OK",
                "application/json",
                &[("Replay-Nonce", nonce)],
                &body,
            );
        }
        Err(e) => {
            send_acme_problem(
                stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:unauthorized",
                &e,
            );
        }
    }
}
