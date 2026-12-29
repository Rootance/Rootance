use super::*;

/// Most orders one MTC settlement block carries.
const MTC_MICROBATCH_MAX_ORDERS: usize = 64;

struct ActiveMtcFinalizeWorkerGuard(Arc<MtcFinalizeBatchCoordinator>);

impl Drop for ActiveMtcFinalizeWorkerGuard {
    fn drop(&mut self) {
        self.0.active_workers.fetch_sub(1, Ordering::SeqCst);
        self.0.queue_cv.notify_all();
    }
}

/// Pre-decodes and cryptographically verifies the `ML-DSA-44` or `ML-DSA-65` CSR (`~90 us` lattice
/// signature check) outside `shared_state.lock()` so concurrent `POST /acme/finalize/{id}` workers
/// scale linearly across CPU cores (`P1`).
fn preverify_jws_csr_outside_lock(
    raw_jws_body: &[u8],
) -> Option<Result<VerifiedMldsaCsr, (u16, &'static str, String)>> {
    let jws: JwsFlattened = serde_json::from_slice(raw_jws_body).ok()?;
    if jws.payload.is_empty() {
        return None;
    }
    let payload_bytes = URL_SAFE_NO_PAD.decode(&jws.payload).ok()?;
    let body_val: Value = serde_json::from_slice(&payload_bytes).ok()?;
    let csr_b64 = body_val.get("csr")?.as_str()?;
    let Ok(csr_der) = URL_SAFE_NO_PAD.decode(csr_b64) else {
        return Some(Err((
            400,
            "urn:ietf:params:acme:error:badCSR",
            "invalid base64url csr".into(),
        )));
    };
    Some(
        parse_and_verify_mldsa_csr(&csr_der)
            .map_err(|e| (403, "urn:ietf:params:acme:error:badCSR", e)),
    )
}

// Encoding and queueing release the gateway lock. Recheck first-come URI ownership against
// the ledger that will actually settle this order.
fn recheck_mtc_uris(st: &AcmeGatewayState, item: &StagedMtcFinalizeItem) -> Result<(), String> {
    for uri in &item.final_uri_sans {
        authorize_identity_claim(&st.chain.identity_registry, uri, item.account_id, |host| {
            order_validates_host(&item.ord_domains, host)
        })?;
    }
    Ok(())
}

/// Settles every order in one block with one fee record per order, whoever pays for it.
/// All or nothing: on error the ledger is unchanged and no order was settled.
fn settle_mtc_block(
    st: &mut AcmeGatewayState,
    items: &[&StagedMtcFinalizeItem],
) -> Result<(), String> {
    let target_height = st.chain.next_block_height()?;
    let mut next = BTreeMap::new();
    for track in [MtcCaTrack::TrackAPublicWebPki, MtcCaTrack::TrackBSovereignAgent] {
        let log = st.chain.cert_registry.mtc_logs.current_log(track);
        next.insert(track, (log.log_number, log.tree_size()));
    }
    let mut fees = Vec::with_capacity(items.len());
    let mut ops = Vec::with_capacity(items.len() * 3);
    let mut assigned = Vec::with_capacity(items.len());
    let mut superseded: Vec<Vec<u8>> = Vec::new();
    let mut seen_uris = BTreeSet::new();
    for item in items {
        recheck_mtc_uris(st, item)?;
        let bound: BTreeSet<String> = item
            .csr_domains
            .iter()
            .map(|d| format!("dns:{d}"))
            .chain(item.final_uri_sans.iter().cloned())
            .collect();
        // Two orders for one URI settle in separate blocks, so the later one supersedes a sealed one.
        if bound.iter().any(|uri| seen_uris.contains(uri)) {
            return Err("DUPLICATE_URI_IN_MICROBATCH".into());
        }
        let (log_no, next_index) = next.get_mut(&item.mtc_track).expect("both tracks present");
        let (log_no, index) = (*log_no, *next_index);
        *next_index += 1;
        let serial_u64 = encode_mtc_serial(log_no, index)?;
        let serial_be = serial_u64.to_be_bytes().to_vec();
        let smt_key = cert_smt_key(
            &mtc_issuer_ski_20(&item.mtc_track.ca_id(RTA_DEFAULT_PEN)),
            &serial_be,
        );
        for uri in &item.final_uri_sans {
            superseded.extend(
                st.chain
                    .identity_registry
                    .get(uri)
                    .and_then(|reg| st.chain.cert_registry.records.get(&*reg.record_key))
                    .map(|r| r.serial_bytes.to_vec()),
            );
            ops.push(SystemOp::SupersedeIdentity {
                height: target_height,
                revocation_utc: item.finalize_utc.clone(),
                identity_uri: uri.clone(),
            });
        }
        ops.push(SystemOp::AppendMtcLogEntry {
            track: item.mtc_track,
            expected_log_number: log_no,
            expected_index: index,
            entry_tls: ByteBuf::from(item.entry_tls.clone()),
            record_key: ByteArray::new(smt_key),
            height: target_height,
            record: CtCertRecord {
                serial_bytes: ByteBuf::from(serial_be),
                subject_dn: item.subject_dn.clone(),
                spki_sha256: ByteArray::new(item.spki_sha256),
                logged_at_height: target_height,
                updated_at_height: target_height,
                expires_at_height: target_height + item.validity_blocks,
                status: CertLifecycleStatus::Active,
                expires_at_unix_secs: item.na_unix,
            },
            owner: item.account_id,
        });
        ops.extend(bound.iter().map(|uri| SystemOp::BindIdentity {
            record_key: ByteArray::new(smt_key),
            height: target_height,
            owner: item.account_id,
            identity_uri: uri.clone(),
        }));
        seen_uris.extend(bound);
        let (sponsor_account, sponsor_id) = item.sponsor.clone().unzip();
        fees.push(GatewayFeeRecord {
            payer_account: item.account_id,
            sponsor_account,
            sponsor_id,
            gas_cost: item.finalize_gas,
            note: format!(
                "acme-finalize-mtc:{}:{}",
                item.profile_name,
                item.ord_domains.join(",")
            ),
        });
        assigned.push((log_no, index, serial_u64));
    }

    let (blk, receipts) = st.chain.settle_gateway_fees(
        GATEWAY_PROPOSER_ACCOUNT,
        fees,
        ops,
        Some(target_height),
    )?;
    st.certify_smt_root(blk.height, blk.state_root);
    for serial in superseded {
        st.note_revoked_cert_serial(&serial);
    }
    st.sync_block_header_snapshot();
    for ((item, (log_number, index, serial_u64)), receipt) in
        items.iter().zip(assigned).zip(receipts)
    {
        let progress = SettledMtcOrderProgress {
            order_id: item.order_id.clone(),
            cert_id: st.random_id("cert"),
            track: item.mtc_track,
            log_number,
            index,
            serial_u64,
            tbs_entry_der: ByteBuf::from(item.tbs_entry_der.clone()),
            spki_der: ByteBuf::from(item.spki_der.clone()),
            subject_pk: ByteBuf::from(item.subject_pk.clone()),
            not_before_unix: item.nb_unix,
            not_after_unix: item.na_unix,
            fee_receipt_json: serde_json::to_string(&receipt).unwrap_or_else(|_| "{}".into()),
        };
        st.pending_settled_mtc_orders
            .insert(item.order_id.clone(), progress);
        if let Some(order) = st.orders.get_mut(&item.order_id) {
            order.status = "processing".into();
        }
        st.mark_wal_order(&item.order_id);
        st.mark_wal_pending_mtc_upsert(&item.order_id);
    }
    Ok(())
}

/// Settles `items` in as few blocks as possible. A block that fails is split in half and
/// retried, so an unfunded or conflicting order fails alone while the others still share blocks.
fn settle_mtc_items(
    st: &mut AcmeGatewayState,
    items: &[&StagedMtcFinalizeItem],
) -> Vec<Result<(), String>> {
    let err = match settle_mtc_block(st, items) {
        Ok(()) => return vec![Ok(()); items.len()],
        Err(e) => e,
    };
    if let [item] = items {
        if !st.pending_settled_mtc_orders.contains_key(&item.order_id) {
            if let Some(order) = st.orders.get_mut(&item.order_id) {
                if order.status == "processing" {
                    order.status = "ready".into();
                    st.mark_wal_order(&item.order_id);
                }
            }
        }
        return vec![Err(err)];
    }
    let (left, right) = items.split_at(items.len() / 2);
    let mut results = settle_mtc_items(st, left);
    results.extend(settle_mtc_items(st, right));
    results
}

#[test]
fn unfunded_order_fails_alone_in_a_shared_block() {
    let (_, shared) = start_cached_test_rta_acme_cluster("127.0.0.1:0", 19999, 0, false);
    let mut st = shared.lock().unwrap();
    let now = unix_now_secs();
    let track = MtcCaTrack::TrackAPublicWebPki;
    let mut open = |n: u8, gas: u64| {
        let id = AccountId::from_bytes([n; 16]);
        st.chain
            .register_passkey_account(
                id,
                PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: format!("c{n}"),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: vec![n; PK_BYTES].into(),
                },
                true,
                0,
                0,
            )
            .unwrap();
        st.chain.accounts.get_mut(&id).unwrap().minted_gas = gas;
        st.chain.total_gas_supply += gas;
        id
    };
    let payers: Vec<AccountId> = (0..8).map(|n| open(0x40 + n, if n == 5 { 0 } else { 9 })).collect();
    let items: Vec<StagedMtcFinalizeItem> = payers
        .iter()
        .enumerate()
        .map(|(n, &account_id)| {
            let domain = format!("payer{n}.example");
            let nb_unix = now - 60;
            let na_unix = nb_unix + 7 * 86_400 - 1;
            let tbs = TbsCertLogEntryParams {
                issuer_ca_id: track.ca_id(RTA_DEFAULT_PEN),
                track,
                not_before_unix: nb_unix,
                not_after_unix: na_unix,
                common_name: domain.clone(),
                dns_sans: vec![domain.clone()],
                ip_sans: Vec::new(),
                uri_sans: Vec::new(),
                email_sans: Vec::new(),
                spki_alg_tlv: crate::mtc_plants::DER_ALG_ID_ML_DSA_44.to_vec(),
                spki_sha256: [n as u8; 32],
                subject_key_id: None,
                authority_key_id: None,
                aia_ca_issuers_url: None,
            }
            .encode_entry()
            .unwrap();
            StagedMtcFinalizeItem {
                order_id: format!("order{n}"),
                account_id,
                sponsor: None,
                finalize_gas: 5,
                profile_name: "mtc".into(),
                ord_domains: vec![domain.clone()],
                csr_domains: vec![domain.clone()],
                final_uri_sans: Vec::new(),
                subject_dn: format!("CN={domain}"),
                mtc_track: track,
                validity_blocks: 7 * 86_400 / 2,
                nb_unix,
                na_unix,
                finalize_utc: "20261224000000Z".into(),
                tbs_entry_der: tbs.to_der_sequence(),
                entry_tls: MtcLogEntry::new_tbs_cert(tbs).encode().unwrap(),
                spki_der: Vec::new(),
                spki_sha256: [n as u8; 32],
                subject_pk: vec![n as u8; ML_DSA_44_PK_BYTES],
                outcome: Default::default(),
            }
        })
        .collect();
    let refs: Vec<&StagedMtcFinalizeItem> = items.iter().collect();
    let height = st.chain.height;
    let results = settle_mtc_items(&mut st, &refs);
    for (n, result) in results.iter().enumerate() {
        assert_eq!(result.is_ok(), n != 5, "order {n}: {result:?}");
    }
    // Halving isolates order 5: 0..4 share a block, 4 and 6..8 need one each.
    assert_eq!(st.chain.height, height + 3);
    assert_eq!(st.chain.cert_registry.mtc_logs.current_log(track).tree_size(), 7);
    for (n, payer) in payers.iter().enumerate() {
        let left = if n == 5 { 0 } else { 4 };
        assert_eq!(st.chain.accounts[payer].total_gas(), left);
        let receipt = st
            .pending_settled_mtc_orders
            .get(&format!("order{n}"))
            .map(|p| serde_json::from_str::<GatewayFeeReceipt>(&p.fee_receipt_json).unwrap());
        assert_eq!(receipt.map(|r| r.payer_account), (n != 5).then_some(*payer));
    }
}

fn execute_mtc_microbatch_settlement<'a>(
    shared_state: &'a Arc<Mutex<AcmeGatewayState>>,
    mut st: std::sync::MutexGuard<'a, AcmeGatewayState>,
    coord: &Arc<MtcFinalizeBatchCoordinator>,
    item: StagedMtcFinalizeItem,
) -> (std::sync::MutexGuard<'a, AcmeGatewayState>, Result<(), String>) {
    // Zero-latency fast path when this thread is the sole active MTC finalize worker!
    if coord.active_workers.load(Ordering::SeqCst) <= 1
        && coord.queue.lock().unwrap().items.is_empty()
    {
        let res = settle_mtc_items(&mut st, &[&item]).remove(0);
        if res.is_ok() {
            st.sync_mtc_http_view();
            return persist_unlocked(shared_state, st);
        }
        return (st, res);
    }

    let my_outcome = Arc::clone(&item.outcome);
    let am_leader = {
        let mut q = coord.queue.lock().unwrap();
        q.items.push(item);
        coord.queue_cv.notify_all();
        if !q.leader_active {
            q.leader_active = true;
            true
        } else {
            false
        }
    };
    drop(st);

    if am_leader {
        loop {
            let batch: Vec<StagedMtcFinalizeItem> = {
                let mut q = coord.queue.lock().unwrap();
                let deadline = Instant::now() + Duration::from_millis(2);
                while q.items.len() < MTC_MICROBATCH_MAX_ORDERS
                    && q.items.len() < coord.active_workers.load(Ordering::SeqCst)
                {
                    let Some(rem) = deadline
                        .checked_duration_since(Instant::now())
                        .filter(|d| !d.is_zero())
                    else {
                        break;
                    };
                    let (guard, _) = coord.queue_cv.wait_timeout(q, rem).unwrap();
                    q = guard;
                }
                if q.items.is_empty() {
                    q.leader_active = false;
                    break;
                }
                std::mem::take(&mut q.items)
            };

            let mut st_batch = shared_state.lock().unwrap();
            let refs: Vec<&StagedMtcFinalizeItem> = batch.iter().collect();
            let outcomes: Vec<Result<(), String>> = refs
                .chunks(MTC_MICROBATCH_MAX_ORDERS)
                .flat_map(|chunk| settle_mtc_items(&mut st_batch, chunk))
                .collect();
            let mut saved = Ok(());
            if outcomes.iter().any(Result::is_ok) {
                st_batch.sync_mtc_http_view();
                (st_batch, saved) = persist_unlocked(shared_state, st_batch);
            }
            drop(st_batch);

            for (it, res) in batch.into_iter().zip(outcomes) {
                let mut slot = it.outcome.0.lock().unwrap();
                *slot = Some(res.and(saved.clone()));
                it.outcome.1.notify_all();
            }

            let mut q = coord.queue.lock().unwrap();
            if q.items.is_empty() {
                q.leader_active = false;
                break;
            }
        }
    }

    let final_res = {
        let mut slot = my_outcome.0.lock().unwrap();
        while slot.is_none() {
            slot = my_outcome.1.wait(slot).unwrap();
        }
        slot.take().unwrap()
    };
    st = shared_state.lock().unwrap();
    (st, final_res)
}

pub(in crate::acme_server) fn finalize(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
    order_id: &str,
) {
    // Pre-verify ML-DSA-65 CSR signature in parallel BEFORE acquiring `shared_state` (`P1`).
    let preverified_csr = preverify_jws_csr_outside_lock(&req.body);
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
    let Some(order) = st.orders.get(order_id).cloned() else {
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
    // Idempotent retry path for already-settled MTC orders (`M13`):
    // - If `order.status == "valid"`, return the finalized order JSON directly without re-billing!
    // - If `order.status == "processing"` with a recorded `SettledMtcOrderProgress`, verify CSR
    //   public key match and resume checkpoint/DER completion without appending a second leaf!
    if order.status == "valid" {
        let resp = format_order_json(&st.base_url, &order);
        let nonce = st.issue_nonce();
        let loc = format!("{}/acme/order/{}", st.base_url, order_id);
        write_http_response(
            stream,
            200,
            "OK",
            "application/json",
            &[("Replay-Nonce", nonce), ("Location", loc)],
            &serde_json::to_vec_pretty(&resp).unwrap(),
        );
        return;
    }
    if order.status == "processing" && st.pending_settled_mtc_orders.contains_key(order_id) {
        let body_val: Value = serde_json::from_slice(&payload).unwrap_or_else(|_| json!({}));
        if let Some(csr_b64) = body_val["csr"].as_str() {
            let Ok(csr_der) = URL_SAFE_NO_PAD.decode(csr_b64) else {
                send_acme_problem(
                    stream,
                    &mut st,
                    400,
                    "urn:ietf:params:acme:error:badCSR",
                    "invalid base64url csr",
                );
                return;
            };
            let verified_csr = match parse_and_verify_mldsa_csr(&csr_der) {
                Ok(c) => c,
                Err(e) => {
                    send_acme_problem(
                        stream,
                        &mut st,
                        403,
                        "urn:ietf:params:acme:error:badCSR",
                        &e,
                    );
                    return;
                }
            };
            let expected_pk = st.pending_settled_mtc_orders[order_id].subject_pk.as_slice();
            if verified_csr.subject_key.as_bytes() != expected_pk {
                send_acme_problem(
                    stream,
                    &mut st,
                    403,
                    "urn:ietf:params:acme:error:badCSR",
                    "retry CSR subject public key does not match settled MTC order",
                );
                return;
            }
        }
        let now_unix = unix_now_secs();
        let (st, ready) =
            ensure_checkpoint(shared_state, st, CheckpointFor::Order(order_id), now_unix);
        let (mut st, done) = match ready {
            Ok(()) => complete_settled_mtc_order_parallel(shared_state, st, order_id, now_unix),
            Err(e) => (st, Err(e)),
        };
        match done {
            Ok((ord_clone, fee_json)) => {
                let mut resp = format_order_json(&st.base_url, &ord_clone);
                resp["rtaFeeReceipt"] = fee_json;
                resp["rtaMtcWindowId"] = json!(st.mtc_window_id);
                let nonce = st.issue_nonce();
                let loc = format!("{}/acme/order/{}", st.base_url, order_id);
                write_http_response(
                    stream,
                    200,
                    "OK",
                    "application/json",
                    &[("Replay-Nonce", nonce), ("Location", loc)],
                    &serde_json::to_vec_pretty(&resp).unwrap(),
                );
            }
            Err(e) => {
                send_acme_problem(
                    stream,
                    &mut st,
                    500,
                    "urn:ietf:params:acme:error:serverInternal",
                    &e,
                );
            }
        }
        return;
    }
    if order.status != "ready" {
        send_acme_problem(
            stream,
            &mut st,
            403,
            "urn:ietf:params:acme:error:orderNotReady",
            &format!("order status is '{}', expected 'ready'", order.status),
        );
        return;
    }
    if order.expires_rfc3339 <= format_rfc3339_from_unix(unix_now_secs()) {
        send_acme_problem(
            stream,
            &mut st,
            403,
            "urn:ietf:params:acme:error:orderNotReady",
            "order has expired",
        );
        return;
    }
    let body_val: Value = serde_json::from_slice(&payload).unwrap_or_else(|_| json!({}));
    if body_val.get("csr").and_then(Value::as_str).is_none() {
        send_acme_problem(
            stream,
            &mut st,
            400,
            "urn:ietf:params:acme:error:malformed",
            "missing csr field",
        );
        return;
    }
    let verified_csr = match preverified_csr {
        Some(Ok(c)) => c,
        Some(Err((code, kind, detail))) => {
            send_acme_problem(stream, &mut st, code, kind, &detail);
            return;
        }
        None => {
            let Some(csr_b64) = body_val["csr"].as_str() else {
                send_acme_problem(
                    stream,
                    &mut st,
                    400,
                    "urn:ietf:params:acme:error:malformed",
                    "missing csr field",
                );
                return;
            };
            let Ok(csr_der) = URL_SAFE_NO_PAD.decode(csr_b64) else {
                send_acme_problem(
                    stream,
                    &mut st,
                    400,
                    "urn:ietf:params:acme:error:badCSR",
                    "invalid base64url csr",
                );
                return;
            };
            match parse_and_verify_mldsa_csr(&csr_der) {
                Ok(c) => c,
                Err(e) => {
                    send_acme_problem(
                        stream,
                        &mut st,
                        403,
                        "urn:ietf:params:acme:error:badCSR",
                        &e,
                    );
                    return;
                }
            }
        }
    };
    if !verified_csr.email_sans.is_empty() {
        send_acme_problem(
            stream,
            &mut st,
            403,
            "urn:ietf:params:acme:error:badCSR",
            "unverified email SANs are forbidden in DV TLS / mTLS certificates",
        );
        return;
    }

    let (cert_profile, validity_days, validity_blocks, allow_uri_sans, mtc_track_opt) =
        match profile_spec(&order.profile_name) {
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
    match (mtc_track_opt.is_some(), &verified_csr.subject_key) {
        (true, CsrSubjectPublicKey::MlDsa44(_)) | (false, CsrSubjectPublicKey::MlDsa65(_)) => {}
        (true, CsrSubjectPublicKey::MlDsa65(_)) => {
            send_acme_problem(
                stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:badCSR",
                "MTC profiles require an RFC 9881 ML-DSA-44 CSR (OID 2.16.840.1.101.3.4.3.17)",
            );
            return;
        }
        (false, CsrSubjectPublicKey::MlDsa44(_)) => {
            send_acme_problem(
                stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:badCSR",
                "classic X.509 profiles require an RFC 9881 ML-DSA-65 CSR (OID 2.16.840.1.101.3.4.3.18)",
            );
            return;
        }
    }
    if !allow_uri_sans && !verified_csr.uri_sans.is_empty() {
        send_acme_problem(
            stream,
            &mut st,
            403,
            "urn:ietf:params:acme:error:badCSR",
            "URI SANs are forbidden on public TLS profiles ('tls-server' / 'shortlived')",
        );
        return;
    }
    let mut final_uri_sans = order.uri_sans.clone();
    // Re-check URI SAN authority at finalize time (the registry may have changed since the
    // order was created): DNS-authority URIs must use a host validated in THIS order.
    for u in &order.uri_sans {
        if let Err(e) =
            authorize_identity_claim(&st.chain.identity_registry, u, acct.account_id, |host| {
                order_validates_host(&order.domains, host)
            })
        {
            send_acme_problem(
                stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:rejectedIdentifier",
                &e,
            );
            return;
        }
    }
    if !verified_csr.uri_sans.is_empty() {
        let mut cu = verified_csr.uri_sans.clone();
        cu.sort();
        cu.dedup();
        let mut ou = order.uri_sans.clone();
        ou.sort();
        ou.dedup();
        if cu != ou {
            send_acme_problem(
                stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:badCSR",
                "CSR URI SANs do not match authorized order URI identifiers",
            );
            return;
        }
        final_uri_sans = ou;
    }

    let mut csr_domains = verified_csr.dns_sans.clone();
    csr_domains.sort();
    csr_domains.dedup();
    let mut ord_domains = order.domains.clone();
    ord_domains.sort();
    ord_domains.dedup();
    if csr_domains != ord_domains {
        send_acme_problem(
            stream,
            &mut st,
            403,
            "urn:ietf:params:acme:error:badCSR",
            &format!(
                "CSR DNS SANs {:?} do not match dACME authorized identifiers {:?}",
                csr_domains, ord_domains
            ),
        );
        return;
    }

    let cn = if verified_csr.subject.common_name.is_empty() {
        ord_domains.first().cloned().unwrap_or_default()
    } else if ord_domains.is_empty() {
        if !final_uri_sans.contains(&verified_csr.subject.common_name) {
            send_acme_problem(
                stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:badCSR",
                "CSR Subject CN must be empty or match an authorized URI SAN on DNS-less Track B orders",
            );
            return;
        }
        verified_csr.subject.common_name.clone()
    } else {
        let lower_cn = verified_csr.subject.common_name.to_lowercase();
        if !ord_domains.contains(&lower_cn) {
            send_acme_problem(
                stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:badCSR",
                "CSR Subject CN must match one of the dACME-validated DNS SANs",
            );
            return;
        }
        lower_cn
    };
    let sanitized_subject = DistinguishedName {
        country: String::new(),
        organization: String::new(),
        common_name: cn,
    };

    // Every order SAN must hold its own dACME attestor quorum (re-checked here as defence in
    // depth; challenge validation only marks an authz valid once the quorum is reached).
    let caa_enforced = st.caa_resolver().is_some();
    let now_unix = unix_now_secs();
    let quorum = st.chain.dacme_quorum();
    for aid in &order.authz_ids {
        let az = &st.authzs[aid];
        if az.status != "valid" {
            send_acme_problem(
                stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:orderNotReady",
                "incomplete authz",
            );
            return;
        }
        // CA/B BR 3.2.2.8: CAA must have been checked within 8 hours before issuance.
        if caa_enforced && now_unix.saturating_sub(az.caa_checked_unix) > CAA_MAX_AGE_SECS {
            let detail = format!(
                "CAA check for '{}' is older than 8 hours; create a new order",
                az.domain
            );
            send_acme_problem(
                stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:caa",
                &detail,
            );
            return;
        }
        let attestors: BTreeSet<NodeId> = az
            .attestations
            .iter()
            .map(|a| a.node_id)
            .filter(|id| st.chain.dacme_attestor_pks.contains_key(id))
            .collect();
        if attestors.len() < quorum {
            let detail = format!(
                "authorization for '{}' holds only {}/{} dACME attestor confirmations",
                az.domain,
                attestors.len(),
                quorum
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
    let spki_der = verified_csr.subject_key.spki_der();
    let spki_alg_tlv = verified_csr.subject_key.spki_alg_tlv().to_vec();
    let spki_sha256: Hash256 = Sha256::digest(&spki_der).into();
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
    let expires_at = target_height + validity_blocks;
    let finalize_utc = x509_now_utc();
    let (nb_unix, na_unix, not_before_utc, not_after_utc) = leaf_validity_window(validity_days);
    let sponsor = st.resolve_sponsor(&acct);

    // ---------------------------------------------------------------------
    // Branch A: Standard IETF PLANTS Merkle Tree Certificate (`mtc*`) (`W4.4`, `P1`)
    // ---------------------------------------------------------------------
    if let Some(mtc_track) = mtc_track_opt {
        let coord = Arc::clone(&st.mtc_microbatch);
        coord.active_workers.fetch_add(1, Ordering::SeqCst);
        let _active_worker_guard = ActiveMtcFinalizeWorkerGuard(Arc::clone(&coord));

        let finalize_gas = if validity_days <= SHORTLIVED_LEAF_VALIDITY_DAYS {
            GAS_COST_MTC_SHORTLIVED
        } else {
            GAS_COST_MTC_ENTRY
        };
        if let Err(e) =
            st.chain
                .preflight_gateway_fee(acct.account_id, sponsor.clone(), finalize_gas)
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
        let max_gen = st.config.mtc_max_entries_per_generation;
        if max_gen > 0
            && st
                .chain
                .cert_registry
                .mtc_logs
                .current_log(mtc_track)
                .tree_size()
                >= max_gen
        {
            let target_log = st
                .chain
                .cert_registry
                .mtc_logs
                .current_log_number(mtc_track);
            let (guard, cp_res) = ensure_checkpoint(
                shared_state,
                st,
                CheckpointFor::LandmarkLog {
                    track: mtc_track,
                    log_number: target_log,
                },
                now_unix,
            );
            st = guard;
            if cp_res.is_ok()
                && st
                    .chain
                    .cert_registry
                    .mtc_logs
                    .current_log_number(mtc_track)
                    == target_log
                && st
                    .chain
                    .cert_registry
                    .mtc_logs
                    .current_log(mtc_track)
                    .tree_size()
                    >= max_gen
            {
                let promoted = matches!(
                    st.promote_checkpointed_mtc_landmark_for_log(
                        mtc_track,
                        target_log,
                        now_unix,
                    ),
                    Ok(Some(_))
                );
                let covered_or_bg_drained = st.config.mtc_landmark_interval_secs > 0
                    || st
                        .chain
                        .cert_registry
                        .mtc_logs
                        .current_log(mtc_track)
                        .landmarks
                        .latest_tree_size()
                        >= st
                            .chain
                            .cert_registry
                            .mtc_logs
                            .current_log(mtc_track)
                            .tree_size();
                let rotated =
                    covered_or_bg_drained && st.rotate_mtc_log_via_block(mtc_track).is_ok();
                if promoted && !rotated {
                    st.persist_snapshot();
                }
            }
        }
        let aia_url = format!("{}/pki/mtc/{}/ca.pem", st.base_url, mtc_track.slug());
        let subject_dn_str = sanitized_subject.display_dn();
        let common_name = sanitized_subject.common_name.clone();
        // Encode `TbsCertificateLogEntry` + TLS wire outside `shared_state.lock()` (`P1`):
        drop(st);
        let encoded_entry_res = (|| -> Result<(Vec<u8>, Vec<u8>), (u16, String)> {
            let tbs_entry = (TbsCertLogEntryParams {
                issuer_ca_id: mtc_track.ca_id(RTA_DEFAULT_PEN),
                track: mtc_track,
                not_before_unix: nb_unix,
                not_after_unix: na_unix,
                common_name,
                dns_sans: csr_domains.clone(),
                ip_sans: Vec::new(),
                uri_sans: final_uri_sans.clone(),
                email_sans: Vec::new(),
                spki_alg_tlv: spki_alg_tlv.clone(),
                spki_sha256,
                subject_key_id: None,
                authority_key_id: None,
                aia_ca_issuers_url: Some(aia_url),
            })
            .encode_entry_with_profile(cert_profile)
            .map_err(|e| (403u16, e))?;
            let tbs_entry_der = tbs_entry.to_der_sequence();
            let entry_tls = MtcLogEntry::new_tbs_cert(tbs_entry)
                .encode()
                .map_err(|e| (400u16, e))?;
            Ok((tbs_entry_der, entry_tls))
        })();
        st = shared_state.lock().unwrap();
        let (tbs_entry_der, entry_tls) = match encoded_entry_res {
            Ok(v) => v,
            Err((code, e)) => {
                send_acme_problem(stream, &mut st, code, "urn:ietf:params:acme:error:badCSR", &e);
                return;
            }
        };
        // Re-verify order wasn't concurrently settled/invalidated while encoding outside lock:
        match st.orders.get(order_id).map(|o| o.status.as_str()) {
            Some("valid") => {
                let ord_clone = st.orders[order_id].clone();
                let resp = format_order_json(&st.base_url, &ord_clone);
                let nonce = st.issue_nonce();
                let loc = format!("{}/acme/order/{}", st.base_url, order_id);
                write_http_response(
                    stream,
                    200,
                    "OK",
                    "application/json",
                    &[("Replay-Nonce", nonce), ("Location", loc)],
                    &serde_json::to_vec_pretty(&resp).unwrap(),
                );
                return;
            }
            Some("ready") => {
                if let Some(ord_mut) = st.orders.get_mut(order_id) {
                    ord_mut.status = "processing".into();
                }
            }
            Some("processing") if st.pending_settled_mtc_orders.contains_key(order_id) => {}
            other => {
                let msg = format!("order status changed to '{:?}', expected 'ready'", other);
                send_acme_problem(
                    stream,
                    &mut st,
                    403,
                    "urn:ietf:params:acme:error:orderNotReady",
                    &msg,
                );
                return;
            }
        }

        if !st.pending_settled_mtc_orders.contains_key(order_id) {
            let item = StagedMtcFinalizeItem {
                order_id: order_id.to_string(),
                account_id: acct.account_id,
                sponsor,
                finalize_gas,
                profile_name: order.profile_name.clone(),
                ord_domains,
                csr_domains,
                final_uri_sans,
                subject_dn: subject_dn_str,
                mtc_track,
                validity_blocks,
                nb_unix,
                na_unix,
                finalize_utc,
                tbs_entry_der,
                entry_tls,
                spki_der,
                spki_sha256,
                subject_pk: verified_csr.subject_key.as_bytes().to_vec(),
                outcome: Arc::new((Mutex::new(None), std::sync::Condvar::new())),
            };
            let (guard, settle_res) =
                execute_mtc_microbatch_settlement(shared_state, st, &coord, item);
            st = guard;
            if let Err(e) = settle_res {
                let (code, kind) = gateway_op_problem(&e);
                send_acme_problem(stream, &mut st, code, kind, &e);
                return;
            }
        }
        drop(_active_worker_guard);

        let (st, ready) =
            ensure_checkpoint(shared_state, st, CheckpointFor::Order(order_id), now_unix);
        let (mut st, done) = match ready {
            Ok(()) => complete_settled_mtc_order_parallel(shared_state, st, order_id, now_unix),
            Err(e) => (st, Err(e)),
        };
        match done {
            Ok((ord_clone, fee_json)) => {
                let mut resp = format_order_json(&st.base_url, &ord_clone);
                resp["rtaFeeReceipt"] = fee_json;
                resp["rtaMtcWindowId"] = json!(st.mtc_window_id);
                let nonce = st.issue_nonce();
                let loc = format!("{}/acme/order/{}", st.base_url, order_id);
                write_http_response(
                    stream,
                    200,
                    "OK",
                    "application/json",
                    &[("Replay-Nonce", nonce), ("Location", loc)],
                    &serde_json::to_vec_pretty(&resp).unwrap(),
                );
            }
            Err(e) => {
                send_acme_problem(
                    stream,
                    &mut st,
                    500,
                    "urn:ietf:params:acme:error:serverInternal",
                    &e,
                );
            }
        }
        return;
    }

    // ---------------------------------------------------------------------
    // Branch B: Threshold-Signed `ML-DSA-65` X.509v3 Certificate
    // ---------------------------------------------------------------------
    let CsrSubjectPublicKey::MlDsa65(subject_pk_65) = verified_csr.subject_key else {
        send_acme_problem(
            stream,
            &mut st,
            403,
            "urn:ietf:params:acme:error:badCSR",
            "classic X.509 profiles require an RFC 9881 ML-DSA-65 CSR (OID 2.16.840.1.101.3.4.3.18)",
        );
        return;
    };
    let signer_set: Vec<NodeId> = (1..=st.chain.ica_transcript.threshold as u32).collect();
    let serial_be = generate_random_serial_16(&mut st.rng);
    let smt_key = cert_smt_key(&st.chain.ica_ski, &serial_be);
    let rec = CtCertRecord {
        serial_bytes: ByteBuf::from(serial_be.clone()),
        subject_dn: sanitized_subject.display_dn(),
        spki_sha256: ByteArray::new(spki_sha256),
        logged_at_height: target_height,
        updated_at_height: target_height,
        expires_at_height: expires_at,
        status: CertLifecycleStatus::Active,
        expires_at_unix_secs: na_unix,
    };
    let cdp_url = format!("{}/pki/crl.pem", st.base_url);
    let aia_url = format!("{}/pki/ica.pem", st.base_url);
    let tbs_der = build_tbs_certificate_der(&TbsCertParams {
        serial_be: serial_be.clone(),
        issuer: st.chain.ica_dn.clone(),
        subject: sanitized_subject,
        not_before_utc,
        not_after_utc,
        subject_pk: subject_pk_65,
        issuer_ski: st.chain.ica_ski,
        profile: cert_profile,
        dns_sans: csr_domains.clone(),
        email_sans: vec![],
        uri_sans: final_uri_sans.clone(),
        crl_dp_url: Some(cdp_url),
        ca_issuers_url: Some(aia_url),
    });

    let base_gas = if order.profile_name == "shortlived" {
        GAS_COST_THRESHOLD_X509_SHORTLIVED
    } else {
        GAS_COST_THRESHOLD_X509
    };
    let finalize_gas = st.chain.next_block_x509_gas(base_gas).unwrap_or(base_gas);
    if let Err(e) = st
        .chain
        .preflight_gateway_fee(acct.account_id, sponsor.clone(), finalize_gas)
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

    let (sig_bytes, _win_slot) = match st.p2p_threshold_sign_tbs(&signer_set, &tbs_der) {
        Ok(s) => s,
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

    let superseded_x509_serials: Vec<Vec<u8>> = final_uri_sans
        .iter()
        .filter_map(|uri| {
            st.chain
                .identity_registry
                .get(uri)
                .and_then(|reg| st.chain.cert_registry.records.get(&*reg.record_key))
                .map(|r| r.serial_bytes.to_vec())
        })
        .collect();
    let mut ops: Vec<SystemOp> = final_uri_sans
        .iter()
        .map(|uri| SystemOp::SupersedeIdentity {
            height: target_height,
            revocation_utc: finalize_utc.clone(),
            identity_uri: uri.clone(),
        })
        .collect();
    ops.push(SystemOp::UpsertCertRecord {
        record_key: ByteArray::new(smt_key),
        height: target_height,
        record: rec,
    });
    ops.push(SystemOp::SetCertOwner {
        serial_be: ByteBuf::from(serial_be.clone()),
        owner: acct.account_id,
    });
    ops.extend(
        csr_domains
            .iter()
            .map(|d| format!("dns:{}", d))
            .chain(final_uri_sans.iter().cloned())
            .map(|uri| SystemOp::BindIdentity {
                record_key: ByteArray::new(smt_key),
                height: target_height,
                owner: acct.account_id,
                identity_uri: uri,
            }),
    );
    let fee_rcpt: GatewayFeeReceipt = match st.chain.settle_gateway_operation(
        GATEWAY_PROPOSER_ACCOUNT,
        GatewayOperation {
            payer_account: acct.account_id,
            sponsor,
            gas_cost: finalize_gas,
            note: format!(
                "acme-finalize:{}:{}",
                order.profile_name,
                ord_domains.join(",")
            ),
            ops,
            at_height: Some(target_height),
        },
    ) {
        Ok((blk, r)) => {
            st.certify_smt_root(blk.height, blk.state_root);
            r
        }
        Err(e) => {
            let (code, kind) = gateway_op_problem(&e);
            send_acme_problem(stream, &mut st, code, kind, &e);
            return;
        }
    };
    for old_s in superseded_x509_serials {
        st.note_revoked_cert_serial(&old_s);
    }
    st.sync_block_header_snapshot();

    let leaf_der = assemble_x509_certificate_der(&tbs_der, &sig_bytes);
    let full_chain_pem = format!(
        "{}{}{}",
        to_pem("CERTIFICATE", &leaf_der),
        to_pem("CERTIFICATE", &st.chain.ica_cert_der),
        to_pem("CERTIFICATE", &st.chain.root_cert_der)
    );
    let cert_id = st.random_id("cert");
    let serial_hex = hex::encode(&serial_be);
    let ari_cert_id = match compute_rfc9773_cert_id_from_der(&leaf_der) {
        Ok(id) => id,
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

    let offloaded_leaf = match st.persist_offloaded_cert_der(&cert_id, &leaf_der) {
        Ok(flag) => flag,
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
    if !offloaded_leaf {
        st.issued_certs_pem_chain
            .insert(cert_id.clone(), full_chain_pem);
        st.mark_wal_pem_chain(&cert_id);
    }
    st.cert_id_to_account
        .insert(cert_id.clone(), acct.account_id);
    st.mark_wal_cert_owner(&cert_id);
    st.cert_ari_by_serial
        .insert(serial_be.clone(), ari_cert_id.clone());
    st.cert_ari_by_id.insert(
        ari_cert_id.clone(),
        CertAriMeta {
            serial_be: ByteBuf::from(serial_be),
            cert_id: cert_id.clone(),
            ari_cert_id: ari_cert_id.clone(),
            profile_name: order.profile_name,
            not_before_unix: nb_unix,
            not_after_unix: na_unix,
            revoked: false,
        },
    );
    st.mark_wal_ari(&ari_cert_id);
    let ord_mut = st.orders.get_mut(order_id).unwrap();
    ord_mut.status = "valid".into();
    ord_mut.cert_id = Some(cert_id);
    ord_mut.cert_serial_hex = Some(serial_hex);
    ord_mut.ari_cert_id = Some(ari_cert_id);
    let ord_clone = ord_mut.clone();
    st.mark_wal_order(order_id);
    st.metrics_certs_issued += 1;
    st.prune_ephemeral_acme_state_if_due(unix_now_secs());
    st.persist_snapshot();

    let mut resp = format_order_json(&st.base_url, &ord_clone);
    resp["rtaFeeReceipt"] = serde_json::to_value(&fee_rcpt).unwrap();
    resp["rtaMtcWindowId"] = json!(st.mtc_window_id);
    let nonce = st.issue_nonce();
    let loc = format!("{}/acme/order/{}", st.base_url, order_id);
    write_http_response(
        stream,
        200,
        "OK",
        "application/json",
        &[("Replay-Nonce", nonce), ("Location", loc)],
        &serde_json::to_vec_pretty(&resp).unwrap(),
    );
}
