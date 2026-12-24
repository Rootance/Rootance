use super::*;

struct ActiveMtcFinalizeWorkerGuard(Arc<MtcFinalizeBatchCoordinator>);

impl Drop for ActiveMtcFinalizeWorkerGuard {
    fn drop(&mut self) {
        self.0.active_workers.fetch_sub(1, Ordering::SeqCst);
        self.0.queue_cv.notify_all();
    }
}

/// Pre-decodes and cryptographically verifies the `ML-DSA-65` CSR (`~90 us` lattice signature
/// check) outside `shared_state.lock()` so concurrent `POST /acme/finalize/{id}` workers scale
/// linearly across CPU cores (`P1`).
fn preverify_jws_csr_outside_lock(
    raw_jws_body: &[u8],
) -> Option<Result<crate::csr::VerifiedPkcs10Csr, (u16, &'static str, String)>> {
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
        parse_and_verify_mldsa65_csr(&csr_der)
            .map_err(|e| (403, "urn:ietf:params:acme:error:badCSR", e)),
    )
}

// Encoding and queueing release the gateway lock. Recheck first-come URI ownership against
// the ledger that will actually settle this payer, including any earlier payer in this batch.
fn recheck_mtc_uris(st: &AcmeGatewayState, item: &StagedMtcFinalizeItem) -> Result<(), String> {
    for uri in &item.final_uri_sans {
        authorize_identity_claim(&st.chain.identity_registry, uri, item.account_id, |host| {
            order_validates_host(&item.ord_domains, host)
        })?;
    }
    Ok(())
}

fn settle_single_staged_mtc_item(
    st: &mut AcmeGatewayState,
    item: &StagedMtcFinalizeItem,
) -> Result<(), String> {
    recheck_mtc_uris(st, item)?;
    let target_height = st.chain.next_block_height()?;
    let expires_at = target_height + item.validity_blocks;
    let log_no = st
        .chain
        .cert_registry
        .mtc_logs
        .current_log_number(item.mtc_track);
    let index = st
        .chain
        .cert_registry
        .mtc_logs
        .current_log(item.mtc_track)
        .tree_size();
    let serial_u64 = encode_mtc_serial(log_no, index)?;
    let serial_be = serial_u64.to_be_bytes().to_vec();
    let smt_key = cert_smt_key(
        &mtc_issuer_ski_20(&item.mtc_track.ca_id(QTN_DEFAULT_PEN)),
        &serial_be,
    );
    let rec = CtCertRecord {
        serial_bytes: ByteBuf::from(serial_be),
        subject_dn: item.subject_dn.clone(),
        spki_sha256: ByteArray::new(item.spki_sha256),
        logged_at_height: target_height,
        updated_at_height: target_height,
        expires_at_height: expires_at,
        status: CertLifecycleStatus::Active,
        expires_at_unix_secs: item.na_unix,
    };
    let superseded_mtc_serials: Vec<Vec<u8>> = item
        .final_uri_sans
        .iter()
        .filter_map(|uri| {
            st.chain
                .identity_registry
                .get(uri)
                .and_then(|reg| st.chain.cert_registry.records.get(&*reg.record_key))
                .map(|r| r.serial_bytes.to_vec())
        })
        .collect();
    let mut ops: Vec<SystemOp> = item
        .final_uri_sans
        .iter()
        .map(|uri| SystemOp::SupersedeIdentity {
            height: target_height,
            revocation_utc: item.finalize_utc.clone(),
            identity_uri: uri.clone(),
        })
        .collect();
    ops.push(SystemOp::AppendMtcLogEntry {
        track: item.mtc_track,
        expected_log_number: log_no,
        expected_index: index,
        entry_tls: ByteBuf::from(item.entry_tls.clone()),
        record_key: ByteArray::new(smt_key),
        height: target_height,
        record: rec,
        owner: item.account_id,
    });
    ops.extend(
        item.csr_domains
            .iter()
            .map(|d| format!("dns:{}", d))
            .chain(item.final_uri_sans.iter().cloned())
            .map(|uri| SystemOp::BindIdentity {
                record_key: ByteArray::new(smt_key),
                height: target_height,
                owner: item.account_id,
                identity_uri: uri,
            }),
    );
    let (blk, fee_rcpt) = st.chain.settle_gateway_operation(
        GATEWAY_PROPOSER_ACCOUNT,
        GatewayOperation {
            payer_account: item.account_id,
            sponsor: item.sponsor.clone(),
            gas_cost: item.finalize_gas,
            note: format!(
                "acme-finalize-mtc:{}:{}",
                item.profile_name,
                item.ord_domains.join(",")
            ),
            ops,
            at_height: Some(target_height),
        },
    )?;
    st.certify_smt_root(blk.height, blk.state_root);
    for old_s in superseded_mtc_serials {
        st.note_revoked_cert_serial(&old_s);
    }
    st.sync_block_header_snapshot();
    let cert_id = st.random_id("cert");
    let fee_rcpt_json = serde_json::to_string(&fee_rcpt).unwrap_or_else(|_| "{}".into());
    st.pending_settled_mtc_orders.insert(
        item.order_id.clone(),
        SettledMtcOrderProgress {
            order_id: item.order_id.clone(),
            cert_id,
            track: item.mtc_track,
            log_number: log_no,
            index,
            serial_u64,
            tbs_entry_der: ByteBuf::from(item.tbs_entry_der.clone()),
            spki_der: ByteBuf::from(item.spki_der.clone()),
            subject_pk: ByteArray::new(item.subject_pk),
            not_before_unix: item.nb_unix,
            not_after_unix: item.na_unix,
            fee_receipt_json: fee_rcpt_json,
        },
    );
    if let Some(ord_mut) = st.orders.get_mut(&item.order_id) {
        ord_mut.status = "processing".into();
    }
    st.mark_wal_order(&item.order_id);
    st.mark_wal_pending_mtc_upsert(&item.order_id);
    Ok(())
}

// Attribute prepaid Gas in arrival order, as for sequential settlements at the block rate.
fn mtc_order_receipt(
    batch: &GatewayFeeReceipt,
    prepaid_left: &mut u64,
    gas: u64,
) -> GatewayFeeReceipt {
    let prepaid = gas.min(*prepaid_left);
    *prepaid_left -= prepaid;
    let minted = gas - prepaid;
    GatewayFeeReceipt {
        gas_consumed: gas,
        gas_minted: minted,
        total_burned_uqtn: minted
            .checked_mul(batch.gas_mint_rate_uqtn)
            .expect("individual burn is bounded by the settled batch burn"),
        ..batch.clone()
    }
}

#[test]
fn mtc_sponsored_receipts_partition_the_batch_burn() {
    let batch = GatewayFeeReceipt {
        payer_account: AccountId::GATEWAY_PROPOSER,
        sponsored: true,
        sponsor_id: Some("sponsor".into()),
        gas_consumed: 9,
        gas_minted: 5,
        gas_mint_rate_uqtn: 10,
        total_burned_uqtn: 50,
        block_height: 1,
    };
    let mut prepaid = batch.gas_consumed - batch.gas_minted;
    let receipts = [2, 5, 2].map(|cost| mtc_order_receipt(&batch, &mut prepaid, cost));
    assert_eq!(receipts.each_ref().map(|r| r.gas_minted), [0, 3, 2]);
    assert_eq!(
        receipts.iter().map(|r| r.total_burned_uqtn).sum::<u64>(),
        batch.total_burned_uqtn
    );
}

/// Settles a group of `>= 2` concurrent MTC finalize items sharing the SAME `(payer_account, sponsor)`
/// into **ONE finalized block** (`1` `43-of-64` consensus signature, `1` group-commit `append.wal`
/// frame), falling back to individual settlement if the combined block fails (`P1`).
fn settle_payer_group_mtc_items(
    st: &mut AcmeGatewayState,
    group: &[&StagedMtcFinalizeItem],
) -> Vec<Result<(), String>> {
    if group.len() == 1 {
        let res = settle_single_staged_mtc_item(st, group[0]);
        if res.is_err() && !st.pending_settled_mtc_orders.contains_key(&group[0].order_id) {
            if let Some(ord_mut) = st.orders.get_mut(&group[0].order_id) {
                if ord_mut.status == "processing" {
                    ord_mut.status = "ready".into();
                    st.mark_wal_order(&group[0].order_id);
                }
            }
        }
        return vec![res];
    }

    let combined_try = (|| -> Result<Vec<(u16, u64, u64)>, String> {
        let target_height = st.chain.next_block_height()?;
        let mut next_idx_a = st
            .chain
            .cert_registry
            .mtc_logs
            .current_log(MtcCaTrack::TrackAPublicWebPki)
            .tree_size();
        let mut next_idx_b = st
            .chain
            .cert_registry
            .mtc_logs
            .current_log(MtcCaTrack::TrackBSovereignAgent)
            .tree_size();
        let log_a = st
            .chain
            .cert_registry
            .mtc_logs
            .current_log_number(MtcCaTrack::TrackAPublicWebPki);
        let log_b = st
            .chain
            .cert_registry
            .mtc_logs
            .current_log_number(MtcCaTrack::TrackBSovereignAgent);

        let mut total_gas = 0u64;
        let mut combined_ops = Vec::with_capacity(group.len() * 3);
        let mut assigned = Vec::with_capacity(group.len());
        let mut superseded_all: Vec<Vec<u8>> = Vec::new();
        let mut seen_uris_in_batch = BTreeSet::new();

        for item in group {
            recheck_mtc_uris(st, item)?;
            total_gas = total_gas
                .checked_add(item.finalize_gas)
                .ok_or("BATCH_GAS_OVERFLOW")?;
            if total_gas > MAX_BLOCK_GAS {
                return Err("BATCH_EXCEEDS_MAX_BLOCK_GAS".into());
            }
            let (log_no, index) = match item.mtc_track {
                MtcCaTrack::TrackAPublicWebPki => {
                    let i = next_idx_a;
                    next_idx_a += 1;
                    (log_a, i)
                }
                MtcCaTrack::TrackBSovereignAgent => {
                    let i = next_idx_b;
                    next_idx_b += 1;
                    (log_b, i)
                }
            };
            let serial_u64 = encode_mtc_serial(log_no, index)?;
            let serial_be = serial_u64.to_be_bytes().to_vec();
            let smt_key = cert_smt_key(
                &mtc_issuer_ski_20(&item.mtc_track.ca_id(QTN_DEFAULT_PEN)),
                &serial_be,
            );
            let expires_at = target_height + item.validity_blocks;
            let rec = CtCertRecord {
                serial_bytes: ByteBuf::from(serial_be),
                subject_dn: item.subject_dn.clone(),
                spki_sha256: ByteArray::new(item.spki_sha256),
                logged_at_height: target_height,
                updated_at_height: target_height,
                expires_at_height: expires_at,
                status: CertLifecycleStatus::Active,
                expires_at_unix_secs: item.na_unix,
            };
            for uri in &item.final_uri_sans {
                if !seen_uris_in_batch.insert(uri.clone()) {
                    return Err("DUPLICATE_URI_IN_MICROBATCH".into());
                }
                if let Some(old_s) = st
                    .chain
                    .identity_registry
                    .get(uri)
                    .and_then(|reg| st.chain.cert_registry.records.get(&*reg.record_key))
                    .map(|r| r.serial_bytes.to_vec())
                {
                    superseded_all.push(old_s);
                }
                combined_ops.push(SystemOp::SupersedeIdentity {
                    height: target_height,
                    revocation_utc: item.finalize_utc.clone(),
                    identity_uri: uri.clone(),
                });
            }
            combined_ops.push(SystemOp::AppendMtcLogEntry {
                track: item.mtc_track,
                expected_log_number: log_no,
                expected_index: index,
                entry_tls: ByteBuf::from(item.entry_tls.clone()),
                record_key: ByteArray::new(smt_key),
                height: target_height,
                record: rec,
                owner: item.account_id,
            });
            for uri in item
                .csr_domains
                .iter()
                .map(|d| format!("dns:{}", d))
                .chain(item.final_uri_sans.iter().cloned())
            {
                if uri.starts_with("dns:") && !seen_uris_in_batch.insert(uri.clone()) {
                    return Err("DUPLICATE_DNS_URI_IN_MICROBATCH".into());
                }
                combined_ops.push(SystemOp::BindIdentity {
                    record_key: ByteArray::new(smt_key),
                    height: target_height,
                    owner: item.account_id,
                    identity_uri: uri,
                });
            }
            assigned.push((log_no, index, serial_u64));
        }

        let first = group[0];
        let (blk, batch_rcpt) = st.chain.settle_gateway_operation(
            GATEWAY_PROPOSER_ACCOUNT,
            GatewayOperation {
                payer_account: first.account_id,
                sponsor: first.sponsor.clone(),
                gas_cost: total_gas,
                note: format!("acme-finalize-mtc-batch:n={}", group.len()),
                ops: combined_ops,
                at_height: Some(target_height),
            },
        )?;
        st.certify_smt_root(blk.height, blk.state_root);
        for old_s in superseded_all {
            st.note_revoked_cert_serial(&old_s);
        }
        st.sync_block_header_snapshot();

        let mut prepaid_left = batch_rcpt.gas_consumed - batch_rcpt.gas_minted;
        for (item, (log_no, index, serial_u64)) in group.iter().zip(assigned.iter().copied()) {
            let per_item_rcpt =
                mtc_order_receipt(&batch_rcpt, &mut prepaid_left, item.finalize_gas);
            let fee_rcpt_json =
                serde_json::to_string(&per_item_rcpt).unwrap_or_else(|_| "{}".into());
            let cert_id = st.random_id("cert");
            st.pending_settled_mtc_orders.insert(
                item.order_id.clone(),
                SettledMtcOrderProgress {
                    order_id: item.order_id.clone(),
                    cert_id,
                    track: item.mtc_track,
                    log_number: log_no,
                    index,
                    serial_u64,
                    tbs_entry_der: ByteBuf::from(item.tbs_entry_der.clone()),
                    spki_der: ByteBuf::from(item.spki_der.clone()),
                    subject_pk: ByteArray::new(item.subject_pk),
                    not_before_unix: item.nb_unix,
                    not_after_unix: item.na_unix,
                    fee_receipt_json: fee_rcpt_json,
                },
            );
            if let Some(ord_mut) = st.orders.get_mut(&item.order_id) {
                ord_mut.status = "processing".into();
            }
            st.mark_wal_order(&item.order_id);
            st.mark_wal_pending_mtc_upsert(&item.order_id);
        }
        Ok(assigned)
    })();

    if combined_try.is_ok() {
        return vec![Ok(()); group.len()];
    }

    // Automatic per-item isolation fallback so one invalid/unfunded order never fails siblings!
    let mut results = Vec::with_capacity(group.len());
    for item in group {
        let r = settle_single_staged_mtc_item(st, item);
        if r.is_err() && !st.pending_settled_mtc_orders.contains_key(&item.order_id) {
            if let Some(ord_mut) = st.orders.get_mut(&item.order_id) {
                if ord_mut.status == "processing" {
                    ord_mut.status = "ready".into();
                    st.mark_wal_order(&item.order_id);
                }
            }
        }
        results.push(r);
    }
    results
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
        let res = settle_single_staged_mtc_item(&mut st, &item);
        if res.is_ok() {
            st.sync_mtc_http_view();
            st.persist_snapshot();
        } else if !st.pending_settled_mtc_orders.contains_key(&item.order_id) {
            if let Some(ord_mut) = st.orders.get_mut(&item.order_id) {
                if ord_mut.status == "processing" {
                    ord_mut.status = "ready".into();
                    st.mark_wal_order(&item.order_id);
                }
            }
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
                while q.items.len() < 64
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
            // Group items by `(account_id, sponsor)` preserving arrival order within each group.
            let mut groups: Vec<(
                (AccountId, Option<(AccountId, String)>),
                Vec<usize>,
            )> = Vec::new();
            for (idx, it) in batch.iter().enumerate() {
                let key = (it.account_id, it.sponsor.clone());
                if let Some((_, indices)) = groups.iter_mut().find(|(k, _)| *k == key) {
                    indices.push(idx);
                } else {
                    groups.push((key, vec![idx]));
                }
            }
            let mut outcomes: Vec<Option<Result<(), String>>> = vec![None; batch.len()];
            let mut settled_any = false;
            for (_, indices) in groups {
                let refs: Vec<&StagedMtcFinalizeItem> =
                    indices.iter().map(|&i| &batch[i]).collect();
                let group_res = settle_payer_group_mtc_items(&mut st_batch, &refs);
                for (i, r) in indices.into_iter().zip(group_res) {
                    if r.is_ok() {
                        settled_any = true;
                    }
                    outcomes[i] = Some(r);
                }
            }
            if settled_any {
                st_batch.sync_mtc_http_view();
                st_batch.persist_snapshot();
            }
            drop(st_batch);

            for (it, res_opt) in batch.into_iter().zip(outcomes) {
                let res = res_opt.unwrap_or_else(|| Err("MICROBATCH_MISSING_OUTCOME".into()));
                let mut slot = it.outcome.0.lock().unwrap();
                *slot = Some(res);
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
    stream: &mut TcpStream,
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
            let verified_csr = match parse_and_verify_mldsa65_csr(&csr_der) {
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
            let expected_pk = *st.pending_settled_mtc_orders[order_id].subject_pk;
            if verified_csr.subject_pk != expected_pk {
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
                resp["qtnFeeReceipt"] = fee_json;
                resp["qtnMtcWindowId"] = json!(st.mtc_window_id);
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
            match parse_and_verify_mldsa65_csr(&csr_der) {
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
    let spki_der = encode_spki_ml_dsa_65(&verified_csr.subject_pk);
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
                let _ = st.promote_checkpointed_mtc_landmark_for_log(
                    mtc_track,
                    target_log,
                    now_unix,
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
                if covered_or_bg_drained {
                    let _ = st.rotate_mtc_log_via_block(mtc_track);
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
                issuer_ca_id: mtc_track.ca_id(QTN_DEFAULT_PEN),
                track: mtc_track,
                not_before_unix: nb_unix,
                not_after_unix: na_unix,
                common_name,
                dns_sans: csr_domains.clone(),
                ip_sans: Vec::new(),
                uri_sans: final_uri_sans.clone(),
                email_sans: Vec::new(),
                spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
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
                subject_pk: verified_csr.subject_pk,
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
                resp["qtnFeeReceipt"] = fee_json;
                resp["qtnMtcWindowId"] = json!(st.mtc_window_id);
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
        subject_pk: verified_csr.subject_pk,
        issuer_ski: st.chain.ica_ski,
        profile: cert_profile,
        dns_sans: csr_domains.clone(),
        email_sans: vec![],
        uri_sans: final_uri_sans.clone(),
        crl_dp_url: Some(cdp_url),
        ca_issuers_url: Some(aia_url),
    });

    let finalize_gas = if order.profile_name == "shortlived" {
        GAS_COST_THRESHOLD_X509_SHORTLIVED
    } else {
        GAS_COST_THRESHOLD_X509
    };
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
    st.prune_expired_ephemeral_acme_state(unix_now_secs());
    st.persist_snapshot();

    let mut resp = format_order_json(&st.base_url, &ord_clone);
    resp["qtnFeeReceipt"] = serde_json::to_value(&fee_rcpt).unwrap();
    resp["qtnMtcWindowId"] = json!(st.mtc_window_id);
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
