use super::*;

pub(in crate::acme_server) fn finalize(
    stream: &mut TcpStream,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
    order_id: &str,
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
        let (mut st, ready) =
            ensure_checkpoint(shared_state, st, CheckpointFor::Order(order_id), now_unix);
        match ready.and_then(|_| st.complete_settled_mtc_order(order_id, now_unix)) {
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
    // Branch A: Standard IETF PLANTS Merkle Tree Certificate (`mtc*`) (`W4.4`)
    // ---------------------------------------------------------------------
    if let Some(mtc_track) = mtc_track_opt {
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
            let (guard, cp_res) =
                ensure_checkpoint(shared_state, st, CheckpointFor::Landmark(mtc_track), now_unix);
            st = guard;
            if cp_res.is_ok() {
                let _ = st.advance_mtc_landmark(mtc_track, now_unix);
                let _ = st.rotate_mtc_log_via_block(mtc_track);
            }
        }
        let target_height = match st.chain.next_block_height() {
            Ok(h) => h,
            Err(e) => {
                let (code, kind) = gateway_op_problem(&e);
                send_acme_problem(stream, &mut st, code, kind, &e);
                return;
            }
        };
        let expires_at = target_height + validity_blocks;
        let aia_url = format!("{}/pki/mtc/{}/ca.pem", st.base_url, mtc_track.slug());
        let tbs_entry = match (TbsCertLogEntryParams {
            issuer_ca_id: mtc_track.ca_id(QTN_DEFAULT_PEN),
            track: mtc_track,
            not_before_unix: nb_unix,
            not_after_unix: na_unix,
            common_name: sanitized_subject.common_name.clone(),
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
        {
            Ok(e) => e,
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
        let tbs_entry_der = tbs_entry.to_der_sequence();
        let mtc_entry = MtcLogEntry::new_tbs_cert(tbs_entry.clone());
        let entry_tls = match mtc_entry.encode() {
            Ok(b) => b,
            Err(e) => {
                send_acme_problem(
                    stream,
                    &mut st,
                    400,
                    "urn:ietf:params:acme:error:badCSR",
                    &e,
                );
                return;
            }
        };
        let log_no = st
            .chain
            .cert_registry
            .mtc_logs
            .current_log_number(mtc_track);
        let index = st
            .chain
            .cert_registry
            .mtc_logs
            .current_log(mtc_track)
            .tree_size();
        let serial_u64 = match encode_mtc_serial(log_no, index) {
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
        let serial_be = serial_u64.to_be_bytes().to_vec();
        let smt_key = cert_smt_key(
            &mtc_issuer_ski_20(&mtc_track.ca_id(QTN_DEFAULT_PEN)),
            &serial_be,
        );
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

        let superseded_mtc_serials: Vec<Vec<u8>> = final_uri_sans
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
        ops.push(SystemOp::AppendMtcLogEntry {
            track: mtc_track,
            expected_log_number: log_no,
            expected_index: index,
            entry_tls: ByteBuf::from(entry_tls),
            record_key: ByteArray::new(smt_key),
            height: target_height,
            record: rec,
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
                    "acme-finalize-mtc:{}:{}",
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
        for old_s in superseded_mtc_serials {
            st.note_revoked_cert_serial(&old_s);
        }
        st.sync_block_header_snapshot();
        st.sync_mtc_http_view();

        // Persist committed leaf position & fee receipt BEFORE attempting external cosigning
        // or DER assembly so any post-settlement error or crash resumes idempotently (`M13`):
        let cert_id = st.random_id("cert");
        let fee_rcpt_json = serde_json::to_string(&fee_rcpt).unwrap_or_else(|_| "{}".into());
        st.pending_settled_mtc_orders.insert(
            order_id.to_string(),
            SettledMtcOrderProgress {
                order_id: order_id.to_string(),
                cert_id,
                track: mtc_track,
                log_number: log_no,
                index,
                serial_u64,
                tbs_entry_der: ByteBuf::from(tbs_entry_der),
                spki_der: ByteBuf::from(spki_der),
                subject_pk: ByteArray::new(verified_csr.subject_pk),
                not_before_unix: nb_unix,
                not_after_unix: na_unix,
                fee_receipt_json: fee_rcpt_json,
            },
        );
        if let Some(ord_mut) = st.orders.get_mut(order_id) {
            ord_mut.status = "processing".into();
        }
        st.persist_snapshot();

        let (mut st, ready) =
            ensure_checkpoint(shared_state, st, CheckpointFor::Order(order_id), now_unix);
        match ready.and_then(|_| st.complete_settled_mtc_order(order_id, now_unix)) {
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
    }
    st.cert_id_to_account
        .insert(cert_id.clone(), acct.account_id);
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
    let ord_mut = st.orders.get_mut(order_id).unwrap();
    ord_mut.status = "valid".into();
    ord_mut.cert_id = Some(cert_id);
    ord_mut.cert_serial_hex = Some(serial_hex);
    ord_mut.ari_cert_id = Some(ari_cert_id);
    let ord_clone = ord_mut.clone();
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
