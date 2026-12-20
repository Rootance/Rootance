use super::*;

pub(super) fn account_proof(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<QtnConsensusState>>,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    let id_str = &p["/rpc/account/".len()..p.len() - "/proof".len()];
    let acct_id = match AccountId::from_base64url(id_str) {
        Ok(a) => a,
        Err(e) => {
            write_json(
                stream,
                400,
                "Bad Request",
                json!({ "error": format!("invalid AccountId: {e}") }),
            );
            return;
        }
    };
    let state_key = acct_state_key(&acct_id);
    let Some(anchored) =
        query_archive_blocking(archive, |tx| ArchiveRequest::ProveState(state_key, tx))
    else {
        write_json(
            stream,
            503,
            "Service Unavailable",
            json!({ "error": "storage proof engine unavailable" }),
        );
        return;
    };
    write_state_proof(stream, req, state, archive, &anchored, |body| {
        body["account_id"] = json!(acct_id.to_string());
        let decoded_acct = match &anchored.proof {
            QtnVerifiableStateProof::Inclusion { encoded_value, .. } => {
                decode_acct_value(&acct_id, encoded_value.as_slice()).ok()
            }
            QtnVerifiableStateProof::Exclusion { .. } => None,
        };
        if let Some(a) = decoded_acct {
            body["exists"] = json!(true);
            body["account"] = json!({
                "account_id": a.account_id.to_string(),
                "liquid_uqtn": a.liquid_uqtn,
                "locked_bond_uqtn": a.locked_bond_uqtn,
                "locked_governance_gas": a.locked_governance_gas,
                "stake_sheet": a.stake_sheet,
                "minted_gas": a.minted_gas,
                "received_gas": a.received_gas,
                "total_gas": a.total_gas(),
                "tx_nonce": a.tx_nonce,
                "pq_lock": a.pq_lock,
                "is_l2_signer": a.is_l2_signer,
                "credential_count": a.credentials.len(),
            });
        } else {
            body["exists"] = json!(false);
        }
    });
}

pub(super) fn account(
    stream: &mut TcpStream,
    auth_handle: &RwLock<Arc<ChainAuthSnapshot>>,
    p: &str,
) {
    let id_str = &p["/rpc/account/".len()..];
    let acct_id = match AccountId::from_base64url(id_str) {
        Ok(a) => a,
        Err(e) => {
            write_json(
                stream,
                400,
                "Bad Request",
                json!({ "error": format!("invalid AccountId: {e}") }),
            );
            return;
        }
    };
    let auth_snap = auth_handle.read().unwrap().clone();
    if let Some(a) = auth_snap.get_account(&acct_id) {
        write_json(
            stream,
            200,
            "OK",
            json!({
                "account_id": a.account_id.to_string(),
                "liquid_uqtn": a.liquid_uqtn,
                "locked_bond_uqtn": a.locked_bond_uqtn,
                "locked_governance_gas": a.locked_governance_gas,
                "stake_sheet": a.stake_sheet,
                "minted_gas": a.minted_gas,
                "received_gas": a.received_gas,
                "total_gas": a.total_gas(),
                "tx_nonce": a.tx_nonce,
                "pq_lock": a.pq_lock,
                "is_l2_signer": a.is_l2_signer,
                "credential_count": a.credentials.len(),
            }),
        );
    } else {
        write_json(
            stream,
            404,
            "Not Found",
            json!({ "error": "account not found" }),
        );
    }
}

pub(super) fn certificate(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<QtnConsensusState>>,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    let smt_hex = &p["/rpc/cert/".len()..p.len() - "/proof".len()];
    let smt_key = match parse_hex_32(smt_hex, "smt_key") {
        Ok(k) => k,
        Err(e) => {
            write_json(stream, 400, "Bad Request", json!({ "error": e }));
            return;
        }
    };
    let state_key = cert_state_key(&smt_key);
    let Some(anchored) =
        query_archive_blocking(archive, |tx| ArchiveRequest::ProveState(state_key, tx))
    else {
        write_json(
            stream,
            503,
            "Service Unavailable",
            json!({ "error": "storage proof engine unavailable" }),
        );
        return;
    };
    write_state_proof(stream, req, state, archive, &anchored, |body| {
        body["smt_key_hex"] = json!(hex::encode(smt_key));
        let decoded_cert = match &anchored.proof {
            QtnVerifiableStateProof::Inclusion { encoded_value, .. } => {
                decode_cert_value(&smt_key, encoded_value.as_slice()).ok()
            }
            QtnVerifiableStateProof::Exclusion { .. } => None,
        };
        if let Some(cs) = decoded_cert {
            let (status, reason_code) = match cs.record.status {
                CertLifecycleStatus::PendingIssuance { .. } => ("pending", None),
                CertLifecycleStatus::CanceledIssuance { reason_code, .. } => {
                    ("canceled", Some(reason_code))
                }
                CertLifecycleStatus::Active => ("active", None),
                CertLifecycleStatus::Revoked { reason_code } => ("revoked", Some(reason_code)),
            };
            body["status"] = json!(status);
            body["revocation_reason_code"] = json!(reason_code);
            body["owner_account_id"] = json!(cs.owner.map(|o| o.to_string()));
            body["serial_hex"] = json!(hex::encode(&cs.record.serial_bytes));
            body["subject_dn"] = json!(cs.record.subject_dn);
            body["logged_at_height"] = json!(cs.record.logged_at_height);
            body["updated_at_height"] = json!(cs.record.updated_at_height);
            body["expires_at_height"] = json!(cs.record.expires_at_height);
            body["revocation_date"] = json!(cs.revocation_date);
        } else {
            body["status"] = json!("never_issued");
        }
    });
}

pub(super) fn app(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<QtnConsensusState>>,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    use qtn_core::qvsp::{AppAnchor, AppProof, AppQuery};
    let path = p.split_once("/app/").unwrap().1;
    let keys = match AppQuery::proof_keys(path) {
        Ok(keys) => keys,
        Err(e) => return write_json(stream, 400, "Bad Request", json!({"error":e})),
    };
    let known = match parse_query_u64(&req.query, "known_landmark") {
        Ok(v) => v,
        Err(e) => return write_json(stream, 400, "Bad Request", json!({"error":e})),
    };
    let cbor = wants_cbor(req);
    let result = (|| -> Result<Vec<u8>, String> {
        let rows = query_archive_blocking(archive, |tx| {
            ArchiveRequest::ProveStateMany(keys.clone(), tx)
        })
        .ok_or("state proof unavailable")?;
        if rows.len() != keys.len() {
            return Err("incomplete QVSP batch".into());
        }
        let mut common = None;
        let mut paths = Vec::with_capacity(keys.len());
        for (key, r) in keys.into_iter().zip(rows) {
            if r.state_key != key || common.as_ref().is_some_and(|a| a != &r.anchor) {
                return Err("QVSP commit changed during proof assembly".into());
            }
            common = Some(r.anchor);
            paths.push(
                cbor2::to_canonical_vec(&r.proof)
                    .map_err(|e| e.to_string())?
                    .into(),
            );
        }
        let a = common.ok_or("missing QVSP anchor")?;
        let (header, auth) = build_simplex_header_and_auth(
            state,
            archive,
            a.height,
            known,
            wants_omit_pks(req),
            true,
        )
        .filter(|(h, _)| {
            h.height == a.height
                && h.state_root == a.state_root
                && h.simplex_digest() == *a.simplex_digest
        })
        .ok_or("QVSP finality unavailable")?;
        let anchor = AppAnchor::Simplex {
            header: Box::new(header),
            auth: Box::new(auth),
        };
        AppProof { anchor, paths }.response(cbor)
    })();
    match result {
        Ok(bytes) => write_http_response(
            stream,
            200,
            "OK",
            if cbor {
                "application/cbor"
            } else {
                "application/json"
            },
            &bytes,
        ),
        Err(e) => write_json(stream, 503, "Service Unavailable", json!({"error": e})),
    }
}

pub(super) fn state_proof(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<QtnConsensusState>>,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    let key_hex = &p["/rpc/state/proof/".len()..];
    let state_key = match parse_hex_32(key_hex, "state_key") {
        Ok(k) => k,
        Err(e) => {
            write_json(stream, 400, "Bad Request", json!({ "error": e }));
            return;
        }
    };
    let Some(anchored) =
        query_archive_blocking(archive, |tx| ArchiveRequest::ProveState(state_key, tx))
    else {
        write_json(
            stream,
            503,
            "Service Unavailable",
            json!({ "error": "storage proof engine unavailable" }),
        );
        return;
    };
    write_state_proof(stream, req, state, archive, &anchored, |_| {});
}

pub(super) fn block_mmb(stream: &mut TcpStream, archive: Option<&ArchiveSender>, p: &str) {
    let idx_str = &p["/rpc/mmb/block/".len()..p.len() - "/proof".len()];
    let Ok(leaf_idx) = idx_str.parse::<u64>() else {
        write_json(
            stream,
            400,
            "Bad Request",
            json!({ "error": "invalid BlockMmb leaf_idx" }),
        );
        return;
    };
    let Some(anchored) =
        query_archive_blocking(archive, |tx| ArchiveRequest::ProveBlockMmb(leaf_idx, tx))
    else {
        write_json(
            stream,
            404,
            "Not Found",
            json!({ "error": format!("BlockMmb leaf {leaf_idx} proof not found") }),
        );
        return;
    };
    write_json(
        stream,
        200,
        "OK",
        serialize_anchored_mmb_proof_json(&anchored),
    );
}
