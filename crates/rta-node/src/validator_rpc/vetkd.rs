use super::*;

pub(super) fn keys(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<QtnConsensusState>>,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    let requested = p
        .strip_prefix("/pki/vetkd/keys/")
        .or_else(|| p.strip_prefix("/rpc/vetkd/keys/"));
    let known_lm = match parse_query_u64(&req.query, "known_landmark") {
        Ok(v) => v,
        Err(e) => return write_json(stream, 400, "Bad Request", json!({ "error": e })),
    };
    let omit = wants_omit_pks(req);
    let (legacy_key_bytes, legacy_mpk) = state.lock().unwrap().legacy_vetkd_mpk();
    let legacy_key_hex = hex::encode(legacy_key_bytes);

    let (keys_to_prove, is_specific_registered) = if let Some(req_id) = requested {
        if req_id == legacy_key_hex {
            (
                vec![
                    global_state_key(),
                    rta_core::state_delta::vetkd_directory_state_key(),
                ],
                None,
            )
        } else {
            let Ok(parsed) = parse_hex_32(req_id, "key_id") else {
                return write_json(
                    stream,
                    404,
                    "Not Found",
                    json!({ "error": "UNKNOWN_MASTER" }),
                );
            };
            (
                vec![
                    rta_core::state_delta::vetkd_master_state_key(&parsed),
                    rta_core::state_delta::vetkd_budget_state_key(&parsed),
                    rta_core::state_delta::vetkd_directory_state_key(),
                ],
                Some(parsed),
            )
        }
    } else {
        (
            vec![
                global_state_key(),
                rta_core::state_delta::vetkd_directory_state_key(),
            ],
            None,
        )
    };

    let Some(anchored_vec) = query_archive_blocking(archive, |tx| {
        ArchiveRequest::ProveStateMany(keys_to_prove, tx)
    }) else {
        return write_json(
            stream,
            503,
            "Service Unavailable",
            json!({ "error": "storage proof engine unavailable" }),
        );
    };
    let primary = &anchored_vec[0];
    let Some((header, auth)) =
        build_simplex_header_and_auth(state, archive, primary.anchor.height, known_lm, omit, true)
            .filter(|(h, _)| {
                h.height == primary.anchor.height
                    && h.state_root == primary.anchor.state_root
                    && h.simplex_digest() == *primary.anchor.simplex_digest
            })
    else {
        return write_json(
            stream,
            503,
            "Service Unavailable",
            json!({ "error": "state finality unavailable" }),
        );
    };

    let serialize_leaf_only_state_proof_json = |anc: &AnchoredStateProof| -> serde_json::Value {
        let proof_cbor_hex = cbor2::to_canonical_vec(&anc.proof)
            .map(hex::encode)
            .unwrap_or_default();
        match &anc.proof {
            QtnVerifiableStateProof::Inclusion {
                encoded_value,
                proof_bytes,
            } => json!({
                "kind": "inclusion",
                "anchor_height": anc.anchor.height,
                "state_key_hex": hex::encode(anc.state_key),
                "state_root_hex": hex::encode(*anc.anchor.state_root),
                "encoded_value_hex": hex::encode(encoded_value.as_slice()),
                "raw_proof_hex": hex::encode(proof_bytes.as_slice()),
                "verifiable_proof_cbor_hex": proof_cbor_hex,
            }),
            QtnVerifiableStateProof::Exclusion { proof_bytes } => json!({
                "kind": "exclusion",
                "anchor_height": anc.anchor.height,
                "state_key_hex": hex::encode(anc.state_key),
                "state_root_hex": hex::encode(*anc.anchor.state_root),
                "raw_proof_hex": hex::encode(proof_bytes.as_slice()),
                "verifiable_proof_cbor_hex": proof_cbor_hex,
            }),
        }
    };
    let build_primary_proof_json = |anc: &AnchoredStateProof| -> Option<serde_json::Value> {
        let mut v = serialize_leaf_only_state_proof_json(anc);
        attach_simplex_auth(&mut v, header.clone(), auth.clone(), false, true).then_some(v)
    };

    let Some(mut body) = build_primary_proof_json(primary) else {
        return write_json(
            stream,
            500,
            "Internal Server Error",
            json!({ "error": "encode state finality" }),
        );
    };
    body["legacyMasterKeyId"] = json!(legacy_key_hex);

    if let Some(target_id) = is_specific_registered {
        let QtnVerifiableStateProof::Inclusion { encoded_value, .. } = &primary.proof else {
            return write_json(
                stream,
                404,
                "Not Found",
                json!({ "error": "UNKNOWN_MASTER" }),
            );
        };
        let Ok(DecodedStateEntry::VetKdMaster(rec)) =
            decode_state_db_entry(&primary.state_key, encoded_value.as_slice())
        else {
            return write_json(
                stream,
                500,
                "Internal Server Error",
                json!({ "error": "corrupt VetKdMaster state entry" }),
            );
        };
        if *rec.master_key_id != target_id {
            return write_json(
                stream,
                404,
                "Not Found",
                json!({ "error": "UNKNOWN_MASTER" }),
            );
        }
        body["masterKeyId"] = json!(hex::encode(*rec.master_key_id));
        body["generation"] = json!(rec.generation);
        body["activatedEpoch"] = json!(rec.activated_epoch);
        body["status"] = json!(format!("{:?}", rec.status));
        body["purpose"] = json!(format!("{:?}", rec.purpose));
        if !rec.mpk.b_packed.is_empty() {
            if let Ok(mpk_bytes) = cbor2::to_canonical_vec(&rec.mpk) {
                body["mpkCborHex"] = json!(hex::encode(mpk_bytes));
            }
        }
        if let Some(budget_anc) = anchored_vec.get(1) {
            if matches!(budget_anc.proof, QtnVerifiableStateProof::Inclusion { .. }) {
                body["budgetProof"] = serialize_leaf_only_state_proof_json(budget_anc);
            }
        }
        if let Some(dir_anc) = anchored_vec.get(2) {
            if matches!(dir_anc.proof, QtnVerifiableStateProof::Inclusion { .. }) {
                body["directoryProof"] = serialize_leaf_only_state_proof_json(dir_anc);
            }
        }
    } else {
        if requested.is_some() {
            if let Ok(mpk_bytes) = cbor2::to_canonical_vec(&legacy_mpk) {
                body["mpkCborHex"] = json!(hex::encode(mpk_bytes));
            }
        }
        if let Some(dir_anc) = anchored_vec.get(1) {
            match &dir_anc.proof {
                QtnVerifiableStateProof::Inclusion { encoded_value, .. } => {
                    if let Ok(DecodedStateEntry::VetKdDirectory(dir)) =
                        decode_state_db_entry(&dir_anc.state_key, encoded_value.as_slice())
                    {
                        body["directoryProof"] = serialize_leaf_only_state_proof_json(dir_anc);
                        let entries: Vec<serde_json::Value> = dir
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
                        body["activeIdentityKeyId"] =
                            json!(dir.active_identity_key.map(|k| hex::encode(*k)));
                        body["masters"] = json!(entries);
                    }
                }
                QtnVerifiableStateProof::Exclusion { .. } => {
                    body["directoryProof"] = serialize_leaf_only_state_proof_json(dir_anc);
                    body["directoryVersion"] = json!(0);
                    body["activeIdentityKeyId"] = serde_json::Value::Null;
                    body["masters"] = json!([]);
                }
            }
        }
    }
    write_json(stream, 200, "OK", body);
}
