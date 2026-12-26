use super::*;

pub(super) fn keys(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let requested = p
        .strip_prefix("/pki/vetkd/keys/")
        .or_else(|| p.strip_prefix("/rpc/vetkd/keys/"));
    let known_lm = match parse_query_u64(&req.query, "known_landmark") {
        Ok(v) => v,
        Err(e) => return write_wire_error(stream, fmt, 400, "Bad Request", e),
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
                return write_wire_error(stream, fmt, 404, "Not Found", "UNKNOWN_MASTER");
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
        return write_wire_error(
            stream,
            fmt,
            503,
            "Service Unavailable",
            "storage proof engine unavailable",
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
        return write_wire_error(
            stream,
            fmt,
            503,
            "Service Unavailable",
            "state finality unavailable",
        );
    };

    let primary_proof = rta_core::light_client::StateProofEnvelope::Simplex(
        rta_core::light_client::SimplexStateProof {
            state_key: ByteArray::new(primary.state_key),
            proof: primary.proof.to_qmdb_proof(),
            target_header: header,
            auth,
        },
    );
    let build_sub_proof = |anc: &AnchoredStateProof| -> rta_core::light_client::SubStateProof {
        rta_core::light_client::SubStateProof::Simplex {
            state_key: ByteArray::new(anc.state_key),
            proof: anc.proof.to_qmdb_proof(),
        }
    };

    let resp = if let Some(target_id) = is_specific_registered {
        let VerifiableStateProof::Inclusion { encoded_value, .. } = &primary.proof else {
            return write_wire_error(stream, fmt, 404, "Not Found", "UNKNOWN_MASTER");
        };
        let Ok(DecodedStateEntry::VetKdMaster(rec)) =
            decode_state_db_entry(&primary.state_key, encoded_value.as_slice())
        else {
            return write_wire_error(
                stream,
                fmt,
                500,
                "Internal Server Error",
                "corrupt VetKdMaster state entry",
            );
        };
        if *rec.master_key_id != target_id {
            return write_wire_error(stream, fmt, 404, "Not Found", "UNKNOWN_MASTER");
        }
        let mpk = (!rec.mpk.b_packed.is_empty()).then(|| rec.mpk.clone());
        let budget_proof = anchored_vec
            .get(1)
            .filter(|anc| matches!(anc.proof, VerifiableStateProof::Inclusion { .. }))
            .map(build_sub_proof);
        let (directory, directory_proof) = match anchored_vec.get(2) {
            Some(dir_anc) if matches!(dir_anc.proof, VerifiableStateProof::Inclusion { .. }) => {
                let dir_opt = match &dir_anc.proof {
                    VerifiableStateProof::Inclusion { encoded_value, .. } => {
                        match decode_state_db_entry(&dir_anc.state_key, encoded_value.as_slice()) {
                            Ok(DecodedStateEntry::VetKdDirectory(dir)) => Some(dir),
                            _ => None,
                        }
                    }
                    VerifiableStateProof::Exclusion { .. } => None,
                };
                (dir_opt, Some(build_sub_proof(dir_anc)))
            }
            _ => (None, None),
        };
        rta_core::light_client::VetKdKeysResponse {
            legacy_master_key_id: ByteArray::new(legacy_key_bytes),
            master_key_id: Some(rec.master_key_id),
            mpk,
            directory,
            primary_proof,
            directory_proof,
            budget_proof,
        }
    } else {
        let mpk = requested.is_some().then_some(legacy_mpk);
        let (directory, directory_proof) = match anchored_vec.get(1) {
            Some(dir_anc) => match &dir_anc.proof {
                VerifiableStateProof::Inclusion { encoded_value, .. } => {
                    match decode_state_db_entry(&dir_anc.state_key, encoded_value.as_slice()) {
                        Ok(DecodedStateEntry::VetKdDirectory(dir)) => {
                            (Some(dir), Some(build_sub_proof(dir_anc)))
                        }
                        _ => (None, None),
                    }
                }
                VerifiableStateProof::Exclusion { .. } => (
                    Some(rta_core::state_delta::VetKdDirectorySummary::default()),
                    Some(build_sub_proof(dir_anc)),
                ),
            },
            None => (None, None),
        };
        rta_core::light_client::VetKdKeysResponse {
            legacy_master_key_id: ByteArray::new(legacy_key_bytes),
            master_key_id: None,
            mpk,
            directory,
            primary_proof,
            directory_proof,
            budget_proof: None,
        }
    };
    write_wire(stream, fmt, 200, "OK", &resp);
}
