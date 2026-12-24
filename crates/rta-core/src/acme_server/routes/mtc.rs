use super::*;

pub(in crate::acme_server) fn tiles(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
    mtc_http_view: &RwLock<MtcDualTrackTiledStore>,
) {
    let rest = req.path.strip_prefix("/mtc/").unwrap_or("");
    let mut segs = rest.splitn(3, '/');
    let (Some(track_slug), Some(log_no_str), Some(subpath)) =
        (segs.next(), segs.next(), segs.next())
    else {
        write_http_response(
            stream,
            404,
            "Not Found",
            "text/plain",
            &[],
            b"malformed /mtc path",
        );
        return;
    };
    let (Ok(track), Ok(log_no)) = (parse_mtc_track_slug(track_slug), log_no_str.parse::<u16>())
    else {
        write_http_response(
            stream,
            400,
            "Bad Request",
            "text/plain",
            &[],
            b"invalid track or log_no",
        );
        return;
    };
    if subpath == "checkpoint" {
        let needs_mint = {
            let view = mtc_http_view.read().unwrap();
            view.log(track, log_no)
                .is_some_and(|l| l.latest_checkpoint.is_none() && l.tree_size() > 0)
                && view.current_log_number(track) == log_no
        };
        if needs_mint {
            let st = shared_state.lock().unwrap();
            let (_st, _) = ensure_checkpoint(
                shared_state,
                st,
                CheckpointFor::Landmark(track),
                unix_now_secs(),
            );
        }
        let view = mtc_http_view.read().unwrap();
        let Some(log) = view.log(track, log_no) else {
            write_http_response(
                stream,
                404,
                "Not Found",
                "text/plain",
                &[],
                b"log not found",
            );
            return;
        };
        let cbor = wants_cbor(req);
        let bytes = log.checkpoint_body(cbor);
        drop(view);
        match bytes {
            Ok(bytes) => write_http_response(
                stream,
                200,
                "OK",
                if cbor {
                    "application/cbor"
                } else {
                    "text/plain; charset=utf-8"
                },
                &[("Cache-Control", "no-store".into())],
                &bytes,
            ),
            Err(e) if e == "CHECKPOINT_NOT_YET_MINTED" => write_http_response(
                stream,
                404,
                "Not Found",
                "text/plain",
                &[],
                b"empty log checkpoint",
            ),
            Err(e) => write_http_response(stream, 500, "Error", "text/plain", &[], e.as_bytes()),
        }
        return;
    }
    let view = mtc_http_view.read().unwrap();
    let Some(log) = view.log(track, log_no) else {
        write_http_response(
            stream,
            404,
            "Not Found",
            "text/plain",
            &[],
            b"log not found",
        );
        return;
    };
    if subpath == "landmarks" {
        let txt = log.landmarks_body(unix_now_secs());
        drop(view);
        write_http_response(
            stream,
            200,
            "OK",
            "text/plain; charset=utf-8",
            &[("Cache-Control", "no-store".to_string())],
            &txt,
        );
        return;
    }
    if subpath == "consistency" {
        let new_sz = req.query.get("new").and_then(|s| s.parse::<u64>().ok());
        let range_opt =
            if let (Some(s_str), Some(e_str)) = (req.query.get("start"), req.query.get("end")) {
                s_str.parse::<u64>().ok().zip(e_str.parse::<u64>().ok())
            } else {
                req.query
                    .get("old")
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(|old| (0u64, old))
            };
        let (Some((start_sz, end_sz)), Some(new_sz)) = (range_opt, new_sz) else {
            write_http_response(
                stream,
                400,
                "Bad Request",
                "text/plain",
                &[],
                b"need ?old=&new= or ?start=&end=&new=",
            );
            return;
        };
        match log.build_consistency_proof(new_sz, start_sz, end_sz) {
            Ok(proof) => write_http_response(
                stream,
                200,
                "OK",
                "application/octet-stream",
                &[("Cache-Control", "no-store".to_string())],
                &proof,
            ),
            Err(e) => {
                write_http_response(stream, 400, "Bad Request", "text/plain", &[], e.as_bytes())
            }
        }
        return;
    }
    if subpath.starts_with("tile/") {
        let is_partial = subpath.contains(".p/");
        let cache_hdr = if is_partial {
            "no-store"
        } else {
            "public, max-age=31536000, immutable"
        };
        let tile = log.serve_c2sp_tile_path(subpath);
        drop(view);
        match tile {
            Ok(tile_bytes) => write_http_response(
                stream,
                200,
                "OK",
                "application/octet-stream",
                &[("Cache-Control", cache_hdr.to_string())],
                &tile_bytes,
            ),
            Err(e) => {
                let status = if e.starts_with("INVALID_C2SP_")
                    || e.starts_with("UNKNOWN_C2SP_")
                    || e.starts_with("MALFORMED_C2SP_")
                {
                    (400, "Bad Request")
                } else {
                    (404, "Not Found")
                };
                write_http_response(stream, status.0, status.1, "text/plain", &[], e.as_bytes());
            }
        }
        return;
    }
    write_http_response(
        stream,
        404,
        "Not Found",
        "text/plain",
        &[],
        b"unknown /mtc subpath",
    );
}

pub(in crate::acme_server) fn tree_head(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let st = shared_state.lock().unwrap();
    let log_a = st
        .chain
        .cert_registry
        .mtc_logs
        .current_log(MtcCaTrack::TrackAPublicWebPki);
    let log_b = st
        .chain
        .cert_registry
        .mtc_logs
        .current_log(MtcCaTrack::TrackBSovereignAgent);
    if wants_cbor(req) {
        let payload = MtcDualTrackTreeHeadCbor {
            mtc_window_id: st.mtc_window_id,
            ct_mmb_root: ByteArray::new(st.chain.cert_registry.root()),
            track_a_log_number: log_a.log_number,
            track_a_tree_size: log_a.tree_size(),
            track_a_root_hash: ByteArray::new(log_a.root_hash()),
            track_a_checkpoint: log_a.latest_checkpoint.clone(),
            track_b_log_number: log_b.log_number,
            track_b_tree_size: log_b.tree_size(),
            track_b_root_hash: ByteArray::new(log_b.root_hash()),
            track_b_checkpoint: log_b.latest_checkpoint.clone(),
        };
        let cbor = cbor2::to_canonical_vec(&payload).unwrap();
        write_http_response(stream, 200, "OK", "application/cbor", &[], &cbor);
        return;
    }
    let mirrors_json: Vec<Value> = st
        .mtc_mirrors
        .iter()
        .map(|m| {
            json!({
                "cosignerIdRelOidHex": hex::encode(m.cosigner_id.as_bytes()),
                "operatorOrg": m.operator_org,
                "alg": "ML-DSA-44",
                "publicKeyHex": hex::encode(m.pk_bytes),
            })
        })
        .collect();
    let track_a_json = json!({
        "caIdRelOidHex": hex::encode(log_a.ca_id.as_bytes()),
        "logNumber": log_a.log_number,
        "treeSize": log_a.tree_size(),
        "rootHashHex": hex::encode(log_a.root_hash()),
        "latestLandmark": log_a.landmarks.latest_landmark_number(),
    });
    let track_b_json = json!({
        "caIdRelOidHex": hex::encode(log_b.ca_id.as_bytes()),
        "logNumber": log_b.log_number,
        "treeSize": log_b.tree_size(),
        "rootHashHex": hex::encode(log_b.root_hash()),
        "latestLandmark": log_b.landmarks.latest_landmark_number(),
    });
    let body = serde_json::to_vec_pretty(&json!({
        "mtcWindowId": st.mtc_window_id,
        "ctMmbRootHex": hex::encode(st.chain.cert_registry.root()),
        "mirrorCosigners": mirrors_json,
        "trackA": track_a_json,
        "trackB": track_b_json,
    }))
    .unwrap();
    write_http_response(stream, 200, "OK", "application/json", &[], &body);
}

pub(in crate::acme_server) fn by_track(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
    rest: &str,
) {
    if let Some((track_slug, action)) = rest.split_once('/') {
        let Ok(track) = parse_mtc_track_slug(track_slug) else {
            write_http_response(
                stream,
                404,
                "Not Found",
                "text/plain",
                &[],
                b"unknown MTC track",
            );
            return;
        };
        if req.method == "GET" && action == "ca.pem" {
            let st = shared_state.lock().unwrap();
            let der = match track {
                MtcCaTrack::TrackAPublicWebPki => &st.mtc_track_a_ca_der,
                MtcCaTrack::TrackBSovereignAgent => &st.mtc_track_b_ca_der,
            };
            let pem = to_pem("CERTIFICATE", der);
            write_http_response(
                stream,
                200,
                "OK",
                "application/x-pem-file",
                &[],
                pem.as_bytes(),
            );
            return;
        }
        if req.method == "GET" && action == "cosigners.json" {
            // O(R_revoked) incremental index + TTL-cached signed payload; ML-DSA-44 signing runs
            // OUTSIDE the global `shared_state` lock so status queries never stall issuance/revocation (`M12`).
            let now_unix = unix_now_secs();
            let (
                cached_hit,
                revision_snap,
                ca_id_snap,
                ca_pk_snap,
                ca_sk,
                min_active_log_snap,
                active_gen_count_snap,
                log_number_snap,
                tree_size_snap,
                root_hash_snap,
                revoked_serials,
                retired_ranges,
                mirrors_snap,
                landmarks_snap,
                landmarks_valid_until,
            ) = {
                let st = shared_state.lock().unwrap();
                let logs = &st.chain.cert_registry.mtc_logs;
                let log = logs.current_log(track);
                let min_active_log = logs.min_active_log_number(track);
                let active_gen_count = logs.active_logs(track).count();
                let log_number = log.log_number;
                let tree_size = log.tree_size();
                let root_hash = log.root_hash();
                let retired = match track {
                    MtcCaTrack::TrackAPublicWebPki => &logs.track_a_retired_ranges,
                    MtcCaTrack::TrackBSovereignAgent => &logs.track_b_retired_ranges,
                };
                let hit = st
                    .mtc_cosigners_cache
                    .lock()
                    .unwrap()
                    .get(&track)
                    .filter(|c| {
                        c.revision == st.mtc_status_revision
                            && c.log_number == log_number
                            && c.active_gen_count == active_gen_count
                            && c.retired_len == retired.len()
                            && now_unix < c.landmarks_valid_until
                            && now_unix >= c.issued_unix
                            && now_unix
                                < c.issued_unix
                                    .saturating_add((MTC_REVOCATION_STATUS_TTL_SECS / 2).max(1))
                            && now_unix < c.expires_unix
                    })
                    .map(|c| c.status.clone());
                if let Some(mut status) = hit {
                    status["treeSize"] = json!(tree_size);
                    status["rootHashHex"] = json!(hex::encode(root_hash));
                    (
                        Some(status),
                        0,
                        log.ca_id.clone(),
                        [0u8; ML_DSA_44_PK_BYTES],
                        st.mtc_track_a_ca_sk.clone(),
                        min_active_log,
                        active_gen_count,
                        0,
                        0,
                        [0u8; 32],
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        0,
                    )
                } else {
                    let active_lms =
                        logs.active_trusted_subtrees_across_generations(track, now_unix);
                    let lm_expiry = active_lms
                        .iter()
                        .map(|lm| lm.expiry_unix)
                        .min()
                        .unwrap_or(u64::MAX);
                    let (ca_pk, ca_sk) = match track {
                        MtcCaTrack::TrackAPublicWebPki => {
                            (st.mtc_track_a_ca_pk, st.mtc_track_a_ca_sk.clone())
                        }
                        MtcCaTrack::TrackBSovereignAgent => {
                            (st.mtc_track_b_ca_pk, st.mtc_track_b_ca_sk.clone())
                        }
                    };
                    let rev_vec: Vec<u64> = st
                        .mtc_revoked_serials
                        .get(&track)
                        .map(|set| set.iter().copied().collect())
                        .unwrap_or_default();
                    (
                        None,
                        st.mtc_status_revision,
                        log.ca_id.clone(),
                        ca_pk,
                        ca_sk,
                        min_active_log,
                        active_gen_count,
                        log_number,
                        tree_size,
                        root_hash,
                        rev_vec,
                        retired.clone(),
                        st.mtc_mirrors.clone(),
                        active_lms,
                        lm_expiry,
                    )
                }
            };
            if let Some(status) = cached_hit {
                let body = serde_json::to_vec_pretty(&status).unwrap();
                write_http_response(stream, 200, "OK", "application/json", &[], &body);
                return;
            }

            let status_issued_unix = now_unix;
            let status_expires_unix = now_unix.saturating_add(MTC_REVOCATION_STATUS_TTL_SECS);
            let status_payload = match encode_mtc_revocation_status_signing_payload(
                &ca_id_snap,
                status_issued_unix,
                status_expires_unix,
                log_number_snap,
                &revoked_serials,
                &retired_ranges,
                &landmarks_snap,
            ) {
                Ok(p) => p,
                Err(e) => {
                    write_http_response(stream, 500, "Error", "text/plain", &[], e.as_bytes());
                    return;
                }
            };
            let Ok(status_sig) = ca_sk.try_sign(&status_payload, b"") else {
                write_http_response(stream, 500, "Error", "text/plain", &[], b"CA sign error");
                return;
            };
            let retired_json: Vec<Value> = retired_ranges
                .iter()
                .map(|r| {
                    json!({
                        "startInclusive": r.start_inclusive,
                        "endInclusive": r.end_inclusive,
                    })
                })
                .collect();
            let mirrors_json: Vec<Value> = mirrors_snap
                .iter()
                .map(|m| {
                    json!({
                        "cosignerIdRelOidHex": hex::encode(m.cosigner_id.as_bytes()),
                        "operatorOrg": m.operator_org,
                        "alg": "ML-DSA-44",
                        "publicKeyHex": hex::encode(m.pk_bytes),
                    })
                })
                .collect();
            let landmarks_json: Vec<Value> = landmarks_snap
                .into_iter()
                .map(|lm| {
                    json!({
                        "logNumber": lm.log_number,
                        "landmarkNumber": lm.landmark_number,
                        "start": lm.start,
                        "end": lm.end,
                        "subtreeHashHex": hex::encode(lm.subtree_hash),
                        "expiryUnix": lm.expiry_unix,
                    })
                })
                .collect();
            let status_json = json!({
                "track": track.slug(),
                "caIdRelOidHex": hex::encode(ca_id_snap.as_bytes()),
                "caCosignerPublicKeyHex": hex::encode(ca_pk_snap),
                "minActiveLogNumber": min_active_log_snap,
                "activeGenerationsCount": active_gen_count_snap,
                "currentLogNumber": log_number_snap,
                "treeSize": tree_size_snap,
                "rootHashHex": hex::encode(root_hash_snap),
                "mirrorCosigners": mirrors_json,
                "activeLandmarkSubtrees": landmarks_json,
                "revokedSerials": revoked_serials,
                "retiredSerialRanges": retired_json,
                "statusIssuedAtUnix": status_issued_unix,
                "statusExpiresAtUnix": status_expires_unix,
                "statusSignatureHex": hex::encode(status_sig),
            });
            let body = serde_json::to_vec_pretty(&status_json).unwrap();
            {
                let st = shared_state.lock().unwrap();
                if st.mtc_status_revision == revision_snap {
                    st.mtc_cosigners_cache.lock().unwrap().insert(
                        track,
                        CachedMtcCosignersStatus {
                            revision: revision_snap,
                            log_number: log_number_snap,
                            active_gen_count: active_gen_count_snap,
                            retired_len: retired_ranges.len(),
                            landmarks_valid_until,
                            issued_unix: status_issued_unix,
                            expires_unix: status_expires_unix,
                            status: status_json,
                        },
                    );
                }
            }
            write_http_response(stream, 200, "OK", "application/json", &[], &body);
            return;
        }
        if req.method == "POST" && action == "advance-landmark" {
            let requested_log: Option<u16> = req
                .query
                .get("log")
                .and_then(|v| v.parse::<u16>().ok());
            let st = shared_state.lock().unwrap();
            let Some(ref expected_tok) = st.config.operator_bearer_token else {
                let body = serde_json::to_vec_pretty(&json!({
                    "error": "OPERATOR_TOKEN_NOT_CONFIGURED: manual landmark promotion is disabled"
                }))
                .unwrap();
                write_http_response(stream, 403, "Forbidden", "application/json", &[], &body);
                return;
            };
            let Some(provided_tok) = extract_operator_bearer_token(req) else {
                let body = serde_json::to_vec_pretty(&json!({
                    "error": "OPERATOR_AUTH_REQUIRED: pass Authorization: Bearer <token> or X-QTN-Operator-Token"
                }))
                .unwrap();
                write_http_response(stream, 401, "Unauthorized", "application/json", &[], &body);
                return;
            };
            if !ct_eq_bytes(provided_tok.as_bytes(), expected_tok.as_bytes()) {
                let body = serde_json::to_vec_pretty(&json!({
                    "error": "OPERATOR_AUTH_FORBIDDEN: invalid operator bearer token"
                }))
                .unwrap();
                write_http_response(stream, 403, "Forbidden", "application/json", &[], &body);
                return;
            }
            let now_unix = unix_now_secs();
            let target_log = requested_log
                .unwrap_or_else(|| st.chain.cert_registry.mtc_logs.current_log_number(track));
            let (mut st, ready) = ensure_checkpoint(
                shared_state,
                st,
                CheckpointFor::LandmarkLog {
                    track,
                    log_number: target_log,
                },
                now_unix,
            );
            match ready.and_then(|_| {
                st.promote_checkpointed_mtc_landmark_for_log(track, target_log, now_unix)
            }) {
                Ok(Some(rec)) => {
                    if let Err(persist_err) = st.try_persist_snapshot() {
                        let body = serde_json::to_vec_pretty(&json!({
                            "error": format!("LANDMARK_PERSISTENCE_FAILED: {persist_err}"),
                        }))
                        .unwrap();
                        write_http_response(
                            stream,
                            503,
                            "Service Unavailable",
                            "application/json",
                            &[],
                            &body,
                        );
                        return;
                    }
                    let body = serde_json::to_vec_pretty(&json!({
                        "landmarkAllocated": true,
                        "logNumber": target_log,
                        "landmarkNumber": rec.landmark_number,
                        "treeSize": rec.tree_size,
                        "expiryUnix": rec.expiry_unix,
                    }))
                    .unwrap();
                    write_http_response(stream, 200, "OK", "application/json", &[], &body);
                }
                Ok(None) => {
                    let body = serde_json::to_vec_pretty(&json!({
                        "landmarkAllocated": false,
                        "logNumber": target_log,
                        "detail": "no new checkpointed MTC entries since previous Landmark",
                    }))
                    .unwrap();
                    write_http_response(stream, 200, "OK", "application/json", &[], &body);
                }
                Err(e) => {
                    let body = serde_json::to_vec_pretty(&json!({ "error": e })).unwrap();
                    write_http_response(stream, 400, "Bad Request", "application/json", &[], &body);
                }
            }
            return;
        }
        if req.method == "POST" && action == "rotate-log" {
            let mut st = shared_state.lock().unwrap();
            let Some(ref expected_tok) = st.config.operator_bearer_token else {
                let body = serde_json::to_vec_pretty(&json!({
                    "error": "OPERATOR_TOKEN_NOT_CONFIGURED: manual MTC log rotation is disabled"
                }))
                .unwrap();
                write_http_response(stream, 403, "Forbidden", "application/json", &[], &body);
                return;
            };
            let Some(provided_tok) = extract_operator_bearer_token(req) else {
                let body = serde_json::to_vec_pretty(&json!({
                    "error": "OPERATOR_AUTH_REQUIRED: pass Authorization: Bearer <token> or X-QTN-Operator-Token"
                }))
                .unwrap();
                write_http_response(stream, 401, "Unauthorized", "application/json", &[], &body);
                return;
            };
            if !ct_eq_bytes(provided_tok.as_bytes(), expected_tok.as_bytes()) {
                let body = serde_json::to_vec_pretty(&json!({
                    "error": "OPERATOR_AUTH_FORBIDDEN: invalid operator bearer token"
                }))
                .unwrap();
                write_http_response(stream, 403, "Forbidden", "application/json", &[], &body);
                return;
            }
            match st.rotate_mtc_log_via_block(track) {
                Ok(new_log_no) => {
                    let body = serde_json::to_vec_pretty(&json!({
                        "rotated": true,
                        "track": track.slug(),
                        "newLogNumber": new_log_no,
                        "minActiveLogNumber": st.chain.cert_registry.mtc_logs.min_active_log_number(track),
                        "height": st.chain.height,
                    }))
                    .unwrap();
                    write_http_response(stream, 200, "OK", "application/json", &[], &body);
                }
                Err(e) => {
                    let body = serde_json::to_vec_pretty(&json!({ "error": e })).unwrap();
                    write_http_response(stream, 400, "Bad Request", "application/json", &[], &body);
                }
            }
            return;
        }
        if req.method == "POST" && action == "prune-expired" {
            let mut st = shared_state.lock().unwrap();
            let Some(ref expected_tok) = st.config.operator_bearer_token else {
                let body = serde_json::to_vec_pretty(&json!({
                    "error": "OPERATOR_TOKEN_NOT_CONFIGURED: manual MTC log pruning is disabled"
                }))
                .unwrap();
                write_http_response(stream, 403, "Forbidden", "application/json", &[], &body);
                return;
            };
            let Some(provided_tok) = extract_operator_bearer_token(req) else {
                let body = serde_json::to_vec_pretty(&json!({
                    "error": "OPERATOR_AUTH_REQUIRED: pass Authorization: Bearer <token> or X-QTN-Operator-Token"
                }))
                .unwrap();
                write_http_response(stream, 401, "Unauthorized", "application/json", &[], &body);
                return;
            };
            if !ct_eq_bytes(provided_tok.as_bytes(), expected_tok.as_bytes()) {
                let body = serde_json::to_vec_pretty(&json!({
                    "error": "OPERATOR_AUTH_FORBIDDEN: invalid operator bearer token"
                }))
                .unwrap();
                write_http_response(stream, 403, "Forbidden", "application/json", &[], &body);
                return;
            }
            // A future cutoff would retire unexpired generations and drop live ACME state.
            let now_unix = unix_now_secs();
            let cutoff_unix = req
                .query
                .get("cutoff_unix")
                .and_then(|v| v.parse::<u64>().ok())
                .map_or(now_unix, |v| v.min(now_unix));
            match st.prune_expired_mtc_logs_via_block(track, cutoff_unix) {
                Ok(pruned) => {
                    let body = serde_json::to_vec_pretty(&json!({
                        "prunedLogNumbers": pruned,
                        "track": track.slug(),
                        "minActiveLogNumber": st.chain.cert_registry.mtc_logs.min_active_log_number(track),
                        "height": st.chain.height,
                    }))
                    .unwrap();
                    write_http_response(stream, 200, "OK", "application/json", &[], &body);
                }
                Err(e) => {
                    let body = serde_json::to_vec_pretty(&json!({ "error": e })).unwrap();
                    write_http_response(stream, 400, "Bad Request", "application/json", &[], &body);
                }
            }
            return;
        }
        if req.method == "GET" {
            if let Some(serial_hex) = action.strip_prefix("cert/") {
                let Ok(serial_bytes) = hex::decode(serial_hex) else {
                    write_http_response(stream, 400, "Bad Request", "text/plain", &[], b"invalid serial hex");
                    return;
                };
                if serial_bytes.len() != 8 {
                    write_http_response(stream, 400, "Bad Request", "text/plain", &[], b"expected 8-byte MTC serial hex");
                    return;
                }
                let serial_u64 = u64::from_be_bytes(serial_bytes.try_into().unwrap());
                let Ok((log_number, index)) = decode_mtc_serial(serial_u64) else {
                    write_http_response(stream, 400, "Bad Request", "text/plain", &[], b"invalid MTC serial encoding");
                    return;
                };
                let want_landmark = req
                    .query
                    .get("landmark")
                    .is_some_and(|v| v == "1" || v == "true");
                let wants_props = req
                    .headers
                    .get("accept")
                    .is_some_and(|a| a.contains("application/pem-certificate-chain-with-properties"));
                let now_unix = unix_now_secs();
                let mut st = shared_state.lock().unwrap();
                let onchain_key = format!("onchain-{}", hex::encode(serial_u64.to_be_bytes()));
                let meta_opt = st
                    .issued_mtc_certs
                    .get(&onchain_key)
                    .filter(|m| m.track == track && m.serial_u64 == serial_u64)
                    .cloned()
                    .or_else(|| {
                        let ari = st.cert_ari_by_serial.get(serial_u64.to_be_bytes().as_slice())?;
                        let cert_id = &st.cert_ari_by_id.get(ari)?.cert_id;
                        let meta = st.issued_mtc_certs.get(cert_id)?;
                        (meta.track == track).then(|| meta.clone())
                    });
                let Some(meta) = meta_opt else {
                    write_http_response(stream, 404, "Not Found", "text/plain", &[], b"MTC certificate SPKI not indexed on gateway");
                    return;
                };
                let Ok(spki_der) = st.resolve_issued_mtc_spki_der(&meta) else {
                    write_http_response(stream, 500, "Error", "text/plain", &[], b"failed to resolve MTC SPKI");
                    return;
                };
                if want_landmark {
                    let Some(log) = st.chain.cert_registry.mtc_logs.log(track, log_number) else {
                        write_http_response(stream, 404, "Not Found", "text/plain", &[], b"MTC log generation retired or missing");
                        return;
                    };
                    let Some((lm_no, sub)) =
                        log.landmarks.select_landmark_subtree_for_index(index)
                    else {
                        let retry = st.seconds_until_next_landmark(track, now_unix);
                        let body = serde_json::to_vec_pretty(&json!({
                            "status": "pending_landmark",
                            "logNumber": log_number,
                            "leafIndex": index,
                            "retryAfterSecs": retry,
                        }))
                        .unwrap();
                        write_http_response(
                            stream,
                            202,
                            "Accepted",
                            "application/json",
                            &[("Retry-After", retry.to_string())],
                            &body,
                        );
                        return;
                    };
                    let Ok(inc_proof) = log.build_inclusion_proof(sub.start, sub.end, index) else {
                        write_http_response(stream, 500, "Error", "text/plain", &[], b"failed to build landmark inclusion proof");
                        return;
                    };
                    let tbs_entry = if !meta.tbs_entry_der.is_empty() {
                        TbsCertificateLogEntry::from_full_der(&meta.tbs_entry_der)
                    } else {
                        log.get_entry(index).and_then(|e| match e.payload {
                            MtcLogEntryPayload::TbsCertEntry(t) => Ok(t),
                            _ => Err("MTC_CERT_ENTRY_MISSING".into()),
                        })
                    };
                    let Ok(tbs) = tbs_entry else {
                        write_http_response(stream, 500, "Error", "text/plain", &[], b"failed to load MTC TBS entry");
                        return;
                    };
                    let Ok(lm_der) = assemble_landmark_relative_mtc_x509_der(
                        &tbs,
                        Vec::new(),
                        log_number,
                        index,
                        &spki_der,
                        sub.start,
                        sub.end,
                        inc_proof,
                    ) else {
                        write_http_response(stream, 500, "Error", "text/plain", &[], b"failed to assemble Landmark-Relative MTC");
                        return;
                    };
                    let raw_pem = to_pem("CERTIFICATE", &lm_der);
                    let ca_id = track.ca_id(QTN_DEFAULT_PEN);
                    let (ctype, out_body) = if wants_props {
                        match format_mtc_pem_with_properties(&raw_pem, &ca_id, log_number, Some(lm_no)) {
                            Ok(with_props) => ("application/pem-certificate-chain-with-properties", with_props),
                            Err(_) => ("application/pem-certificate-chain", raw_pem),
                        }
                    } else {
                        ("application/pem-certificate-chain", raw_pem)
                    };
                    write_http_response(
                        stream,
                        200,
                        "OK",
                        ctype,
                        &[("X-MTC-Landmark-Number", lm_no.to_string())],
                        out_body.as_bytes(),
                    );
                    return;
                }

                // Standalone MTC path: reuse pre-assembled PEM if present, otherwise ensure a
                // covering checkpoint on `(track, log_number, index)` and assemble on demand!
                let pem = if let Some(existing_pem) = st.load_issued_cert_pem_chain(&meta.cert_id) {
                    existing_pem
                } else {
                    let (guard, ready) = ensure_checkpoint(
                        shared_state,
                        st,
                        CheckpointFor::LeafIndex {
                            track,
                            log_number,
                            index,
                        },
                        now_unix,
                    );
                    st = guard;
                    if let Err(e) = ready {
                        write_http_response(stream, 503, "Service Unavailable", "text/plain", &[], e.as_bytes());
                        return;
                    }
                    let Some(log) = st.chain.cert_registry.mtc_logs.log(track, log_number) else {
                        write_http_response(stream, 404, "Not Found", "text/plain", &[], b"MTC log generation retired or missing");
                        return;
                    };
                    let Some(cp) = log.find_covering_checkpoint_for_index(index) else {
                        write_http_response(stream, 503, "Service Unavailable", "text/plain", &[], b"missing covering checkpoint");
                        return;
                    };
                    let Some((cov_sub, cov_sigs)) = cp.covering_for_index(index) else {
                        write_http_response(stream, 500, "Error", "text/plain", &[], b"checkpoint covering subtree missing");
                        return;
                    };
                    let Ok(inc_proof) = log.build_inclusion_proof(cov_sub.start, cov_sub.end, index) else {
                        write_http_response(stream, 500, "Error", "text/plain", &[], b"failed to build inclusion proof");
                        return;
                    };
                    let tbs_entry = if !meta.tbs_entry_der.is_empty() {
                        TbsCertificateLogEntry::from_full_der(&meta.tbs_entry_der)
                    } else {
                        log.get_entry(index).and_then(|e| match e.payload {
                            MtcLogEntryPayload::TbsCertEntry(t) => Ok(t),
                            _ => Err("MTC_CERT_ENTRY_MISSING".into()),
                        })
                    };
                    let Ok(tbs) = tbs_entry else {
                        write_http_response(stream, 500, "Error", "text/plain", &[], b"failed to load MTC TBS entry");
                        return;
                    };
                    let Ok(standalone_der) = assemble_standalone_mtc_x509_der(
                        &tbs,
                        Vec::new(),
                        log_number,
                        index,
                        &spki_der,
                        cov_sub.start,
                        cov_sub.end,
                        inc_proof,
                        cov_sigs.to_vec(),
                    ) else {
                        write_http_response(stream, 500, "Error", "text/plain", &[], b"failed to assemble Standalone MTC");
                        return;
                    };
                    let raw_pem = to_pem("CERTIFICATE", &standalone_der);
                    if let Ok(offloaded) = st.persist_offloaded_cert_der(&meta.cert_id, &standalone_der) {
                        if let Some(m) = st.issued_mtc_certs.get_mut(&meta.cert_id) {
                            if !offloaded {
                                m.standalone_cert_der = ByteBuf::from(standalone_der);
                                st.mark_wal_mtc_cert(&meta.cert_id);
                            }
                        }
                    }
                    st.persist_snapshot();
                    raw_pem
                };
                let ca_id = track.ca_id(QTN_DEFAULT_PEN);
                let (ctype, out_body) = if wants_props {
                    match format_mtc_pem_with_properties(&pem, &ca_id, log_number, None) {
                        Ok(with_props) => ("application/pem-certificate-chain-with-properties", with_props),
                        Err(_) => ("application/pem-certificate-chain", pem),
                    }
                } else {
                    ("application/pem-certificate-chain", pem)
                };
                write_http_response(stream, 200, "OK", ctype, &[], out_body.as_bytes());
                return;
            }
        }
    }
    unknown_endpoint(stream, shared_state);
}
