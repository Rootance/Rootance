use super::*;

pub(super) fn header_log(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    let mut subpath = p
        .strip_prefix("/rpc/tlog/")
        .or_else(|| p.strip_prefix("/chain/tlog/"))
        .unwrap_or("")
        .to_string();
    if subpath == "landmarks" && !req.query.is_empty() {
        subpath.push('?');
        subpath.push_str(&req.query);
    }
    let want_cbor = wants_cbor(req);
    let Some(res) = query_archive_blocking(archive, |tx| ArchiveRequest::ServeL1HeaderTlog {
        subpath,
        want_cbor,
        reply: tx,
    }) else {
        write_json(
            stream,
            503,
            "Service Unavailable",
            json!({ "error": "L1HeaderTiledLog storage engine unavailable" }),
        );
        return;
    };
    match res {
        Ok((ct, is_immutable, bytes)) => {
            let cc = if is_immutable {
                "public, max-age=31536000, immutable"
            } else {
                "no-store"
            };
            write_http_response_with_cache(stream, 200, "OK", ct, Some(cc), &bytes);
        }
        Err(e) => {
            let (code, reason) = if e == "INVALID_LANDMARK_CURSOR"
                || e.starts_with("INVALID_C2SP_")
                || e.starts_with("MALFORMED_")
                || e.starts_with("UNKNOWN_L1_TLOG_")
            {
                (400, "Bad Request")
            } else {
                (404, "Not Found")
            };
            write_json(stream, code, reason, json!({ "error": e }));
        }
    }
}

pub(super) fn resource(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    let rest = p
        .strip_prefix("/rpc/mtc/")
        .or_else(|| p.strip_prefix("/mtc/"))
        .unwrap_or("");
    let Some((track_slug, tail)) = rest.split_once('/') else {
        write_json(
            stream,
            400,
            "Bad Request",
            json!({ "error": "expected /mtc/{track}/{log_no}/{resource}" }),
        );
        return;
    };
    let track = match track_slug {
        "track-a" => MtcCaTrack::TrackAPublicWebPki,
        "track-b" => MtcCaTrack::TrackBSovereignAgent,
        _ => {
            write_json(
                stream,
                400,
                "Bad Request",
                json!({ "error": format!("unknown MTC track '{track_slug}'") }),
            );
            return;
        }
    };
    let Some((log_str, subpath)) = tail.split_once('/') else {
        write_json(
            stream,
            400,
            "Bad Request",
            json!({ "error": "expected /mtc/{track}/{log_no}/{resource}" }),
        );
        return;
    };
    let Ok(log_number) = log_str.parse::<u16>() else {
        write_json(
            stream,
            400,
            "Bad Request",
            json!({ "error": "invalid MTC log_number" }),
        );
        return;
    };
    let subpath_owned = if subpath == "checkpoint" && wants_cbor(req) {
        "checkpoint?format=cbor".to_owned()
    } else if req.query.is_empty() {
        subpath.to_string()
    } else {
        format!("{subpath}?{}", req.query)
    };
    let now_unix = unix_now_secs();
    let Some(res) = query_archive_blocking(archive, |tx| ArchiveRequest::ServeMtcTlog {
        track,
        log_number,
        subpath: subpath_owned,
        now_unix,
        reply: tx,
    }) else {
        write_json(
            stream,
            503,
            "Service Unavailable",
            json!({ "error": "MTC tiled log store unavailable" }),
        );
        return;
    };
    match res {
        Ok((ct, is_immutable, bytes)) => {
            let cc = if is_immutable {
                "public, max-age=31536000, immutable"
            } else {
                "no-store"
            };
            write_http_response_with_cache(stream, 200, "OK", ct, Some(cc), &bytes);
        }
        Err(e) => {
            let (code, reason) = if e.starts_with("INVALID_C2SP_")
                || e.starts_with("MALFORMED_")
                || e.starts_with("UNKNOWN_C2SP_")
            {
                (400, "Bad Request")
            } else {
                (404, "Not Found")
            };
            write_json(stream, code, reason, json!({ "error": e }));
        }
    }
}

pub(super) fn publish_checkpoint(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    // Multi-host MTC checkpoint + landmark durable publishing endpoint (`R2-MT-03`):
    let track_slug = &p["/rpc/mtc/".len()..p.len() - "/publish-checkpoint".len()];
    let track = match track_slug {
        "track-a" => MtcCaTrack::TrackAPublicWebPki,
        "track-b" => MtcCaTrack::TrackBSovereignAgent,
        _ => {
            write_json(
                stream,
                400,
                "Bad Request",
                json!({ "error": format!("unknown MTC track '{track_slug}'") }),
            );
            return;
        }
    };
    let cp: rta_core::mtc_plants::tiled_log::MtcCheckpoint = match cbor2::from_slice(&req.body) {
        Ok(c) => c,
        Err(e) => {
            write_json(
                stream,
                400,
                "Bad Request",
                json!({ "error": format!("invalid CBOR MtcCheckpoint: {e}") }),
            );
            return;
        }
    };
    // Pre-validate signed-note formatting on the HTTP worker before touching the committer queue (`S2`):
    if !cp.has_complete_note_meta() {
        write_json(
            stream,
            422,
            "Unprocessable Entity",
            json!({ "error": "MISSING_CHECKPOINT_NOTE_KEY_ID_META" }),
        );
        return;
    }
    if let Err(e) = cp.to_c2sp_checkpoint_text() {
        write_json(stream, 422, "Unprocessable Entity", json!({ "error": e }));
        return;
    }
    let allocate_landmark = req.query.split('&').any(|kv| {
        kv.eq_ignore_ascii_case("landmark=1") || kv.eq_ignore_ascii_case("landmark=true")
    });
    let landmark_ca_sig = match req.mtc_landmark_sig_hex.as_deref() {
        Some(hex_s) => match hex::decode(hex_s) {
            Ok(b) => Some(b),
            Err(e) => {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": format!("invalid X-RTA-MTC-Landmark-Sig hex: {e}") }),
                );
                return;
            }
        },
        None => None,
    };
    let operator_token = req.operator_token.clone();
    let now_unix = unix_now_secs().max(1);
    let Some(res) = query_archive_blocking(archive, |tx| ArchiveRequest::PublishMtcCheckpoint {
        track,
        checkpoint: cp,
        allocate_landmark,
        operator_token,
        landmark_ca_sig,
        now_unix,
        reply: tx,
    }) else {
        write_json(
            stream,
            503,
            "Service Unavailable",
            json!({ "error": "MTC tiled log store unavailable" }),
        );
        return;
    };
    match res {
        Ok(lm_opt) => {
            write_json(
                stream,
                200,
                "OK",
                json!({
                    "published": true,
                    "track": track.slug(),
                    "landmarkAllocated": lm_opt.is_some(),
                    "landmarkNumber": lm_opt.as_ref().map(|r| r.landmark_number),
                    "landmarkTreeSize": lm_opt.as_ref().map(|r| r.tree_size),
                }),
            );
        }
        Err(e) => {
            let (code, reason) = if e.starts_with("MTC_LANDMARK_AUTH_REQUIRED") {
                (401, "Unauthorized")
            } else if e.starts_with("MTC_LANDMARK_AUTH_FORBIDDEN")
                || e.starts_with("MTC_LANDMARK_OPERATOR_TOKEN_NOT_CONFIGURED")
                || e.starts_with("MTC_LANDMARK_ALLOC_SIGNATURE_INVALID")
            {
                (403, "Forbidden")
            } else if e.starts_with("MTC_LANDMARK_RATE_LIMITED")
                || e.starts_with("MTC_PUBLISH_QUEUE_FULL")
            {
                (429, "Too Many Requests")
            } else {
                (422, "Unprocessable Entity")
            };
            write_json(stream, code, reason, json!({ "error": e }));
        }
    }
}

pub(super) fn inclusion_proof(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    let idx_str = &p["/rpc/mmb/ct/".len()..p.len() - "/proof".len()];
    let Ok(leaf_idx) = idx_str.parse::<u64>() else {
        write_json(
            stream,
            400,
            "Bad Request",
            json!({ "error": "invalid MTC leaf_idx" }),
        );
        return;
    };
    let inactive_peaks = match parse_query_usize(&req.query, "inactive_peaks") {
        Ok(v) => v.unwrap_or(0),
        Err(e) => {
            write_json(stream, 400, "Bad Request", json!({ "error": e }));
            return;
        }
    };
    if inactive_peaks > 0 {
        write_json(
            stream,
            400,
            "Bad Request",
            json!({
                "error": "inactive_peaks > 0 is not supported on dual-track MtcTiledLogStore"
            }),
        );
        return;
    }
    let track = match parse_query_str(&req.query, "track") {
        None | Some("track-a") => MtcCaTrack::TrackAPublicWebPki,
        Some("track-b") => MtcCaTrack::TrackBSovereignAgent,
        Some(other) => {
            write_json(
                stream,
                400,
                "Bad Request",
                json!({ "error": format!("unknown MTC track '{other}'") }),
            );
            return;
        }
    };
    let log_opt = match parse_query_usize(&req.query, "log") {
        Ok(None) => None,
        Ok(Some(v)) => match u16::try_from(v).ok().filter(|&n| track.allows_log_number(n)) {
            Some(n) => Some(n),
            None => {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": format!("invalid MTC log '{v}' for {}", track.slug()) }),
                );
                return;
            }
        },
        Err(e) => {
            write_json(stream, 400, "Bad Request", json!({ "error": e }));
            return;
        }
    };
    let Some(anchored) = query_archive_blocking(archive, |tx| {
        ArchiveRequest::ProveMtcLog(track, log_opt, leaf_idx, tx)
    }) else {
        write_json(
            stream,
            404,
            "Not Found",
            json!({ "error": format!("MTC leaf {leaf_idx} proof not found") }),
        );
        return;
    };
    write_json(
        stream,
        200,
        "OK",
        serialize_anchored_mtc_proof_json(&anchored),
    );
}
