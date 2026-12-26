use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PublishMtcCheckpointResponse {
    #[cbor(key = 1)]
    pub published: bool,
    #[cbor(key = 2)]
    pub track: String,
    #[cbor(key = 3)]
    #[serde(rename = "landmarkAllocated")]
    pub landmark_allocated: bool,
    #[cbor(key = 4)]
    #[serde(rename = "landmarkNumber", default, skip_serializing_if = "Option::is_none")]
    pub landmark_number: Option<u64>,
    #[cbor(key = 5)]
    #[serde(rename = "landmarkTreeSize", default, skip_serializing_if = "Option::is_none")]
    pub landmark_tree_size: Option<u64>,
}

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
    let is_tile = subpath.starts_with("tile/");
    let fmt = if is_tile {
        WireFormat::Json
    } else {
        match negotiate_or_406(stream, req) {
            Some(f) => f,
            None => return,
        }
    };
    if subpath == "landmarks" && !req.query.is_empty() {
        subpath.push('?');
        subpath.push_str(&req.query);
    }
    let want_cbor = fmt == WireFormat::Cbor;
    let Some(res) = query_archive_blocking(archive, |tx| ArchiveRequest::ServeL1HeaderTlog {
        subpath,
        want_cbor,
        reply: tx,
    }) else {
        write_wire_error(
            stream,
            fmt,
            503,
            "Service Unavailable",
            "L1HeaderTiledLog storage engine unavailable",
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
            write_wire_error(stream, fmt, code, reason, e);
        }
    }
}

pub(super) fn resource(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    let err_fmt = negotiate_wire(req).unwrap_or(WireFormat::Json);
    let rest = p
        .strip_prefix("/rpc/mtc/")
        .or_else(|| p.strip_prefix("/mtc/"))
        .unwrap_or("");
    let Some((track_slug, tail)) = rest.split_once('/') else {
        write_wire_error(
            stream,
            err_fmt,
            400,
            "Bad Request",
            "expected /mtc/{track}/{log_no}/{resource}",
        );
        return;
    };
    let track = match track_slug {
        "track-a" => MtcCaTrack::TrackAPublicWebPki,
        "track-b" => MtcCaTrack::TrackBSovereignAgent,
        _ => {
            write_wire_error(
                stream,
                err_fmt,
                400,
                "Bad Request",
                format!("unknown MTC track '{track_slug}'"),
            );
            return;
        }
    };
    let Some((log_str, subpath)) = tail.split_once('/') else {
        write_wire_error(
            stream,
            err_fmt,
            400,
            "Bad Request",
            "expected /mtc/{track}/{log_no}/{resource}",
        );
        return;
    };
    let Ok(log_number) = log_str.parse::<u16>() else {
        write_wire_error(stream, err_fmt, 400, "Bad Request", "invalid MTC log_number");
        return;
    };
    let want_cbor = subpath == "checkpoint" && err_fmt == WireFormat::Cbor;
    let subpath_owned = if want_cbor {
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
        write_wire_error(
            stream,
            err_fmt,
            503,
            "Service Unavailable",
            "MTC tiled log store unavailable",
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
            write_wire_error(stream, err_fmt, code, reason, e);
        }
    }
}

pub(super) fn publish_checkpoint(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    let Some(resp_fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let Some(req_fmt) = request_wire_or_415(stream, req, resp_fmt) else {
        return;
    };
    // Multi-host MTC checkpoint + landmark durable publishing endpoint (`R2-MT-03`):
    let track_slug = &p["/rpc/mtc/".len()..p.len() - "/publish-checkpoint".len()];
    let track = match track_slug {
        "track-a" => MtcCaTrack::TrackAPublicWebPki,
        "track-b" => MtcCaTrack::TrackBSovereignAgent,
        _ => {
            write_wire_error(
                stream,
                resp_fmt,
                400,
                "Bad Request",
                format!("unknown MTC track '{track_slug}'"),
            );
            return;
        }
    };
    let cp: rta_core::mtc_plants::tiled_log::MtcCheckpoint = match req_fmt.decode(&req.body) {
        Ok(c) => c,
        Err(e) => {
            write_wire_error(
                stream,
                resp_fmt,
                400,
                "Bad Request",
                format!("invalid {} MtcCheckpoint: {e}", req_fmt.as_str()),
            );
            return;
        }
    };
    // Pre-validate signed-note formatting on the HTTP worker before touching the committer queue (`S2`):
    if !cp.has_complete_note_meta() {
        write_wire_error(
            stream,
            resp_fmt,
            422,
            "Unprocessable Entity",
            "MISSING_CHECKPOINT_NOTE_KEY_ID_META",
        );
        return;
    }
    if let Err(e) = cp.to_c2sp_checkpoint_text() {
        write_wire_error(stream, resp_fmt, 422, "Unprocessable Entity", e);
        return;
    }
    let allocate_landmark = req.query.split('&').any(|kv| {
        kv.eq_ignore_ascii_case("landmark=1") || kv.eq_ignore_ascii_case("landmark=true")
    });
    let landmark_ca_sig = match req.mtc_landmark_sig_hex.as_deref() {
        Some(hex_s) => match hex::decode(hex_s) {
            Ok(b) => Some(b),
            Err(e) => {
                write_wire_error(
                    stream,
                    resp_fmt,
                    400,
                    "Bad Request",
                    format!("invalid X-RTA-MTC-Landmark-Sig hex: {e}"),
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
        write_wire_error(
            stream,
            resp_fmt,
            503,
            "Service Unavailable",
            "MTC tiled log store unavailable",
        );
        return;
    };
    match res {
        Ok(lm_opt) => {
            let resp = PublishMtcCheckpointResponse {
                published: true,
                track: track.slug().to_string(),
                landmark_allocated: lm_opt.is_some(),
                landmark_number: lm_opt.as_ref().map(|r| r.landmark_number),
                landmark_tree_size: lm_opt.as_ref().map(|r| r.tree_size),
            };
            write_wire(stream, resp_fmt, 200, "OK", &resp);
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
            write_wire_error(stream, resp_fmt, code, reason, e);
        }
    }
}

pub(super) fn inclusion_proof(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let idx_str = &p["/rpc/mmb/ct/".len()..p.len() - "/proof".len()];
    let Ok(leaf_idx) = idx_str.parse::<u64>() else {
        write_wire_error(stream, fmt, 400, "Bad Request", "invalid MTC leaf_idx");
        return;
    };
    let inactive_peaks = match parse_query_usize(&req.query, "inactive_peaks") {
        Ok(v) => v.unwrap_or(0),
        Err(e) => {
            write_wire_error(stream, fmt, 400, "Bad Request", e);
            return;
        }
    };
    if inactive_peaks > 0 {
        write_wire_error(
            stream,
            fmt,
            400,
            "Bad Request",
            "inactive_peaks > 0 is not supported on dual-track MtcTiledLogStore",
        );
        return;
    }
    let track = match parse_query_str(&req.query, "track") {
        None | Some("track-a") => MtcCaTrack::TrackAPublicWebPki,
        Some("track-b") => MtcCaTrack::TrackBSovereignAgent,
        Some(other) => {
            write_wire_error(
                stream,
                fmt,
                400,
                "Bad Request",
                format!("unknown MTC track '{other}'"),
            );
            return;
        }
    };
    let log_opt = match parse_query_usize(&req.query, "log") {
        Ok(None) => None,
        Ok(Some(v)) => match u16::try_from(v).ok().filter(|&n| track.allows_log_number(n)) {
            Some(n) => Some(n),
            None => {
                write_wire_error(
                    stream,
                    fmt,
                    400,
                    "Bad Request",
                    format!("invalid MTC log '{v}' for {}", track.slug()),
                );
                return;
            }
        },
        Err(e) => {
            write_wire_error(stream, fmt, 400, "Bad Request", e);
            return;
        }
    };
    let Some(anchored) = query_archive_blocking(archive, |tx| {
        ArchiveRequest::ProveMtcLog(track, log_opt, leaf_idx, tx)
    }) else {
        write_wire_error(
            stream,
            fmt,
            404,
            "Not Found",
            format!("MTC leaf {leaf_idx} proof not found"),
        );
        return;
    };
    let resp = build_anchored_mtc_proof_response(&anchored);
    write_wire(stream, fmt, 200, "OK", &resp);
}
