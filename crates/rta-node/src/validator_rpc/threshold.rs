use super::*;
use rta_core::wire_codec::AdmissionResponse;

fn decode_threshold_wire<T>(
    req_fmt: WireFormat,
    body: &[u8],
    max_cbor_bytes: usize,
) -> Result<T, (u16, String)>
where
    T: serde::de::DeserializeOwned + serde::Serialize,
{
    match req_fmt {
        WireFormat::Cbor => {
            if body.len() > max_cbor_bytes {
                return Err((
                    413,
                    format!("payload exceeds {max_cbor_bytes} B CBOR limit"),
                ));
            }
            rta_zk::threshold::decode::<T>(body, max_cbor_bytes).map_err(|e| (400, e))
        }
        WireFormat::Json => {
            let val: T = req_fmt.decode(body).map_err(|e| (400, e))?;
            let sz = cbor2::serialized_size(&val).map_err(|e| (400, e.to_string()))?;
            if sz > max_cbor_bytes as u64 {
                return Err((
                    413,
                    format!("payload exceeds {max_cbor_bytes} B CBOR limit"),
                ));
            }
            Ok(val)
        }
    }
}

pub(super) fn beacon_op(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
) {
    let Some(resp_fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let Some(req_fmt) = request_wire_or_415(stream, req, resp_fmt) else {
        return;
    };
    let op: rta_core::system_ops::SystemOp =
        match decode_threshold_wire(req_fmt, &req.body, MAX_BEACON_OP_HTTP_BYTES) {
            Ok(op) => op,
            Err((code, e)) => {
                let reason = if code == 413 {
                    "Payload Too Large"
                } else {
                    "Bad Request"
                };
                write_wire_error(stream, resp_fmt, code, reason, e);
                return;
            }
        };
    match ConsensusState::submit_beacon_op(state, op) {
        Ok(added) => {
            let resp = AdmissionResponse {
                accepted: true,
                deduplicated: Some(!added),
                status: Some("accepted".to_string()),
                ..Default::default()
            };
            write_wire(stream, resp_fmt, 202, "Accepted", &resp);
        }
        Err(e) => write_wire_error(stream, resp_fmt, 400, "Bad Request", e),
    }
}

pub(super) fn proofs(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    let fmt = match negotiate_binary_default_wire(req) {
        Ok(f) => f,
        Err(e) => {
            write_wire_error(stream, WireFormat::Json, 406, "Not Acceptable", e);
            return;
        }
    };
    let result = (|| -> Result<Vec<u8>, String> {
        let (slot, id) = p["/rpc/threshold/proofs/".len()..]
            .split_once('/')
            .ok_or("missing slot or id")?;
        let slot = crate::signer_vault::slot_from_u8(slot.parse().map_err(|_| "invalid slot")?)
            .map_err(|_| "invalid slot")?;
        let (id, history) = match id.split_once('/') {
            Some(("0", raw)) => {
                let mut bytes = [0; 32];
                hex::decode_to_slice(raw, &mut bytes).map_err(|_| "invalid anchor")?;
                ("0", Some(bytes))
            }
            Some(_) => return Err("unexpected history key".into()),
            None => (id, None),
        };
        let id = id.parse().map_err(|_| "invalid id")?;
        let mut masters = Vec::new();
        if let Some(requested) = parse_query_str(&req.query, "masters").filter(|s| !s.is_empty()) {
            for key in requested.split(',') {
                if masters.len() >= 17 {
                    return Err("too many master proofs".into());
                }
                masters.push(parse_hex_32(key, "master ID")?);
            }
        }
        let (height, proofs) = query_archive_blocking(archive, |tx| {
            ArchiveRequest::ThresholdProofs(slot, id, history, masters, tx)
        })
        .ok_or("threshold proofs unavailable")?;
        let (entry, suffix) = {
            let st = state.lock().map_err(|_| "unavailable")?;
            let entry = st
                .finalized_entry_at(height)
                .ok_or("no retained finality for anchor")?;
            let mut suffix = vec![];
            let mut digest = entry.digest;
            while digest != entry.certified_digest {
                if suffix.len() >= 32 {
                    return Err("finalization path too long".into());
                }
                let next = st
                    .finalized_entry_at(
                        height
                            .checked_add(suffix.len() as u64 + 1)
                            .ok_or("height overflow")?,
                    )
                    .ok_or("missing finality suffix")?;
                digest = next.digest;
                suffix.push(next.simplex_block);
            }
            (entry, suffix)
        };
        let bundle = crate::worker_rpc::ProofBundle {
            height,
            packet: crate::finality_wire::FinalityPacket::encode(&entry)?.into(),
            suffix,
            proofs: proofs
                .into_iter()
                .map(|(k, p)| (ByteArray::new(k), p))
                .collect(),
        };
        let cbor_sz = cbor2::serialized_size(&bundle).map_err(|e| e.to_string())?;
        if cbor_sz > crate::worker_rpc::MAX_BUNDLE as u64 {
            return Err("authorization bundle too large".into());
        }
        fmt.encode(&bundle)
    })();
    match result {
        Ok(bytes) => write_http_response(stream, 200, "OK", fmt.content_type(), &bytes),
        Err(e) => write_wire_error(stream, fmt, 503, "Unavailable", e),
    }
}

pub(super) fn finality(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
    p: &str,
) {
    let fmt = match negotiate_binary_default_wire(req) {
        Ok(f) => f,
        Err(e) => {
            write_wire_error(stream, WireFormat::Json, 406, "Not Acceptable", e);
            return;
        }
    };
    let Ok(height) = p["/rpc/threshold/finality/".len()..].parse::<u64>() else {
        write_wire_error(stream, fmt, 400, "Bad Request", "invalid height");
        return;
    };
    let entry = state.lock().unwrap().finalized_entry_at(height);
    let Some(entry) = entry else {
        write_wire_error(
            stream,
            fmt,
            404,
            "Not Found",
            "outside the retained finality window",
        );
        return;
    };
    match crate::finality_wire::FinalityPacket::encode_wire(&entry, fmt) {
        Ok(bytes) => write_http_response(stream, 200, "OK", fmt.content_type(), &bytes),
        Err(e) => write_wire_error(stream, fmt, 503, "Unavailable", e),
    }
}

pub(super) fn order_status(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let Ok(id) = p["/rpc/threshold/".len()..].parse::<u64>() else {
        write_wire_error(stream, fmt, 400, "Bad Request", "invalid call id");
        return;
    };
    let Some(proof) = query_archive_blocking(archive, |tx| ArchiveRequest::OrderStatus(id, tx))
    else {
        write_wire_error(stream, fmt, 503, "Unavailable", "state proof unavailable");
        return;
    };
    if let Some((kind, anchored)) = proof {
        match build_simplex_state_proof_envelope(req, state, archive, &anchored) {
            Ok(proof_env) => {
                let resp = rta_core::light_client::ThresholdStatusResponse {
                    call_id: id,
                    kind: kind.to_string(),
                    proof: proof_env,
                };
                write_wire(stream, fmt, 200, "OK", &resp);
            }
            Err((code, reason, msg)) => write_wire_error(stream, fmt, code, reason, msg),
        }
    } else {
        write_wire_error(stream, fmt, 404, "Not Found", "call not in current state");
    }
}

pub(super) fn submit_order(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
    archive: Option<&ArchiveSender>,
) {
    let Some(resp_fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let Some(req_fmt) = request_wire_or_415(stream, req, resp_fmt) else {
        return;
    };
    let order: rta_core::threshold::GatewayOrder =
        match decode_threshold_wire(req_fmt, &req.body, MAX_TX_CBOR_BYTES) {
            Ok(o) => o,
            Err((code, e)) => {
                let reason = if code == 413 {
                    "Payload Too Large"
                } else {
                    "Bad Request"
                };
                write_wire_error(stream, resp_fmt, code, reason, e);
                return;
            }
        };
    match ConsensusState::submit_gateway_order_with_archive(state, archive, order) {
        Ok(added) => {
            let resp = AdmissionResponse {
                accepted: true,
                deduplicated: Some(!added),
                status: Some("accepted".to_string()),
                ..Default::default()
            };
            write_wire(stream, resp_fmt, 202, "Accepted", &resp);
        }
        Err(e) => write_wire_error(stream, resp_fmt, 400, "Bad Request", e),
    }
}

pub(super) fn submit_command(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
) {
    let Some(resp_fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let Some(req_fmt) = request_wire_or_415(stream, req, resp_fmt) else {
        return;
    };
    let cmd: rta_core::threshold::Command =
        match decode_threshold_wire(req_fmt, &req.body, MAX_TX_CBOR_BYTES) {
            Ok(c) => c,
            Err((code, e)) => {
                let reason = if code == 413 {
                    "Payload Too Large"
                } else {
                    "Bad Request"
                };
                write_wire_error(stream, resp_fmt, code, reason, e);
                return;
            }
        };
    match ConsensusState::submit_threshold(state, cmd) {
        Ok(added) => {
            let resp = AdmissionResponse {
                accepted: true,
                deduplicated: Some(!added),
                status: Some("accepted".to_string()),
                ..Default::default()
            };
            write_wire(stream, resp_fmt, 202, "Accepted", &resp);
        }
        Err(e) => write_wire_error(stream, resp_fmt, 400, "Bad Request", e),
    }
}

pub(super) fn head(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
) {
    let err_fmt = negotiate_binary_default_wire(req).unwrap_or(WireFormat::Cbor);
    if req.body.len() != 64 {
        write_wire_error(stream, err_fmt, 400, "Bad Request", "expected 64 bytes");
        return;
    }
    let report = state.lock().unwrap().head_report(
        req.body[..32].try_into().unwrap(),
        req.body[32..].try_into().unwrap(),
    );
    match report.and_then(|v| cbor2::to_canonical_vec(&v).map_err(|e| e.to_string())) {
        Ok(bytes) => write_http_response(stream, 200, "OK", "application/cbor", &bytes),
        Err(e) => write_wire_error(stream, err_fmt, 503, "Unavailable", e),
    }
}
