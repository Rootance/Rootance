use super::*;

pub(super) fn beacon_op(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<QtnConsensusState>>,
) {
    let res = cbor2::from_slice::<rta_core::system_ops::SystemOp>(&req.body)
        .map_err(|e| format!("invalid system op CBOR: {e}"))
        .and_then(|op| QtnConsensusState::submit_beacon_op(state, op));
    match res {
        Ok(added) => write_json(
            stream,
            202,
            "Accepted",
            json!({"accepted":true,"deduplicated":!added}),
        ),
        Err(e) => write_json(stream, 400, "Bad Request", json!({"error":e})),
    }
}

pub(super) fn proofs(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<QtnConsensusState>>,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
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
                .map(|(k, p)| (serde_bytes::ByteArray::new(k), p))
                .collect(),
        };
        let bytes = cbor2::to_canonical_vec(&bundle).map_err(|e| e.to_string())?;
        if bytes.len() > crate::worker_rpc::MAX_BUNDLE {
            return Err("authorization bundle too large".into());
        }
        Ok(bytes)
    })();
    match result {
        Ok(bytes) => write_http_response(stream, 200, "OK", "application/cbor", &bytes),
        Err(e) => write_json(stream, 503, "Unavailable", json!({"error":e})),
    }
}

pub(super) fn finality(stream: &mut TcpStream, state: &Arc<Mutex<QtnConsensusState>>, p: &str) {
    let Ok(height) = p["/rpc/threshold/finality/".len()..].parse::<u64>() else {
        write_json(
            stream,
            400,
            "Bad Request",
            json!({"error":"invalid height"}),
        );
        return;
    };
    let entry = state.lock().unwrap().finalized_entry_at(height);
    let Some(entry) = entry else {
        write_json(
            stream,
            404,
            "Not Found",
            json!({"error":"outside the retained finality window"}),
        );
        return;
    };
    match crate::finality_wire::FinalityPacket::encode(&entry) {
        Ok(bytes) => write_http_response(stream, 200, "OK", "application/cbor", &bytes),
        Err(e) => write_json(stream, 503, "Unavailable", json!({"error":e})),
    }
}

pub(super) fn order_status(stream: &mut TcpStream, archive: Option<&ArchiveSender>, p: &str) {
    let Ok(id) = p["/rpc/threshold/".len()..].parse::<u64>() else {
        write_json(
            stream,
            400,
            "Bad Request",
            json!({"error":"invalid call id"}),
        );
        return;
    };
    let Some(proof) = query_archive_blocking(archive, |tx| ArchiveRequest::OrderStatus(id, tx))
    else {
        write_json(
            stream,
            503,
            "Unavailable",
            json!({"error":"state proof unavailable"}),
        );
        return;
    };
    if let Some((kind, anchored)) = proof {
        let mut body = serialize_anchored_state_proof_json(&anchored);
        body["call_id"] = json!(id);
        body["type"] = json!(kind);
        write_json(stream, 200, "OK", body);
    } else {
        write_json(
            stream,
            404,
            "Not Found",
            json!({"error":"call not in current state"}),
        );
    }
}

pub(super) fn submit_order(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<QtnConsensusState>>,
) {
    let res = rta_zk::threshold::decode::<rta_core::threshold::GatewayOrder>(
        &req.body,
        MAX_TX_CBOR_BYTES,
    )
    .and_then(|order| QtnConsensusState::submit_gateway_order(state, order));
    match res {
        Ok(added) => write_json(
            stream,
            202,
            "Accepted",
            json!({"accepted":true,"deduplicated":!added}),
        ),
        Err(e) => write_json(stream, 400, "Bad Request", json!({"error":e})),
    }
}

pub(super) fn submit_command(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<QtnConsensusState>>,
) {
    let res =
        rta_zk::threshold::decode::<rta_core::threshold::Command>(&req.body, MAX_TX_CBOR_BYTES)
            .and_then(|cmd| QtnConsensusState::submit_threshold(state, cmd));
    match res {
        Ok(added) => write_json(
            stream,
            202,
            "Accepted",
            json!({"accepted":true,"deduplicated":!added}),
        ),
        Err(e) => write_json(stream, 400, "Bad Request", json!({"error":e})),
    }
}

pub(super) fn head(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<QtnConsensusState>>,
) {
    if req.body.len() != 64 {
        write_json(
            stream,
            400,
            "Bad Request",
            json!({"error":"expected 64 bytes"}),
        );
        return;
    }
    let report = state.lock().unwrap().head_report(
        req.body[..32].try_into().unwrap(),
        req.body[32..].try_into().unwrap(),
    );
    match report.and_then(|v| cbor2::to_canonical_vec(&v).map_err(|e| e.to_string())) {
        Ok(bytes) => write_http_response(stream, 200, "OK", "application/cbor", &bytes),
        Err(e) => write_json(stream, 503, "Unavailable", json!({"error":e})),
    }
}
