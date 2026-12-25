use super::*;

pub(super) fn inclusion_proof(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    let inner = p
        .strip_prefix("/rpc/tx/")
        .or_else(|| p.strip_prefix("/chain/tx/"))
        .and_then(|s| s.strip_suffix("/proof"))
        .unwrap_or("");
    let Some((h_str, ord_str)) = inner.split_once('/') else {
        write_json(
            stream,
            400,
            "Bad Request",
            json!({ "error": "expected /rpc/tx/{height}/{ordinal}/proof" }),
        );
        return;
    };
    let (Ok(height), Ok(ordinal)) = (h_str.parse::<u64>(), ord_str.parse::<usize>()) else {
        write_json(
            stream,
            400,
            "Bad Request",
            json!({ "error": "invalid height or ordinal" }),
        );
        return;
    };
    let known_lm = match parse_query_u64(&req.query, "known_landmark") {
        Ok(v) => v,
        Err(e) => {
            write_json(stream, 400, "Bad Request", json!({ "error": e }));
            return;
        }
    };
    let in_memory = state.lock().unwrap().finalized_info_at(height);
    let info = in_memory
        .or_else(|| query_archive_blocking(archive, |tx| ArchiveRequest::Info(height, tx)));
    let Some(info) = info else {
        write_json(
            stream,
            404,
            "Not Found",
            json!({ "error": format!("finalized block #{height} not found") }),
        );
        return;
    };
    let canon_txs: Vec<rta_core::block::CanonicalTxEntry> =
        if !info.simplex_block.canonical_txs.is_empty() {
            info.simplex_block.canonical_txs.clone()
        } else {
            info.simplex_block
                .txs
                .iter()
                .map(|t| t.split_witness().0)
                .collect()
        };
    let Some(tx_entry) = canon_txs.get(ordinal).cloned() else {
        write_json(
            stream,
            404,
            "Not Found",
            json!({ "error": format!("tx ordinal {ordinal} out of range (tx_count={})", canon_txs.len()) }),
        );
        return;
    };
    let tx_ids: Vec<[u8; 32]> = canon_txs.iter().map(|c| c.tx_id()).collect();
    let Ok(inc_proof) = rta_core::block::build_tx_inclusion_proof(&tx_ids, ordinal) else {
        write_json(
            stream,
            500,
            "Internal Server Error",
            json!({ "error": "failed to build tx inclusion proof" }),
        );
        return;
    };
    let Some((target_header, auth)) =
        build_simplex_header_and_auth(state, archive, height, known_lm, wants_omit_pks(req), true)
    else {
        write_json(
            stream,
            503,
            "Service Unavailable",
            json!({ "error": "Simplex finality proof unavailable" }),
        );
        return;
    };
    let env = rta_core::light_client::SimplexTxProofCbor {
        version: 1,
        target_header,
        tx_ordinal: ordinal as u32,
        tx_entry: tx_entry.clone(),
        tx_inclusion_proof: serde_bytes::ByteBuf::from(inc_proof.clone()),
        auth,
    };
    let Ok(cbor_bytes) = cbor2::to_canonical_vec(&env) else {
        write_json(
            stream,
            500,
            "Internal Server Error",
            json!({ "error": "encode SimplexTxProofCbor failed" }),
        );
        return;
    };
    if wants_cbor(req) {
        write_http_response(stream, 200, "OK", "application/cbor", &cbor_bytes);
    } else {
        write_json(
            stream,
            200,
            "OK",
            json!({
                "height": height,
                "tx_ordinal": ordinal,
                "tx_id_hex": hex::encode(tx_entry.tx_id()),
                "sender": tx_entry.sender.to_string(),
                "tx_inclusion_proof_hex": hex::encode(inc_proof),
                "tx_proof_cbor_hex": hex::encode(cbor_bytes),
            }),
        );
    }
}

pub(super) fn block(
    stream: &mut TcpStream,
    state: &Arc<Mutex<ConsensusState>>,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    let h_str = &p["/rpc/block/".len()..];
    let Ok(height) = h_str.parse::<u64>() else {
        write_json(
            stream,
            400,
            "Bad Request",
            json!({ "error": "invalid block height" }),
        );
        return;
    };
    // Recent blocks come from memory, older finalized ones from BlockArchive.
    let in_memory = state.lock().unwrap().finalized_info_at(height);
    let info = in_memory
        .or_else(|| query_archive_blocking(archive, |tx| ArchiveRequest::Info(height, tx)));
    if let Some(info) = info {
        write_json(stream, 200, "OK", finalized_block_json(&info));
    } else {
        write_json(
            stream,
            404,
            "Not Found",
            json!({ "error": format!("finalized block #{height} not found") }),
        );
    }
}

pub(super) fn batch(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
    auth_handle: &RwLock<Arc<ChainAuthSnapshot>>,
) {
    let txs: Vec<SignedPasskeyTx> = if req
        .content_type
        .to_ascii_lowercase()
        .contains("application/cbor")
    {
        if let Err(Some(over_len)) = crate::validator_rpc::check_cbor_array_max_len(
            &req.body,
            crate::consensus_node::MAX_MICRO_BATCH_TXS,
        ) {
            write_json(
                stream,
                413,
                "Payload Too Large",
                json!({
                    "error": format!(
                        "tx batch count {over_len} exceeds MAX_MICRO_BATCH_TXS ({})",
                        crate::consensus_node::MAX_MICRO_BATCH_TXS
                    )
                }),
            );
            return;
        }
        match cbor2::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": format!("invalid CBOR Vec<SignedPasskeyTx>: {e}") }),
                );
                return;
            }
        }
    } else {
        let parsed_json: serde_json::Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": format!("expected application/cbor or JSON {{txs_cbor_hex}}: {e}") }),
                );
                return;
            }
        };
        let Some(arr) = parsed_json
            .get("txs_cbor_hex")
            .and_then(serde_json::Value::as_array)
            .or_else(|| parsed_json.as_array())
        else {
            write_json(
                stream,
                400,
                "Bad Request",
                json!({ "error": "expected JSON {txs_cbor_hex: [...]}" }),
            );
            return;
        };
        if arr.len() > crate::consensus_node::MAX_MICRO_BATCH_TXS {
            write_json(
                stream,
                413,
                "Payload Too Large",
                json!({
                    "error": format!(
                        "tx batch count {} exceeds MAX_MICRO_BATCH_TXS ({})",
                        arr.len(),
                        crate::consensus_node::MAX_MICRO_BATCH_TXS
                    )
                }),
            );
            return;
        }
        let mut decoded = Vec::with_capacity(arr.len());
        for (i, item) in arr.iter().enumerate() {
            let Some(h) = item.as_str() else {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": format!("txs_cbor_hex[{i}] must be a hex string") }),
                );
                return;
            };
            let Ok(raw) = hex::decode(h.trim()) else {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": format!("txs_cbor_hex[{i}] invalid hex") }),
                );
                return;
            };
            if raw.len() > MAX_TX_CBOR_BYTES {
                write_json(
                    stream,
                    413,
                    "Payload Too Large",
                    json!({ "error": format!("tx[{i}] exceeds 1 MiB") }),
                );
                return;
            }
            match cbor2::from_slice::<SignedPasskeyTx>(&raw) {
                Ok(tx) => decoded.push(tx),
                Err(e) => {
                    write_json(
                        stream,
                        400,
                        "Bad Request",
                        json!({ "error": format!("tx[{i}] invalid CBOR: {e}") }),
                    );
                    return;
                }
            }
        }
        decoded
    };

    if txs.is_empty() {
        write_json(
            stream,
            400,
            "Bad Request",
            json!({ "error": "tx batch must not be empty" }),
        );
        return;
    }
    if txs.len() > crate::consensus_node::MAX_MICRO_BATCH_TXS {
        write_json(
            stream,
            413,
            "Payload Too Large",
            json!({
                "error": format!(
                    "tx batch count {} exceeds MAX_MICRO_BATCH_TXS ({})",
                    txs.len(),
                    crate::consensus_node::MAX_MICRO_BATCH_TXS
                )
            }),
        );
        return;
    }

    // Parallel Rayon signature verification completely OUTSIDE `Mutex<ConsensusState>`!
    let auth_snap = auth_handle.read().unwrap().clone();
    let verifications = auth_snap.preverify_tx_batch_tokens_parallel(&txs);
    let entries_with_ver: Vec<_> = txs
        .into_iter()
        .zip(verifications)
        .map(|(tx, ver)| match ver {
            Ok(token) => {
                let hex_id = hex::encode(token.tx_digest());
                let entry =
                    crate::consensus_node::MempoolTxEntry::new(tx, token.tx_digest(), Some(token));
                (hex_id, Ok((entry, token)))
            }
            Err(e) => {
                let hex_id = hex::encode(tx.signing_digest());
                (hex_id, Err(format!("PASSKEY_AUTH_REJECTED: {e}")))
            }
        })
        .collect();

    let mut accepted_count = 0usize;
    let mut deduplicated_count = 0usize;
    let mut rejected_count = 0usize;
    let mut all_mempool_full = true;
    let mut all_sender_full = true;
    let mut results = Vec::with_capacity(entries_with_ver.len());
    let mut tokens_for_store = Vec::with_capacity(entries_with_ver.len());
    let batch_store_arc = {
        let mut st = state.lock().unwrap();
        for (tx_id_hex, item_res) in entries_with_ver {
            let result = item_res.and_then(|(entry, token)| {
                let ins = st.try_submit_mempool_entry(entry).map_err(str::to_owned)?;
                tokens_for_store.push(token);
                Ok(ins)
            });
            match result {
                Ok(inserted) => {
                    accepted_count += 1;
                    if !inserted {
                        deduplicated_count += 1;
                    }
                    results.push(json!({
                        "accepted": true,
                        "deduplicated": !inserted,
                        "tx_digest_hex": tx_id_hex,
                    }));
                }
                Err(e) => {
                    all_mempool_full &= e == "MEMPOOL_FULL";
                    all_sender_full &= e == "MEMPOOL_SENDER_FULL";
                    rejected_count += 1;
                    results.push(json!({
                        "accepted": false,
                        "tx_digest_hex": tx_id_hex,
                        "error": e,
                    }));
                }
            }
        }
        Arc::clone(&st.batch_store)
    };
    if !tokens_for_store.is_empty() {
        let mut bs = batch_store_arc.lock().unwrap();
        for tok in tokens_for_store {
            bs.record_preverified_auth(tok);
        }
    }
    let (status_code, reason) = if accepted_count > 0 {
        (202, "Accepted")
    } else if rejected_count > 0 && all_mempool_full {
        (503, "Service Unavailable")
    } else if rejected_count > 0 && all_sender_full {
        (429, "Too Many Requests")
    } else {
        (400, "Bad Request")
    };
    write_json(
        stream,
        status_code,
        reason,
        json!({
            "accepted_count": accepted_count,
            "deduplicated_count": deduplicated_count,
            "rejected_count": rejected_count,
            "results": results,
        }),
    );
}

pub(super) fn submit(
    stream: &mut TcpStream,
    req: SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
    auth_handle: &RwLock<Arc<ChainAuthSnapshot>>,
) {
    if req.body.len() > MAX_TX_HTTP_BYTES {
        write_json(
            stream,
            413,
            "Payload Too Large",
            json!({"error":"transaction exceeds HTTP limit"}),
        );
        return;
    }
    let tx: SignedPasskeyTx = if req
        .content_type
        .to_ascii_lowercase()
        .contains("application/cbor")
    {
        if req.body.len() > MAX_TX_CBOR_BYTES {
            write_json(
                stream,
                413,
                "Payload Too Large",
                json!({"error":"transaction exceeds 1 MiB"}),
            );
            return;
        }
        match cbor2::from_slice(&req.body) {
            Ok(t) => t,
            Err(e) => {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": format!("invalid SignedPasskeyTx CBOR: {e}") }),
                );
                return;
            }
        }
    } else if let Ok(t) = serde_json::from_slice::<SignedPasskeyTx>(&req.body) {
        if cbor2::serialized_size(&t).is_ok_and(|sz| sz as usize > MAX_TX_CBOR_BYTES) {
            write_json(
                stream,
                413,
                "Payload Too Large",
                json!({"error":"transaction exceeds 1 MiB"}),
            );
            return;
        }
        t
    } else {
        let raw_cbor = match serde_json::from_slice::<serde_json::Value>(&req.body) {
            Ok(v) => match v.get("tx_cbor_hex").and_then(|x| x.as_str()) {
                Some(h) => match hex::decode(h) {
                    Ok(b) => b,
                    Err(_) => {
                        write_json(
                            stream,
                            400,
                            "Bad Request",
                            json!({ "error": "invalid tx_cbor_hex" }),
                        );
                        return;
                    }
                },
                None => {
                    write_json(
                        stream,
                        400,
                        "Bad Request",
                        json!({ "error": "expected application/cbor, SignedPasskeyTx JSON, or JSON {tx_cbor_hex}" }),
                    );
                    return;
                }
            },
            Err(_) => req.body,
        };
        if raw_cbor.len() > MAX_TX_CBOR_BYTES {
            write_json(
                stream,
                413,
                "Payload Too Large",
                json!({"error":"transaction exceeds 1 MiB"}),
            );
            return;
        }
        match cbor2::from_slice(&raw_cbor) {
            Ok(t) => t,
            Err(e) => {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": format!("invalid SignedPasskeyTx CBOR: {e}") }),
                );
                return;
            }
        }
    };
    if req.path == "/pki/vetkd/derive"
        && !matches!(
            tx.payload,
            rta_core::chain_kernel::SystemPrimitivePayload::DeriveVetKdByKey { .. }
        )
    {
        write_json(
            stream,
            400,
            "Bad Request",
            json!({ "error": "expected signed DeriveVetKdByKey transaction" }),
        );
        return;
    }

    // Verify ML-DSA-65 / ES256 / PoP / dACME + wire cost completely OUTSIDE `Mutex<ConsensusState>`!
    let auth_snap = auth_handle.read().unwrap().clone();
    let token = match auth_snap.verify_mempool_tx_admission_with_token(&tx) {
        Ok(tok) => tok,
        Err(e) => {
            write_json(
                stream,
                400,
                "Bad Request",
                json!({ "error": format!("PASSKEY_AUTH_REJECTED: {e}") }),
            );
            return;
        }
    };
    let digest_hex = hex::encode(token.tx_digest());
    let entry = crate::consensus_node::MempoolTxEntry::new(tx, token.tx_digest(), Some(token));
    let (submission, bs_arc) = {
        let mut st = state.lock().unwrap();
        (st.try_submit_mempool_entry(entry), Arc::clone(&st.batch_store))
    };
    let inserted = match submission {
        Ok(inserted) => {
            bs_arc.lock().unwrap().record_preverified_auth(token);
            inserted
        }
        Err("MEMPOOL_SENDER_FULL") => {
            write_json(
                stream,
                429,
                "Too Many Requests",
                json!({ "error": "MEMPOOL_SENDER_FULL" }),
            );
            return;
        }
        Err(e) => {
            write_json(stream, 503, "Service Unavailable", json!({ "error": e }));
            return;
        }
    };
    write_json(
        stream,
        202,
        "Accepted",
        json!({
            "accepted": true,
            "deduplicated": !inserted,
            "tx_digest_hex": digest_hex,
        }),
    );
}
