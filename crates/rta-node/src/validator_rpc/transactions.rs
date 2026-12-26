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

/// Whether only this sender has to wait. Trying other validators would not help.
fn is_sender_limit(error: &str) -> bool {
    matches!(
        error,
        "MEMPOOL_SENDER_FULL" | "MEMPOOL_ZERO_GAS_COOLDOWN" | "MEMPOOL_DUPLICATE_REVEAL"
    )
}

/// Keep a sender-limited batch on the primary/backup pair even if another
/// transaction also hit the node limit. Invalid items still take precedence.
pub(crate) fn tx_batch_status(
    accepted: usize,
    results: &[serde_json::Value],
) -> (u16, &'static str) {
    if accepted > 0 {
        return (202, "Accepted");
    }
    let mut sender_limited = false;
    for result in results {
        match result.get("error").and_then(serde_json::Value::as_str) {
            Some(e) if is_sender_limit(e) => sender_limited = true,
            Some("MEMPOOL_FULL") => {}
            Some(e) if e.starts_with("VALIDATOR_STORAGE_RECOVERING") => {}
            _ => return (400, "Bad Request"),
        }
    }
    if sender_limited {
        (429, "Too Many Requests")
    } else {
        (503, "Service Unavailable")
    }
}

/// Both the validator and the gateway enforce the per-transaction CBOR limit
/// before signature verification, routing, or temporary mempool backpressure.
pub(crate) fn decode_tx_batch(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
) -> Option<Vec<SignedPasskeyTx>> {
    match parse_tx_batch(&req.content_type, &req.body) {
        Ok(txs) => Some(txs),
        Err((code, error)) => {
            let reason = if code == 413 {
                "Payload Too Large"
            } else {
                "Bad Request"
            };
            write_json(stream, code, reason, json!({ "error": error }));
            None
        }
    }
}

fn parse_tx_batch(content_type: &str, body: &[u8]) -> Result<Vec<SignedPasskeyTx>, (u16, String)> {
    use crate::consensus_node::MAX_MICRO_BATCH_TXS;
    let too_many = |n: u64| {
        (
            413,
            format!("tx batch count {n} exceeds MAX_MICRO_BATCH_TXS ({MAX_MICRO_BATCH_TXS})"),
        )
    };
    let oversized = |i| (413, format!("tx[{i}] exceeds 1 MiB"));
    let txs: Vec<SignedPasskeyTx> = if content_type
        .to_ascii_lowercase()
        .contains("application/cbor")
    {
        if let Err(Some(n)) = check_cbor_array_max_len(body, MAX_MICRO_BATCH_TXS) {
            return Err(too_many(n));
        }
        cbor2::from_slice(body)
            .map_err(|e| (400, format!("invalid CBOR Vec<SignedPasskeyTx>: {e}")))?
    } else {
        let json: serde_json::Value = serde_json::from_slice(body).map_err(|e| {
            (
                400,
                format!("expected application/cbor or JSON {{txs_cbor_hex}}: {e}"),
            )
        })?;
        let arr = json
            .get("txs_cbor_hex")
            .and_then(serde_json::Value::as_array)
            .or_else(|| json.as_array())
            .ok_or_else(|| (400, "expected JSON {txs_cbor_hex: [...]}".to_string()))?;
        if arr.len() > MAX_MICRO_BATCH_TXS {
            return Err(too_many(arr.len() as u64));
        }
        let mut decoded = Vec::with_capacity(arr.len());
        for (i, item) in arr.iter().enumerate() {
            let h = item
                .as_str()
                .ok_or_else(|| (400, format!("txs_cbor_hex[{i}] must be a hex string")))?;
            let raw = hex::decode(h.trim())
                .map_err(|_| (400, format!("txs_cbor_hex[{i}] invalid hex")))?;
            if raw.len() > MAX_TX_CBOR_BYTES {
                return Err(oversized(i));
            }
            decoded.push(
                cbor2::from_slice(&raw).map_err(|e| (400, format!("tx[{i}] invalid CBOR: {e}")))?,
            );
        }
        decoded
    };
    if txs.is_empty() {
        return Err((400, "tx batch must not be empty".into()));
    }
    if txs.len() > MAX_MICRO_BATCH_TXS {
        return Err(too_many(txs.len() as u64));
    }
    for (i, tx) in txs.iter().enumerate() {
        let size =
            cbor2::serialized_size(tx).map_err(|e| (400, format!("tx[{i}] invalid CBOR: {e}")))?;
        if size > MAX_TX_CBOR_BYTES as u64 {
            return Err(oversized(i));
        }
    }
    Ok(txs)
}

#[test]
fn tx_batch_status_keeps_mixed_limits_retryable() {
    let sender = json!({"error": "MEMPOOL_SENDER_FULL"});
    let node = json!({"error": "MEMPOOL_FULL"});
    let recovery = json!({"error": "VALIDATOR_STORAGE_RECOVERING: cold boot"});
    let invalid = json!({"error": "PASSKEY_AUTH_REJECTED"});
    assert_eq!(tx_batch_status(0, &[node.clone(), recovery]).0, 503);
    assert_eq!(tx_batch_status(0, &[sender.clone(), node]).0, 429);
    for code in ["MEMPOOL_ZERO_GAS_COOLDOWN", "MEMPOOL_DUPLICATE_REVEAL"] {
        assert_eq!(tx_batch_status(0, &[json!({"error": code})]).0, 429);
    }
    assert_eq!(tx_batch_status(0, &[invalid, sender.clone()]).0, 400);
    assert_eq!(
        tx_batch_status(1, &[sender, json!({"accepted": true})]).0,
        202
    );
}

#[test]
fn tx_batch_decoding_checks_each_transaction_before_admission() {
    let mut tx = SignedPasskeyTx {
        chain_id: "chain".into(),
        sender: AccountId::from_u128(1 << 64),
        cred_id: "key".into(),
        nonce: 1,
        payload: rta_core::chain_kernel::SystemPrimitivePayload::ClaimStakingRewards,
        qvsp_witness: None,
        signature: vec![0; 64].into(),
    };
    let cbor = cbor2::to_canonical_vec(&[&tx]).unwrap();
    let json = json!({"txs_cbor_hex": [hex::encode(cbor2::to_canonical_vec(&tx).unwrap())]});
    assert_eq!(
        parse_tx_batch("application/cbor", &cbor).unwrap(),
        [tx.clone()]
    );
    assert_eq!(
        parse_tx_batch("application/json", json.to_string().as_bytes()).unwrap(),
        [tx.clone()]
    );
    let first = tx.clone();
    tx.signature = vec![0; MAX_TX_CBOR_BYTES].into();
    let oversized = cbor2::to_canonical_vec(&[first, tx]).unwrap();
    assert!(oversized.len() < MAX_TX_HTTP_BYTES);
    assert_eq!(
        parse_tx_batch("application/cbor", &oversized).unwrap_err(),
        (413, "tx[1] exceeds 1 MiB".into())
    );
}

pub(super) fn batch(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
    auth_handle: &RwLock<Arc<ChainAuthSnapshot>>,
) {
    let Some(txs) = decode_tx_batch(stream, req) else {
        return;
    };

    // Parallel Rayon signature verification completely OUTSIDE `Mutex<ConsensusState>`!
    let auth_snap = auth_handle.read().unwrap().clone();
    let verifications = auth_snap.preverify_tx_batch_tokens_parallel(&txs);
    let entries_with_ver: Vec<_> = txs
        .into_iter()
        .zip(verifications)
        .map(|(tx, ver)| match ver {
            Ok(token) => {
                let hex_id = hex::encode(token.tx_digest());
                let entry = crate::consensus_node::MempoolTxEntry::new(
                    tx,
                    token.tx_digest(),
                    Some(token.clone()),
                );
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
    let (status_code, reason) = tx_batch_status(accepted_count, &results);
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
    let entry =
        crate::consensus_node::MempoolTxEntry::new(tx, token.tx_digest(), Some(token.clone()));
    let (submission, bs_arc) = {
        let mut st = state.lock().unwrap();
        (st.try_submit_mempool_entry(entry), Arc::clone(&st.batch_store))
    };
    let inserted = match submission {
        Ok(inserted) => {
            bs_arc.lock().unwrap().record_preverified_auth(token);
            inserted
        }
        Err(e) if is_sender_limit(e) => {
            write_json(stream, 429, "Too Many Requests", json!({ "error": e }));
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
