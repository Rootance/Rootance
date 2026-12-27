use super::*;
use rta_core::wire_codec::{AdmissionResponse, TxBatchItemResult, TxBatchResponse};

pub(super) fn inclusion_proof(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let inner = p
        .strip_prefix("/rpc/tx/")
        .or_else(|| p.strip_prefix("/chain/tx/"))
        .and_then(|s| s.strip_suffix("/proof"))
        .unwrap_or("");
    let Some((h_str, ord_str)) = inner.split_once('/') else {
        write_wire_error(
            stream,
            fmt,
            400,
            "Bad Request",
            "expected /rpc/tx/{height}/{ordinal}/proof",
        );
        return;
    };
    let (Ok(height), Ok(ordinal)) = (h_str.parse::<u64>(), ord_str.parse::<usize>()) else {
        write_wire_error(
            stream,
            fmt,
            400,
            "Bad Request",
            "invalid height or ordinal",
        );
        return;
    };
    let known_lm = match parse_query_u64(&req.query, "known_landmark") {
        Ok(v) => v,
        Err(e) => {
            write_wire_error(stream, fmt, 400, "Bad Request", e);
            return;
        }
    };
    let in_memory = state.lock().unwrap().finalized_info_at(height);
    let info = in_memory
        .or_else(|| query_archive_blocking(archive, |tx| ArchiveRequest::Info(height, tx)));
    let Some(info) = info else {
        write_wire_error(
            stream,
            fmt,
            404,
            "Not Found",
            format!("finalized block #{height} not found"),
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
        write_wire_error(
            stream,
            fmt,
            404,
            "Not Found",
            format!(
                "tx ordinal {ordinal} out of range (tx_count={})",
                canon_txs.len()
            ),
        );
        return;
    };
    let tx_ids: Vec<[u8; 32]> = canon_txs.iter().map(|c| c.tx_id()).collect();
    let Ok(inc_proof) = rta_core::block::build_tx_inclusion_proof(&tx_ids, ordinal) else {
        write_wire_error(
            stream,
            fmt,
            500,
            "Internal Server Error",
            "failed to build tx inclusion proof",
        );
        return;
    };
    let Some((target_header, auth)) =
        build_simplex_header_and_auth(state, archive, height, known_lm, wants_omit_pks(req), true)
    else {
        write_wire_error(
            stream,
            fmt,
            503,
            "Service Unavailable",
            "Simplex finality proof unavailable",
        );
        return;
    };
    let env = rta_core::light_client::SimplexTxProofCbor {
        version: 1,
        target_header,
        tx_ordinal: ordinal as u32,
        tx_entry,
        tx_inclusion_proof: ByteBuf::from(inc_proof),
        auth,
    };
    write_wire(stream, fmt, 200, "OK", &env);
}

pub(super) fn block(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let h_str = &p["/rpc/block/".len()..];
    let Ok(height) = h_str.parse::<u64>() else {
        write_wire_error(stream, fmt, 400, "Bad Request", "invalid block height");
        return;
    };
    // Recent blocks come from memory, older finalized ones from BlockArchive.
    let in_memory = state.lock().unwrap().finalized_info_at(height);
    let info = in_memory
        .or_else(|| query_archive_blocking(archive, |tx| ArchiveRequest::Info(height, tx)));
    if let Some(info) = info {
        let resp = finalized_block_response(&info);
        write_wire(stream, fmt, 200, "OK", &resp);
    } else {
        write_wire_error(
            stream,
            fmt,
            404,
            "Not Found",
            format!("finalized block #{height} not found"),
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
    results: &[TxBatchItemResult],
) -> (u16, &'static str) {
    if accepted > 0 {
        return (202, "Accepted");
    }
    let mut sender_limited = false;
    for result in results {
        match result.error.as_deref() {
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
    resp_fmt: WireFormat,
) -> Option<Vec<SignedPasskeyTx>> {
    let req_fmt = request_wire_or_415(stream, req, resp_fmt)?;
    match parse_tx_batch(req_fmt, &req.body) {
        Ok(txs) => Some(txs),
        Err((code, error)) => {
            let reason = if code == 413 {
                "Payload Too Large"
            } else {
                "Bad Request"
            };
            write_wire_error(stream, resp_fmt, code, reason, error);
            None
        }
    }
}

fn parse_tx_batch(req_fmt: WireFormat, body: &[u8]) -> Result<Vec<SignedPasskeyTx>, (u16, String)> {
    use crate::consensus_node::MAX_MICRO_BATCH_TXS;
    let too_many = |n: u64| {
        (
            413,
            format!("tx batch count {n} exceeds MAX_MICRO_BATCH_TXS ({MAX_MICRO_BATCH_TXS})"),
        )
    };
    let oversized = |i| (413, format!("tx[{i}] exceeds 1 MiB"));
    let txs: Vec<SignedPasskeyTx> = match req_fmt {
        WireFormat::Cbor => {
            if let Err(Some(n)) = check_cbor_array_max_len(body, MAX_MICRO_BATCH_TXS) {
                return Err(too_many(n));
            }
            req_fmt
                .decode(body)
                .map_err(|e| (400, format!("invalid CBOR Vec<SignedPasskeyTx>: {e}")))?
        }
        WireFormat::Json => req_fmt
            .decode(body)
            .map_err(|e| (400, format!("invalid JSON Vec<SignedPasskeyTx>: {e}")))?,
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
    let err_item = |e: &str| TxBatchItemResult {
        accepted: false,
        error: Some(e.to_string()),
        ..Default::default()
    };
    let ok_item = TxBatchItemResult {
        accepted: true,
        ..Default::default()
    };
    let sender = err_item("MEMPOOL_SENDER_FULL");
    let node = err_item("MEMPOOL_FULL");
    let recovery = err_item("VALIDATOR_STORAGE_RECOVERING: cold boot");
    let invalid = err_item("PASSKEY_AUTH_REJECTED");
    assert_eq!(tx_batch_status(0, &[node.clone(), recovery]).0, 503);
    assert_eq!(tx_batch_status(0, &[sender.clone(), node]).0, 429);
    for code in ["MEMPOOL_ZERO_GAS_COOLDOWN", "MEMPOOL_DUPLICATE_REVEAL"] {
        assert_eq!(tx_batch_status(0, &[err_item(code)]).0, 429);
    }
    assert_eq!(tx_batch_status(0, &[invalid, sender.clone()]).0, 400);
    assert_eq!(tx_batch_status(1, &[sender, ok_item]).0, 202);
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
    let cbor = WireFormat::Cbor.encode(&vec![tx.clone()]).unwrap();
    let json = WireFormat::Json.encode(&vec![tx.clone()]).unwrap();
    assert_eq!(
        parse_tx_batch(WireFormat::Cbor, &cbor).unwrap(),
        [tx.clone()]
    );
    assert_eq!(
        parse_tx_batch(WireFormat::Json, &json).unwrap(),
        [tx.clone()]
    );
    let first = tx.clone();
    tx.signature = vec![0; MAX_TX_CBOR_BYTES].into();
    let oversized = WireFormat::Cbor.encode(&vec![first, tx]).unwrap();
    assert!(oversized.len() < MAX_TX_HTTP_BYTES);
    assert_eq!(
        parse_tx_batch(WireFormat::Cbor, &oversized).unwrap_err(),
        (413, "tx[1] exceeds 1 MiB".into())
    );
}

fn warm_cold_auth_accounts_blocking(
    auth_snap: &ChainAuthSnapshot,
    txs: &[SignedPasskeyTx],
    archive: Option<&ArchiveSender>,
) {
    let cold_ids = auth_snap.missing_cold_accounts_for_txs(txs);
    if cold_ids.is_empty() {
        return;
    }
    let keys: Vec<[u8; 32]> = cold_ids
        .iter()
        .map(rta_core::state_delta::acct_state_key)
        .collect();
    let Some(fetched) = query_archive_blocking(archive, |reply| {
        ArchiveRequest::PrefetchRawStates(keys, reply)
    }) else {
        return;
    };
    let decoded: Vec<_> = cold_ids
        .into_iter()
        .zip(fetched)
        .map(|(aid, (k, raw_opt))| {
            let acct = raw_opt.and_then(|raw| {
                match rta_core::state_delta::decode_state_db_entry(&k, &raw).ok()? {
                    rta_core::state_delta::DecodedStateEntry::Account(a) => Some(a),
                    _ => None,
                }
            });
            (aid, acct)
        })
        .collect();
    auth_snap.seed_cold_accounts(&decoded);
}

pub(super) fn batch(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
    auth_handle: &RwLock<Arc<ChainAuthSnapshot>>,
    archive: Option<&ArchiveSender>,
) {
    let Some(resp_fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let Some(txs) = decode_tx_batch(stream, req, resp_fmt) else {
        return;
    };

    // Parallel Rayon signature verification completely OUTSIDE `Mutex<ConsensusState>`!
    let auth_snap = auth_handle.read().unwrap().clone();
    warm_cold_auth_accounts_blocking(&auth_snap, &txs, archive);
    let verifications = auth_snap.preverify_tx_batch_tokens_parallel(&txs);
    let entries_with_ver: Vec<_> = txs
        .into_iter()
        .zip(verifications)
        .map(|(tx, ver)| {
            let sender = tx.sender;
            let nonce = tx.nonce;
            match ver {
                Ok(token) => {
                    let tx_digest = token.tx_digest();
                    let entry = crate::consensus_node::MempoolTxEntry::new(
                        tx,
                        tx_digest,
                        Some(token.clone()),
                    );
                    (tx_digest, sender, nonce, Ok((entry, token)))
                }
                Err(e) => {
                    let tx_digest = tx.signing_digest();
                    (
                        tx_digest,
                        sender,
                        nonce,
                        Err(format!("PASSKEY_AUTH_REJECTED: {e}")),
                    )
                }
            }
        })
        .collect();

    let mut accepted_count = 0usize;
    let mut rejected_count = 0usize;
    let mut results = Vec::with_capacity(entries_with_ver.len());
    let mut tokens_for_store = Vec::with_capacity(entries_with_ver.len());
    let (batch_store_arc, mempool_len) = {
        let mut st = state.lock().unwrap();
        for (idx, (tx_digest, sender, nonce, item_res)) in entries_with_ver.into_iter().enumerate() {
            let result = item_res.and_then(|(entry, token)| {
                let ins = st.try_submit_mempool_entry(entry).map_err(str::to_owned)?;
                tokens_for_store.push(token);
                Ok(ins)
            });
            match result {
                Ok(inserted) => {
                    accepted_count += 1;
                    results.push(TxBatchItemResult {
                        index: idx,
                        accepted: true,
                        deduplicated: Some(!inserted),
                        tx_id: Some(ByteArray::new(tx_digest)),
                        sender: Some(sender),
                        nonce: Some(nonce),
                        error: None,
                    });
                }
                Err(e) => {
                    rejected_count += 1;
                    results.push(TxBatchItemResult {
                        index: idx,
                        accepted: false,
                        deduplicated: None,
                        tx_id: Some(ByteArray::new(tx_digest)),
                        sender: Some(sender),
                        nonce: Some(nonce),
                        error: Some(e),
                    });
                }
            }
        }
        (Arc::clone(&st.batch_store), st.mempool_len())
    };
    if !tokens_for_store.is_empty() {
        let mut bs = batch_store_arc.lock().unwrap();
        for tok in tokens_for_store {
            bs.record_preverified_auth(tok);
        }
    }
    let (status_code, reason) = tx_batch_status(accepted_count, &results);
    let resp = TxBatchResponse {
        accepted: accepted_count,
        rejected: rejected_count,
        mempool_len: Some(mempool_len),
        results,
    };
    write_wire(stream, resp_fmt, status_code, reason, &resp);
}

pub(super) fn submit(
    stream: &mut TcpStream,
    req: SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
    auth_handle: &RwLock<Arc<ChainAuthSnapshot>>,
    archive: Option<&ArchiveSender>,
) {
    let Some(resp_fmt) = negotiate_or_406(stream, &req) else {
        return;
    };
    if req.body.len() > MAX_TX_HTTP_BYTES {
        write_wire_error(
            stream,
            resp_fmt,
            413,
            "Payload Too Large",
            "transaction exceeds HTTP limit",
        );
        return;
    }
    let Some(req_fmt) = request_wire_or_415(stream, &req, resp_fmt) else {
        return;
    };
    if req_fmt == WireFormat::Cbor && req.body.len() > MAX_TX_CBOR_BYTES {
        write_wire_error(
            stream,
            resp_fmt,
            413,
            "Payload Too Large",
            "transaction exceeds 1 MiB",
        );
        return;
    }
    let tx: SignedPasskeyTx = match req_fmt.decode(&req.body) {
        Ok(t) => t,
        Err(e) => {
            write_wire_error(
                stream,
                resp_fmt,
                400,
                "Bad Request",
                format!("invalid SignedPasskeyTx {}: {e}", req_fmt.as_str()),
            );
            return;
        }
    };
    if req_fmt == WireFormat::Json
        && cbor2::serialized_size(&tx).is_ok_and(|sz| sz as usize > MAX_TX_CBOR_BYTES)
    {
        write_wire_error(
            stream,
            resp_fmt,
            413,
            "Payload Too Large",
            "transaction exceeds 1 MiB",
        );
        return;
    }
    if req.path == "/pki/tkd/derive"
        && !matches!(
            tx.payload,
            rta_core::chain_kernel::SystemPrimitivePayload::DeriveTkdByKey { .. }
        )
    {
        write_wire_error(
            stream,
            resp_fmt,
            400,
            "Bad Request",
            "expected signed DeriveTkdByKey transaction",
        );
        return;
    }

    // Verify ML-DSA-65 / ES256 / PoP / dACME + wire cost completely OUTSIDE `Mutex<ConsensusState>`!
    let auth_snap = auth_handle.read().unwrap().clone();
    warm_cold_auth_accounts_blocking(&auth_snap, std::slice::from_ref(&tx), archive);
    let token = match auth_snap.verify_mempool_tx_admission_with_token(&tx) {
        Ok(tok) => tok,
        Err(e) => {
            write_wire_error(
                stream,
                resp_fmt,
                400,
                "Bad Request",
                format!("PASSKEY_AUTH_REJECTED: {e}"),
            );
            return;
        }
    };
    let tx_digest = token.tx_digest();
    let sender = tx.sender;
    let nonce = tx.nonce;
    let entry =
        crate::consensus_node::MempoolTxEntry::new(tx, tx_digest, Some(token.clone()));
    let (submission, bs_arc, mempool_len) = {
        let mut st = state.lock().unwrap();
        let res = st.try_submit_mempool_entry(entry);
        (res, Arc::clone(&st.batch_store), st.mempool_len())
    };
    let inserted = match submission {
        Ok(inserted) => {
            bs_arc.lock().unwrap().record_preverified_auth(token);
            inserted
        }
        Err(e) if is_sender_limit(e) => {
            write_wire_error(stream, resp_fmt, 429, "Too Many Requests", e);
            return;
        }
        Err(e) => {
            write_wire_error(stream, resp_fmt, 503, "Service Unavailable", e);
            return;
        }
    };
    let resp = AdmissionResponse {
        accepted: true,
        deduplicated: Some(!inserted),
        status: Some("accepted".to_string()),
        tx_id: Some(ByteArray::new(tx_digest)),
        sender: Some(sender),
        nonce: Some(nonce),
        mempool_len: Some(mempool_len),
        block: None,
    };
    write_wire(stream, resp_fmt, 202, "Accepted", &resp);
}
