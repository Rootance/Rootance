//! Lightweight HTTP/1.1 RPC Server for `qtn-validator` (`RFC-001` §4.2 & `RFC-002` §8.2).
//!
//! Exposes read-only consensus/state queries, verifiable `QtnStateDb` (`KeyValueProof` /
//! `ExclusionProof`) and `BlockMmb` / `CtMmb` (`BackwardFold`) proof endpoints, and `POST /rpc/tx`
//! mempool submission directly from the validator's [`QtnConsensusState`] and four-pillar
//! [`QtnStorageEngine`](crate::storage_engine::QtnStorageEngine).

use crate::consensus_node::{
    query_archive_blocking, ArchiveRequest, ArchiveSender, FinalizedBlockInfo, QtnConsensusState,
};
use crate::mldsa_scheme::{MlDsa65Certificate, MlDsa65PublicKey};
use crate::storage_engine::{
    AnchoredMmbProof, AnchoredMtcInclusionProof, AnchoredStateProof, CommitAnchor,
    QtnVerifiableStateProof, StoredBlockRecord,
};
use commonware_codec::Decode;
use qtn_core::{
    account_id::AccountId,
    chain_kernel::{ChainAuthSnapshot, SignedPasskeyTx},
    light_client::compute_simplex_validator_set_digest,
    mtc_plants::{CertLifecycleStatus, MtcCaTrack},
    state_delta::{
        acct_state_key, beacon_round_state_key, cert_state_key, decode_acct_value,
        decode_cert_value, decode_state_db_entry, global_state_key, timelock_utc_state_key,
        tsa_digest_state_key, BeaconNamespaceEntry, DecodedStateEntry,
    },
    time_util::unix_now_secs,
};
use serde_json::json;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex, RwLock,
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

mod beacon;
pub(crate) use beacon::TipBeaconBundleCache;

/// Maximum HTTP request body accepted by `qtn-validator` RPC (`512 KiB`).
pub const MAX_RPC_BODY_BYTES: usize = 512 * 1024;
pub const MAX_TX_HTTP_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_TX_CBOR_BYTES: usize = 1024 * 1024;
/// Use the proposal limit for signed beacon batches (including masked checks)
/// and multi-master handovers at both HTTP admission points.
pub const MAX_BEACON_OP_HTTP_BYTES: usize = crate::consensus_node::MAX_PROPOSAL_BEACON_OP_BYTES;

fn body_limit(method: &str, path: &str, default: usize) -> usize {
    match (method, path, default) {
        (
            "POST",
            "/rpc/tx" | "/chain/tx" | "/pki/vetkd/derive" | "/rpc/tx/batch" | "/chain/tx/batch",
            MAX_RPC_BODY_BYTES,
        ) => MAX_TX_HTTP_BYTES,
        (
            "POST",
            "/rpc/threshold"
            | "/chain/threshold"
            | "/rpc/threshold/order"
            | "/chain/threshold/order",
            MAX_RPC_BODY_BYTES,
        ) => MAX_TX_CBOR_BYTES,
        ("POST", "/rpc/beacon/op" | "/chain/beacon/op", MAX_RPC_BODY_BYTES) => {
            MAX_BEACON_OP_HTTP_BYTES
        }
        _ => default,
    }
}
/// Maximum HTTP header block size (`16 KiB`).
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

std::thread_local! {
    static RESPONSE_KEEP_ALIVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Parsed lightweight HTTP/1.1 request.
#[derive(Debug)]
pub struct SimpleHttpRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub content_type: String,
    pub accept: String,
    pub keep_alive: bool,
    pub body: Vec<u8>,
}

/// A slow client occupies one bounded pending slot, never a request worker.
struct PendingRequest {
    stream: TcpStream,
    until: std::time::Instant,
    head: Vec<u8>,
    parsed: Option<(SimpleHttpRequest, usize)>,
}
impl PendingRequest {
    fn poll(&mut self, limit: usize) -> Result<bool, String> {
        let mut chunk = [0; 16384];
        let n = match self.stream.read(&mut chunk) {
            Ok(0) => {
                if self.head.is_empty() && self.parsed.is_none() {
                    return Err("idle EOF".into());
                }
                return Err("early EOF".into());
            }
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                return Ok(false)
            }
            Err(e) => return Err(e.to_string()),
        };
        if let Some((req, _)) = &mut self.parsed {
            req.body.extend_from_slice(&chunk[..n]);
        } else {
            let start = self.head.len().saturating_sub(3);
            self.head.extend_from_slice(&chunk[..n]);
            let Some(end) = self.head[start..]
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|i| start + i + 4)
            else {
                if self.head.len() >= MAX_HTTP_HEADER_BYTES {
                    return Err("HTTP header too large".into());
                }
                return Ok(false);
            };
            if end > MAX_HTTP_HEADER_BYTES {
                return Err("HTTP header too large".into());
            }
            self.parsed = Some(parse_head(&self.head, end, limit)?);
            self.head = Vec::new();
        }
        let (req, expected) = self.parsed.as_ref().ok_or("missing headers")?;
        if req.body.len() > *expected {
            return Err("unexpected data after request".into());
        }
        Ok(req.body.len() == *expected)
    }
}
fn parse_head(
    buf: &[u8],
    header_end: usize,
    max_body_bytes: usize,
) -> Result<(SimpleHttpRequest, usize), String> {
    let header_str =
        std::str::from_utf8(&buf[..header_end]).map_err(|_| "HTTP headers are not valid UTF-8")?;
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().ok_or("missing HTTP request line")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or("missing HTTP method")?.to_string();
    let raw_target = parts.next().ok_or("missing HTTP target")?;
    let (path_part, query_part) = raw_target.split_once('?').unwrap_or((raw_target, ""));
    let path = path_part.to_string();
    let query = query_part.to_string();

    let max_body_bytes = body_limit(&method, &path, max_body_bytes);
    let mut saw_length = false;
    let mut content_length: usize = 0;
    let mut content_type = String::new();
    let mut accept = String::new();
    let mut keep_alive = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k_lower = k.trim().to_ascii_lowercase();
            let v_trim = v.trim();
            if k_lower == "transfer-encoding" {
                return Err("Transfer-Encoding unsupported".into());
            }
            if k_lower == "content-length" {
                if saw_length {
                    return Err("duplicate Content-Length".into());
                }
                saw_length = true;
                content_length = v_trim
                    .parse::<usize>()
                    .map_err(|_| "invalid Content-Length")?;
            } else if k_lower == "content-type" {
                content_type = v_trim.to_string();
            } else if k_lower == "accept" {
                accept = v_trim.to_string();
            } else if k_lower == "connection" {
                keep_alive = v_trim.to_ascii_lowercase().contains("keep-alive");
            }
        }
    }
    if content_length > max_body_bytes {
        return Err(format!(
            "HTTP body length {content_length} exceeds limit {max_body_bytes}"
        ));
    }

    if buf.len() - header_end > content_length {
        return Err("unexpected data after request".into());
    }
    Ok((
        SimpleHttpRequest {
            method,
            path,
            query,
            content_type,
            accept,
            keep_alive,
            body: buf[header_end..].to_vec(),
        },
        content_length,
    ))
}

/// No unauthenticated POSTs to a holder status endpoint.
pub fn read_signer_status_request(stream: &mut TcpStream, r: &SimpleHttpRequest) -> bool {
    if r.method == "GET" && matches!(r.path.as_str(), "/" | "/health" | "/status") {
        return true;
    }
    write_json(
        stream,
        400,
        "Bad Request",
        json!({"error":"status endpoint only"}),
    );
    false
}

/// Writes an HTTP/1.1 response with `Connection: close`.
pub fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) {
    write_http_response_with_cache(stream, status, reason, content_type, None, body);
}

/// Writes an HTTP/1.1 response with an optional `Cache-Control` header (`S09`).
pub fn write_http_response_with_cache(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    cache_control: Option<&str>,
    body: &[u8],
) {
    write_http_response_with_headers(stream, status, reason, content_type, cache_control, None, body);
}

/// Writes an HTTP/1.1 response with optional `Cache-Control` and `Retry-After` headers.
pub fn write_http_response_with_headers(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    cache_control: Option<&str>,
    retry_after: Option<&str>,
    body: &[u8],
) {
    let cache_line = cache_control
        .map(|cc| format!("Cache-Control: {cc}\r\n"))
        .unwrap_or_default();
    let retry_line = retry_after
        .map(|ra| format!("Retry-After: {ra}\r\n"))
        .unwrap_or_default();
    let conn_line = if RESPONSE_KEEP_ALIVE.with(std::cell::Cell::get) {
        "Connection: keep-alive\r\nKeep-Alive: timeout=15\r\n"
    } else {
        "Connection: close\r\n"
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Vary: Accept\r\n\
         {cache_line}\
         {retry_line}\
         Content-Length: {}\r\n\
         {conn_line}\
         X-QTN-Version: {}\r\n\r\n",
        body.len(),
        env!("CARGO_PKG_VERSION")
    );
    let mut reply = crate::deadline_io::Timed::for_duration(stream, Duration::from_secs(5));
    if reply
        .write_all(header.as_bytes())
        .and_then(|_| reply.write_all(body))
        .is_err()
    {
        RESPONSE_KEEP_ALIVE.with(|c| c.set(false));
    }
}

pub(crate) fn write_json(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    val: serde_json::Value,
) {
    let body = serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec());
    write_http_response(stream, status, reason, "application/json", &body);
}

/// Running handle for a background `qtn-validator` HTTP RPC server.
pub struct ValidatorRpcHandle {
    pub local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl ValidatorRpcHandle {
    /// Signals the listener loop to exit cleanly and joins the background thread.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.local_addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for ValidatorRpcHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.local_addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

/// Bounded concurrency for all lightweight HTTP listeners. No thread
/// creation per connection, no unbounded user-space accept queue.
pub fn serve_http(
    listener: TcpListener,
    stop: &AtomicBool,
    limit: usize,
    handler: impl Fn(&mut TcpStream, SimpleHttpRequest) + Sync,
) {
    if listener.set_nonblocking(true).is_err() {
        return;
    }
    const PENDING: usize = 64;
    const BUFFER_BYTES: usize = 16 * 1024 * 1024;
    let (tx, rx) =
        std::sync::mpsc::sync_channel::<(TcpStream, Result<SimpleHttpRequest, String>)>(8);
    let (ka_tx, ka_rx) = std::sync::mpsc::sync_channel::<TcpStream>(PENDING);
    let rx = Mutex::new(rx);
    let rx = &rx;
    let ka_tx = &ka_tx;
    let handler = &handler;
    thread::scope(move |scope| {
        for _ in 0..4 {
            scope.spawn(move || loop {
                let item = rx.lock().unwrap().recv();
                let Ok((mut stream, r)) = item else {
                    break;
                };
                if stream.set_nonblocking(false).is_err() {
                    continue;
                }
                match r {
                    Ok(req) => {
                        let want_ka = req.keep_alive;
                        RESPONSE_KEEP_ALIVE.with(|c| c.set(want_ka));
                        handler(&mut stream, req);
                        let recycle = RESPONSE_KEEP_ALIVE.with(|c| {
                            let cur = c.get();
                            c.set(false);
                            cur
                        });
                        if recycle && stream.set_nonblocking(true).is_ok() {
                            let _ = ka_tx.try_send(stream);
                        }
                    }
                    Err(e) => {
                        RESPONSE_KEEP_ALIVE.with(|c| c.set(false));
                        let (code, msg) = if e.starts_with("HTTP body length ") {
                            (413, "Payload Too Large")
                        } else {
                            (400, "Bad Request")
                        };
                        write_json(&mut stream, code, msg, json!({"error":e}));
                    }
                }
            });
        }
        let mut clients = std::collections::VecDeque::<PendingRequest>::new();
        while !stop.load(Ordering::Acquire) {
            while let Ok(recycled) = ka_rx.try_recv() {
                if clients.len() == PENDING {
                    clients.pop_front();
                }
                clients.push_back(PendingRequest {
                    stream: recycled,
                    head: Vec::new(),
                    parsed: None,
                    until: std::time::Instant::now() + Duration::from_secs(15),
                });
            }
            for _ in 0..16 {
                match listener.accept() {
                    Ok((stream, _)) if stream.set_nonblocking(true).is_ok() => {
                        if clients.len() == PENDING {
                            clients.pop_front();
                        }
                        clients.push_back(PendingRequest {
                            stream,
                            head: Vec::new(),
                            parsed: None,
                            until: std::time::Instant::now() + Duration::from_secs(5),
                        });
                    }
                    Ok(_) => continue,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return,
                }
            }
            let mut buffered = 0;
            for _ in 0..clients.len() {
                let Some(mut c) = clients.pop_front() else {
                    break;
                };
                if std::time::Instant::now() >= c.until {
                    continue;
                }
                let result = match c.poll(limit) {
                    Ok(false) => {
                        let size = c.head.capacity()
                            + c.parsed.as_ref().map_or(0, |(r, _)| r.body.capacity());
                        if buffered + size <= BUFFER_BYTES {
                            buffered += size;
                            clients.push_back(c);
                        }
                        continue;
                    }
                    Ok(true) => Ok(c.parsed.take().unwrap().0),
                    Err(e) if e == "idle EOF" => continue,
                    Err(e) => Err(e),
                };
                let _ = tx.try_send((c.stream, result));
            }
            thread::sleep(Duration::from_millis(if clients.is_empty() {
                5
            } else {
                1
            }));
        }
    });
}

/// Spawns the `qtn-validator` HTTP/1.1 RPC server on `bind_addr`. With `archive`, finalized
/// blocks older than the in-memory window and verifiable `QtnStateDb` / `MMB` proofs are served
/// directly from the four-pillar [`QtnStorageEngine`](crate::storage_engine::QtnStorageEngine).
pub fn spawn_validator_rpc_server(
    bind_addr: SocketAddr,
    state: Arc<Mutex<QtnConsensusState>>,
    validator_pk: MlDsa65PublicKey,
    archive: Option<ArchiveSender>,
) -> Result<ValidatorRpcHandle, String> {
    let listener =
        TcpListener::bind(bind_addr).map_err(|e| format!("bind validator RPC {bind_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let pk_hex = hex::encode(validator_pk.as_array());
    let auth_handle = state.lock().unwrap().auth_snapshot_handle();
    let proofs = beacon::ProofCache::new(state.lock().unwrap().beacon_tip.clone());

    let join = thread::spawn(move || {
        serve_http(listener, &stop_bg, MAX_RPC_BODY_BYTES, |stream, req| {
            handle_validator_rpc_connection(
                stream,
                req,
                &state,
                &auth_handle,
                archive.as_ref(),
                &pk_hex,
                &proofs,
            )
        });
    });

    Ok(ValidatorRpcHandle {
        local_addr,
        stop,
        join: Some(join),
    })
}

/// `/rpc/block/{height}` response body. The Simplex block's expected `V8` roots and entropy are
/// the ones every validator re-derived when it verified the block.
fn finalized_block_json(info: &FinalizedBlockInfo) -> serde_json::Value {
    let b = &info.simplex_block;
    let simplex_block_cbor_hex = cbor2::to_canonical_vec(b)
        .map(hex::encode)
        .unwrap_or_default();
    json!({
        "height": b.height,
        "epoch": b.epoch,
        "view": b.view,
        "digest_hex": hex::encode(info.digest.as_ref()),
        "certified_digest_hex": hex::encode(info.certified_digest.as_ref()),
        "block_state_root_hex": hex::encode(*b.expected_block_state_root),
        "header_hash_hex": hex::encode(*b.expected_header_hash),
        "block_entropy_hex": hex::encode(*b.block_entropy),
        "timestamp_unix_ms": b.timestamp_unix_ms,
        "tx_count": info.tx_count,
        "certificate_signers": info.certificate_signers,
        "certificate_hex": hex::encode(&info.encoded_certificate),
        "simplex_block_cbor_hex": simplex_block_cbor_hex,
    })
}

fn parse_hex_32(hex_str: &str, label: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hex_str).map_err(|e| format!("invalid {label} hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{label} must be 32 bytes (64 hex chars)"))
}

fn parse_query_str<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for kv in query.split('&').filter(|s| !s.is_empty()) {
        if let Some((k, v)) = kv.split_once('=') {
            if k == key {
                return Some(v);
            }
        }
    }
    None
}

fn parse_query_usize(query: &str, key: &str) -> Result<Option<usize>, String> {
    for kv in query.split('&').filter(|s| !s.is_empty()) {
        if let Some((k, v)) = kv.split_once('=') {
            if k == key {
                let parsed = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid query parameter '{key}={v}'"))?;
                return Ok(Some(parsed));
            }
        }
    }
    Ok(None)
}

fn parse_query_u64(query: &str, key: &str) -> Result<Option<u64>, String> {
    for kv in query.split('&').filter(|s| !s.is_empty()) {
        if let Some((k, v)) = kv.split_once('=') {
            if k == key {
                let parsed = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid query parameter '{key}={v}'"))?;
                return Ok(Some(parsed));
            }
        }
    }
    Ok(None)
}

fn wants_cbor(req: &SimpleHttpRequest) -> bool {
    parse_query_str(&req.query, "format") == Some("cbor")
        || req.accept.to_ascii_lowercase().contains("application/cbor")
}

fn wants_omit_pks(req: &SimpleHttpRequest) -> bool {
    matches!(
        parse_query_str(&req.query, "omit_pks"),
        Some("1" | "true" | "yes")
    )
}

fn attach_anchor_and_cert_fields(
    body: &mut serde_json::Value,
    anchor: &CommitAnchor,
    block_record: Option<&StoredBlockRecord>,
) {
    body["proof_format"] = json!("qmdb-current-v8");
    body["anchor_height"] = json!(anchor.height);
    body["header_hash_hex"] = json!(hex::encode(*anchor.header_hash));
    body["simplex_digest_hex"] = json!(hex::encode(*anchor.simplex_digest));
    if let Some(rec) = block_record {
        let summary_json = json!({
            "height": rec.summary.height,
            "header_hash_hex": rec.summary.header_hash_hex,
            "block_state_root_hex": rec.summary.block_state_root_hex,
            "state_root_hex": rec.summary.state_root_hex,
            "block_mmb_root_hex": rec.summary.block_mmb_root_hex,
            "ct_mmb_root_hex": rec.summary.ct_mmb_root_hex,
            "timestamp_unix_ms": rec.summary.timestamp_unix_ms,
            "tx_count": rec.summary.tx_count,
        });
        body["block_summary"] = summary_json;
        body["certified_digest_hex"] = json!(hex::encode(*rec.certified_digest));
        body["certificate_hex"] = json!(hex::encode(rec.simplex_finality_cert.as_slice()));
        body["simplex_block_cbor_hex"] = json!(hex::encode(rec.simplex_block.as_slice()));
    }
}

/// Serve state and account proofs from the same committed height as the QMDB root.
fn write_state_proof(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<QtnConsensusState>>,
    archive: Option<&ArchiveSender>,
    anchored: &AnchoredStateProof,
    decorate: impl FnOnce(&mut serde_json::Value),
) {
    let known = match parse_query_u64(&req.query, "known_landmark") {
        Ok(v) => v,
        Err(e) => return write_json(stream, 400, "Bad Request", json!({"error":e})),
    };
    let omit = wants_omit_pks(req);
    let Some((header, auth)) =
        build_simplex_header_and_auth(state, archive, anchored.anchor.height, known, omit, true)
            .filter(|(h, _)| {
                h.height == anchored.anchor.height
                    && h.state_root == anchored.anchor.state_root
                    && h.simplex_digest() == *anchored.anchor.simplex_digest
            })
    else {
        return write_json(
            stream,
            503,
            "Service Unavailable",
            json!({"error":"state finality unavailable"}),
        );
    };
    if wants_cbor(req) {
        let result = cbor2::to_canonical_vec(&anchored.proof).and_then(|bytes| {
            cbor2::to_canonical_vec(&qtn_core::light_client::SimplexStateProofCbor {
                state_key: serde_bytes::ByteArray::new(anchored.state_key),
                verifiable_proof_cbor: bytes.into(),
                target_header: header,
                auth,
            })
        });
        return match result {
            Ok(bytes) => write_http_response(stream, 200, "OK", "application/cbor", &bytes),
            Err(e) => write_json(
                stream,
                500,
                "Internal Server Error",
                json!({"error":e.to_string()}),
            ),
        };
    }
    let mut body = serialize_anchored_state_proof_json(anchored);
    decorate(&mut body);
    if !attach_simplex_auth(&mut body, header, auth, !omit && known.is_none(), true) {
        return write_json(
            stream,
            500,
            "Internal Server Error",
            json!({"error":"encode state finality"}),
        );
    }
    write_json(stream, 200, "OK", body);
}

/// Attaches portable `simplex-mldsa65` (`RFC-004` §3.1 & §4.2) offline verification fields:
/// sorted validator `ML-DSA-65` public keys, `~460 B` `SimplexHeader` CBOR, optional `< 1.1 KB`
/// RFC 9162 `L1HeaderTiledLog` [`qtn_core::block::SimplexAncestryProof`] (replacing multi-block
/// `ancestorChainCborHex`), and decoded `(signerIndex, signatureHex)` quorum signatures.
fn attach_portable_simplex_proof_fields(
    body: &mut serde_json::Value,
    header: qtn_core::block::SimplexHeader,
    auth: qtn_core::light_client::SimplexProofAuthCbor,
) -> bool {
    if !matches!(auth, qtn_core::light_client::SimplexProofAuthCbor::Mldsa65 { .. }) {
        return false;
    }
    attach_simplex_auth(body, header, auth, false, false)
}

fn attach_simplex_auth(
    body: &mut serde_json::Value,
    header: qtn_core::block::SimplexHeader,
    auth: qtn_core::light_client::SimplexProofAuthCbor,
    legacy_block: bool,
    state_proof: bool,
) -> bool {
    use qtn_core::light_client::SimplexProofAuthCbor;
    let Ok(target_hdr_cbor) = cbor2::to_canonical_vec(&header) else {
        return false;
    };
    body["chainId"] = json!(header.chain_id);
    body["simplexHeaderCborHex"] = json!(hex::encode(target_hdr_cbor));
    let is_qc = matches!(auth, SimplexProofAuthCbor::Mldsa65 { .. });
    if !legacy_block || !is_qc {
        if let Some(fields) = body.as_object_mut() {
            fields.remove("simplex_block_cbor_hex");
            fields.remove("certificate_hex");
        }
    }
    if state_proof || !is_qc {
        let Ok(bytes) = cbor2::to_canonical_vec(&auth) else {
            return false;
        };
        body["simplexAuthCborHex"] = json!(hex::encode(bytes));
    }
    let SimplexProofAuthCbor::Mldsa65 {
        validator_set_digest,
        validator_pks,
        ancestry_proof,
        signatures,
    } = auth
    else {
        body["proofFormat"] = json!(if matches!(auth, SimplexProofAuthCbor::Landmark { .. }) {
            "simplex-landmark"
        } else {
            "simplex-stark"
        });
        return true;
    };
    let pk_hexes: Vec<String> = validator_pks.iter().map(hex::encode).collect();
    let sig_entries: Vec<_> = signatures
        .into_iter()
        .map(|(idx, sig)| json!({ "signerIndex": idx, "signatureHex": hex::encode(sig) }))
        .collect();
    body["proofFormat"] = json!("simplex-mldsa65");
    body["validatorPublicKeysHex"] = json!(pk_hexes);
    body["consensusPkDigestHex"] = json!(hex::encode(*validator_set_digest));
    if let Some(anc) = ancestry_proof {
        let Ok(anc_cbor) = cbor2::to_canonical_vec(&anc) else {
            return false;
        };
        body["ancestryProofCborHex"] = json!(hex::encode(anc_cbor));
    }
    body["certificateSignatures"] = json!(sig_entries);
    true
}

/// Builds a binary CBOR `(SimplexHeader, SimplexProofAuthCbor)` pair (`RFC-004` §4.2):
/// 1. When `known_landmark_id` covers `target_height`, emits `"simplex-landmark"` (`0` sigs, `< 5 µs`).
/// 2. When a `Stark`-upgraded Landmark covers `target_height`, emits `"simplex-stark"`.
/// 3. Otherwise emits `"simplex-mldsa65"` (omitting `validator_pks` when `omit_pks == true`).
fn build_simplex_header_and_auth(
    state: &Arc<Mutex<QtnConsensusState>>,
    archive: Option<&ArchiveSender>,
    target_height: u64,
    known_landmark_id: Option<u64>,
    omit_pks: bool,
    prefer_stark: bool,
) -> Option<(
    qtn_core::block::SimplexHeader,
    qtn_core::light_client::SimplexProofAuthCbor,
)> {
    simplex_proof_parts(
        state,
        archive,
        target_height,
        known_landmark_id,
        omit_pks,
        prefer_stark,
        false,
    )
    .map(|(header, auth, _)| (header, auth))
}

fn simplex_proof_parts(
    state: &Arc<Mutex<QtnConsensusState>>,
    archive: Option<&ArchiveSender>,
    target_height: u64,
    known_landmark_id: Option<u64>,
    omit_pks: bool,
    prefer_stark: bool,
    direct_tip: bool,
) -> Option<(
    qtn_core::block::SimplexHeader,
    qtn_core::light_client::SimplexProofAuthCbor,
    FinalizedBlockInfo,
)> {
    let (pks, active_epoch, info_opt, inmem_ancestry_opt) = {
        let st = state.lock().unwrap();
        let pks = st.validator_pks_sorted();
        let info = st.finalized_info_at(target_height);
        let inmem_anc = info.as_ref().and_then(|i| {
            // Use the existing tiled log on storage-backed nodes. Reconstructing
            // every previous block while holding the state lock blocks voting.
            if archive.is_some() || i.digest == i.certified_digest {
                return None;
            }
            let suffix = st.finalized_ancestry_suffix(
                i.simplex_block.height,
                i.digest,
                i.certified_digest,
            )?;
            let cert_blk = suffix.last()?;
            let cert_hdr = cert_blk.effective_simplex_header();
            let mut log = qtn_core::mtc_plants::L1HeaderTiledLog::new_in_memory();
            for h in 1..cert_hdr.height {
                let hi = st.finalized_info_at(h)?;
                log.append_header_digest(&crate::consensus_node::digest_bytes(&hi.digest))
                    .ok()?;
            }
            let proof_bytes = log
                .build_inclusion_proof_at_size(cert_hdr.height - 1, target_height - 1)
                .ok()?;
            Some(qtn_core::block::SimplexAncestryProof {
                certified_header: cert_hdr,
                inclusion_proof: serde_bytes::ByteBuf::from(proof_bytes),
            })
        });
        (pks, st.active_simplex_epoch(), info, inmem_anc)
    };
    let mut info = info_opt.or_else(|| {
        query_archive_blocking(archive, |tx| ArchiveRequest::Info(target_height, tx))
    })?;
    let target_header = info.simplex_block.effective_simplex_header();

    if let Some(lm_id) = known_landmark_id {
        if let Some((lm, post_proof, _)) =
            query_archive_blocking(archive, |tx| ArchiveRequest::ResolveLandmarkAuth {
                target_height,
                known_landmark_id: Some(lm_id),
                reply: tx,
            })
        {
            return Some((
                target_header,
                qtn_core::light_client::SimplexProofAuthCbor::Landmark {
                    landmark_id: lm.landmark_id,
                    landmark_tree_size: lm.tree_size,
                    inclusion_proof: serde_bytes::ByteBuf::from(post_proof),
                },
                info,
            ));
        }
    }

    let covering_lm = if info.digest == info.certified_digest
        && !info.encoded_certificate.is_empty()
        && target_header.epoch == active_epoch
        && direct_tip
    {
        None
    } else {
        query_archive_blocking(archive, |tx| ArchiveRequest::ResolveLandmarkAuth {
            target_height,
            known_landmark_id: None,
            reply: tx,
        })
    };
    if let Some((ref lm, ref post_proof, _)) = covering_lm {
        if prefer_stark && matches!(lm.auth, qtn_core::block::L1LandmarkAuthProof::Stark { .. }) {
            return Some((
                target_header,
                qtn_core::light_client::SimplexProofAuthCbor::Stark {
                    landmark: Box::new(lm.clone()),
                    inclusion_proof: serde_bytes::ByteBuf::from(post_proof.clone()),
                },
                info,
            ));
        }
    }

    let pk_digest = compute_simplex_validator_set_digest(&pks);
    let pk_bufs = if omit_pks {
        Vec::new()
    } else {
        pks.iter()
            .map(|k| serde_bytes::ByteBuf::from(k.to_vec()))
            .collect()
    };

    // JSON clients use the ML-DSA roster. After a STARK upgrade and hot pruning,
    // any already-committed self-certified hot header in the active epoch proves the historical leaf
    // without racing uncommitted mid-batch descendants.
    if target_header.epoch < active_epoch
        || (info.encoded_certificate.is_empty()
            && covering_lm.as_ref().is_some_and(|(lm, _, _)| {
                matches!(lm.auth, qtn_core::block::L1LandmarkAuthProof::Stark { .. })
            }))
    {
        if let Some(cut) =
            query_archive_blocking(archive, |tx| ArchiveRequest::LatestSelfCertifiedCut {
                min_after_height: target_height,
                epoch: active_epoch,
                reply: tx,
            })
        {
            info.encoded_certificate = cut.encoded_certificate;
            info.certified_digest = cut.certified_digest;
        } else if target_header.epoch < active_epoch {
            // A previous roster's certificate cannot be paired with the active keys.
            info.encoded_certificate.clear();
        }
    }

    if !info.encoded_certificate.is_empty() {
        let ancestry_proof = if info.digest == info.certified_digest {
            None
        } else if let Some(anc) = inmem_ancestry_opt {
            Some(anc)
        } else {
            let cert_d = crate::consensus_node::digest_bytes(&info.certified_digest);
            Some(query_archive_blocking(archive, |tx| {
                ArchiveRequest::BuildAncestryProof {
                    target_height,
                    certified_digest: cert_d,
                    reply: tx,
                }
            })?)
        };
        let cert =
            MlDsa65Certificate::decode_cfg(info.encoded_certificate.clone(), &pks.len()).ok()?;
        let signatures = crate::consensus_node::extract_cert_signatures(&cert)?;
        return Some((
            target_header,
            qtn_core::light_client::SimplexProofAuthCbor::Mldsa65 {
                validator_set_digest: serde_bytes::ByteArray::new(pk_digest),
                validator_pks: pk_bufs,
                ancestry_proof,
                signatures,
            },
            info,
        ));
    }

    let (lm, post_proof, qc_anc) = covering_lm?;
    let auth = match lm.auth {
        qtn_core::block::L1LandmarkAuthProof::Stark { .. } => {
            qtn_core::light_client::SimplexProofAuthCbor::Stark {
                landmark: Box::new(lm),
                inclusion_proof: post_proof.into(),
            }
        }
        qtn_core::block::L1LandmarkAuthProof::QuorumCert {
            certified_epoch,
            signatures,
            ..
        } if certified_epoch == active_epoch => {
            qtn_core::light_client::SimplexProofAuthCbor::Mldsa65 {
                validator_set_digest: serde_bytes::ByteArray::new(pk_digest),
                validator_pks: pk_bufs,
                ancestry_proof: qc_anc,
                signatures,
            }
        }
        _ => return None,
    };
    Some((target_header, auth, info))
}

fn serialize_anchored_state_proof_json(anchored: &AnchoredStateProof) -> serde_json::Value {
    let proof_cbor_hex = cbor2::to_canonical_vec(&anchored.proof)
        .map(hex::encode)
        .unwrap_or_default();
    let mut body = match &anchored.proof {
        QtnVerifiableStateProof::Inclusion {
            encoded_value,
            proof_bytes,
        } => json!({
            "kind": "inclusion",
            "state_key_hex": hex::encode(anchored.state_key),
            "state_root_hex": hex::encode(*anchored.anchor.state_root),
            "encoded_value_hex": hex::encode(encoded_value.as_slice()),
            "raw_proof_hex": hex::encode(proof_bytes.as_slice()),
            "verifiable_proof_cbor_hex": proof_cbor_hex,
        }),
        QtnVerifiableStateProof::Exclusion { proof_bytes } => json!({
            "kind": "exclusion",
            "state_key_hex": hex::encode(anchored.state_key),
            "state_root_hex": hex::encode(*anchored.anchor.state_root),
            "raw_proof_hex": hex::encode(proof_bytes.as_slice()),
            "verifiable_proof_cbor_hex": proof_cbor_hex,
        }),
    };
    attach_anchor_and_cert_fields(&mut body, &anchored.anchor, anchored.block_record.as_ref());
    body
}

fn serialize_anchored_mmb_proof_json(anchored: &AnchoredMmbProof) -> serde_json::Value {
    let tree_size = if anchored.anchored_to_header_root {
        anchored.anchor.block_mmb_leaves.saturating_sub(1)
    } else {
        anchored.anchor.block_mmb_leaves
    };
    let mut body = json!({
        "leaf_idx": anchored.leaf_idx,
        "height": anchored.leaf_idx + 1,
        "tree_size": tree_size,
        "anchored_to_header_root": anchored.anchored_to_header_root,
        "block_mmb_root_hex": hex::encode(anchored.root),
        "post_commit_block_mmb_root_hex": hex::encode(*anchored.anchor.block_mmb_root),
        "proof_hex": hex::encode(&anchored.proof_bytes),
    });
    attach_anchor_and_cert_fields(&mut body, &anchored.anchor, anchored.block_record.as_ref());
    body
}

fn serialize_anchored_mtc_proof_json(anchored: &AnchoredMtcInclusionProof) -> serde_json::Value {
    let mut body = json!({
        "pen": anchored.pen,
        "track": anchored.track.slug(),
        "log_number": anchored.log_number,
        "leaf_idx": anchored.leaf_idx,
        "tree_size": anchored.tree_size,
        "track_root_hash_hex": hex::encode(anchored.track_root_hash),
        "sibling_track_log_number": anchored.sibling_track_log_number,
        "sibling_track_tree_size": anchored.sibling_track_tree_size,
        "sibling_track_root_hash_hex": hex::encode(anchored.sibling_track_root_hash),
        "historical_generations_digest_hex": hex::encode(anchored.historical_generations_digest),
        "encoded_entry_hex": hex::encode(&anchored.encoded_entry),
        "inclusion_proof_hex": hex::encode(&anchored.inclusion_proof),
        "anchored_to_header_root": true,
        "ct_mmb_root_hex": hex::encode(*anchored.anchor.ct_mmb_root),
    });
    attach_anchor_and_cert_fields(&mut body, &anchored.anchor, anchored.block_record.as_ref());
    body
}

fn handle_validator_rpc_connection(
    stream: &mut TcpStream,
    req: SimpleHttpRequest,
    state: &Arc<Mutex<QtnConsensusState>>,
    auth_handle: &RwLock<Arc<ChainAuthSnapshot>>,
    archive: Option<&ArchiveSender>,
    validator_pk_hex: &str,
    proofs: &beacon::ProofCache,
) {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") => {
            write_json(
                stream,
                200,
                "OK",
                json!({
                    "status": "ok",
                    "role": "qtn-validator",
                    "version": env!("CARGO_PKG_VERSION"),
                }),
            );
        }
        ("GET", "/rpc/status") => {
            let summary = state.lock().unwrap().status_summary();
            let (jumps, drift) = qtn_core::clock::clock_health();
            let commit_json = summary.last_storage_commit.map(|c| {
                json!({
                    "height": c.height,
                    "state_root_hex": hex::encode(c.state_root),
                    "block_mmb_root_hex": hex::encode(c.block_mmb_root),
                    "block_mmb_leaves": c.block_mmb_leaves,
                    "ct_mmb_root_hex": hex::encode(c.ct_mmb_root),
                    "ct_mmb_leaves": c.ct_mmb_leaves,
                })
            });
            write_json(
                stream,
                200,
                "OK",
                json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "role": "qtn-validator",
                    "protocol_version": 21,
                    "storage_schema_version": qtn_core::storage::STORAGE_SCHEMA_VERSION,
                    "chain_id": summary.chain_id,
                    "height": summary.height,
                    "finalized_count": summary.finalized_count,
                    "genesis_unix_ms": summary.genesis_unix_ms,
                    "last_block_timestamp_ms": summary.last_block_timestamp_ms,
                    "validator_pk_hex": validator_pk_hex,
                    "last_block_header_hash_hex": hex::encode(summary.last_block_header_hash),
                    "fast_beacon_hex": hex::encode(summary.fast_beacon),
                    "latest_strong_beacon_hex": hex::encode(summary.latest_strong_beacon),
                    "latest_strong_beacon_round": summary.latest_strong_beacon_round,
                    "beacon_window_blocks": summary.beacon_window_blocks,
                    "beacon_window_slots": summary.beacon_window_slots,
                    "beacon_buffer_count": summary.beacon_buffer_count,
                    "clock_jump_events_total": jumps,
                    "last_clock_drift_ms": drift,
                    "proposal_lag_warnings_total": summary.proposal_lag_warnings_total,
                    "total_supply_uqtn": summary.total_supply_uqtn,
                    "total_gas_supply": summary.total_gas_supply,
                    "observed_equivocations": summary.observed_equivocations,
                    "last_storage_commit": commit_json,
                }),
            );
        }
        ("GET", "/rpc/finalized") => {
            let (finalized_count, entries) = {
                let st = state.lock().unwrap();
                (st.finalized_count(), st.finalized_tail(32))
            };
            let blocks: Vec<serde_json::Value> = entries
                .iter()
                .map(|e| {
                    json!({
                        "height": e.height,
                        "epoch": e.epoch,
                        "view": e.view,
                        "digest_hex": hex::encode(e.digest.as_ref()),
                        "block_state_root_hex": hex::encode(e.ledger_block.block_state_root),
                        "state_root_hex": hex::encode(e.ledger_block.state_root),
                        "block_mmb_root_hex": hex::encode(e.ledger_block.block_mmb_root),
                        "ct_mmb_root_hex": hex::encode(e.ledger_block.ct_mmb_root),
                        "header_hash_hex": hex::encode(e.ledger_block.header_hash()),
                        "tx_count": e.ledger_block.tx_count,
                        "certificate_signers": e.certificate.signers.count(),
                    })
                })
                .collect();
            write_json(
                stream,
                200,
                "OK",
                json!({
                    "finalized_count": finalized_count,
                    "blocks": blocks,
                }),
            );
        }
        ("GET", p) if p.starts_with("/rpc/account/") && p.ends_with("/proof") => {
            let id_str = &p["/rpc/account/".len()..p.len() - "/proof".len()];
            let acct_id = match AccountId::from_base64url(id_str) {
                Ok(a) => a,
                Err(e) => {
                    write_json(
                        stream,
                        400,
                        "Bad Request",
                        json!({ "error": format!("invalid AccountId: {e}") }),
                    );
                    return;
                }
            };
            let state_key = acct_state_key(&acct_id);
            let Some(anchored) =
                query_archive_blocking(archive, |tx| ArchiveRequest::ProveState(state_key, tx))
            else {
                write_json(
                    stream,
                    503,
                    "Service Unavailable",
                    json!({ "error": "storage proof engine unavailable" }),
                );
                return;
            };
            write_state_proof(stream, &req, state, archive, &anchored, |body| {
                body["account_id"] = json!(acct_id.to_string());
                let decoded_acct = match &anchored.proof {
                    QtnVerifiableStateProof::Inclusion { encoded_value, .. } => {
                        decode_acct_value(&acct_id, encoded_value.as_slice()).ok()
                    }
                    QtnVerifiableStateProof::Exclusion { .. } => None,
                };
                if let Some(a) = decoded_acct {
                    body["exists"] = json!(true);
                    body["account"] = json!({
                        "account_id": a.account_id.to_string(),
                        "liquid_uqtn": a.liquid_uqtn,
                        "locked_bond_uqtn": a.locked_bond_uqtn,
                        "locked_governance_gas": a.locked_governance_gas,
                        "stake_sheet": a.stake_sheet,
                        "minted_gas": a.minted_gas,
                        "received_gas": a.received_gas,
                        "total_gas": a.total_gas(),
                        "tx_nonce": a.tx_nonce,
                        "pq_lock": a.pq_lock,
                        "is_l2_signer": a.is_l2_signer,
                        "credential_count": a.credentials.len(),
                    });
                } else {
                    body["exists"] = json!(false);
                }
            });
        }
        ("GET", p) if p.starts_with("/rpc/account/") => {
            let id_str = &p["/rpc/account/".len()..];
            let acct_id = match AccountId::from_base64url(id_str) {
                Ok(a) => a,
                Err(e) => {
                    write_json(
                        stream,
                        400,
                        "Bad Request",
                        json!({ "error": format!("invalid AccountId: {e}") }),
                    );
                    return;
                }
            };
            let auth_snap = auth_handle.read().unwrap().clone();
            if let Some(a) = auth_snap.get_account(&acct_id) {
                write_json(
                    stream,
                    200,
                    "OK",
                    json!({
                        "account_id": a.account_id.to_string(),
                        "liquid_uqtn": a.liquid_uqtn,
                        "locked_bond_uqtn": a.locked_bond_uqtn,
                        "locked_governance_gas": a.locked_governance_gas,
                        "stake_sheet": a.stake_sheet,
                        "minted_gas": a.minted_gas,
                        "received_gas": a.received_gas,
                        "total_gas": a.total_gas(),
                        "tx_nonce": a.tx_nonce,
                        "pq_lock": a.pq_lock,
                        "is_l2_signer": a.is_l2_signer,
                        "credential_count": a.credentials.len(),
                    }),
                );
            } else {
                write_json(
                    stream,
                    404,
                    "Not Found",
                    json!({ "error": "account not found" }),
                );
            }
        }
        ("GET", p) if p.starts_with("/rpc/cert/") && p.ends_with("/proof") => {
            let smt_hex = &p["/rpc/cert/".len()..p.len() - "/proof".len()];
            let smt_key = match parse_hex_32(smt_hex, "smt_key") {
                Ok(k) => k,
                Err(e) => {
                    write_json(stream, 400, "Bad Request", json!({ "error": e }));
                    return;
                }
            };
            let state_key = cert_state_key(&smt_key);
            let Some(anchored) =
                query_archive_blocking(archive, |tx| ArchiveRequest::ProveState(state_key, tx))
            else {
                write_json(
                    stream,
                    503,
                    "Service Unavailable",
                    json!({ "error": "storage proof engine unavailable" }),
                );
                return;
            };
            write_state_proof(stream, &req, state, archive, &anchored, |body| {
                body["smt_key_hex"] = json!(hex::encode(smt_key));
                let decoded_cert = match &anchored.proof {
                    QtnVerifiableStateProof::Inclusion { encoded_value, .. } => {
                        decode_cert_value(&smt_key, encoded_value.as_slice()).ok()
                    }
                    QtnVerifiableStateProof::Exclusion { .. } => None,
                };
                if let Some(cs) = decoded_cert {
                    let (status, reason_code) = match cs.record.status {
                        CertLifecycleStatus::PendingIssuance { .. } => ("pending", None),
                        CertLifecycleStatus::CanceledIssuance { reason_code, .. } => {
                            ("canceled", Some(reason_code))
                        }
                        CertLifecycleStatus::Active => ("active", None),
                        CertLifecycleStatus::Revoked { reason_code } => {
                            ("revoked", Some(reason_code))
                        }
                    };
                    body["status"] = json!(status);
                    body["revocation_reason_code"] = json!(reason_code);
                    body["owner_account_id"] = json!(cs.owner.map(|o| o.to_string()));
                    body["serial_hex"] = json!(hex::encode(&cs.record.serial_bytes));
                    body["subject_dn"] = json!(cs.record.subject_dn);
                    body["logged_at_height"] = json!(cs.record.logged_at_height);
                    body["updated_at_height"] = json!(cs.record.updated_at_height);
                    body["expires_at_height"] = json!(cs.record.expires_at_height);
                    body["revocation_date"] = json!(cs.revocation_date);
                } else {
                    body["status"] = json!("never_issued");
                }
            });
        }
        ("GET", "/rpc/threshold/pending") => {
            let body = state.lock().unwrap().pending_threshold_orders_summary();
            write_json(stream, 200, "OK", body);
        }
        ("GET", "/rpc/beacon/status") => {
            let body = state.lock().unwrap().beacon_status_summary();
            write_json(stream, 200, "OK", body);
        }
        ("POST", "/rpc/beacon/op") => {
            let res = cbor2::from_slice::<qtn_core::system_ops::SystemOp>(&req.body)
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
        ("GET", p) if p.starts_with("/rpc/threshold/proofs/") => {
            let result = (|| -> Result<Vec<u8>, String> {
                let (slot, id) = p["/rpc/threshold/proofs/".len()..]
                    .split_once('/')
                    .ok_or("missing slot or id")?;
                let slot =
                    crate::signer_vault::slot_from_u8(slot.parse().map_err(|_| "invalid slot")?)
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
                        if masters.len() >= 17 { return Err("too many master proofs".into()); }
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
        ("GET", p) if p.starts_with("/rpc/threshold/finality/") => {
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
        ("GET", p) if p.starts_with("/rpc/threshold/") => {
            let Ok(id) = p["/rpc/threshold/".len()..].parse::<u64>() else {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({"error":"invalid call id"}),
                );
                return;
            };
            let Some(proof) =
                query_archive_blocking(archive, |tx| ArchiveRequest::OrderStatus(id, tx))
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
        ("GET", "/rpc/validators" | "/chain/validators") => {
            let (chain_id, pks, wots_root) = {
                let st = state.lock().unwrap();
                (
                    st.status_summary().chain_id,
                    st.validator_pks_sorted(),
                    st.wots_validator_set_root(),
                )
            };
            let pk_digest = compute_simplex_validator_set_digest(&pks);
            let quorum = qtn_core::committee::bft_quorum(pks.len());
            if wants_cbor(&req) {
                let pk_bufs: Vec<serde_bytes::ByteBuf> = pks
                    .iter()
                    .map(|k| serde_bytes::ByteBuf::from(k.to_vec()))
                    .collect();
                let wots_opt = wots_root.map(serde_bytes::ByteArray::new);
                let Ok(bytes) = cbor2::to_canonical_vec(&(
                    chain_id,
                    serde_bytes::ByteArray::new(pk_digest),
                    wots_opt,
                    quorum as u64,
                    pk_bufs,
                )) else {
                    write_json(
                        stream,
                        500,
                        "Internal Server Error",
                        json!({"error":"encode validators CBOR failed"}),
                    );
                    return;
                };
                write_http_response_with_cache(
                    stream,
                    200,
                    "OK",
                    "application/cbor",
                    Some("public, max-age=3600"),
                    &bytes,
                );
            } else {
                let pk_hexes: Vec<String> = pks.iter().map(hex::encode).collect();
                let body = serde_json::to_vec(&json!({
                    "chain_id": chain_id,
                    "validator_count": pks.len(),
                    "quorum": quorum,
                    "consensus_pk_digest_hex": hex::encode(pk_digest),
                    "wots_validator_set_root_hex": wots_root.map(hex::encode),
                    "validator_public_keys_hex": pk_hexes,
                }))
                .unwrap_or_default();
                write_http_response_with_cache(
                    stream,
                    200,
                    "OK",
                    "application/json",
                    Some("public, max-age=3600"),
                    &body,
                );
            }
        }
        ("GET", p) if p.starts_with("/rpc/tlog/") || p.starts_with("/chain/tlog/") => {
            let mut subpath = p
                .strip_prefix("/rpc/tlog/")
                .or_else(|| p.strip_prefix("/chain/tlog/"))
                .unwrap_or("")
                .to_string();
            if subpath == "landmarks" && !req.query.is_empty() {
                subpath.push('?');
                subpath.push_str(&req.query);
            }
            let want_cbor = wants_cbor(&req);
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
        ("GET", p)
            if p.starts_with("/rpc/randomness/")
                || p.starts_with("/rpc/tsa/")
                || p.starts_with("/rpc/timelock/") =>
        {
            proofs.serve(stream, &req, state, archive);
        }
        ("GET", p) if p.starts_with("/rpc/app/") || p.starts_with("/chain/app/") => {
            use qtn_core::qvsp::{AppAnchor, AppProof, AppQuery};
            let path = p.split_once("/app/").unwrap().1;
            let keys = match AppQuery::proof_keys(path) {
                Ok(keys) => keys,
                Err(e) => return write_json(stream, 400, "Bad Request", json!({"error":e})),
            };
            let known = match parse_query_u64(&req.query, "known_landmark") {
                Ok(v) => v,
                Err(e) => return write_json(stream, 400, "Bad Request", json!({"error":e})),
            };
            let cbor = wants_cbor(&req);
            let result = (|| -> Result<Vec<u8>, String> {
                let rows = query_archive_blocking(archive, |tx| {
                    ArchiveRequest::ProveStateMany(keys.clone(), tx)
                })
                .ok_or("state proof unavailable")?;
                if rows.len() != keys.len() {
                    return Err("incomplete QVSP batch".into());
                }
                let mut common = None;
                let mut paths = Vec::with_capacity(keys.len());
                for (key, r) in keys.into_iter().zip(rows) {
                    if r.state_key != key || common.as_ref().is_some_and(|a| a != &r.anchor) {
                        return Err("QVSP commit changed during proof assembly".into());
                    }
                    common = Some(r.anchor);
                    paths.push(cbor2::to_canonical_vec(&r.proof).map_err(|e| e.to_string())?.into());
                }
                let a = common.ok_or("missing QVSP anchor")?;
                let (header, auth) = build_simplex_header_and_auth(
                    state, archive, a.height, known, wants_omit_pks(&req), true,
                ).filter(|(h, _)| h.height == a.height && h.state_root == a.state_root
                    && h.simplex_digest() == *a.simplex_digest).ok_or("QVSP finality unavailable")?;
                let anchor = AppAnchor::Simplex { header: Box::new(header), auth: Box::new(auth) };
                AppProof { anchor, paths }.response(cbor)
            })();
            match result {
                Ok(bytes) => write_http_response(stream, 200, "OK",
                    if cbor { "application/cbor" } else { "application/json" }, &bytes),
                Err(e) => write_json(stream, 503, "Service Unavailable", json!({"error": e})),
            }
        }
        ("GET", p) if p.starts_with("/rpc/state/proof/") => {
            let key_hex = &p["/rpc/state/proof/".len()..];
            let state_key = match parse_hex_32(key_hex, "state_key") {
                Ok(k) => k,
                Err(e) => {
                    write_json(stream, 400, "Bad Request", json!({ "error": e }));
                    return;
                }
            };
            let Some(anchored) =
                query_archive_blocking(archive, |tx| ArchiveRequest::ProveState(state_key, tx))
            else {
                write_json(
                    stream,
                    503,
                    "Service Unavailable",
                    json!({ "error": "storage proof engine unavailable" }),
                );
                return;
            };
            write_state_proof(stream, &req, state, archive, &anchored, |_| {});
        }
        ("GET", p) if p.starts_with("/rpc/mmb/block/") && p.ends_with("/proof") => {
            let idx_str = &p["/rpc/mmb/block/".len()..p.len() - "/proof".len()];
            let Ok(leaf_idx) = idx_str.parse::<u64>() else {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": "invalid BlockMmb leaf_idx" }),
                );
                return;
            };
            let Some(anchored) =
                query_archive_blocking(archive, |tx| ArchiveRequest::ProveBlockMmb(leaf_idx, tx))
            else {
                write_json(
                    stream,
                    404,
                    "Not Found",
                    json!({ "error": format!("BlockMmb leaf {leaf_idx} proof not found") }),
                );
                return;
            };
            write_json(
                stream,
                200,
                "OK",
                serialize_anchored_mmb_proof_json(&anchored),
            );
        }
        ("GET", p) if p.starts_with("/rpc/mtc/") || p.starts_with("/mtc/") => {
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
            let subpath_owned = if subpath == "checkpoint" && wants_cbor(&req) {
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
        ("POST", p) if p.starts_with("/rpc/mtc/") && p.ends_with("/publish-checkpoint") => {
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
            let cp: qtn_core::mtc_plants::tiled_log::MtcCheckpoint =
                match cbor2::from_slice(&req.body) {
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
            let allocate_landmark = req
                .query
                .split('&')
                .any(|kv| kv.eq_ignore_ascii_case("landmark=1") || kv.eq_ignore_ascii_case("landmark=true"));
            let now_unix = unix_now_secs().max(1);
            let Some(res) = query_archive_blocking(archive, |tx| ArchiveRequest::PublishMtcCheckpoint {
                track,
                checkpoint: cp,
                allocate_landmark,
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
                    write_json(stream, 422, "Unprocessable Entity", json!({ "error": e }));
                }
            }
        }
        ("GET", p) if p.starts_with("/rpc/mmb/ct/") && p.ends_with("/proof") => {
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
            let Some(anchored) = query_archive_blocking(archive, |tx| {
                ArchiveRequest::ProveMtcLog(track, leaf_idx, tx)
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
        ("GET", p)
            if (p.starts_with("/rpc/tx/") || p.starts_with("/chain/tx/"))
                && p.ends_with("/proof") =>
        {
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
            let canon_txs: Vec<qtn_core::block::CanonicalTxEntry> =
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
            let Ok(inc_proof) = qtn_core::block::build_tx_inclusion_proof(&tx_ids, ordinal) else {
                write_json(
                    stream,
                    500,
                    "Internal Server Error",
                    json!({ "error": "failed to build tx inclusion proof" }),
                );
                return;
            };
            let Some((target_header, auth)) = build_simplex_header_and_auth(
                state,
                archive,
                height,
                known_lm,
                wants_omit_pks(&req),
                true,
            ) else {
                write_json(
                    stream,
                    503,
                    "Service Unavailable",
                    json!({ "error": "Simplex finality proof unavailable" }),
                );
                return;
            };
            let env = qtn_core::light_client::SimplexTxProofCbor {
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
            if wants_cbor(&req) {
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
        ("GET", p) if p.starts_with("/rpc/block/") => {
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
        ("POST", "/rpc/threshold/order") => {
            let res = qtn_zk::threshold::decode::<qtn_core::threshold::GatewayOrder>(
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
        ("POST", "/rpc/threshold") => {
            let res = qtn_zk::threshold::decode::<qtn_core::threshold::Command>(
                &req.body,
                MAX_TX_CBOR_BYTES,
            )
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
        ("POST", "/rpc/threshold/head") => {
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
        ("POST", "/rpc/tx/batch" | "/chain/tx/batch") => {
            let txs: Vec<SignedPasskeyTx> = if req
                .content_type
                .to_ascii_lowercase()
                .contains("application/cbor")
            {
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

            // Parallel Rayon signature verification completely OUTSIDE `Mutex<QtnConsensusState>`!
            let auth_snap = auth_handle.read().unwrap().clone();
            let verifications = auth_snap.preverify_tx_batch_parallel(&txs);

            let mut accepted_count = 0usize;
            let mut deduplicated_count = 0usize;
            let mut rejected_count = 0usize;
            let mut results = Vec::with_capacity(txs.len());
            {
                let mut st = state.lock().unwrap();
                for (tx, ver) in txs.into_iter().zip(verifications.into_iter()) {
                    let tx_id_hex = hex::encode(tx.signing_digest());
                    let result = ver
                        .map_err(|e| format!("PASSKEY_AUTH_REJECTED: {e}"))
                        .and_then(|_| st.try_submit_tx(tx).map_err(str::to_owned));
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
            }
            let status_code = if accepted_count > 0 { 202 } else { 400 };
            let reason = if accepted_count > 0 {
                "Accepted"
            } else {
                "Bad Request"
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
        ("GET", p)
            if p == "/pki/vetkd/keys"
                || p.starts_with("/pki/vetkd/keys/")
                || p == "/rpc/vetkd/keys"
                || p.starts_with("/rpc/vetkd/keys/") =>
        {
            let requested = p
                .strip_prefix("/pki/vetkd/keys/")
                .or_else(|| p.strip_prefix("/rpc/vetkd/keys/"));
            let known_lm = match parse_query_u64(&req.query, "known_landmark") {
                Ok(v) => v,
                Err(e) => return write_json(stream, 400, "Bad Request", json!({ "error": e })),
            };
            let omit = wants_omit_pks(&req);
            let (legacy_key_bytes, legacy_mpk) = state.lock().unwrap().legacy_vetkd_mpk();
            let legacy_key_hex = hex::encode(legacy_key_bytes);

            let (keys_to_prove, is_specific_registered) = if let Some(req_id) = requested {
                if req_id == legacy_key_hex {
                    (
                        vec![
                            global_state_key(),
                            qtn_core::state_delta::vetkd_directory_state_key(),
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
                            qtn_core::state_delta::vetkd_master_state_key(&parsed),
                            qtn_core::state_delta::vetkd_budget_state_key(&parsed),
                            qtn_core::state_delta::vetkd_directory_state_key(),
                        ],
                        Some(parsed),
                    )
                }
            } else {
                (
                    vec![
                        global_state_key(),
                        qtn_core::state_delta::vetkd_directory_state_key(),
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
            let Some((header, auth)) = build_simplex_header_and_auth(
                state,
                archive,
                primary.anchor.height,
                known_lm,
                omit,
                true,
            )
            .filter(|(h, _)| {
                h.height == primary.anchor.height
                    && h.state_root == primary.anchor.state_root
                    && h.simplex_digest() == *primary.anchor.simplex_digest
            }) else {
                return write_json(
                    stream,
                    503,
                    "Service Unavailable",
                    json!({ "error": "state finality unavailable" }),
                );
            };

            let serialize_leaf_only_state_proof_json =
                |anc: &AnchoredStateProof| -> serde_json::Value {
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
            let build_primary_proof_json =
                |anc: &AnchoredStateProof| -> Option<serde_json::Value> {
                    let mut v = serialize_leaf_only_state_proof_json(anc);
                    attach_simplex_auth(&mut v, header.clone(), auth.clone(), false, true)
                        .then_some(v)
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
                let QtnVerifiableStateProof::Inclusion { encoded_value, .. } = &primary.proof
                else {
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
                                body["directoryProof"] =
                                    serialize_leaf_only_state_proof_json(dir_anc);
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
        ("POST", "/rpc/tx" | "/chain/tx" | "/pki/vetkd/derive") => {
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
                    qtn_core::chain_kernel::SystemPrimitivePayload::DeriveVetKdByKey { .. }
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

            // Verify ML-DSA-65 / ES256 / PoP / dACME completely OUTSIDE `Mutex<QtnConsensusState>`!
            let auth_snap = auth_handle.read().unwrap().clone();
            if let Err(e) = auth_snap.verify_mempool_tx_admission(&tx) {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": format!("PASSKEY_AUTH_REJECTED: {e}") }),
                );
                return;
            }
            let digest_hex = hex::encode(tx.signing_digest());
            let submission = state.lock().unwrap().try_submit_tx(tx);
            let inserted = match submission {
                Ok(inserted) => inserted,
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
        _ => {
            write_json(
                stream,
                404,
                "Not Found",
                json!({ "error": format!("unknown route {} {}", req.method, req.path) }),
            );
        }
    }
}

#[cfg(test)]
mod tests;

#[test]
fn status_body_limit_cannot_be_raised_by_route() {
    for route in [
        "/rpc/tx",
        "/chain/threshold",
        "/rpc/threshold/order",
        "/rpc/beacon/op",
        "/chain/beacon/op",
    ] {
        assert_eq!(body_limit("POST", route, 0), 0);
        assert_eq!(
            body_limit("POST", route, MAX_RPC_BODY_BYTES),
            if route == "/rpc/tx" {
                MAX_TX_HTTP_BYTES
            } else {
                MAX_TX_CBOR_BYTES
            }
        );
    }
}

#[test]
fn idle_clients_cannot_block_bounded_threshold_request_reads() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let signal = stop.clone();
    let server = thread::spawn(move || {
        serve_http(listener, &signal, MAX_RPC_BODY_BYTES, |s, _| {
            write_json(s, 200, "OK", json!({}))
        })
    });
    let idle: Vec<_> = (0..8).map(|_| TcpStream::connect(addr).unwrap()).collect();
    for n in [
        MAX_TX_CBOR_BYTES - 1,
        MAX_TX_CBOR_BYTES,
        MAX_TX_CBOR_BYTES + 1,
    ] {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        write!(
            stream,
            "POST /rpc/threshold/order HTTP/1.1\r\nContent-Length: {n}\r\n\r\n"
        )
        .unwrap();
        if n <= MAX_TX_CBOR_BYTES {
            stream.write_all(&vec![0; n]).unwrap();
        }
        let mut buf = [0; 12];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(
            &buf[9..],
            if n > MAX_TX_CBOR_BYTES {
                b"413"
            } else {
                b"200"
            }
        );
    }
    drop(idle);
    stop.store(true, Ordering::Release);
    server.join().unwrap();
}
