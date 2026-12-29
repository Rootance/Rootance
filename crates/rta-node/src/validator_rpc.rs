//! Lightweight HTTP/1.1 RPC Server for `rta-validator` (`RFC-001` §4.2 & `RFC-002` §8.2).
//!
//! Exposes read-only consensus/state queries, verifiable `StateDb` (`KeyValueProof` /
//! `ExclusionProof`) and `BlockMmb` / `CtMmb` (`BackwardFold`) proof endpoints, and `POST /rpc/tx`
//! mempool submission directly from the validator's [`ConsensusState`] and four-pillar
//! [`StorageEngine`](crate::storage_engine::StorageEngine).

use crate::consensus_node::{
    query_archive_blocking, ArchiveRequest, ArchiveSender, ConsensusState, FinalizedBlockInfo,
    SimplexBlock,
};
use crate::mldsa_scheme::{MlDsa65Certificate, MlDsa65PublicKey};
use crate::storage_engine::{
    AnchoredMmbProof, AnchoredMtcInclusionProof, AnchoredStateProof, StoredBlockRecord,
    VerifiableStateProof,
};
use cbor2::Cbor;
use commonware_codec::Decode;
use rta_core::{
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
    wire_codec::{ApiError, WireFormat},
};
use serde_bytes::{ByteArray, ByteBuf};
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
mod mtc;
mod state_proofs;
mod status;
mod threshold;
mod transactions;
mod tkd;
pub(crate) use beacon::TipBeaconBundleCache;
pub(crate) use transactions::{decode_tx_batch, tx_batch_status};

/// Maximum HTTP request body accepted by `rta-validator` RPC (`512 KiB`).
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
            "/rpc/tx" | "/chain/tx" | "/pki/tkd/derive" | "/rpc/tx/batch" | "/chain/tx/batch",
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
    pub operator_token: Option<String>,
    pub mtc_landmark_sig_hex: Option<String>,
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
/// Inspects the top-level RFC 8949 CBOR array header (`major type 4`) in `O(1)` before allocating
/// or deserializing elements so oversized `application/cbor` batches fail closed without vector
/// pre-allocation amplification.
pub fn check_cbor_array_max_len(raw: &[u8], max_len: usize) -> Result<usize, Option<u64>> {
    let Some(&b0) = raw.first() else {
        return Err(None);
    };
    if (b0 >> 5) != 4 {
        return Err(None);
    }
    let len: u64 = match b0 & 0x1f {
        n @ 0..=23 => u64::from(n),
        24 => u64::from(*raw.get(1).ok_or(None)?),
        25 => u64::from(u16::from_be_bytes([
            *raw.get(1).ok_or(None)?,
            *raw.get(2).ok_or(None)?,
        ])),
        26 => u64::from(u32::from_be_bytes([
            *raw.get(1).ok_or(None)?,
            *raw.get(2).ok_or(None)?,
            *raw.get(3).ok_or(None)?,
            *raw.get(4).ok_or(None)?,
        ])),
        27 => u64::from_be_bytes([
            *raw.get(1).ok_or(None)?,
            *raw.get(2).ok_or(None)?,
            *raw.get(3).ok_or(None)?,
            *raw.get(4).ok_or(None)?,
            *raw.get(5).ok_or(None)?,
            *raw.get(6).ok_or(None)?,
            *raw.get(7).ok_or(None)?,
            *raw.get(8).ok_or(None)?,
        ]),
        _ => return Err(None),
    };
    if len > max_len as u64 {
        return Err(Some(len));
    }
    usize::try_from(len).map_err(|_| Some(len))
}

fn has_http_ctl_bytes(s: &str) -> bool {
    s.bytes()
        .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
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
    if has_http_ctl_bytes(request_line) {
        return Err("malformed HTTP request line (control bytes)".into());
    }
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
    let mut operator_token: Option<String> = None;
    let mut mtc_landmark_sig_hex: Option<String> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if has_http_ctl_bytes(line) {
            return Err("malformed HTTP header line (bare LF or control bytes)".into());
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
            } else if k_lower == "x-rta-operator-token" {
                if !v_trim.is_empty() {
                    operator_token = Some(v_trim.to_string());
                }
            } else if k_lower == "authorization" {
                if let Some(rest) = v_trim
                    .strip_prefix("Bearer ")
                    .or_else(|| v_trim.strip_prefix("bearer "))
                {
                    let tok = rest.trim();
                    if !tok.is_empty() && operator_token.is_none() {
                        operator_token = Some(tok.to_string());
                    }
                }
            } else if k_lower == "x-rta-mtc-landmark-sig" && !v_trim.is_empty() {
                mtc_landmark_sig_hex = Some(v_trim.to_string());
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
            operator_token,
            mtc_landmark_sig_hex,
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
    write_http_response_with_cors(
        stream, status, reason, content_type, cache_control, retry_after, body, false,
    );
}

/// The public gateway explicitly opts in for MTC reads. Other RPCs keep their default headers.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_http_response_with_cors(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    cache_control: Option<&str>,
    retry_after: Option<&str>,
    body: &[u8],
    read_cors: bool,
) {
    let cors_lines = if read_cors {
        "Access-Control-Allow-Origin: *\r\nAccess-Control-Expose-Headers: Retry-After\r\n"
    } else {
        ""
    };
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
         {cors_lines}\
         {cache_line}\
         {retry_line}\
         Content-Length: {}\r\n\
         {conn_line}\
         X-RTA-Version: {}\r\n\r\n",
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

pub(crate) fn negotiate_wire_parts(
    method: &str,
    query: &str,
    accept: &str,
    content_type: &str,
) -> Result<WireFormat, String> {
    let q_fmt = parse_query_str(query, "format");
    let acc = (!accept.trim().is_empty()).then_some(accept);
    let ct = (!content_type.trim().is_empty()).then_some(content_type);
    WireFormat::negotiate_http(method, q_fmt, acc, ct)
}

pub(crate) fn negotiate_wire(req: &SimpleHttpRequest) -> Result<WireFormat, String> {
    negotiate_wire_parts(&req.method, &req.query, &req.accept, &req.content_type)
}

/// Negotiates response [`WireFormat`] for internal binary framing routes (`/rpc/threshold/proofs/*`,
/// `/rpc/threshold/finality/*`), defaulting to [`WireFormat::Cbor`] when `Accept` and `?format=`
/// are omitted while honoring explicit `Accept: application/json` or `?format=json`.
pub(crate) fn negotiate_binary_default_wire(req: &SimpleHttpRequest) -> Result<WireFormat, String> {
    let q_fmt = parse_query_str(&req.query, "format");
    let acc = (!req.accept.trim().is_empty()).then_some(req.accept.as_str());
    WireFormat::negotiate_http_with_default("GET", q_fmt, acc, None, WireFormat::Cbor)
}

pub(crate) fn negotiate_or_406(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
) -> Option<WireFormat> {
    match negotiate_wire(req) {
        Ok(fmt) => Some(fmt),
        Err(e) => {
            let fallback =
                WireFormat::from_content_type(&req.content_type).unwrap_or(WireFormat::Json);
            write_wire_error(stream, fallback, 406, "Not Acceptable", e);
            None
        }
    }
}

pub(crate) fn request_wire_or_415(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    resp_fmt: WireFormat,
) -> Option<WireFormat> {
    match WireFormat::from_content_type(&req.content_type) {
        Ok(fmt) => Some(fmt),
        Err(e) => {
            write_wire_error(stream, resp_fmt, 415, "Unsupported Media Type", e);
            None
        }
    }
}

pub(crate) fn write_wire<T: serde::Serialize>(
    stream: &mut TcpStream,
    fmt: WireFormat,
    status: u16,
    reason: &str,
    val: &T,
) {
    write_wire_with_headers(stream, fmt, status, reason, None, None, val);
}

pub(crate) fn write_wire_with_cache<T: serde::Serialize>(
    stream: &mut TcpStream,
    fmt: WireFormat,
    status: u16,
    reason: &str,
    cache_control: Option<&str>,
    val: &T,
) {
    write_wire_with_headers(stream, fmt, status, reason, cache_control, None, val);
}

pub(crate) fn write_wire_with_headers<T: serde::Serialize>(
    stream: &mut TcpStream,
    fmt: WireFormat,
    status: u16,
    reason: &str,
    cache_control: Option<&str>,
    retry_after: Option<&str>,
    val: &T,
) {
    match fmt.encode(val) {
        Ok(body) => write_http_response_with_headers(
            stream,
            status,
            reason,
            fmt.content_type(),
            cache_control,
            retry_after,
            &body,
        ),
        Err(e) => {
            let err = ApiError::new(format!("wire serialization failed: {e}"));
            let body = fmt
                .encode(&err)
                .unwrap_or_else(|_| b"{\"error\":\"wire serialization failed\"}".to_vec());
            write_http_response_with_headers(
                stream,
                500,
                "Internal Server Error",
                fmt.content_type(),
                Some("no-store"),
                None,
                &body,
            );
        }
    }
}

pub(crate) fn write_wire_error(
    stream: &mut TcpStream,
    fmt: WireFormat,
    status: u16,
    reason: &str,
    error: impl Into<String>,
) {
    let payload = ApiError::new(error);
    write_wire_with_headers(stream, fmt, status, reason, Some("no-store"), None, &payload);
}

/// Running handle for a background `rta-validator` HTTP RPC server.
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
    const WORKERS: usize = 8;
    const BUFFER_BYTES: usize = 16 * 1024 * 1024;
    let (tx, rx) =
        std::sync::mpsc::sync_channel::<(TcpStream, Result<SimpleHttpRequest, String>)>(PENDING);
    let (ka_tx, ka_rx) = std::sync::mpsc::sync_channel::<TcpStream>(PENDING);
    let rx = Mutex::new(rx);
    let rx = &rx;
    let ka_tx = &ka_tx;
    let handler = &handler;
    thread::scope(move |scope| {
        for _ in 0..WORKERS {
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
        let mut idle_spins = 0u32;
        while !stop.load(Ordering::Acquire) {
            let mut did_work = false;
            while let Ok(recycled) = ka_rx.try_recv() {
                did_work = true;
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
                        let _ = stream.set_nodelay(true);
                        did_work = true;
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
                let prev_bytes =
                    c.head.len() + c.parsed.as_ref().map_or(0, |(r, _)| r.body.len());
                let result = match c.poll(limit) {
                    Ok(false) => {
                        let cur_bytes =
                            c.head.len() + c.parsed.as_ref().map_or(0, |(r, _)| r.body.len());
                        if cur_bytes != prev_bytes {
                            did_work = true;
                        }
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
                did_work = true;
                match tx.try_send((c.stream, result)) {
                    Ok(()) => {}
                    Err(std::sync::mpsc::TrySendError::Full((stream, res))) => {
                        let _ = tx.send((stream, res));
                    }
                    Err(std::sync::mpsc::TrySendError::Disconnected(_)) => return,
                }
            }
            if did_work {
                idle_spins = 0;
            } else {
                idle_spins = idle_spins.saturating_add(1);
                if idle_spins <= 8 {
                    thread::yield_now();
                } else if idle_spins <= 32 {
                    thread::sleep(Duration::from_micros(50));
                } else if idle_spins <= 128 {
                    thread::sleep(Duration::from_micros(250));
                } else {
                    thread::sleep(Duration::from_millis(
                        if clients.is_empty() { 2 } else { 1 },
                    ));
                }
            }
        }
    });
}

/// Spawns the `rta-validator` HTTP/1.1 RPC server on `bind_addr`. With `archive`, finalized
/// blocks older than the in-memory window and verifiable `StateDb` / `MMB` proofs are served
/// directly from the four-pillar [`StorageEngine`](crate::storage_engine::StorageEngine).
pub fn spawn_validator_rpc_server(
    bind_addr: SocketAddr,
    state: Arc<Mutex<ConsensusState>>,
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
    let (auth_handle, rpc_ready, proofs) = {
        let st = state.lock().unwrap();
        (
            st.auth_snapshot_handle(),
            st.rpc_ready_handle(),
            beacon::ProofCache::new(st.beacon_tip.clone()),
        )
    };
    let app_anchors = state_proofs::TipAppAnchorCache::default();

    let join = thread::spawn(move || {
        serve_http(listener, &stop_bg, MAX_RPC_BODY_BYTES, |stream, req| {
            handle_validator_rpc_connection(
                stream,
                req,
                &state,
                &auth_handle,
                &rpc_ready,
                archive.as_ref(),
                &pk_hex,
                &proofs,
                &app_anchors,
            )
        });
    });

    Ok(ValidatorRpcHandle {
        local_addr,
        stop,
        join: Some(join),
    })
}

/// Isomorphic `/rpc/block/{height}` (`/chain/block/{height}`) response.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SimplexBlockResponse {
    #[cbor(key = 1)]
    pub height: u64,
    #[cbor(key = 2)]
    pub epoch: u64,
    #[cbor(key = 3)]
    pub view: u64,
    #[cbor(key = 4)]
    pub digest: ByteArray<32>,
    #[cbor(key = 5)]
    pub certified_digest: ByteArray<32>,
    #[cbor(key = 6)]
    pub block_state_root: ByteArray<32>,
    #[cbor(key = 7)]
    pub header_hash: ByteArray<32>,
    #[cbor(key = 8)]
    pub block_entropy: ByteArray<32>,
    #[cbor(key = 9)]
    pub timestamp_unix_ms: u64,
    #[cbor(key = 10)]
    pub tx_count: usize,
    #[cbor(key = 11)]
    pub certificate_signers: usize,
    #[cbor(key = 12)]
    pub certificate: ByteBuf,
    #[cbor(key = 13)]
    pub simplex_block: SimplexBlock,
}

fn finalized_block_response(info: &FinalizedBlockInfo) -> SimplexBlockResponse {
    let b = &info.simplex_block;
    let digest: [u8; 32] = info.digest.as_ref().try_into().unwrap_or([0u8; 32]);
    let cert_digest: [u8; 32] = info
        .certified_digest
        .as_ref()
        .try_into()
        .unwrap_or([0u8; 32]);
    SimplexBlockResponse {
        height: b.height,
        epoch: b.epoch,
        view: b.view,
        digest: ByteArray::new(digest),
        certified_digest: ByteArray::new(cert_digest),
        block_state_root: b.expected_block_state_root,
        header_hash: b.expected_header_hash,
        block_entropy: b.block_entropy,
        timestamp_unix_ms: b.timestamp_unix_ms,
        tx_count: info.tx_count,
        certificate_signers: info.certificate_signers,
        certificate: ByteBuf::from(info.encoded_certificate.clone()),
        simplex_block: b.clone(),
    }
}

/// Isomorphic `/rpc/mmb/block/{leaf_idx}/proof` (`/chain/mmb/block/{leaf_idx}/proof`) response.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AnchoredBlockMmbProofResponse {
    #[cbor(key = 1)]
    pub leaf_idx: u64,
    #[cbor(key = 2)]
    pub height: u64,
    #[cbor(key = 3)]
    pub tree_size: u64,
    #[cbor(key = 4)]
    pub anchored_to_header_root: bool,
    #[cbor(key = 5)]
    pub block_mmb_root: ByteArray<32>,
    #[cbor(key = 6)]
    pub post_commit_block_mmb_root: ByteArray<32>,
    #[cbor(key = 7)]
    pub proof: ByteBuf,
    #[cbor(key = 8)]
    pub anchor_height: u64,
    #[cbor(key = 9)]
    pub header_hash: ByteArray<32>,
    #[cbor(key = 10)]
    pub simplex_digest: ByteArray<32>,
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_summary: Option<rta_core::block::FinalizedBlockSummary>,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certified_digest: Option<ByteArray<32>>,
    #[cbor(key = 13)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<ByteBuf>,
    #[cbor(key = 14)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simplex_block: Option<SimplexBlock>,
}

/// Historical generation log entry inside [`HistoricalMtcGenerationBindingView`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct HistoricalMtcLogView {
    #[cbor(key = 1)]
    pub log_number: u16,
    #[cbor(key = 2)]
    pub tree_size: u64,
    #[cbor(key = 3)]
    pub root_hash: ByteArray<32>,
}

/// Retired log range inside [`HistoricalMtcGenerationBindingView`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct RetiredMtcRangeView {
    #[cbor(key = 1)]
    pub start_inclusive: u64,
    #[cbor(key = 2)]
    pub end_inclusive: u64,
}

/// Isomorphic historical MTC generation binding inside [`AnchoredMtcInclusionProofResponse`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct HistoricalMtcGenerationBindingView {
    #[cbor(key = 1)]
    pub current_track_log_number: u16,
    #[cbor(key = 2)]
    pub current_track_tree_size: u64,
    #[cbor(key = 3)]
    pub current_track_root_hash: ByteArray<32>,
    #[cbor(key = 4)]
    pub track_a_historical_logs: Vec<HistoricalMtcLogView>,
    #[cbor(key = 5)]
    pub track_a_retired_ranges: Vec<RetiredMtcRangeView>,
    #[cbor(key = 6)]
    pub track_b_historical_logs: Vec<HistoricalMtcLogView>,
    #[cbor(key = 7)]
    pub track_b_retired_ranges: Vec<RetiredMtcRangeView>,
}

/// Isomorphic `/rpc/mmb/ct/{leaf_idx}/proof` (`/chain/mmb/ct/{leaf_idx}/proof`) response.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AnchoredMtcInclusionProofResponse {
    #[cbor(key = 1)]
    pub pen: u64,
    #[cbor(key = 2)]
    pub track: String,
    #[cbor(key = 3)]
    pub log_number: u16,
    #[cbor(key = 4)]
    pub leaf_idx: u64,
    #[cbor(key = 5)]
    pub tree_size: u64,
    #[cbor(key = 6)]
    pub track_root_hash: ByteArray<32>,
    #[cbor(key = 7)]
    pub sibling_track_log_number: u16,
    #[cbor(key = 8)]
    pub sibling_track_tree_size: u64,
    #[cbor(key = 9)]
    pub sibling_track_root_hash: ByteArray<32>,
    #[cbor(key = 10)]
    pub historical_generations_digest: ByteArray<32>,
    #[cbor(key = 11)]
    pub encoded_entry: ByteBuf,
    #[cbor(key = 12)]
    pub inclusion_proof: ByteBuf,
    #[cbor(key = 13)]
    pub anchored_to_header_root: bool,
    #[cbor(key = 14)]
    pub ct_mmb_root: ByteArray<32>,
    #[cbor(key = 15)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub historical_binding: Option<HistoricalMtcGenerationBindingView>,
    #[cbor(key = 16)]
    pub anchor_height: u64,
    #[cbor(key = 17)]
    pub header_hash: ByteArray<32>,
    #[cbor(key = 18)]
    pub simplex_digest: ByteArray<32>,
    #[cbor(key = 19)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_summary: Option<rta_core::block::FinalizedBlockSummary>,
    #[cbor(key = 20)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certified_digest: Option<ByteArray<32>>,
    #[cbor(key = 21)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<ByteBuf>,
    #[cbor(key = 22)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simplex_block: Option<SimplexBlock>,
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

fn wants_omit_pks(req: &SimpleHttpRequest) -> bool {
    matches!(
        parse_query_str(&req.query, "omit_pks"),
        Some("1" | "true" | "yes")
    )
}

fn decode_anchor_block_record(
    block_record: Option<&StoredBlockRecord>,
) -> (
    Option<rta_core::block::FinalizedBlockSummary>,
    Option<ByteArray<32>>,
    Option<ByteBuf>,
    Option<SimplexBlock>,
) {
    let Some(rec) = block_record else {
        return (None, None, None, None);
    };
    let decoded_sb = cbor2::from_slice::<SimplexBlock>(rec.simplex_block.as_slice()).ok();
    (
        Some(rec.summary.clone()),
        Some(rec.certified_digest),
        Some(rec.simplex_finality_cert.clone()),
        decoded_sb,
    )
}

/// Builds an isomorphic [`rta_core::light_client::StateProofEnvelope::Simplex`] from an
/// [`AnchoredStateProof`] at the exact committed height of the QMDB root.
fn build_simplex_state_proof_envelope(
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
    archive: Option<&ArchiveSender>,
    anchored: &AnchoredStateProof,
) -> Result<rta_core::light_client::StateProofEnvelope, (u16, &'static str, String)> {
    let known = parse_query_u64(&req.query, "known_landmark")
        .map_err(|e| (400, "Bad Request", e))?;
    let omit = wants_omit_pks(req);
    let Some((header, auth)) =
        build_simplex_header_and_auth(state, archive, anchored.anchor.height, known, omit, true)
            .filter(|(h, _)| {
                h.height == anchored.anchor.height
                    && h.state_root == anchored.anchor.state_root
                    && h.simplex_digest() == *anchored.anchor.simplex_digest
            })
    else {
        return Err((
            503,
            "Service Unavailable",
            "state finality unavailable".to_string(),
        ));
    };
    Ok(rta_core::light_client::StateProofEnvelope::Simplex(
        rta_core::light_client::SimplexStateProof {
            state_key: ByteArray::new(anchored.state_key),
            proof: anchored.proof.to_qmdb_proof(),
            target_header: header,
            auth,
        },
    ))
}

/// Builds a binary CBOR `(SimplexHeader, SimplexProofAuthCbor)` pair (`RFC-004` §4.2):
/// 1. When `known_landmark_id` covers `target_height`, emits `"simplex-landmark"` (`0` sigs, `< 5 µs`).
/// 2. When a `Stark`-upgraded Landmark covers `target_height`, emits `"simplex-stark"`.
/// 3. Otherwise emits `"simplex-mldsa65"` (omitting `validator_pks` when `omit_pks == true`).
fn build_simplex_header_and_auth(
    state: &Arc<Mutex<ConsensusState>>,
    archive: Option<&ArchiveSender>,
    target_height: u64,
    known_landmark_id: Option<u64>,
    omit_pks: bool,
    prefer_stark: bool,
) -> Option<(
    rta_core::block::SimplexHeader,
    rta_core::light_client::SimplexProofAuthCbor,
)> {
    build_simplex_header_and_auth_with_tip(
        state,
        archive,
        target_height,
        known_landmark_id,
        omit_pks,
        prefer_stark,
        false,
    )
}

fn build_simplex_header_and_auth_with_tip(
    state: &Arc<Mutex<ConsensusState>>,
    archive: Option<&ArchiveSender>,
    target_height: u64,
    known_landmark_id: Option<u64>,
    omit_pks: bool,
    prefer_stark: bool,
    direct_tip: bool,
) -> Option<(
    rta_core::block::SimplexHeader,
    rta_core::light_client::SimplexProofAuthCbor,
)> {
    simplex_proof_parts(
        state,
        archive,
        target_height,
        known_landmark_id,
        omit_pks,
        prefer_stark,
        direct_tip,
    )
    .map(|(header, auth, _)| (header, auth))
}

fn simplex_proof_parts(
    state: &Arc<Mutex<ConsensusState>>,
    archive: Option<&ArchiveSender>,
    target_height: u64,
    known_landmark_id: Option<u64>,
    omit_pks: bool,
    prefer_stark: bool,
    direct_tip: bool,
) -> Option<(
    rta_core::block::SimplexHeader,
    rta_core::light_client::SimplexProofAuthCbor,
    FinalizedBlockInfo,
)> {
    let ((pk_digest, pks_arc, pks_wire_arc), active_epoch, info_opt) = {
        let st = state.lock().unwrap();
        (
            st.validator_roster_cached(),
            st.active_simplex_epoch(),
            st.finalized_info_at(target_height),
        )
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
                rta_core::light_client::SimplexProofAuthCbor::Landmark {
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
        if prefer_stark && matches!(lm.auth, rta_core::block::L1LandmarkAuthProof::Stark { .. }) {
            return Some((
                target_header,
                rta_core::light_client::SimplexProofAuthCbor::Stark {
                    landmark: Box::new(lm.clone()),
                    inclusion_proof: serde_bytes::ByteBuf::from(post_proof.clone()),
                },
                info,
            ));
        }
    }

    let pk_bufs = if omit_pks {
        Vec::new()
    } else {
        (*pks_wire_arc).clone()
    };

    // JSON clients use the ML-DSA roster. After a STARK upgrade and hot pruning,
    // any already-committed self-certified hot header in the active epoch proves the historical leaf
    // without racing uncommitted mid-batch descendants.
    if target_header.epoch < active_epoch
        || (info.encoded_certificate.is_empty()
            && covering_lm.as_ref().is_some_and(|(lm, _, _)| {
                matches!(lm.auth, rta_core::block::L1LandmarkAuthProof::Stark { .. })
            }))
    {
        // The committer needs the state lock to advance the tiled log. Release it
        // before waiting for storage and only use cuts already visible to that log.
        let cached_cut = {
            let st = state.lock().unwrap();
            st.latest_in_memory_self_certified_cut(target_height, active_epoch)
                .filter(|cut| {
                    archive.is_none()
                        || st
                            .last_storage_commit()
                            .is_some_and(|s| s.height >= cut.simplex_block.height)
                })
        };
        let cut_opt = cached_cut.or_else(|| {
            query_archive_blocking(archive, |tx| ArchiveRequest::LatestSelfCertifiedCut {
                min_after_height: target_height,
                epoch: active_epoch,
                reply: tx,
            })
        });
        if let Some(cut) = cut_opt {
            info.encoded_certificate = cut.encoded_certificate;
            info.certified_digest = cut.certified_digest;
            info.certificate_signers = cut.certificate_signers;
        } else if target_header.epoch < active_epoch {
            // A previous roster's certificate cannot be paired with the active keys.
            info.encoded_certificate.clear();
        }
    }

    if !info.encoded_certificate.is_empty() {
        let ancestry_proof = if info.digest == info.certified_digest {
            None
        } else if archive.is_none() {
            // Build the path only after selecting the final certificate. Its
            // descendant may differ from the one that originally finalized the block.
            let st = state.lock().unwrap();
            let suffix =
                st.finalized_ancestry_suffix(target_height, info.digest, info.certified_digest)?;
            let certified_header = suffix.last()?.effective_simplex_header();
            let mut log = rta_core::mtc_plants::L1HeaderTiledLog::new_in_memory();
            for h in 1..certified_header.height {
                let hi = st.finalized_info_at(h)?;
                log.append_header_digest(&crate::consensus_node::digest_bytes(&hi.digest))
                    .ok()?;
            }
            let proof = log
                .build_inclusion_proof_at_size(certified_header.height - 1, target_height - 1)
                .ok()?;
            Some(rta_core::block::SimplexAncestryProof {
                certified_header,
                inclusion_proof: proof.into(),
            })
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
        let cert = MlDsa65Certificate::decode_cfg(
            info.encoded_certificate.clone(),
            &pks_arc.len(),
        )
        .ok()?;
        let signatures = crate::consensus_node::extract_cert_signatures(&cert)?;
        return Some((
            target_header,
            rta_core::light_client::SimplexProofAuthCbor::Mldsa65 {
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
        rta_core::block::L1LandmarkAuthProof::Stark { .. } => {
            rta_core::light_client::SimplexProofAuthCbor::Stark {
                landmark: Box::new(lm),
                inclusion_proof: post_proof.into(),
            }
        }
        rta_core::block::L1LandmarkAuthProof::QuorumCert {
            certified_epoch,
            signatures,
            ..
        } if certified_epoch == active_epoch => {
            rta_core::light_client::SimplexProofAuthCbor::Mldsa65 {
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

fn build_anchored_mmb_proof_response(anchored: &AnchoredMmbProof) -> AnchoredBlockMmbProofResponse {
    let tree_size = if anchored.anchored_to_header_root {
        anchored.anchor.block_mmb_leaves.saturating_sub(1)
    } else {
        anchored.anchor.block_mmb_leaves
    };
    let root_arr: [u8; 32] = anchored.root.as_ref().try_into().unwrap_or([0u8; 32]);
    let (block_summary, certified_digest, certificate, simplex_block) =
        decode_anchor_block_record(anchored.block_record.as_ref());
    AnchoredBlockMmbProofResponse {
        leaf_idx: anchored.leaf_idx,
        height: anchored.leaf_idx + 1,
        tree_size,
        anchored_to_header_root: anchored.anchored_to_header_root,
        block_mmb_root: ByteArray::new(root_arr),
        post_commit_block_mmb_root: anchored.anchor.block_mmb_root,
        proof: ByteBuf::from(anchored.proof_bytes.clone()),
        anchor_height: anchored.anchor.height,
        header_hash: anchored.anchor.header_hash,
        simplex_digest: anchored.anchor.simplex_digest,
        block_summary,
        certified_digest,
        certificate,
        simplex_block,
    }
}

fn build_anchored_mtc_proof_response(
    anchored: &AnchoredMtcInclusionProof,
) -> AnchoredMtcInclusionProofResponse {
    let historical_binding = anchored.historical_binding.as_ref().map(|hb| {
        HistoricalMtcGenerationBindingView {
            current_track_log_number: hb.current_track_log_number,
            current_track_tree_size: hb.current_track_tree_size,
            current_track_root_hash: ByteArray::new(hb.current_track_root_hash),
            track_a_historical_logs: hb
                .track_a_historical_logs
                .iter()
                .map(|&(no, sz, r)| HistoricalMtcLogView {
                    log_number: no,
                    tree_size: sz,
                    root_hash: ByteArray::new(r),
                })
                .collect(),
            track_a_retired_ranges: hb
                .track_a_retired_ranges
                .iter()
                .map(|&(s, e)| RetiredMtcRangeView {
                    start_inclusive: s,
                    end_inclusive: e,
                })
                .collect(),
            track_b_historical_logs: hb
                .track_b_historical_logs
                .iter()
                .map(|&(no, sz, r)| HistoricalMtcLogView {
                    log_number: no,
                    tree_size: sz,
                    root_hash: ByteArray::new(r),
                })
                .collect(),
            track_b_retired_ranges: hb
                .track_b_retired_ranges
                .iter()
                .map(|&(s, e)| RetiredMtcRangeView {
                    start_inclusive: s,
                    end_inclusive: e,
                })
                .collect(),
        }
    });
    let (block_summary, certified_digest, certificate, simplex_block) =
        decode_anchor_block_record(anchored.block_record.as_ref());
    AnchoredMtcInclusionProofResponse {
        pen: anchored.pen,
        track: anchored.track.slug().to_string(),
        log_number: anchored.log_number,
        leaf_idx: anchored.leaf_idx,
        tree_size: anchored.tree_size,
        track_root_hash: ByteArray::new(anchored.track_root_hash),
        sibling_track_log_number: anchored.sibling_track_log_number,
        sibling_track_tree_size: anchored.sibling_track_tree_size,
        sibling_track_root_hash: ByteArray::new(anchored.sibling_track_root_hash),
        historical_generations_digest: ByteArray::new(anchored.historical_generations_digest),
        encoded_entry: ByteBuf::from(anchored.encoded_entry.clone()),
        inclusion_proof: ByteBuf::from(anchored.inclusion_proof.clone()),
        anchored_to_header_root: true,
        ct_mmb_root: anchored.anchor.ct_mmb_root,
        historical_binding,
        anchor_height: anchored.anchor.height,
        header_hash: anchored.anchor.header_hash,
        simplex_digest: anchored.anchor.simplex_digest,
        block_summary,
        certified_digest,
        certificate,
        simplex_block,
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_validator_rpc_connection(
    stream: &mut TcpStream,
    req: SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
    auth_handle: &RwLock<Arc<ChainAuthSnapshot>>,
    rpc_ready: &AtomicBool,
    archive: Option<&ArchiveSender>,
    validator_pk_hex: &str,
    proofs: &beacon::ProofCache,
    app_anchors: &state_proofs::TipAppAnchorCache,
) {
    if !rpc_ready.load(Ordering::Acquire) {
        let Some(fmt) = negotiate_or_406(stream, &req) else {
            return;
        };
        if req.method == "GET" && req.path == "/health" {
            write_wire(
                stream,
                fmt,
                503,
                "Service Unavailable",
                &json!({
                    "status": "recovering_storage",
                    "role": "rta-validator",
                    "version": env!("CARGO_PKG_VERSION"),
                }),
            );
        } else {
            let err = ApiError::new(
                "VALIDATOR_STORAGE_RECOVERING: cold-boot storage recovery in progress",
            );
            write_wire_with_headers(
                stream,
                fmt,
                503,
                "Service Unavailable",
                Some("no-store"),
                Some("1"),
                &err,
            );
        }
        return;
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") => {
            if let Some(fmt) = negotiate_or_406(stream, &req) {
                write_wire(
                    stream,
                    fmt,
                    200,
                    "OK",
                    &json!({
                        "status": "ok",
                        "role": "rta-validator",
                        "version": env!("CARGO_PKG_VERSION"),
                    }),
                );
            }
        }
        ("GET", "/rpc/status") => status::summary(stream, &req, state, validator_pk_hex),
        ("GET", "/rpc/finalized") => status::finalized(stream, &req, state),
        ("GET", p) if p.starts_with("/rpc/account/") && p.ends_with("/proof") => {
            state_proofs::account_proof(stream, &req, state, archive, p)
        }
        ("GET", p) if p.starts_with("/rpc/account/") => {
            state_proofs::account(stream, &req, auth_handle, archive, p)
        }
        ("GET", p) if p.starts_with("/rpc/cert/") && p.ends_with("/proof") => {
            state_proofs::certificate(stream, &req, state, archive, p)
        }
        ("GET", "/rpc/threshold/pending") => {
            if let Some(fmt) = negotiate_or_406(stream, &req) {
                let body = state.lock().unwrap().pending_threshold_orders_summary();
                write_wire(stream, fmt, 200, "OK", &body);
            }
        }
        ("GET", "/rpc/beacon/status") => {
            if let Some(fmt) = negotiate_or_406(stream, &req) {
                let body = state.lock().unwrap().beacon_status_summary();
                write_wire(stream, fmt, 200, "OK", &body);
            }
        }
        ("POST", "/rpc/beacon/op") => threshold::beacon_op(stream, &req, state),
        ("GET", p) if p.starts_with("/rpc/threshold/proofs/") => {
            threshold::proofs(stream, &req, state, archive, p)
        }
        ("GET", p) if p.starts_with("/rpc/threshold/finality/") => {
            threshold::finality(stream, &req, state, p)
        }
        ("GET", p) if p.starts_with("/rpc/threshold/") => {
            threshold::order_status(stream, &req, state, archive, p)
        }
        ("GET", "/rpc/validators" | "/chain/validators") => status::validators(stream, &req, state),
        ("GET", p) if p.starts_with("/rpc/tlog/") || p.starts_with("/chain/tlog/") => {
            mtc::header_log(stream, &req, archive, p)
        }
        ("GET", p)
            if p.starts_with("/rpc/randomness/")
                || p.starts_with("/rpc/tsa/")
                || p.starts_with("/rpc/timelock/") =>
        {
            proofs.serve(stream, &req, state, archive);
        }
        ("GET", p) if p.starts_with("/rpc/app/") || p.starts_with("/chain/app/") => {
            state_proofs::app(stream, &req, state, archive, app_anchors, p)
        }
        ("GET", p) if p.starts_with("/rpc/app-list/") || p.starts_with("/chain/app-list/") => {
            state_proofs::app_list(stream, &req, state, archive, app_anchors, p)
        }
        (
            "POST",
            "/rpc/archive/retrievability-proof" | "/chain/archive/retrievability-proof",
        ) => state_proofs::archive_retrievability(stream, &req, archive),
        ("GET", p) if p.starts_with("/rpc/state/proof/") => {
            state_proofs::state_proof(stream, &req, state, archive, p)
        }
        ("GET", p) if p.starts_with("/rpc/mmb/block/") && p.ends_with("/proof") => {
            state_proofs::block_mmb(stream, &req, archive, p)
        }
        ("GET", p) if p.starts_with("/rpc/mtc/") || p.starts_with("/mtc/") => {
            mtc::resource(stream, &req, archive, p)
        }
        ("POST", p) if p.starts_with("/rpc/mtc/") && p.ends_with("/publish-checkpoint") => {
            mtc::publish_checkpoint(stream, &req, archive, p)
        }
        ("GET", p) if p.starts_with("/rpc/mmb/ct/") && p.ends_with("/proof") => {
            mtc::inclusion_proof(stream, &req, archive, p)
        }
        ("GET", p)
            if (p.starts_with("/rpc/tx/") || p.starts_with("/chain/tx/"))
                && p.ends_with("/proof") =>
        {
            transactions::inclusion_proof(stream, &req, state, archive, p)
        }
        ("GET", p) if p.starts_with("/rpc/block/") => {
            transactions::block(stream, &req, state, archive, p)
        }
        ("POST", "/rpc/threshold/order") => threshold::submit_order(stream, &req, state, archive),
        ("POST", "/rpc/threshold") => threshold::submit_command(stream, &req, state),
        ("POST", "/rpc/threshold/head") => threshold::head(stream, &req, state),
        ("POST", "/rpc/tx/batch" | "/chain/tx/batch") => {
            transactions::batch(stream, &req, state, auth_handle, archive)
        }
        ("GET", p)
            if p == "/pki/tkd/keys"
                || p.starts_with("/pki/tkd/keys/")
                || p == "/rpc/tkd/keys"
                || p.starts_with("/rpc/tkd/keys/") =>
        {
            tkd::keys(stream, &req, state, archive, p)
        }
        ("POST", "/rpc/tx" | "/chain/tx" | "/pki/tkd/derive") => {
            transactions::submit(stream, req, state, auth_handle, archive)
        }
        _ => {
            if let Some(fmt) = negotiate_or_406(stream, &req) {
                write_wire_error(
                    stream,
                    fmt,
                    404,
                    "Not Found",
                    format!("unknown route {} {}", req.method, req.path),
                );
            }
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
