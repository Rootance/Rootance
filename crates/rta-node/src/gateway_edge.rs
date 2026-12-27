//! Stateless Untrusted HTTP Edge Proxy for `rta-gateway` (`RFC-001` §4.2).
//!
//! Security & trust boundary:
//! - Holds **ZERO** private keys, **ZERO** signing shares, **ZERO** plaintext nonces, and **ZERO**
//!   mutable ledger state.
//! - Horizontally scalable behind any L4/L7 load balancer.
//! - Proxies Chain RPC queries and signed transaction submissions to an ordered pool of upstream
//!   `rta-validator` RPC nodes with automatic failover on connection/5xx errors.
//! - Serves RFC 8555 `/acme/directory` metadata referencing this stateless edge.

use crate::validator_rpc::{
    negotiate_or_406, negotiate_wire, negotiate_wire_parts, request_wire_or_415,
    write_http_response_with_cors, write_http_response_with_headers, write_wire, write_wire_error,
    write_wire_with_headers, SimpleHttpRequest, MAX_RPC_BODY_BYTES, MAX_TX_CBOR_BYTES,
};
use rta_core::{
    chain_kernel::SignedPasskeyTx,
    wire_codec::{AdmissionResponse, ApiError, TxBatchItemResult, TxBatchResponse, WireFormat},
};
use serde_json::json;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Maximum pooled idle HTTP/1.1 Keep-Alive sockets retained per upstream `rta-validator` endpoint.
pub const MAX_KEEPALIVE_CONNS_PER_UPSTREAM: usize = 4;

type UpstreamHttpReply = (
    u16,
    String,
    String,
    Option<String>,
    Option<String>,
    Vec<u8>,
);

enum KeepAliveAttemptErr {
    /// Socket broke before a response started (e.g., idle server timeout / peer close); safe to
    /// discard the pooled socket and retry once on a fresh TCP connection.
    Retryable(String),
    /// Protocol or mid-response error; do not replay non-idempotent requests blindly.
    Fatal(String),
}

impl KeepAliveAttemptErr {
    fn into_message(self) -> String {
        match self {
            Self::Retryable(m) | Self::Fatal(m) => m,
        }
    }
}

/// Bounded per-upstream HTTP/1.1 Keep-Alive connection pool eliminating per-request TCP handshakes
/// between `rta-gateway` and `rta-validator` (`RFC-004` §6.2).
#[derive(Clone)]
pub struct UpstreamKeepAlivePool {
    inner: Arc<UpstreamKeepAlivePoolInner>,
}

#[derive(Clone)]
struct ImmutableReply {
    content_type: String,
    cache_control: String,
    expires: Instant,
    body: Arc<[u8]>,
}

#[derive(Default)]
struct ImmutableTiles {
    bytes: usize,
    entries: BTreeMap<String, ImmutableReply>,
    order: std::collections::VecDeque<String>,
}

impl ImmutableTiles {
    fn insert(&mut self, path: &str, content_type: &str, cc: &str, body: Arc<[u8]>) {
        const LIMIT: usize = 32 * 1024 * 1024;
        if body.is_empty() || body.len() > LIMIT || path.len() > 256 {
            return;
        }
        // Cache only the explicit public immutable policy emitted for sealed tiles.
        let mut public = false;
        let mut immutable = false;
        let mut age = 0;
        for directive in cc.split(',').map(str::trim) {
            match directive {
                "public" => public = true,
                "immutable" => immutable = true,
                d if d.starts_with("max-age=") => age = d[8..].parse::<u64>().unwrap_or(0),
                _ => return,
            }
        }
        if !public || !immutable || age == 0 {
            return;
        }
        if let Some(prev) = self.entries.remove(path) {
            self.bytes -= prev.body.len();
            self.order.retain(|p| p != path);
        }
        while self.bytes + body.len() > LIMIT || self.entries.len() >= 4096 {
            let key = self.order.pop_front().unwrap();
            self.bytes -= self.entries.remove(&key).unwrap().body.len();
        }
        self.bytes += body.len();
        self.order.push_back(path.to_string());
        self.entries.insert(
            path.to_string(),
            ImmutableReply {
                content_type: content_type.to_string(),
                cache_control: cc.to_string(),
                expires: Instant::now() + Duration::from_secs(age.min(31_536_000)),
                body,
            },
        );
    }
}

struct UpstreamKeepAlivePoolInner {
    tiles: Mutex<ImmutableTiles>,
    beacon_windows: Mutex<BTreeMap<IpAddr, (Instant, u32)>>,
    idle: Mutex<BTreeMap<String, Vec<TcpStream>>>,
    reused_connections: AtomicU64,
    total_requests: AtomicU64,
}

impl Default for UpstreamKeepAlivePool {
    fn default() -> Self {
        Self::new()
    }
}

impl UpstreamKeepAlivePool {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(UpstreamKeepAlivePoolInner {
                tiles: Mutex::default(),
                beacon_windows: Mutex::default(),
                idle: Mutex::new(BTreeMap::new()),
                reused_connections: AtomicU64::new(0),
                total_requests: AtomicU64::new(0),
            }),
        }
    }

    fn admit_beacon_op(&self, peer: IpAddr) -> bool {
        const MAX_PEERS: usize = 4096;
        let Ok(mut windows) = self.inner.beacon_windows.lock() else {
            return false;
        };
        let peer = match peer.to_canonical() {
            IpAddr::V6(ip) => IpAddr::V6((u128::from(ip) & (u128::MAX << 64)).into()),
            ip => ip,
        };
        let now = Instant::now();
        let period = Duration::from_secs(1);
        if windows.len() >= MAX_PEERS && !windows.contains_key(&peer) {
            windows.retain(|_, (start, _)| now.duration_since(*start) < period);
            if windows.len() >= MAX_PEERS {
                return false;
            }
        }
        let window = windows.entry(peer).or_insert((now, 0));
        if now.duration_since(window.0) >= period {
            *window = (now, 0);
        }
        if window.1 >= 8 {
            return false;
        }
        window.1 += 1;
        true
    }

    pub fn reused_connections(&self) -> u64 {
        self.inner.reused_connections.load(Ordering::Relaxed)
    }

    pub fn total_requests(&self) -> u64 {
        self.inner.total_requests.load(Ordering::Relaxed)
    }

    pub fn idle_connection_count(&self) -> usize {
        self.inner
            .idle
            .lock()
            .unwrap()
            .values()
            .map(std::vec::Vec::len)
            .sum()
    }

    fn checkout(&self, host_port: &str) -> Option<TcpStream> {
        let mut guard = self.inner.idle.lock().unwrap();
        let sock = guard.get_mut(host_port).and_then(std::vec::Vec::pop)?;
        let _ = sock.set_nonblocking(false);
        Some(sock)
    }

    fn checkin(&self, host_port: &str, stream: TcpStream) {
        let mut guard = self.inner.idle.lock().unwrap();
        let bucket = guard.entry(host_port.to_string()).or_default();
        if bucket.len() < MAX_KEEPALIVE_CONNS_PER_UPSTREAM {
            bucket.push(stream);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn forward_http(
        &self,
        host_port: &str,
        method: &str,
        path: &str,
        content_type: &str,
        accept: &str,
        body: &[u8],
        timeout: Duration,
    ) -> Result<UpstreamHttpReply, String> {
        self.inner.total_requests.fetch_add(1, Ordering::Relaxed);
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or("invalid timeout")?;

        if let Some(mut pooled) = self.checkout(host_port) {
            match send_and_read_keepalive_http(
                &mut pooled,
                host_port,
                method,
                path,
                content_type,
                accept,
                body,
                deadline,
            ) {
                Ok((reply, can_recycle)) => {
                    self.inner
                        .reused_connections
                        .fetch_add(1, Ordering::Relaxed);
                    if can_recycle {
                        self.checkin(host_port, pooled);
                    }
                    return Ok(reply);
                }
                Err(KeepAliveAttemptErr::Retryable(_)) => {
                    // Stale idle socket closed by upstream; fall through to fresh connect.
                }
                Err(KeepAliveAttemptErr::Fatal(e)) => return Err(e),
            }
        }

        let addr = host_port
            .to_socket_addrs()
            .map_err(|e| format!("resolve {host_port}: {e}"))?
            .next()
            .ok_or_else(|| format!("no socket address for {host_port}"))?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!("connect {host_port}: timeout expired"));
        }
        let mut conn = TcpStream::connect_timeout(&addr, remaining)
            .map_err(|e| format!("connect {host_port}: {e}"))?;
        let _ = conn.set_nodelay(true);
        match send_and_read_keepalive_http(
            &mut conn,
            host_port,
            method,
            path,
            content_type,
            accept,
            body,
            deadline,
        ) {
            Ok((reply, can_recycle)) => {
                if can_recycle {
                    self.checkin(host_port, conn);
                }
                Ok(reply)
            }
            Err(e) => Err(e.into_message()),
        }
    }
}

fn upstream_response_body_limit(method: &str, path: &str) -> usize {
    if method == "GET"
        && (path.starts_with("/rpc/threshold/")
            || path.starts_with("/rpc/block/")
            || path.starts_with("/rpc/randomness/")
            || path.starts_with("/rpc/timelock/")
            || path.starts_with("/rpc/tsa/")
            || path.starts_with("/rpc/validators")
            || path.starts_with("/rpc/tlog/")
            || path.starts_with("/rpc/tx/")
            || path.starts_with("/rpc/app/")
            || path.starts_with("/rpc/state/proof/")
            || path.starts_with("/rpc/mtc/")
            || path.starts_with("/mtc/")
            || path.starts_with("/pki/vetkd/keys")
            || path.starts_with("/rpc/vetkd/keys")
            || path.ends_with("/proof"))
    {
        16 * 1024 * 1024
    } else {
        MAX_RPC_BODY_BYTES
    }
}

#[allow(clippy::too_many_arguments)]
fn send_and_read_keepalive_http(
    stream: &mut TcpStream,
    host_port: &str,
    method: &str,
    path: &str,
    content_type: &str,
    accept: &str,
    body: &[u8],
    deadline: Instant,
) -> Result<(UpstreamHttpReply, bool), KeepAliveAttemptErr> {
    if [host_port, method, path, content_type, accept]
        .into_iter()
        .any(|s| s.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f))
    {
        return Err(KeepAliveAttemptErr::Fatal(
            "refusing upstream HTTP request with control characters in headers".into(),
        ));
    }
    let mut conn = crate::deadline_io::Timed::until(stream, deadline);
    let ct_line = if !content_type.is_empty() {
        format!("Content-Type: {content_type}\r\n")
    } else if !body.is_empty() {
        "Content-Type: application/json\r\n".to_string()
    } else {
        String::new()
    };
    let accept_line = if accept.is_empty() {
        String::new()
    } else {
        format!("Accept: {accept}\r\n")
    };
    let req_head = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {host_port}\r\n\
         {ct_line}\
         {accept_line}\
         Content-Length: {}\r\n\
         Connection: keep-alive\r\n\r\n",
        body.len()
    );
    conn.write_all(req_head.as_bytes())
        .map_err(|e| KeepAliveAttemptErr::Retryable(format!("write header: {e}")))?;
    if !body.is_empty() {
        conn.write_all(body)
            .map_err(|e| KeepAliveAttemptErr::Retryable(format!("write body: {e}")))?;
    }
    conn.flush()
        .map_err(|e| KeepAliveAttemptErr::Retryable(format!("flush: {e}")))?;

    const MAX_RESP_HEADER_BYTES: usize = 64 * 1024;
    let body_limit = upstream_response_body_limit(method, path);
    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        match conn.read(&mut chunk) {
            Ok(0) => {
                if raw.is_empty() {
                    return Err(KeepAliveAttemptErr::Retryable(
                        "upstream closed idle keep-alive connection".into(),
                    ));
                }
                return Err(KeepAliveAttemptErr::Fatal(
                    "malformed upstream HTTP response (EOF before headers)".into(),
                ));
            }
            Ok(n) => {
                let search_from = raw.len().saturating_sub(3);
                raw.extend_from_slice(&chunk[..n]);
                if let Some(pos) = raw[search_from..].windows(4).position(|w| w == b"\r\n\r\n") {
                    break search_from + pos;
                }
                if raw.len() > MAX_RESP_HEADER_BYTES {
                    return Err(KeepAliveAttemptErr::Fatal(
                        "upstream HTTP response headers exceeded 64 KiB".into(),
                    ));
                }
            }
            Err(e) => {
                if raw.is_empty() {
                    return Err(KeepAliveAttemptErr::Retryable(format!(
                        "read upstream header: {e}"
                    )));
                }
                return Err(KeepAliveAttemptErr::Fatal(format!(
                    "read upstream response: {e}"
                )));
            }
        }
    };

    let head_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| KeepAliveAttemptErr::Fatal("non-UTF8 upstream headers".into()))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| KeepAliveAttemptErr::Fatal("missing upstream status line".into()))?;
    let mut status_parts = status_line.splitn(3, ' ');
    let _http_ver = status_parts
        .next()
        .ok_or_else(|| KeepAliveAttemptErr::Fatal("missing HTTP version".into()))?;
    let status_code = status_parts
        .next()
        .ok_or_else(|| KeepAliveAttemptErr::Fatal("missing status code".into()))?
        .parse::<u16>()
        .map_err(|_| KeepAliveAttemptErr::Fatal("invalid status code".into()))?;
    let reason = status_parts.next().unwrap_or("OK").to_string();

    let mut resp_ct = "application/json".to_string();
    let mut resp_cc: Option<String> = None;
    let mut resp_ra: Option<String> = None;
    let mut content_length: Option<usize> = None;
    let mut resp_conn_close = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
            if kt.eq_ignore_ascii_case("content-type") {
                resp_ct = vt.to_string();
            } else if kt.eq_ignore_ascii_case("cache-control") {
                resp_cc = Some(vt.to_string());
            } else if kt.eq_ignore_ascii_case("retry-after") {
                resp_ra = Some(vt.to_string());
            } else if kt.eq_ignore_ascii_case("content-length") {
                let parsed = vt.parse::<usize>().map_err(|_| {
                    KeepAliveAttemptErr::Fatal("invalid upstream Content-Length".into())
                })?;
                content_length = Some(parsed);
            } else if kt.eq_ignore_ascii_case("connection") {
                resp_conn_close = vt.to_ascii_lowercase().contains("close");
            }
        }
    }

    let body_start = header_end + 4;
    let (resp_body, can_recycle) = if let Some(cl) = content_length {
        if cl > body_limit {
            return Err(KeepAliveAttemptErr::Fatal(
                "upstream response Content-Length exceeded size bound".into(),
            ));
        }
        let target_total = body_start + cl;
        while raw.len() < target_total {
            let need = (target_total - raw.len()).min(chunk.len());
            match conn.read(&mut chunk[..need]) {
                Ok(0) => {
                    return Err(KeepAliveAttemptErr::Fatal(
                        "unexpected EOF while reading upstream response body".into(),
                    ))
                }
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
                Err(e) => {
                    return Err(KeepAliveAttemptErr::Fatal(format!(
                        "read upstream body: {e}"
                    )))
                }
            }
        }
        let exact_match = raw.len() == target_total;
        (
            raw[body_start..target_total].to_vec(),
            !resp_conn_close && exact_match,
        )
    } else {
        loop {
            match conn.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if (raw.len() - body_start).saturating_add(n) > body_limit {
                        return Err(KeepAliveAttemptErr::Fatal(
                            "upstream response exceeded size bound".into(),
                        ));
                    }
                    raw.extend_from_slice(&chunk[..n]);
                }
                Err(e) => {
                    return Err(KeepAliveAttemptErr::Fatal(format!(
                        "read upstream body: {e}"
                    )))
                }
            }
        }
        (raw[body_start..].to_vec(), false)
    };

    Ok((
        (status_code, reason, resp_ct, resp_cc, resp_ra, resp_body),
        can_recycle,
    ))
}

/// Configuration for a stateless `rta-gateway` edge node.
#[derive(Clone, Debug)]
pub struct GatewayEdgeConfig {
    pub bind_addr: SocketAddr,
    pub public_base_url: String,
    /// Upstream `rta-validator` RPC `host:port` endpoints (or `http://host:port`).
    pub upstream_validators: Vec<String>,
    /// Optional upstream ACME / PKI service (`host:port` or `http://host:port`, e.g., `rta-core --serve`).
    /// When set, all `/acme/*` and `/pki/*` routes are proxied cleanly to this upstream; when `None`,
    /// `/acme/directory` returns HTTP 501 instead of advertising dead 404 issuance URLs (`M09`).
    pub acme_upstream: Option<String>,
    pub upstream_timeout: Duration,
}

/// Running handle for a background stateless `rta-gateway` server.
pub struct GatewayEdgeHandle {
    pub local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl GatewayEdgeHandle {
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.local_addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for GatewayEdgeHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.local_addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn normalize_host_port(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .strip_prefix("http://")
        .or_else(|| raw.trim().strip_prefix("https://"))
        .unwrap_or(raw.trim());
    trimmed.trim_end_matches('/').to_string()
}

/// Sends a single HTTP/1.1 request to one upstream `rta-validator` host:port and parses `(status,
/// reason, content_type, body)`.
pub fn forward_http_once(
    host_port: &str,
    method: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, String, String, Vec<u8>), String> {
    let (code, reason, ct, _cc, resp_body) =
        forward_http_once_with_cache(host_port, method, path, content_type, body, timeout)?;
    Ok((code, reason, ct, resp_body))
}

/// Same as [`forward_http_once`], also returning any upstream `Cache-Control` header (`S09`).
pub fn forward_http_once_with_cache(
    host_port: &str,
    method: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, String, String, Option<String>, Vec<u8>), String> {
    let (code, reason, ct, cc, _ra, resp_body) =
        forward_http_once_with_headers(host_port, method, path, content_type, body, timeout)?;
    Ok((code, reason, ct, cc, resp_body))
}

fn forward_http_once_with_headers(
    host_port: &str,
    method: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, String, String, Option<String>, Option<String>, Vec<u8>), String> {
    forward_http_once_with_headers_and_accept(
        host_port,
        method,
        path,
        content_type,
        "",
        body,
        timeout,
    )
}

fn forward_http_once_with_headers_and_accept(
    host_port: &str,
    method: &str,
    path: &str,
    content_type: &str,
    accept: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, String, String, Option<String>, Option<String>, Vec<u8>), String> {
    let deadline = std::time::Instant::now()
        .checked_add(timeout)
        .ok_or("invalid timeout")?;
    let addr = host_port
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host_port}: {e}"))?
        .next()
        .ok_or_else(|| format!("no socket address for {host_port}"))?;
    let mut conn = TcpStream::connect_timeout(
        &addr,
        deadline.saturating_duration_since(std::time::Instant::now()),
    )
    .map_err(|e| format!("connect {host_port}: {e}"))?;
    let mut conn = crate::deadline_io::Timed::until(&mut conn, deadline);

    let ct_line = if !content_type.is_empty() {
        format!("Content-Type: {content_type}\r\n")
    } else if !body.is_empty() {
        "Content-Type: application/json\r\n".to_string()
    } else {
        String::new()
    };
    let accept_line = if accept.is_empty() {
        String::new()
    } else {
        format!("Accept: {accept}\r\n")
    };
    let req_head = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {host_port}\r\n\
         {ct_line}\
         {accept_line}\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    conn.write_all(req_head.as_bytes())
        .map_err(|e| format!("write header: {e}"))?;
    if !body.is_empty() {
        conn.write_all(body)
            .map_err(|e| format!("write body: {e}"))?;
    }
    conn.flush().map_err(|e| format!("flush: {e}"))?;

    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    // Proof bundles include a hex-encoded full proposal, finalization and
    // both raw and typed encodings of the Current inclusion proof.
    let limit = if method == "GET"
        && (path.starts_with("/rpc/threshold/")
            || path.starts_with("/rpc/block/")
            || path.starts_with("/rpc/randomness/")
            || path.starts_with("/rpc/timelock/")
            || path.starts_with("/rpc/tsa/")
            || path.starts_with("/rpc/validators")
            || path.starts_with("/rpc/tlog/")
            || path.starts_with("/rpc/tx/")
            || path.starts_with("/rpc/app/")
            || path.starts_with("/rpc/state/proof/")
            || path.starts_with("/chain/state/proof/")
            || path.starts_with("/rpc/mtc/")
            || path.starts_with("/mtc/")
            || path.starts_with("/pki/vetkd/keys")
            || path.starts_with("/rpc/vetkd/keys")
            || path.ends_with("/proof"))
    {
        16 * 1024 * 1024
    } else {
        MAX_RPC_BODY_BYTES
    } + 16 * 1024;
    loop {
        match conn.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len().saturating_add(n) > limit {
                    return Err("upstream response exceeded size bound".into());
                }
                raw.extend_from_slice(&chunk[..n]);
            }
            Err(e) => return Err(format!("read upstream response: {e}")),
        }
    }

    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed upstream HTTP response")?;
    let head_str =
        std::str::from_utf8(&raw[..header_end]).map_err(|_| "non-UTF8 upstream headers")?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or("missing upstream status line")?;
    let mut status_parts = status_line.splitn(3, ' ');
    let _http_ver = status_parts.next().ok_or("missing HTTP version")?;
    let status_code = status_parts
        .next()
        .ok_or("missing status code")?
        .parse::<u16>()
        .map_err(|_| "invalid status code")?;
    let reason = status_parts.next().unwrap_or("OK").to_string();

    let mut resp_ct = "application/json".to_string();
    let mut resp_cc: Option<String> = None;
    let mut resp_ra: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-type") {
                resp_ct = v.trim().to_string();
            } else if k.trim().eq_ignore_ascii_case("cache-control") {
                resp_cc = Some(v.trim().to_string());
            } else if k.trim().eq_ignore_ascii_case("retry-after") {
                resp_ra = Some(v.trim().to_string());
            }
        }
    }
    let resp_body = raw[header_end + 4..].to_vec();
    Ok((status_code, reason, resp_ct, resp_cc, resp_ra, resp_body))
}

#[allow(clippy::too_many_arguments)]
fn forward_with_failover_accept(
    upstreams: &[String],
    rr_cursor: &AtomicUsize,
    pool: &UpstreamKeepAlivePool,
    method: &str,
    path: &str,
    content_type: &str,
    accept: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<UpstreamHttpReply, String> {
    if upstreams.is_empty() {
        return Err("no upstream rta-validator RPC endpoints configured".into());
    }
    let start = rr_cursor.fetch_add(1, Ordering::Relaxed) % upstreams.len();
    let mut last_err = String::new();
    let mut missing = None;
    let deadline = std::time::Instant::now()
        .checked_add(timeout)
        .ok_or("invalid timeout")?;
    for offset in 0..upstreams.len() {
        let idx = (start + offset) % upstreams.len();
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            break;
        }
        match pool.forward_http(
            &upstreams[idx],
            method,
            path,
            content_type,
            accept,
            body,
            left,
        ) {
            Ok(response)
                if (response.0 == 404 || response.0 == 425)
                    && method == "GET"
                    && (path.strip_prefix("/rpc/threshold/").is_some_and(|s| {
                        s.split('?')
                            .next()
                            .is_some_and(|id| id.parse::<u64>().is_ok())
                    }) || path.starts_with("/rpc/threshold/finality/")
                        || path.starts_with("/rpc/block/")
                        || path.starts_with("/rpc/randomness/")
                        || path.starts_with("/rpc/timelock/")
                        || path.starts_with("/rpc/tlog/")
                        || path.starts_with("/rpc/tx/")
                        || path.starts_with("/rpc/tsa/")) =>
            {
                // Fall through across validators when an older/lagging replica reports 404 or
                // 425 Too Early (`B23`), returning it only if no fresher validator answers 200.
                missing = Some(response)
            }
            Ok((status, reason, ct, cc, ra, resp_body)) if status < 500 => {
                return Ok((status, reason, ct, cc, ra, resp_body));
            }
            Ok((status, reason, _, _, _, _)) => {
                last_err = format!("upstream {} returned {status} {reason}", upstreams[idx]);
            }
            Err(e) => {
                last_err = e;
            }
        }
    }
    missing.ok_or_else(|| format!("all upstream validators failed: {last_err}"))
}

fn decode_single_tx_for_routing(
    req_fmt: WireFormat,
    body: &[u8],
) -> Result<(SignedPasskeyTx, Vec<u8>), (u16, &'static str, String)> {
    if req_fmt == WireFormat::Cbor && body.len() > MAX_TX_CBOR_BYTES {
        return Err((
            413,
            "Payload Too Large",
            "transaction exceeds 1 MiB".to_string(),
        ));
    }
    let tx: SignedPasskeyTx = req_fmt.decode(body).map_err(|e| {
        (
            400,
            "Bad Request",
            format!("invalid SignedPasskeyTx {}: {e}", req_fmt.as_str()),
        )
    })?;
    let raw = match req_fmt {
        WireFormat::Cbor => body.to_vec(),
        WireFormat::Json => cbor2::to_canonical_vec(&tx).map_err(|e| {
            (
                400,
                "Bad Request",
                format!("invalid SignedPasskeyTx CBOR encoding: {e}"),
            )
        })?,
    };
    if raw.len() > MAX_TX_CBOR_BYTES {
        return Err((
            413,
            "Payload Too Large",
            "transaction exceeds 1 MiB".to_string(),
        ));
    }
    Ok((tx, raw))
}

/// Maximum short grace period waited for the sibling (`backup` or `primary`) leg after the first
/// leg already returned an unambiguous `2xx` acceptance, so healthy local/LAN dual delivery stays
/// synchronized while a stalled partner detaches in `<= 100 ms` instead of blocking for `timeout`.
const DUAL_DELIVERY_PEER_GRACE: Duration = Duration::from_millis(100);
/// Maximum number of upstream validators fanned out to concurrently for threshold commands
/// (`/chain/threshold`, `/chain/threshold/order`). Because `threshold_pool` and `order_pool` are
/// validator-local (not P2P-gossiped), delivering only to one round-robin validator stalls
/// inclusion until that single node wins a leader slot — risking `ATTEMPT_TTL` expiry under load.
const MAX_THRESHOLD_FANOUT: usize = 4;
/// Maximum number of upstream validators fanned out to concurrently for ephemeral beacon /
/// multi-master `SystemOp`s (`/chain/beacon/op`), which are rare (~2/min) and need fast round-
/// boundary inclusion across multi-validator clusters.
const MAX_BEACON_FANOUT: usize = 8;
/// Upper bound on concurrent upstream deliveries across the gateway process.
const MAX_DELIVERY_WORKERS: usize = 256;

type DeliveryJob = Box<dyn FnOnce() + Send + 'static>;

#[derive(Default)]
struct DeliveryLoad {
    workers: usize,
    /// Accepted jobs that have not finished yet (`<= workers`).
    active: usize,
}

/// Persistent delivery threads (`512 KiB` stacks), added on demand up to `max_workers`.
///
/// A job is accepted only when a thread is free for it and is never queued behind others: the leg
/// to a stalled validator holds its thread until the deadline, long after the request was answered.
struct DeliveryPool {
    jobs: std::sync::mpsc::Sender<DeliveryJob>,
    queue: Arc<Mutex<std::sync::mpsc::Receiver<DeliveryJob>>>,
    load: Arc<Mutex<DeliveryLoad>>,
    max_workers: usize,
}

impl DeliveryPool {
    fn new(max_workers: usize) -> Self {
        let (jobs, queue) = std::sync::mpsc::channel();
        Self {
            jobs,
            queue: Arc::new(Mutex::new(queue)),
            load: Arc::default(),
            max_workers,
        }
    }

    fn global() -> &'static Self {
        static POOL: std::sync::OnceLock<DeliveryPool> = std::sync::OnceLock::new();
        POOL.get_or_init(|| Self::new(MAX_DELIVERY_WORKERS))
    }

    /// Runs `job` on a delivery thread, or hands it back while all `max_workers` are busy.
    fn try_spawn(&self, job: DeliveryJob) -> Result<(), DeliveryJob> {
        let mut load = self.load.lock().unwrap();
        if load.active == load.workers {
            if load.workers == self.max_workers || !self.add_worker(load.workers) {
                return Err(job);
            }
            load.workers += 1;
        }
        load.active += 1;
        self.jobs.send(job).expect("the pool owns the receiver");
        Ok(())
    }

    fn add_worker(&self, id: usize) -> bool {
        let (queue, load) = (Arc::clone(&self.queue), Arc::clone(&self.load));
        thread::Builder::new()
            .name(format!("rta-gw-deliver-{id}"))
            .stack_size(512 * 1024)
            .spawn(move || loop {
                let job = queue.lock().unwrap().recv();
                let Ok(job) = job else {
                    break;
                };
                // A panicking job must not take its thread and its `active` slot with it.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
                load.lock().unwrap().active -= 1;
            })
            .is_ok()
    }
}

/// Runs `deliver(upstream, deadline)` for every upstream on `pool` and returns the replies as they
/// arrive. Upstreams without a free thread are served here one by one, each within an equal share
/// of the remaining time, so a stalled validator still leaves the next one its turn.
fn fan_out<E: Send + 'static>(
    pool: &DeliveryPool,
    upstreams: &[&str],
    deadline: Instant,
    deliver: impl Fn(&str, Instant) -> Result<UpstreamHttpReply, E> + Clone + Send + 'static,
) -> std::sync::mpsc::Receiver<Result<UpstreamHttpReply, E>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let mut inline = Vec::new();
    for &upstream in upstreams {
        let (tx, deliver, target) = (tx.clone(), deliver.clone(), upstream.to_string());
        let job = Box::new(move || {
            let _ = tx.send(deliver(&target, deadline));
        });
        if pool.try_spawn(job).is_err() {
            inline.push(upstream);
        }
    }
    for (done, upstream) in inline.iter().enumerate() {
        let now = Instant::now();
        let share = deadline.saturating_duration_since(now) / (inline.len() - done) as u32;
        let _ = tx.send(deliver(upstream, now + share));
    }
    rx
}

fn decode_upstream_batch_response(reply: &UpstreamHttpReply) -> Option<TxBatchResponse> {
    let fmt = WireFormat::from_content_type(&reply.2).unwrap_or(WireFormat::Json);
    if let Ok(parsed) = fmt.decode::<TxBatchResponse>(&reply.5) {
        return Some(parsed);
    }
    if fmt == WireFormat::Json {
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&reply.5) {
            let results_arr = v.get("results")?.as_array()?;
            let results: Vec<TxBatchItemResult> = results_arr
                .iter()
                .enumerate()
                .map(|(i, r)| TxBatchItemResult {
                    index: r.get("index").and_then(|x| x.as_u64()).unwrap_or(i as u64) as usize,
                    accepted: r.get("accepted").and_then(|x| x.as_bool()).unwrap_or(false),
                    deduplicated: r.get("deduplicated").and_then(|x| x.as_bool()),
                    tx_id: None,
                    sender: None,
                    nonce: None,
                    error: r.get("error").and_then(|x| x.as_str()).map(str::to_owned),
                })
                .collect();
            let accepted = results.iter().filter(|r| r.accepted).count();
            let rejected = results.len() - accepted;
            return Some(TxBatchResponse {
                accepted,
                rejected,
                mempool_len: None,
                results,
            });
        }
    }
    None
}

fn is_full_success_tx_reply(path: &str, reply: &UpstreamHttpReply) -> bool {
    if reply.0 >= 400 {
        return false;
    }
    if path == "/rpc/tx/batch" {
        return decode_upstream_batch_response(reply).is_some_and(|r| r.rejected == 0);
    }
    true
}

/// Whether a validator turned down a transaction batch because its mempool is full. Validators
/// share their pending transactions, so the others are most likely full too, and each of them
/// would check every signature in the batch before saying so.
fn is_mempool_full_batch_reply(path: &str, reply: &UpstreamHttpReply) -> bool {
    path == "/rpc/tx/batch"
        && reply.0 == 503
        && decode_upstream_batch_response(reply).is_some_and(|r| {
            r.results
                .iter()
                .any(|item| item.error.as_deref() == Some("MEMPOOL_FULL"))
        })
}

fn merge_tx_replies(
    path: &str,
    first: UpstreamHttpReply,
    second: UpstreamHttpReply,
) -> UpstreamHttpReply {
    if path == "/rpc/tx/batch" && first.0 < 400 && second.0 < 400 {
        if let (Some(v1), Some(v2)) = (
            decode_upstream_batch_response(&first),
            decode_upstream_batch_response(&second),
        ) {
            if v1.results.len() == v2.results.len() {
                let mut merged = Vec::with_capacity(v1.results.len());
                let mut accepted_count = 0usize;
                let mut rejected_count = 0usize;
                for (a, b) in v1.results.into_iter().zip(v2.results.into_iter()) {
                    let pick = if a.accepted || !b.accepted { a } else { b };
                    if pick.accepted {
                        accepted_count += 1;
                    } else {
                        rejected_count += 1;
                    }
                    merged.push(pick);
                }
                let out_fmt = WireFormat::from_content_type(&first.2).unwrap_or(WireFormat::Json);
                let resp = TxBatchResponse {
                    accepted: accepted_count,
                    rejected: rejected_count,
                    mempool_len: v1.mempool_len.or(v2.mempool_len),
                    results: merged,
                };
                if let Ok(body) = out_fmt.encode(&resp) {
                    let (code, reason) = if accepted_count > 0 {
                        (202, "Accepted".to_string())
                    } else {
                        (first.0, first.1)
                    };
                    return (
                        code,
                        reason,
                        out_fmt.content_type().to_string(),
                        first.3,
                        first.4,
                        body,
                    );
                }
            }
        }
    }
    if first.0 < 400 {
        first
    } else if second.0 < 400 || first.0 >= 500 {
        second
    } else {
        first
    }
}

enum UpstreamTxError {
    Http5xx(UpstreamHttpReply),
    Transport(String),
}

impl UpstreamTxError {
    fn into_parts(self) -> (Option<UpstreamHttpReply>, String) {
        match self {
            Self::Http5xx(reply) => {
                let msg = format!("upstream returned {} {}", reply.0, reply.1);
                (Some(reply), msg)
            }
            Self::Transport(msg) => (None, msg),
        }
    }
}

fn deliver_single_upstream(
    upstream: &str,
    pool: &UpstreamKeepAlivePool,
    path: &str,
    content_type: &str,
    accept: &str,
    body: &[u8],
    attempt_deadline: Instant,
) -> Result<UpstreamHttpReply, UpstreamTxError> {
    let left = attempt_deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(UpstreamTxError::Transport(
            "upstream delivery timed out".to_string(),
        ));
    }
    let reply = pool
        .forward_http(upstream, "POST", path, content_type, accept, body, left)
        .map_err(UpstreamTxError::Transport)?;
    if reply.0 >= 500 && !is_mempool_full_batch_reply(path, &reply) {
        return Err(UpstreamTxError::Http5xx(reply));
    }
    Ok(reply)
}

fn deliver_to_primary_and_backup(
    upstreams: &[String],
    pool: &UpstreamKeepAlivePool,
    primary: usize,
    backup: usize,
    path: &str,
    cbor_body: &[u8],
    deadline: Instant,
) -> Result<UpstreamHttpReply, String> {
    deliver_to_primary_and_backup_with_accept(
        upstreams,
        pool,
        primary,
        backup,
        path,
        "application/cbor",
        cbor_body,
        deadline,
    )
}

#[allow(clippy::too_many_arguments)]
fn deliver_to_primary_and_backup_with_accept(
    upstreams: &[String],
    pool: &UpstreamKeepAlivePool,
    primary: usize,
    backup: usize,
    path: &str,
    accept: &str,
    cbor_body: &[u8],
    deadline: Instant,
) -> Result<UpstreamHttpReply, String> {
    let total_left = deadline.saturating_duration_since(Instant::now());
    if total_left.is_zero() {
        return Err("upstream delivery timed out".to_string());
    }
    // Reserve 1/3 of the deadline for failover to a 3rd+ upstream when both primary & backup fail.
    let pair_budget = if upstreams.len() > 2 {
        ((total_left * 2) / 3)
            .max(Duration::from_millis(200))
            .min(total_left)
    } else {
        total_left
    };
    let pair_deadline = Instant::now()
        .checked_add(pair_budget)
        .unwrap_or(deadline)
        .min(deadline);

    let deliver = {
        let (pool, path, accept, body) = (
            pool.clone(),
            path.to_string(),
            accept.to_string(),
            Arc::<[u8]>::from(cbor_body),
        );
        move |upstream: &str, deadline: Instant| {
            deliver_single_upstream(
                upstream,
                &pool,
                &path,
                "application/cbor",
                &accept,
                &body,
                deadline,
            )
        }
    };
    let mut last_http_5xx: Option<UpstreamHttpReply> = None;
    let pair = if primary == backup {
        deliver(&upstreams[primary], pair_deadline).map_err(|e| {
            let (http_5xx, msg) = e.into_parts();
            if let Some(r) = http_5xx {
                last_http_5xx = Some(r);
            }
            msg
        })
    } else {
        let rx = fan_out(
            DeliveryPool::global(),
            &[&upstreams[primary], &upstreams[backup]],
            pair_deadline,
            deliver.clone(),
        );
        let wait_first = pair_deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(wait_first) {
            Ok(Ok(first)) => {
                if is_full_success_tx_reply(path, &first) {
                    let grace = DUAL_DELIVERY_PEER_GRACE
                        .min(pair_deadline.saturating_duration_since(Instant::now()));
                    if let Ok(Ok(second)) = rx.recv_timeout(grace) {
                        Ok(merge_tx_replies(path, first, second))
                    } else {
                        Ok(first)
                    }
                } else {
                    // First leg returned 4xx or partial rejection (e.g. 1-block lag); wait for sibling!
                    let rem = pair_deadline.saturating_duration_since(Instant::now());
                    match rx.recv_timeout(rem) {
                        Ok(Ok(second)) => Ok(merge_tx_replies(path, first, second)),
                        _ => Ok(first),
                    }
                }
            }
            Ok(Err(e1)) => {
                let (r1, m1) = e1.into_parts();
                if let Some(r) = r1 {
                    last_http_5xx = Some(r);
                }
                let rem = pair_deadline.saturating_duration_since(Instant::now());
                match rx.recv_timeout(rem) {
                    Ok(Ok(second)) => Ok(second),
                    Ok(Err(e2)) => {
                        let (r2, m2) = e2.into_parts();
                        if let Some(r) = r2 {
                            last_http_5xx = Some(r);
                        }
                        Err(format!("{m1}; {m2}"))
                    }
                    Err(_) => Err(m1),
                }
            }
            Err(_) => Err("upstream delivery timed out".to_string()),
        }
    };

    let mut last_err = match pair {
        Ok(reply) => return Ok(reply),
        Err(e) => e,
    };
    for idx in 0..upstreams.len() {
        if idx != primary && idx != backup && Instant::now() < deadline {
            match deliver(&upstreams[idx], deadline) {
                Ok(reply) => return Ok(reply),
                Err(e) => {
                    let (http_5xx, msg) = e.into_parts();
                    if let Some(r) = http_5xx {
                        last_http_5xx = Some(r);
                    }
                    last_err = msg;
                }
            }
        }
    }
    if let Some(reply_5xx) = last_http_5xx {
        return Ok(reply_5xx);
    }
    Err(format!("all upstream validators failed: {last_err}"))
}

/// How long a mapping that covers every configured upstream is reused before it is re-read.
const PARTICIPANT_ROUTE_REFRESH: Duration = Duration::from_secs(300);
/// Retry interval while some upstreams are still unresolved (down, or not validators).
const PARTICIPANT_ROUTE_RETRY: Duration = Duration::from_secs(30);
/// Per-request timeout for the `/rpc/validators` and `/rpc/status` probes.
const PARTICIPANT_ROUTE_PROBE_TIMEOUT: Duration = Duration::from_secs(1);

/// Maps Simplex participant indices to configured upstreams (`RFC-004` §6.1).
///
/// A validator treats a transaction as its own primary work only when its index in the sorted
/// participant set equals `primary_backup_validators_for_sender`, so the gateway must route by
/// that index rather than by the order of `--validators`.
#[derive(Clone, Default)]
struct ParticipantRoutes {
    state: Arc<Mutex<ParticipantRouteState>>,
}

#[derive(Default)]
struct ParticipantRouteState {
    /// Lowercase hex validator public keys in participant order.
    participants: Vec<String>,
    /// `slots[participant_idx]` is the upstream serving that validator, if configured.
    slots: Vec<Option<usize>>,
    next_refresh: Option<Instant>,
    refreshing: bool,
}

struct RefreshingResetGuard<'a>(&'a Mutex<ParticipantRouteState>);

impl Drop for RefreshingResetGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut st) = self.0.lock() {
            st.refreshing = false;
        }
    }
}

impl ParticipantRoutes {
    /// Returns the `(primary, backup)` upstream indices for `sender`.
    fn route(
        &self,
        sender: &rta_core::account_id::AccountId,
        upstreams: &[String],
        pool: &UpstreamKeepAlivePool,
        timeout: Duration,
    ) -> (usize, usize) {
        self.refresh_if_due(upstreams, pool, timeout);
        let slots = self.state.lock().unwrap().slots.clone();
        route_by_participant_slots(&slots, sender, upstreams.len())
    }

    fn refresh_if_due(&self, upstreams: &[String], pool: &UpstreamKeepAlivePool, timeout: Duration) {
        let is_initial = {
            let mut st = self.state.lock().unwrap();
            if st.refreshing || st.next_refresh.is_some_and(|at| Instant::now() < at) {
                return;
            }
            st.refreshing = true;
            st.next_refresh.is_none()
        };
        let probe_timeout = timeout.min(PARTICIPANT_ROUTE_PROBE_TIMEOUT);
        if is_initial {
            self.execute_refresh(upstreams, pool, probe_timeout);
        } else {
            let this = self.clone();
            let ups = upstreams.to_vec();
            let pool_c = pool.clone();
            thread::spawn(move || {
                this.execute_refresh(&ups, &pool_c, probe_timeout);
            });
        }
    }

    fn execute_refresh(
        &self,
        upstreams: &[String],
        pool: &UpstreamKeepAlivePool,
        probe_timeout: Duration,
    ) {
        let _reset = RefreshingResetGuard(&self.state);
        let resolved = resolve_participant_routes(upstreams, pool, probe_timeout);
        let mut st = self.state.lock().unwrap();
        let mut complete = false;
        if let Some((participants, mut slots)) = resolved {
            if participants == st.participants {
                // Keep upstreams that did not answer this time.
                for (slot, old) in slots.iter_mut().zip(&st.slots) {
                    if slot.is_none() {
                        *slot = *old;
                    }
                }
            }
            complete = (0..upstreams.len()).all(|up| slots.contains(&Some(up)));
            st.participants = participants;
            st.slots = slots;
        }
        let wait = if complete {
            PARTICIPANT_ROUTE_REFRESH
        } else {
            PARTICIPANT_ROUTE_RETRY
        };
        st.next_refresh = Some(Instant::now() + wait);
    }
}

/// Reads the participant order from any upstream and each upstream's own validator key concurrently.
fn resolve_participant_routes(
    upstreams: &[String],
    pool: &UpstreamKeepAlivePool,
    timeout: Duration,
) -> Option<(Vec<String>, Vec<Option<usize>>)> {
    let get_json = |upstream: &str, path: &str, budget: Duration| -> Option<serde_json::Value> {
        if budget.is_zero() {
            return None;
        }
        let reply = pool
            .forward_http(upstream, "GET", path, "", "application/json", &[], budget)
            .ok()?;
        if reply.0 != 200 {
            return None;
        }
        serde_json::from_slice(&reply.5).ok()
    };
    let overall_deadline = Instant::now() + timeout.saturating_mul(2);
    let participants = upstreams.iter().find_map(|upstream| {
        let rem = overall_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return None;
        }
        let v = get_json(upstream, "/rpc/validators", timeout.min(rem))?;
        v.get("validator_public_keys")
            .or_else(|| v.get("validator_public_keys_hex"))?
            .as_array()?
            .iter()
            .map(|pk| pk.as_str().map(str::to_ascii_lowercase))
            .collect::<Option<Vec<String>>>()
            .filter(|pks| !pks.is_empty())
    })?;
    let mut slots = vec![None; participants.len()];
    let pks: Vec<Option<String>> = thread::scope(|scope| {
        let handles: Vec<_> = upstreams
            .iter()
            .map(|upstream| {
                scope.spawn(move || {
                    let rem = overall_deadline.saturating_duration_since(Instant::now());
                    get_json(upstream, "/rpc/status", timeout.min(rem)).and_then(|status| {
                        status
                            .get("validator_pk")
                            .or_else(|| status.get("validator_pk_hex"))?
                            .as_str()
                            .map(str::to_ascii_lowercase)
                    })
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().ok().flatten())
            .collect()
    });
    for (up_idx, maybe_pk) in pks.into_iter().enumerate() {
        let Some(pk) = maybe_pk else {
            continue;
        };
        if let Some(pos) = participants.iter().position(|p| *p == pk) {
            slots[pos].get_or_insert(up_idx);
        }
    }
    Some((participants, slots))
}

/// Picks the upstreams serving `sender`'s primary and backup validators. Without a resolved
/// mapping (or when those validators are not configured), falls back to hashing over upstreams.
fn route_by_participant_slots(
    slots: &[Option<usize>],
    sender: &rta_core::account_id::AccountId,
    upstream_count: usize,
) -> (usize, usize) {
    let fallback =
        crate::consensus_node::primary_backup_validators_for_sender(sender, upstream_count);
    if slots.is_empty() {
        return fallback;
    }
    let (primary, backup) =
        crate::consensus_node::primary_backup_validators_for_sender(sender, slots.len());
    let first = slots[primary].or(slots[backup]).unwrap_or(fallback.0);
    let second = [slots[backup], Some(fallback.0), Some(fallback.1)]
        .into_iter()
        .flatten()
        .find(|&up| up != first)
        .unwrap_or(first);
    (first, second)
}

fn proxy_tx_primary_backup(
    stream: &mut TcpStream,
    upstreams: &[String],
    _rr_cursor: &AtomicUsize,
    pool: &UpstreamKeepAlivePool,
    routes: &ParticipantRoutes,
    req: &SimpleHttpRequest,
    timeout: Duration,
) {
    let Some(resp_fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let Some(req_fmt) = request_wire_or_415(stream, req, resp_fmt) else {
        return;
    };
    let keyed = req.path == "/pki/vetkd/derive";
    let (tx, raw_cbor) = match decode_single_tx_for_routing(req_fmt, &req.body) {
        Ok(pair) => pair,
        Err((code, reason, msg)) => {
            if keyed && code == 400 {
                write_wire_error(
                    stream,
                    resp_fmt,
                    400,
                    "Bad Request",
                    "expected signed DeriveVetKdByKey transaction",
                );
            } else {
                write_wire_error(stream, resp_fmt, code, reason, msg);
            }
            return;
        }
    };
    if keyed
        && !matches!(
            tx.payload,
            rta_core::chain_kernel::SystemPrimitivePayload::DeriveVetKdByKey { .. }
        )
    {
        write_wire_error(
            stream,
            resp_fmt,
            400,
            "Bad Request",
            "expected signed DeriveVetKdByKey transaction",
        );
        return;
    }
    let (primary, backup) = routes.route(&tx.sender, upstreams, pool, timeout);
    let Some(deadline) = Instant::now().checked_add(timeout) else {
        write_wire_error(stream, resp_fmt, 502, "Bad Gateway", "invalid timeout");
        return;
    };
    match deliver_to_primary_and_backup(
        upstreams,
        pool,
        primary,
        backup,
        "/rpc/tx",
        &raw_cbor,
        deadline,
    ) {
        Ok(reply) => {
            write_upstream_admission_reply(stream, resp_fmt, reply);
        }
        Err(e) => {
            write_wire_error(stream, resp_fmt, 502, "Bad Gateway", e);
        }
    }
}

fn write_upstream_admission_reply(
    stream: &mut TcpStream,
    resp_fmt: WireFormat,
    (status, reason, ct, cc, ra, resp_body): UpstreamHttpReply,
) {
    if resp_fmt == WireFormat::Json && ct.starts_with("application/cbor") {
        if let Ok(adm) = WireFormat::Cbor.decode::<AdmissionResponse>(&resp_body) {
            write_wire_with_headers(
                stream,
                WireFormat::Json,
                status,
                &reason,
                cc.as_deref(),
                ra.as_deref(),
                &adm,
            );
            return;
        }
        if let Ok(err) = WireFormat::Cbor.decode::<ApiError>(&resp_body) {
            write_wire_with_headers(
                stream,
                WireFormat::Json,
                status,
                &reason,
                cc.as_deref(),
                ra.as_deref(),
                &err,
            );
            return;
        }
    }
    write_http_response_with_headers(
        stream,
        status,
        &reason,
        &ct,
        cc.as_deref(),
        ra.as_deref(),
        &resp_body,
    );
}

fn handle_gateway_tx_batch(
    stream: &mut TcpStream,
    upstreams: &[String],
    pool: &UpstreamKeepAlivePool,
    routes: &ParticipantRoutes,
    req: &SimpleHttpRequest,
    timeout: Duration,
) {
    let Some(resp_fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let Some(txs) = crate::validator_rpc::decode_tx_batch(stream, req, resp_fmt) else {
        return;
    };

    let total_txs = txs.len();
    let mut grouped: BTreeMap<(usize, usize), Vec<(usize, SignedPasskeyTx)>> = BTreeMap::new();
    for (orig_idx, tx) in txs.into_iter().enumerate() {
        let pair = routes.route(&tx.sender, upstreams, pool, timeout);
        grouped.entry(pair).or_default().push((orig_idx, tx));
    }

    let Some(deadline) = Instant::now().checked_add(timeout) else {
        write_wire_error(stream, resp_fmt, 502, "Bad Gateway", "invalid timeout");
        return;
    };

    let mut ordered_results: Vec<Option<TxBatchItemResult>> = vec![None; total_txs];
    let mut accepted_count = 0usize;
    let mut rejected_count = 0usize;

    let mut prepared_groups = Vec::with_capacity(grouped.len());
    for ((primary, backup), entries) in grouped {
        let indices: Vec<usize> = entries.iter().map(|(i, _)| *i).collect();
        let sub_txs: Vec<SignedPasskeyTx> = entries.into_iter().map(|(_, t)| t).collect();
        let Ok(sub_cbor) = cbor2::to_canonical_vec(&sub_txs) else {
            write_wire_error(
                stream,
                resp_fmt,
                500,
                "Internal Server Error",
                "encode sub-batch CBOR failed",
            );
            return;
        };
        prepared_groups.push((primary, backup, indices, sub_txs, sub_cbor));
    }

    // Fan out all `(primary, backup)` sub-batches concurrently so a 64-sender batch completes in
    // ~1 upstream RTT. These jobs block on the network: they belong on delivery threads, not on
    // the CPU-sized Rayon pool. This thread takes the last group and any that find no free thread.
    let upstreams = Arc::<[String]>::from(upstreams);
    let (tx, group_outcomes) = std::sync::mpsc::channel();
    let mut inline = Vec::new();
    let mut remaining = prepared_groups.len();
    for (primary, backup, indices, sub_txs, sub_cbor) in prepared_groups {
        let (tx, upstreams, pool) = (tx.clone(), Arc::clone(&upstreams), pool.clone());
        let job: DeliveryJob = Box::new(move || {
            let res = deliver_to_primary_and_backup_with_accept(
                &upstreams,
                &pool,
                primary,
                backup,
                "/rpc/tx/batch",
                "application/cbor",
                &sub_cbor,
                deadline,
            );
            let _ = tx.send((indices, sub_txs, res));
        });
        remaining -= 1;
        if remaining == 0 {
            inline.push(job);
        } else if let Err(job) = DeliveryPool::global().try_spawn(job) {
            inline.push(job);
        }
    }
    drop(tx);
    for job in inline {
        job();
    }

    for (indices, sub_txs, reply_res) in group_outcomes {
        let reply = match reply_res {
            Ok(r) => r,
            Err(e) => {
                write_wire_error(stream, resp_fmt, 502, "Bad Gateway", e);
                return;
            }
        };
        let Some(parsed) = decode_upstream_batch_response(&reply) else {
            let upstream_fmt = WireFormat::from_content_type(&reply.2).unwrap_or(WireFormat::Json);
            if let Ok(api_err) = upstream_fmt.decode::<ApiError>(&reply.5) {
                for (local_i, &orig_idx) in indices.iter().enumerate() {
                    rejected_count += 1;
                    ordered_results[orig_idx] = Some(TxBatchItemResult {
                        index: orig_idx,
                        accepted: false,
                        deduplicated: None,
                        tx_id: Some(serde_bytes::ByteArray::new(
                            sub_txs[local_i].signing_digest(),
                        )),
                        sender: Some(sub_txs[local_i].sender),
                        nonce: Some(sub_txs[local_i].nonce),
                        error: Some(api_err.error.clone()),
                    });
                }
                continue;
            }
            write_wire_error(
                stream,
                resp_fmt,
                502,
                "Bad Gateway",
                "invalid reply from upstream /rpc/tx/batch",
            );
            return;
        };
        for (local_i, &orig_idx) in indices.iter().enumerate() {
            let mut item = parsed.results.get(local_i).cloned().unwrap_or_else(|| {
                TxBatchItemResult {
                    index: orig_idx,
                    accepted: false,
                    deduplicated: None,
                    tx_id: Some(serde_bytes::ByteArray::new(
                        sub_txs[local_i].signing_digest(),
                    )),
                    sender: Some(sub_txs[local_i].sender),
                    nonce: Some(sub_txs[local_i].nonce),
                    error: Some("missing per-tx result from validator".to_string()),
                }
            });
            item.index = orig_idx;
            if item.accepted {
                accepted_count += 1;
            } else {
                rejected_count += 1;
            }
            ordered_results[orig_idx] = Some(item);
        }
    }

    let final_results: Vec<TxBatchItemResult> = ordered_results
        .into_iter()
        .enumerate()
        .map(|(idx, opt)| {
            opt.unwrap_or_else(|| TxBatchItemResult {
                index: idx,
                accepted: false,
                error: Some("unprocessed".to_string()),
                ..Default::default()
            })
        })
        .collect();
    let (code, reason) = crate::validator_rpc::tx_batch_status(accepted_count, &final_results);
    let resp = TxBatchResponse {
        accepted: accepted_count,
        rejected: rejected_count,
        mempool_len: None,
        results: final_results,
    };
    write_wire(stream, resp_fmt, code, reason, &resp);
}

/// Spawns the stateless `rta-gateway` HTTP edge server on `config.bind_addr`.
pub fn spawn_gateway_edge_server(config: GatewayEdgeConfig) -> Result<GatewayEdgeHandle, String> {
    if config.upstream_validators.is_empty() {
        return Err("rta-gateway requires at least one upstream --validators RPC endpoint".into());
    }
    let listener = TcpListener::bind(config.bind_addr)
        .map_err(|e| format!("bind gateway edge {}: {e}", config.bind_addr))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking: {e}"))?;

    let upstreams: Vec<String> = config
        .upstream_validators
        .iter()
        .map(|u| normalize_host_port(u))
        .collect();
    let acme_upstream = config
        .acme_upstream
        .as_deref()
        .map(normalize_host_port)
        .filter(|s| !s.is_empty());
    let public_base_url = if config.public_base_url.trim().is_empty() {
        format!("http://{local_addr}")
    } else {
        config.public_base_url.trim_end_matches('/').to_string()
    };
    let timeout = config.upstream_timeout;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let rr_cursor = Arc::new(AtomicUsize::new(0));
    let keepalive_pool = Arc::new(UpstreamKeepAlivePool::new());
    let routes = ParticipantRoutes::default();

    let join = thread::spawn(move || {
        crate::validator_rpc::serve_http(listener, &stop_bg, MAX_RPC_BODY_BYTES, |stream, req| {
            handle_gateway_connection(
                stream,
                req,
                &public_base_url,
                &upstreams,
                acme_upstream.as_deref(),
                &rr_cursor,
                &keepalive_pool,
                &routes,
                timeout,
            )
        });
    });

    Ok(GatewayEdgeHandle {
        local_addr,
        stop,
        join: Some(join),
    })
}

fn proxy_to_acme_upstream(
    stream: &mut TcpStream,
    acme_host: &str,
    method: &str,
    path_and_query: &str,
    content_type: &str,
    accept: &str,
    body: &[u8],
    timeout: Duration,
) {
    let err_fmt = negotiate_wire_parts(method, "", accept, content_type).unwrap_or(WireFormat::Json);
    let Ok(mut addrs) = acme_host.to_socket_addrs() else {
        write_wire_error(
            stream,
            err_fmt,
            502,
            "Bad Gateway",
            format!("resolve ACME upstream '{acme_host}' failed"),
        );
        return;
    };
    let Some(addr) = addrs.next() else {
        write_wire_error(
            stream,
            err_fmt,
            502,
            "Bad Gateway",
            format!("no address for ACME upstream '{acme_host}'"),
        );
        return;
    };
    let mut conn = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(c) => c,
        Err(e) => {
            write_wire_error(
                stream,
                err_fmt,
                502,
                "Bad Gateway",
                format!("connect ACME upstream {acme_host}: {e}"),
            );
            return;
        }
    };
    let _ = conn.set_read_timeout(Some(timeout));
    let _ = conn.set_write_timeout(Some(timeout));
    let mut req_buf = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {acme_host}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if !content_type.is_empty() {
        req_buf.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    if !accept.is_empty() {
        req_buf.push_str(&format!("Accept: {accept}\r\n"));
    }
    req_buf.push_str("\r\n");
    if conn.write_all(req_buf.as_bytes()).is_err() || (!body.is_empty() && conn.write_all(body).is_err()) {
        write_wire_error(
            stream,
            err_fmt,
            502,
            "Bad Gateway",
            "write to ACME upstream failed",
        );
        return;
    }
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let limit = 16 * 1024 * 1024 + 16 * 1024;
    loop {
        match conn.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len().saturating_add(n) > limit {
                    write_wire_error(
                        stream,
                        err_fmt,
                        502,
                        "Bad Gateway",
                        "ACME upstream response exceeded size bound",
                    );
                    return;
                }
                raw.extend_from_slice(&chunk[..n]);
            }
            Err(_) => {
                write_wire_error(
                    stream,
                    err_fmt,
                    502,
                    "Bad Gateway",
                    "read from ACME upstream failed",
                );
                return;
            }
        }
    }
    let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        write_wire_error(
            stream,
            err_fmt,
            502,
            "Bad Gateway",
            "malformed ACME upstream HTTP response",
        );
        return;
    };
    let Ok(head_str) = std::str::from_utf8(&raw[..header_end]) else {
        write_wire_error(
            stream,
            err_fmt,
            502,
            "Bad Gateway",
            "non-UTF8 ACME upstream headers",
        );
        return;
    };
    let mut lines = head_str.split("\r\n");
    let Some(status_line) = lines.next() else {
        write_wire_error(stream, err_fmt, 502, "Bad Gateway", "missing status line");
        return;
    };
    let mut parts = status_line.splitn(3, ' ');
    let _ = parts.next();
    let status_code = parts.next().and_then(|s| s.parse::<u16>().ok()).unwrap_or(502);
    let reason = parts.next().unwrap_or("OK");
    let mut resp_ct = "application/json".to_string();
    let mut extra_headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kn = k.trim();
            let vn = v.trim();
            if kn.eq_ignore_ascii_case("content-type") {
                resp_ct = vn.to_string();
            } else if kn.eq_ignore_ascii_case("replay-nonce")
                || kn.eq_ignore_ascii_case("location")
                || kn.eq_ignore_ascii_case("link")
                || kn.eq_ignore_ascii_case("retry-after")
                || kn.eq_ignore_ascii_case("cache-control")
                || kn.eq_ignore_ascii_case("vary")
                || kn.eq_ignore_ascii_case("x-mtc-landmark-number")
                || kn.eq_ignore_ascii_case("access-control-allow-origin")
                || kn.eq_ignore_ascii_case("access-control-allow-methods")
                || kn.eq_ignore_ascii_case("access-control-allow-headers")
                || kn.eq_ignore_ascii_case("access-control-expose-headers")
                || kn.eq_ignore_ascii_case("access-control-max-age")
            {
                extra_headers.push((kn.to_string(), vn.to_string()));
            }
        }
    }
    let body_slice = &raw[header_end + 4..];
    let mut head = format!(
        "HTTP/1.1 {status_code} {reason}\r\nContent-Type: {resp_ct}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body_slice.len()
    );
    for (k, v) in &extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    if !body_slice.is_empty() {
        let _ = stream.write_all(body_slice);
    }
    let _ = stream.flush();
}

#[allow(clippy::too_many_arguments)]
fn handle_gateway_connection(
    stream: &mut TcpStream,
    req: SimpleHttpRequest,
    public_base_url: &str,
    upstreams: &[String],
    acme_upstream: Option<&str>,
    rr_cursor: &AtomicUsize,
    pool: &UpstreamKeepAlivePool,
    routes: &ParticipantRoutes,
    timeout: Duration,
) {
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
                        "role": "rta-gateway",
                        "version": env!("CARGO_PKG_VERSION"),
                        "stateless": true,
                        "holds_private_keys": false,
                        "upstream_validators": upstreams,
                        "acme_upstream_configured": acme_upstream.is_some(),
                    }),
                );
            }
        }
        ("GET", "/gateway/status") => {
            let Some(fmt) = negotiate_or_406(stream, &req) else {
                return;
            };
            let mut healthy = Vec::new();
            let mut unreachable = Vec::new();
            let mut max_height = 0u64;
            for u in upstreams {
                match pool.forward_http(u, "GET", "/rpc/status", "", "application/json", &[], timeout) {
                    Ok((200, _, _, _, _, body)) => {
                        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) {
                            if let Some(h) = v.get("height").and_then(|x| x.as_u64()) {
                                max_height = max_height.max(h);
                            }
                        }
                        healthy.push(u.clone());
                    }
                    _ => unreachable.push(u.clone()),
                }
            }
            write_wire(
                stream,
                fmt,
                200,
                "OK",
                &json!({
                    "role": "rta-gateway",
                    "stateless": true,
                    "holds_private_keys": false,
                    "healthy_validators": healthy,
                    "unreachable_validators": unreachable,
                    "observed_max_height": max_height,
                    "keepalive_reused_connections": pool.reused_connections(),
                    "keepalive_idle_connections": pool.idle_connection_count(),
                    "keepalive_total_requests": pool.total_requests(),
                }),
            );
        }
        ("GET", p) if p.starts_with("/pki/tsa/timestamp/") || p.starts_with("/chain/tsa/") => {
            // `B11` / `R2-TB-06`: Multi-host PQ TSA proof lookup directly from L1 validators.
            let digest_hex = p
                .strip_prefix("/pki/tsa/timestamp/")
                .or_else(|| p.strip_prefix("/chain/tsa/"))
                .unwrap_or("");
            let upstream_path = append_query(format!("/rpc/tsa/{digest_hex}"), &req.query);
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("POST", "/pki/vetkd/derive")
            if acme_upstream.is_none()
                || WireFormat::from_content_type(&req.content_type).is_ok() =>
        {
            proxy_tx_primary_backup(stream, upstreams, rr_cursor, pool, routes, &req, timeout);
        }
        ("GET", p) if p == "/pki/vetkd/keys" || p.starts_with("/pki/vetkd/keys/") => {
            let upstream_path = append_query(p.to_string(), &req.query);
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        (_, p) if p.starts_with("/acme/") || p.starts_with("/pki/") => {
            // Proxy ACME & PKI routes to the configured `--acme-upstream` service (`M09`).
            // When no ACME backend is configured, fail honestly with 501 instead of advertising
            // dead 404 directory URLs.
            if let Some(acme_host) = acme_upstream {
                let target = append_query(p.to_string(), &req.query);
                proxy_to_acme_upstream(
                    stream,
                    acme_host,
                    &req.method,
                    &target,
                    &req.content_type,
                    &req.accept,
                    &req.body,
                    timeout,
                );
            } else {
                let fmt = negotiate_wire(&req).unwrap_or(WireFormat::Json);
                write_wire(
                    stream,
                    fmt,
                    501,
                    "Not Implemented",
                    &ApiError {
                        error: "ACME_UPSTREAM_NOT_CONFIGURED".into(),
                        detail: Some(format!(
                            "This stateless rta-gateway ({public_base_url}) serves Chain RPC and C2SP /mtc/* tiles; pass --acme-upstream <HOST:PORT> to enable RFC 8555 ACME issuance and revocation."
                        )),
                        ..Default::default()
                    },
                );
            }
        }
        ("GET", "/chain/status") => {
            let upstream_path = append_query("/rpc/status".to_string(), &req.query);
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", "/chain/finalized") => {
            let upstream_path = append_query("/rpc/finalized".to_string(), &req.query);
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/account/") => {
            let upstream_path = append_query(
                format!("/rpc/account/{}", &p["/chain/account/".len()..]),
                &req.query,
            );
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/cert/") => {
            let upstream_path = append_query(
                format!("/rpc/cert/{}", &p["/chain/cert/".len()..]),
                &req.query,
            );
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/state/proof/") || p.starts_with("/chain/app/") => {
            let upstream_path = append_query(
                format!("/rpc/{}", &p["/chain/".len()..]),
                &req.query,
            );
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/mmb/") => {
            let upstream_path = append_query(
                format!("/rpc/mmb/{}", &p["/chain/mmb/".len()..]),
                &req.query,
            );
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("OPTIONS", p) if p.starts_with("/mtc/") => {
            let head = concat!(
                "HTTP/1.1 204 No Content\r\n",
                "Content-Length: 0\r\n",
                "Access-Control-Allow-Origin: *\r\n",
                "Access-Control-Allow-Methods: GET, OPTIONS\r\n",
                "Access-Control-Allow-Headers: Accept, Content-Type\r\n",
                "Access-Control-Max-Age: 86400\r\n",
                "Connection: close\r\n\r\n",
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.flush();
        }
        ("GET", p) if p.starts_with("/mtc/") => {
            let upstream_path =
                append_query(format!("/rpc/mtc/{}", &p["/mtc/".len()..]), &req.query);
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/validators") => {
            let upstream_path = append_query("/rpc/validators".to_string(), &req.query);
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/tlog/") => {
            let upstream_path = append_query(
                format!("/rpc/tlog/{}", &p["/chain/tlog/".len()..]),
                &req.query,
            );
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/tx/") && p.ends_with("/proof") => {
            let upstream_path = append_query(
                format!("/rpc/tx/{}", &p["/chain/tx/".len()..]),
                &req.query,
            );
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/randomness/") => {
            let upstream_path = append_query(
                format!("/rpc/randomness/{}", &p["/chain/randomness/".len()..]),
                &req.query,
            );
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/timelock/") => {
            let upstream_path = append_query(
                format!("/rpc/timelock/{}", &p["/chain/timelock/".len()..]),
                &req.query,
            );
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/block/") => {
            let upstream_path = append_query(
                format!("/rpc/block/{}", &p["/chain/block/".len()..]),
                &req.query,
            );
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/threshold/") => {
            let path = append_query(
                format!("/rpc/threshold/{}", &p["/chain/threshold/".len()..]),
                &req.query,
            );
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &path,
                "",
                &req.accept,
                &[],
                timeout,
            )
        }
        ("GET", "/chain/beacon/status") => {
            let upstream_path = append_query("/rpc/beacon/status".to_string(), &req.query);
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("POST", "/chain/beacon/op") => proxy_threshold_fanout(
            stream,
            upstreams,
            rr_cursor,
            pool,
            "/rpc/beacon/op",
            &req,
            timeout,
            MAX_BEACON_FANOUT,
        ),
        ("POST", "/chain/threshold/order") => proxy_threshold_fanout(
            stream,
            upstreams,
            rr_cursor,
            pool,
            "/rpc/threshold/order",
            &req,
            timeout,
            MAX_THRESHOLD_FANOUT,
        ),
        ("POST", "/chain/threshold") => proxy_threshold_fanout(
            stream,
            upstreams,
            rr_cursor,
            pool,
            "/rpc/threshold",
            &req,
            timeout,
            MAX_THRESHOLD_FANOUT,
        ),
        ("POST", "/chain/tx/batch") => {
            handle_gateway_tx_batch(stream, upstreams, pool, routes, &req, timeout);
        }
        ("POST", "/chain/tx") => {
            proxy_tx_primary_backup(stream, upstreams, rr_cursor, pool, routes, &req, timeout);
        }
        _ => {
            if let Some(fmt) = negotiate_or_406(stream, &req) {
                write_wire_error(
                    stream,
                    fmt,
                    404,
                    "Not Found",
                    format!("unknown gateway route {} {}", req.method, req.path),
                );
            }
        }
    }
}

fn append_query(path: String, query: &str) -> String {
    if query.is_empty() {
        path
    } else {
        format!("{path}?{query}")
    }
}

#[allow(clippy::too_many_arguments)]
fn proxy_threshold_fanout(
    stream: &mut TcpStream,
    upstreams: &[String],
    rr_cursor: &AtomicUsize,
    pool: &UpstreamKeepAlivePool,
    upstream_path: &str,
    req: &SimpleHttpRequest,
    timeout: Duration,
    max_fanout: usize,
) {
    let Some(resp_fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let Some(req_fmt) = request_wire_or_415(stream, req, resp_fmt) else {
        return;
    };
    let mut forwarded_body: Option<Vec<u8>> = None;
    if upstream_path == "/rpc/beacon/op" {
        if req_fmt == WireFormat::Cbor
            && req.body.len() > crate::consensus_node::MAX_PROPOSAL_BEACON_OP_BYTES
        {
            return write_wire_error(
                stream,
                resp_fmt,
                413,
                "Payload Too Large",
                "beacon op too large",
            );
        }
        // Charge malformed requests before decoding or canonicalizing up to 1 MiB.
        if !stream
            .peer_addr()
            .is_ok_and(|addr| pool.admit_beacon_op(addr.ip()))
        {
            return write_wire_error(
                stream,
                resp_fmt,
                429,
                "Too Many Requests",
                "beacon op rate limit",
            );
        }
        let valid_cbor = match req_fmt {
            WireFormat::Cbor => cbor2::from_slice::<rta_core::system_ops::SystemOp>(&req.body)
                .ok()
                .filter(|op| crate::consensus_node::beacon_op_rank(op).is_some())
                .and_then(|op| cbor2::to_canonical_vec(&op).ok())
                .filter(|raw| raw == &req.body),
            WireFormat::Json => req_fmt
                .decode::<rta_core::system_ops::SystemOp>(&req.body)
                .ok()
                .filter(|op| crate::consensus_node::beacon_op_rank(op).is_some())
                .and_then(|op| cbor2::to_canonical_vec(&op).ok()),
        };
        let Some(canon) = valid_cbor else {
            return write_wire_error(stream, resp_fmt, 400, "Bad Request", "invalid beacon op");
        };
        if canon.len() > crate::consensus_node::MAX_PROPOSAL_BEACON_OP_BYTES {
            return write_wire_error(
                stream,
                resp_fmt,
                413,
                "Payload Too Large",
                "beacon op too large",
            );
        }
        forwarded_body = Some(canon);
    }
    let (ct, accept) = if forwarded_body.is_some() {
        ("application/cbor", "application/cbor")
    } else {
        (req_fmt.content_type(), resp_fmt.content_type())
    };
    let body: &[u8] = forwarded_body.as_deref().unwrap_or(&req.body);
    let res = if upstreams.len() <= 1 {
        forward_with_failover_accept(
            upstreams,
            rr_cursor,
            pool,
            "POST",
            upstream_path,
            ct,
            accept,
            body,
            timeout,
        )
    } else {
        let fanout = upstreams.len().min(max_fanout);
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            write_wire_error(stream, resp_fmt, 502, "Bad Gateway", "invalid timeout");
            return;
        };
        let start = rr_cursor.fetch_add(1, Ordering::Relaxed) % upstreams.len();
        let targets: Vec<&str> = (0..fanout)
            .map(|offset| upstreams[(start + offset) % upstreams.len()].as_str())
            .collect();
        let rx = {
            let (pool, path, ct, acc) = (
                pool.clone(),
                upstream_path.to_string(),
                ct.to_string(),
                accept.to_string(),
            );
            let body = Arc::<[u8]>::from(body);
            fan_out(
                DeliveryPool::global(),
                &targets,
                deadline,
                move |upstream: &str, deadline: Instant| {
                    deliver_single_upstream(upstream, &pool, &path, &ct, &acc, &body, deadline)
                        .map_err(|e| e.into_parts().1)
                },
            )
        };

        let mut accepted: Option<UpstreamHttpReply> = None;
        let mut first_4xx: Option<UpstreamHttpReply> = None;
        let mut last_err = String::new();
        for _ in 0..fanout {
            // A zero wait still returns replies that already arrived.
            let wait = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(wait) {
                Ok(Ok(reply)) if reply.0 < 400 => {
                    accepted = Some(reply);
                    let grace_until = Instant::now() + DUAL_DELIVERY_PEER_GRACE;
                    while let Some(rem) = grace_until.checked_duration_since(Instant::now()) {
                        if rem.is_zero() || rx.recv_timeout(rem).is_err() {
                            break;
                        }
                    }
                    break;
                }
                Ok(Ok(reply)) => {
                    if first_4xx.is_none() {
                        first_4xx = Some(reply);
                    }
                }
                Ok(Err(e)) => last_err = e,
                Err(_) => {
                    if last_err.is_empty() {
                        last_err = "upstream delivery timed out".to_string();
                    }
                    break;
                }
            }
        }
        if let Some(reply) = accepted {
            Ok(reply)
        } else if let Some(reply) = first_4xx {
            Ok(reply)
        } else {
            let mut fallback = Err(format!("all upstream validators failed: {last_err}"));
            for offset in fanout..upstreams.len() {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                let idx = (start + offset) % upstreams.len();
                match pool.forward_http(
                    &upstreams[idx],
                    "POST",
                    upstream_path,
                    ct,
                    accept,
                    body,
                    left,
                ) {
                    Ok(reply) if reply.0 < 500 => {
                        fallback = Ok(reply);
                        break;
                    }
                    Ok(reply) => {
                        last_err = format!(
                            "upstream {} returned {} {}",
                            upstreams[idx], reply.0, reply.1
                        );
                        fallback = Err(format!("all upstream validators failed: {last_err}"));
                    }
                    Err(e) => {
                        last_err = e;
                        fallback = Err(format!("all upstream validators failed: {last_err}"));
                    }
                }
            }
            fallback
        }
    };
    match res {
        Ok(reply) => {
            write_upstream_admission_reply(stream, resp_fmt, reply);
        }
        Err(e) => {
            write_wire_error(stream, resp_fmt, 502, "Bad Gateway", e);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn proxy_to_validators_accept(
    stream: &mut TcpStream,
    upstreams: &[String],
    rr_cursor: &AtomicUsize,
    pool: &UpstreamKeepAlivePool,
    method: &str,
    upstream_path: &str,
    content_type: &str,
    accept: &str,
    body: &[u8],
    timeout: Duration,
) {
    let mtc_read = method == "GET" && upstream_path.starts_with("/rpc/mtc/");
    let tile = method == "GET"
        && !upstream_path.contains(['?', '#'])
        && !upstream_path.contains(".p/")
        && (upstream_path.starts_with("/rpc/tlog/tile/")
            || (mtc_read && upstream_path.contains("/tile/")));
    // Public immutable proofs share the bounded cache with sealed tiles. The
    // query and representation both affect the validator's finality evidence.
    let proof = method == "GET"
        && (upstream_path.starts_with("/rpc/tsa/")
            || upstream_path.starts_with("/rpc/timelock/")
            || (upstream_path.starts_with("/rpc/randomness/")
                && !upstream_path.starts_with("/rpc/randomness/latest")));
    let query_part = upstream_path.split_once('?').map_or("", |(_, q)| q);
    let negotiated_proof_fmt = if proof {
        match negotiate_wire_parts(method, query_part, accept, content_type) {
            Ok(f) => Some(f),
            Err(e) => {
                write_wire_error(stream, WireFormat::Json, 406, "Not Acceptable", e);
                return;
            }
        }
    } else {
        None
    };
    let cache_key = if let Some(f) = negotiated_proof_fmt {
        format!("{}|{upstream_path}", f.as_str())
    } else {
        upstream_path.to_owned()
    };
    if tile || proof {
        let hit = pool
            .inner
            .tiles
            .lock()
            .unwrap()
            .entries
            .get(&cache_key)
            .cloned();
        if let Some(hit) = hit.filter(|hit| hit.expires > Instant::now()) {
            return write_http_response_with_cors(
                stream,
                200,
                "OK",
                &hit.content_type,
                Some(&hit.cache_control),
                None,
                &hit.body,
                mtc_read,
            );
        }
    }
    match forward_with_failover_accept(
        upstreams,
        rr_cursor,
        pool,
        method,
        upstream_path,
        content_type,
        accept,
        body,
        timeout,
    ) {
        Ok((status, reason, ct, cc, ra, resp_body)) => {
            if status == 200
                && ra.is_none()
                && ((tile && ct == "application/octet-stream")
                    || (proof && matches!(ct.as_str(), "application/json" | "application/cbor")))
            {
                if let Some(policy) = &cc {
                    pool.inner.tiles.lock().unwrap().insert(
                        &cache_key,
                        &ct,
                        policy,
                        resp_body.as_slice().into(),
                    );
                }
            }
            write_http_response_with_cors(
                stream,
                status,
                &reason,
                &ct,
                cc.as_deref(),
                ra.as_deref(),
                &resp_body,
                mtc_read,
            );
        }
        Err(e) => {
            let err_fmt = negotiate_wire_parts(method, query_part, accept, content_type)
                .unwrap_or(WireFormat::Json);
            write_wire_error(stream, err_fmt, 502, "Bad Gateway", e);
        }
    }
}

#[cfg(test)]
mod tests;
