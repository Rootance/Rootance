use super::*;
use std::cell::Cell;

thread_local! {
    static HTTP_CONN_KEEP_ALIVE: Cell<bool> = const { Cell::new(false) };
    static HTTP_READ_CORS: Cell<bool> = const { Cell::new(false) };
}

pub(super) fn set_http_keep_alive_for_current_request(keep_alive: bool) {
    HTTP_CONN_KEEP_ALIVE.with(|c| c.set(keep_alive));
}

pub(super) fn set_http_read_cors_for_current_request(enabled: bool) {
    HTTP_READ_CORS.with(|c| c.set(enabled));
}

pub(super) fn take_http_keep_alive_after_response() -> bool {
    HTTP_CONN_KEEP_ALIVE.with(|c| c.replace(false))
}

pub(super) struct HttpRequest {
    pub(super) method: String,
    pub(super) path: String,
    pub(super) is_http11: bool,
    pub(super) query: BTreeMap<String, String>,
    pub(super) headers: BTreeMap<String, String>,
    pub(super) body: Vec<u8>,
}

impl HttpRequest {
    pub(super) fn client_allows_keep_alive(&self) -> bool {
        if !self.is_http11 {
            return false;
        }
        !self.headers.get("connection").is_some_and(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
        })
    }
}

pub(super) enum HttpReadError {
    Malformed,
    PayloadTooLarge,
}

fn read_bounded_line_from_reader<R: Read>(
    reader: &mut BufReader<R>,
    set_timeout: impl FnOnce(Duration),
    deadline: Instant,
    max_bytes: usize,
) -> Option<String> {
    if reader.buffer().is_empty() {
        let rem = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())?;
        set_timeout(rem);
    }
    let mut buf = Vec::new();
    let n = reader
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut buf)
        .ok()?;
    if n == 0 || buf.len() > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

pub(super) fn parse_query_params(raw_q: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for pair in raw_q.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            out.insert(k.to_string(), v.to_string());
        } else {
            out.insert(pair.to_string(), String::new());
        }
    }
    out
}

/// Keep-Alive-safe HTTP/1.1 request reader retaining any pipelined bytes in `reader` across
/// multiple requests on the same persistent `TcpStream` (`P3`).
pub(super) fn read_http_request_from_persistent_reader(
    reader: &mut BufReader<TcpStream>,
    deadline: Instant,
    max_body_bytes: usize,
) -> Result<HttpRequest, HttpReadError> {
    let _ = reader.get_ref().set_write_timeout(Some(Duration::from_secs(10)));
    parse_http_request_from_buf_reader(
        reader,
        |rem, r| {
            let _ = r.get_ref().set_read_timeout(Some(rem));
        },
        deadline,
        max_body_bytes,
    )
}

fn parse_http_request_from_buf_reader<R: Read>(
    reader: &mut BufReader<R>,
    set_timeout: fn(Duration, &mut BufReader<R>),
    deadline: Instant,
    max_body_bytes: usize,
) -> Result<HttpRequest, HttpReadError> {
    let req_line = {
        if reader.buffer().is_empty() {
            let rem = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(HttpReadError::Malformed)?;
            set_timeout(rem, reader);
        }
        let mut buf = Vec::new();
        let n = reader
            .take((MAX_HEADER_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf)
            .map_err(|_| HttpReadError::Malformed)?;
        if n == 0 || buf.len() > MAX_HEADER_LINE_BYTES {
            return Err(HttpReadError::Malformed);
        }
        String::from_utf8(buf).map_err(|_| HttpReadError::Malformed)?
    };
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(HttpReadError::Malformed);
    }
    let method = parts[0].to_string();
    let raw_target = parts[1];
    let is_http11 = parts.get(2).copied() == Some("HTTP/1.1");
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), parse_query_params(q)),
        None => (raw_target.to_string(), BTreeMap::new()),
    };

    let mut headers = BTreeMap::new();
    let mut header_count = 0usize;
    loop {
        if reader.buffer().is_empty() {
            let rem = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(HttpReadError::Malformed)?;
            set_timeout(rem, reader);
        }
        let line = read_bounded_line_from_reader(reader, |_| {}, deadline, MAX_HEADER_LINE_BYTES)
            .ok_or(HttpReadError::Malformed)?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADERS {
            return Err(HttpReadError::Malformed);
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_lowercase();
            if key == "content-length" && headers.contains_key("content-length") {
                return Err(HttpReadError::Malformed);
            }
            headers.insert(key, v.trim().to_string());
        }
    }
    if headers.contains_key("transfer-encoding") {
        return Err(HttpReadError::Malformed);
    }

    let content_len: usize = match headers.get("content-length") {
        Some(v) => v.parse().map_err(|_| HttpReadError::Malformed)?,
        None => 0,
    };
    if content_len > max_body_bytes {
        return Err(HttpReadError::PayloadTooLarge);
    }
    let mut body = Vec::with_capacity(content_len.min(64 * 1024));
    let mut chunk = [0u8; 8192];
    while body.len() < content_len {
        if reader.buffer().is_empty() {
            let rem = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(HttpReadError::Malformed)?;
            set_timeout(rem, reader);
        }
        let want = (content_len - body.len()).min(chunk.len());
        let n = reader
            .read(&mut chunk[..want])
            .map_err(|_| HttpReadError::Malformed)?;
        if n == 0 {
            return Err(HttpReadError::Malformed);
        }
        body.extend_from_slice(&chunk[..n]);
    }

    Ok(HttpRequest {
        method,
        path,
        is_http11,
        query,
        headers,
        body,
    })
}

pub(super) fn wants_cbor(req: &HttpRequest) -> bool {
    req.query.get("format").map(String::as_str) == Some("cbor")
        || req
            .headers
            .get("accept")
            .is_some_and(|a| a.contains("application/cbor"))
}

pub(super) fn negotiate_wire(req: &HttpRequest) -> Result<crate::wire_codec::WireFormat, String> {
    crate::wire_codec::WireFormat::negotiate_http(
        &req.method,
        req.query.get("format").map(String::as_str),
        req.headers.get("accept").map(String::as_str),
        req.headers.get("content-type").map(String::as_str),
    )
}

pub(super) fn negotiate_or_406(
    stream: &mut impl Write,
    req: &HttpRequest,
) -> Option<crate::wire_codec::WireFormat> {
    match negotiate_wire(req) {
        Ok(fmt) => Some(fmt),
        Err(msg) => {
            use crate::wire_codec::{ApiError, WireFormat};
            let fmt = req
                .headers
                .get("content-type")
                .and_then(|ct| WireFormat::from_content_type(ct).ok())
                .unwrap_or_default();
            write_wire_error(
                stream,
                fmt,
                406,
                "Not Acceptable",
                &[],
                &ApiError::new(msg),
            );
            None
        }
    }
}

pub(super) fn request_wire_or_415(
    stream: &mut impl Write,
    req: &HttpRequest,
    err_fmt: crate::wire_codec::WireFormat,
) -> Option<crate::wire_codec::WireFormat> {
    let ct = req
        .headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("");
    match crate::wire_codec::WireFormat::from_content_type(ct) {
        Ok(fmt) => Some(fmt),
        Err(msg) => {
            write_wire_error(
                stream,
                err_fmt,
                415,
                "Unsupported Media Type",
                &[],
                &crate::wire_codec::ApiError::new(msg),
            );
            None
        }
    }
}

pub(super) fn write_wire_response<T: serde::Serialize>(
    stream: &mut impl Write,
    fmt: crate::wire_codec::WireFormat,
    status_code: u16,
    status_text: &str,
    extra_headers: &[(&str, String)],
    value: &T,
) {
    let mut hdrs = Vec::with_capacity(extra_headers.len() + 1);
    hdrs.extend_from_slice(extra_headers);
    if !hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("Vary")) {
        hdrs.push(("Vary", "Accept".to_string()));
    }
    match fmt.encode_pretty(value) {
        Ok(body) => {
            write_http_response(
                stream,
                status_code,
                status_text,
                fmt.content_type(),
                &hdrs,
                &body,
            );
        }
        Err(e) => {
            let fallback = crate::wire_codec::ApiError::new(e);
            let body = fmt.encode_pretty(&fallback).unwrap_or_default();
            write_http_response(
                stream,
                500,
                "Internal Server Error",
                fmt.content_type(),
                &hdrs,
                &body,
            );
        }
    }
}

pub(super) fn write_wire_error(
    stream: &mut impl Write,
    fmt: crate::wire_codec::WireFormat,
    status_code: u16,
    status_text: &str,
    extra_headers: &[(&str, String)],
    err: &crate::wire_codec::ApiError,
) {
    write_wire_response(stream, fmt, status_code, status_text, extra_headers, err);
}

/// A complete response held in memory until its handler has returned and dropped the gateway
/// lock. Handlers never touch the socket, so a client that stops reading only blocks itself.
#[derive(Default)]
pub(super) struct ResponseBuf(Vec<u8>);

impl Write for ResponseBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl ResponseBuf {
    #[cfg(test)]
    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Sends the response under one overall deadline (10 s plus 1 s per 16 KiB), so a client that
    /// drains a few bytes at a time cannot hold a worker by restarting a per-write timeout.
    pub(super) fn send(&self, stream: &mut TcpStream) -> std::io::Result<()> {
        let deadline = Instant::now()
            + Duration::from_secs(10)
            + Duration::from_secs(self.0.len() as u64 / (16 * 1024));
        let mut rest = self.0.as_slice();
        while !rest.is_empty() {
            let left = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(std::io::ErrorKind::TimedOut)?;
            stream.set_write_timeout(Some(left))?;
            match stream.write(rest) {
                Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
                Ok(n) => rest = &rest[n..],
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

pub(super) fn write_http_response(
    stream: &mut impl Write,
    status_code: u16,
    status_text: &str,
    content_type: &str,
    extra_headers: &[(&str, String)],
    body: &[u8],
) {
    let has_custom_cc = extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("Cache-Control"));
    let default_cc = if has_custom_cc {
        ""
    } else {
        "Cache-Control: no-store\r\n"
    };
    let explicit_close = status_code == 413
        || status_code == 503
        || extra_headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("Connection") && v.eq_ignore_ascii_case("close"));
    let has_custom_conn = extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("Connection"));
    let keep_alive = !explicit_close && HTTP_CONN_KEEP_ALIVE.with(|c| c.get());
    if explicit_close {
        HTTP_CONN_KEEP_ALIVE.with(|c| c.set(false));
    }
    let conn_hdr = if has_custom_conn {
        ""
    } else if keep_alive {
        "Connection: keep-alive\r\nKeep-Alive: timeout=5, max=256\r\n"
    } else {
        "Connection: close\r\n"
    };
    let cors_hdr = if HTTP_READ_CORS.with(|c| c.replace(false)) {
        "Access-Control-Allow-Origin: *\r\nAccess-Control-Expose-Headers: Replay-Nonce, Link, Location, Retry-After, X-MTC-Landmark-Number\r\n"
    } else {
        ""
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}{}{}",
        status_code,
        status_text,
        content_type,
        body.len(),
        default_cc,
        conn_hdr,
        cors_hdr
    );
    for (k, v) in extra_headers {
        let safe_v = v.replace(['\r', '\n'], "");
        head.push_str(&format!("{}: {}\r\n", k, safe_v));
    }
    head.push_str("\r\n");
    if stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(body))
        .and_then(|()| stream.flush())
        .is_err()
    {
        HTTP_CONN_KEEP_ALIVE.with(|c| c.set(false));
    }
}

#[test]
fn client_that_never_reads_cannot_stall_other_requests() {
    let (addr, _shared) = start_cached_test_rta_acme_cluster("127.0.0.1:0", 19999, 0, false);
    let mut idle = TcpStream::connect(addr).unwrap();
    let request = "GET /pki/mtc/tree-head HTTP/1.1\r\nHost: x\r\n\r\n";
    idle.write_all(request.repeat(MAX_HTTP_KEEP_ALIVE_REQS).as_bytes())
        .unwrap();
    thread::sleep(Duration::from_millis(1_000));
    let started = Instant::now();
    let mut other = TcpStream::connect(addr).unwrap();
    other
        .write_all(b"GET /acme/new-nonce HTTP/1.1\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut reply = String::new();
    other.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 20"), "{reply}");
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
}
