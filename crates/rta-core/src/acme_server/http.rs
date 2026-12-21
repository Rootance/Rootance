use super::*;

pub(super) struct HttpRequest {
    pub(super) method: String,
    pub(super) path: String,
    pub(super) query: BTreeMap<String, String>,
    pub(super) headers: BTreeMap<String, String>,
    pub(super) body: Vec<u8>,
}

pub(super) enum HttpReadError {
    Malformed,
    PayloadTooLarge,
}

pub(super) fn read_bounded_line_with_deadline(
    reader: &mut BufReader<&mut TcpStream>,
    deadline: Instant,
    max_bytes: usize,
) -> Option<String> {
    let rem = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())?;
    let _ = reader.get_ref().set_read_timeout(Some(rem));
    let mut buf = Vec::new();
    let n = reader.take((max_bytes + 1) as u64).read_until(b'\n', &mut buf).ok()?;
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

pub(super) fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, HttpReadError> {
    read_http_request_with_limits(
        stream,
        Instant::now() + Duration::from_secs(10),
        MAX_HTTP_BODY_BYTES,
    )
}

pub(super) fn read_http_request_with_limits(
    stream: &mut TcpStream,
    deadline: Instant,
    max_body_bytes: usize,
) -> Result<HttpRequest, HttpReadError> {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut reader = BufReader::new(stream);
    let req_line = read_bounded_line_with_deadline(&mut reader, deadline, MAX_HEADER_LINE_BYTES)
        .ok_or(HttpReadError::Malformed)?;
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(HttpReadError::Malformed);
    }
    let method = parts[0].to_string();
    let raw_target = parts[1];
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), parse_query_params(q)),
        None => (raw_target.to_string(), BTreeMap::new()),
    };

    let mut headers = BTreeMap::new();
    let mut header_count = 0usize;
    loop {
        let line = read_bounded_line_with_deadline(&mut reader, deadline, MAX_HEADER_LINE_BYTES)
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
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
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
        let rem = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(HttpReadError::Malformed)?;
        let _ = reader.get_ref().set_read_timeout(Some(rem));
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

pub(super) fn write_http_response(
    stream: &mut TcpStream,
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
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}Connection: close\r\n",
        status_code,
        status_text,
        content_type,
        body.len(),
        default_cc
    );
    for (k, v) in extra_headers {
        let safe_v = v.replace(['\r', '\n'], "");
        head.push_str(&format!("{}: {}\r\n", k, safe_v));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}
