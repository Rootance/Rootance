use super::*;

/// Validates RFC 1035 DNS names (blocks CRLF injection, whitespace, and control chars).
pub fn is_safe_dns_name(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..")
}

/// Validates an ACME DNS identifier, optionally permitting a single leftmost wildcard (`*.example.com`)
/// per RFC 8555 §7.1.3 (wildcards are restricted to `dns-01` challenges).
pub fn is_safe_acme_dns_identifier(ident: &str) -> bool {
    if let Some(base) = ident.strip_prefix("*.") {
        base.contains('.') && is_safe_dns_name(base)
    } else {
        is_safe_dns_name(ident)
    }
}

/// Returns `true` if `ip` is loopback, RFC 1918 private, link-local, CGNAT, unspecified,
/// multicast, unique-local IPv6, or an IPv4-mapped form thereof (SSRF guard for public HTTP-01).
pub fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_public_v4(v4);
            }
            is_non_public_v6(v6)
        }
    }
}

fn is_non_public_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // RFC 6598 CGNAT 100.64.0.0/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // TEST-NET-1
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // TEST-NET-3
        || o[0] >= 240 // Reserved
}

fn is_non_public_v6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 Unique Local
        || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 Link Local
}

/// Validates RFC 8555 ACME challenge tokens (base64url charset only — blocks path traversal & CRLF).
fn is_safe_acme_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 128
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub(super) fn fetch_http01_token(
    target_addr: &str,
    domain: &str,
    token: &str,
    allow_loopback: bool,
) -> Result<String, String> {
    if !is_safe_dns_name(domain) {
        return Err("HTTP-01 rejected: invalid domain characters (wildcards require dns-01)".into());
    }
    if !is_safe_acme_token(token) {
        return Err("HTTP-01 rejected: invalid ACME challenge token characters".into());
    }
    let sock_addr: SocketAddr = if target_addr == "AUTO_DNS" {
        let resolved: Vec<SocketAddr> = (domain, 80)
            .to_socket_addrs()
            .map_err(|e| format!("DNS resolution failed for '{}': {}", domain, e))?
            .collect();
        if resolved.is_empty() {
            return Err(format!("DNS returned no A/AAAA records for '{}'", domain));
        }
        let chosen = resolved
            .into_iter()
            .find(|sa| allow_loopback || !is_private_or_loopback_ip(sa.ip()))
            .ok_or_else(|| {
                format!(
                    "SSRF_BLOCKED: domain '{}' resolved exclusively to private/loopback IP",
                    domain
                )
            })?;
        chosen
    } else {
        let sa: SocketAddr = target_addr
            .parse()
            .map_err(|e: std::net::AddrParseError| e.to_string())?;
        if !allow_loopback && is_private_or_loopback_ip(sa.ip()) {
            return Err(format!(
                "SSRF_BLOCKED: HTTP-01 target {} is a private/loopback address",
                sa.ip()
            ));
        }
        sa
    };
    let mut stream =
        TcpStream::connect_timeout(&sock_addr, Duration::from_secs(3)).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;

    let req = format!(
        "GET /.well-known/acme-challenge/{} HTTP/1.1\r\nHost: {}\r\nUser-Agent: QuantumTrust-dACME-Validator/0.5.0\r\nConnection: close\r\n\r\n",
        token, domain
    );
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;

    let mut raw = Vec::new();
    stream
        .take(MAX_HTTP01_RESPONSE_BYTES)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    let resp = String::from_utf8(raw).map_err(|_| "non-UTF-8 HTTP-01 response".to_string())?;
    let (headers, body) = resp
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP-01 response".to_string())?;
    if !headers.starts_with("HTTP/1.1 200") && !headers.starts_with("HTTP/1.0 200") {
        return Err(format!(
            "HTTP-01 challenge non-200 status: {}",
            headers.lines().next().unwrap_or("")
        ));
    }
    Ok(body.trim().to_string())
}

// =============================================================================
// Zero-dependency RFC 1035 DNS client (TXT for dns-01, CAA for RFC 8659)
// =============================================================================

pub const DNS_TYPE_CNAME: u16 = 5;
pub const DNS_TYPE_TXT: u16 = 16;
pub const DNS_TYPE_CAA: u16 = 257;
/// Issuer domain this CA matches in CAA `issue` / `issuewild` properties (also advertised in
/// the ACME directory `meta.caaIdentities`).
pub const CAA_ISSUER_DOMAIN: &str = "quantumtrust.network";
const DNS_TIMEOUT: Duration = Duration::from_secs(3);
const DNS_MAX_CNAME_CHAIN: usize = 8;

/// One resource record from a DNS answer section (owner names lower-cased, no trailing dot).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsRecord {
    pub owner: String,
    pub rtype: u16,
    pub rdata: Vec<u8>,
    /// Decompressed target for `CNAME` records.
    pub cname_target: Option<String>,
}

/// Parsed DNS response (`rcode` 0 = NOERROR, 3 = NXDOMAIN).
#[derive(Clone, Debug)]
pub struct DnsResponse {
    pub rcode: u8,
    pub answers: Vec<DnsRecord>,
}

/// Reads a (possibly compressed) domain name; returns it lower-cased without the trailing dot,
/// plus the position right after the name in the original byte stream.
fn read_dns_name(packet: &[u8], start: usize) -> Result<(String, usize), String> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut end_pos: Option<usize> = None;
    let mut jumps = 0usize;
    let mut total = 0usize;
    loop {
        let len = *packet.get(pos).ok_or("unterminated DNS name")? as usize;
        if len == 0 {
            let after = end_pos.unwrap_or(pos + 1);
            return Ok((labels.join("."), after));
        }
        if len & 0xC0 == 0xC0 {
            let lo = *packet.get(pos + 1).ok_or("truncated DNS compression pointer")? as usize;
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            jumps += 1;
            if jumps > 32 {
                return Err("DNS compression pointer loop".into());
            }
            let target = ((len & 0x3F) << 8) | lo;
            if target >= pos {
                return Err("forward DNS compression pointer".into());
            }
            pos = target;
            continue;
        }
        if len & 0xC0 != 0 {
            return Err("invalid DNS label header bits".into());
        }
        let label = packet
            .get(pos + 1..pos + 1 + len)
            .ok_or("truncated DNS label")?;
        total += len + 1;
        if total > 255 {
            return Err("DNS name too long".into());
        }
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        pos += 1 + len;
    }
}

pub(crate) fn build_dns_query(txid: u16, qname: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let clean = qname.trim_end_matches('.');
    if clean.is_empty() || clean.len() > 253 {
        return Err("invalid DNS qname length".into());
    }
    let mut query = Vec::with_capacity(32 + clean.len());
    query.extend_from_slice(&txid.to_be_bytes());
    query.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1 standard query
    query.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    query.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR = 0
    for label in clean.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid DNS label '{}'", label));
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0x00);
    query.extend_from_slice(&qtype.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Ok(query)
}

/// Parses a response and checks that it answers EXACTLY our question (`txid`, QR bit, opcode,
/// one echoed question with the same name/type/class). Returns `(truncated, response)`.
pub(crate) fn parse_dns_response(
    resp: &[u8],
    txid: u16,
    qname: &str,
    qtype: u16,
) -> Result<(bool, DnsResponse), String> {
    if resp.len() < 12 {
        return Err("truncated DNS header".into());
    }
    if u16::from_be_bytes([resp[0], resp[1]]) != txid {
        return Err("DNS transaction ID mismatch".into());
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    if flags & 0x8000 == 0 || (flags >> 11) & 0x0F != 0 {
        return Err("DNS packet is not a standard-query response".into());
    }
    let truncated = flags & 0x0200 != 0;
    let rcode = (flags & 0x000F) as u8;
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    if qdcount != 1 {
        return Err("DNS response must echo exactly one question".into());
    }
    let (echo_name, mut pos) = read_dns_name(resp, 12)?;
    let q = resp.get(pos..pos + 4).ok_or("truncated DNS question")?;
    if echo_name != qname.trim_end_matches('.').to_ascii_lowercase()
        || u16::from_be_bytes([q[0], q[1]]) != qtype
        || u16::from_be_bytes([q[2], q[3]]) != 1
    {
        return Err("DNS response question does not match the query".into());
    }
    pos += 4;
    let mut answers = Vec::new();
    if !truncated {
        for _ in 0..ancount {
            let (owner, p) = read_dns_name(resp, pos)?;
            let hdr = resp.get(p..p + 10).ok_or("truncated DNS answer header")?;
            let rtype = u16::from_be_bytes([hdr[0], hdr[1]]);
            let rclass = u16::from_be_bytes([hdr[2], hdr[3]]);
            let rdlen = u16::from_be_bytes([hdr[8], hdr[9]]) as usize;
            let rstart = p + 10;
            let rdata = resp
                .get(rstart..rstart + rdlen)
                .ok_or("truncated DNS answer RDATA")?;
            if rclass == 1 {
                let cname_target = if rtype == DNS_TYPE_CNAME {
                    let (target, cend) = read_dns_name(resp, rstart)?;
                    if cend != rstart + rdlen {
                        return Err("malformed DNS CNAME RDATA length".into());
                    }
                    Some(target)
                } else {
                    None
                };
                answers.push(DnsRecord {
                    owner,
                    rtype,
                    rdata: rdata.to_vec(),
                    cname_target,
                });
            }
            pos = rstart + rdlen;
        }
    }
    Ok((truncated, DnsResponse { rcode, answers }))
}

fn dns_query_tcp(resolver: SocketAddr, query: &[u8]) -> Result<Vec<u8>, String> {
    let mut stream = TcpStream::connect_timeout(&resolver, DNS_TIMEOUT)
        .map_err(|e| format!("DNS TCP connect failed: {}", e))?;
    stream.set_read_timeout(Some(DNS_TIMEOUT)).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(DNS_TIMEOUT)).map_err(|e| e.to_string())?;
    let mut framed = Vec::with_capacity(query.len() + 2);
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(query);
    stream.write_all(&framed).map_err(|e| format!("DNS TCP send failed: {}", e))?;
    let mut len_buf = [0u8; 2];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| format!("DNS TCP recv failed: {}", e))?;
    let mut resp = vec![0u8; u16::from_be_bytes(len_buf) as usize];
    stream
        .read_exact(&mut resp)
        .map_err(|e| format!("DNS TCP recv failed: {}", e))?;
    Ok(resp)
}

/// Hardened RFC 1035 stub query: random txid + ephemeral port on a CONNECTED UDP socket (only the
/// resolver's address is accepted), echoed-question check, ignores forged/stray datagrams until
/// the deadline, and retries over TCP when the response is truncated (TC bit).
/// NXDOMAIN is returned as `rcode = 3` with no answers; other non-zero RCODEs are errors.
pub fn dns_query(resolver_addr: &str, qname: &str, qtype: u16) -> Result<DnsResponse, String> {
    let resolver: SocketAddr = resolver_addr
        .parse()
        .map_err(|e: std::net::AddrParseError| format!("bad DNS resolver address: {}", e))?;
    let txid: u16 = {
        let mut b = [0u8; 2];
        rand::RngExt::fill(&mut os_seeded_rng(), &mut b);
        u16::from_be_bytes(b)
    };
    let query = build_dns_query(txid, qname, qtype)?;
    let bind_local = if resolver.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = UdpSocket::bind(bind_local).map_err(|e| format!("UDP bind failed: {}", e))?;
    sock.connect(resolver)
        .map_err(|e| format!("UDP connect failed: {}", e))?;
    sock.set_write_timeout(Some(DNS_TIMEOUT)).map_err(|e| e.to_string())?;
    sock.send(&query).map_err(|e| format!("DNS send failed: {}", e))?;
    let deadline = std::time::Instant::now() + DNS_TIMEOUT;
    let mut buf = [0u8; 4096];
    let (truncated, parsed) = loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(format!("DNS timeout querying {} type {}", qname, qtype));
        }
        sock.set_read_timeout(Some(remaining)).map_err(|e| e.to_string())?;
        let (n, from) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) => return Err(format!("DNS recv timeout/error: {}", e)),
        };
        if from != resolver {
            continue; // defense in depth (connected sockets already filter by peer)
        }
        match parse_dns_response(&buf[..n], txid, qname, qtype) {
            Ok(v) => break v,
            Err(_) => continue, // forged / stray datagram: keep waiting for the real answer
        }
    };
    let parsed = if truncated {
        let resp = dns_query_tcp(resolver, &query)?;
        let (tcp_truncated, full) = parse_dns_response(&resp, txid, qname, qtype)?;
        if tcp_truncated {
            return Err(format!(
                "DNS TCP response remained truncated (TC=1) for {} type {}",
                qname, qtype
            ));
        }
        full
    } else {
        parsed
    };
    match parsed.rcode {
        0 | 3 => Ok(DnsResponse {
            rcode: parsed.rcode,
            answers: if parsed.rcode == 3 { Vec::new() } else { parsed.answers },
        }),
        rc => Err(format!("DNS resolver returned RCODE {} for {}", rc, qname)),
    }
}

/// Owner names that answer for `qname`: `qname` plus its CNAME chain inside the response.
/// Fails closed on CNAME loops, conflicting CNAME targets for the same owner, or chains exceeding
/// [`DNS_MAX_CNAME_CHAIN`] hops so CAA lookups can never drop terminal records silently.
fn dns_answer_owners(qname: &str, answers: &[DnsRecord]) -> Result<Vec<String>, String> {
    let mut owners = vec![qname.trim_end_matches('.').to_ascii_lowercase()];
    for _ in 0..DNS_MAX_CNAME_CHAIN {
        let last = owners.last().cloned().unwrap_or_default();
        let mut cnames = answers
            .iter()
            .filter(|r| r.rtype == DNS_TYPE_CNAME && r.owner == last)
            .filter_map(|r| r.cname_target.as_ref());
        let Some(first) = cnames.next() else {
            return Ok(owners);
        };
        if cnames.any(|other| other != first) {
            return Err(format!("conflicting DNS CNAME records for '{}'", last));
        }
        if owners.contains(first) {
            return Err(format!("DNS CNAME loop detected at '{}'", first));
        }
        owners.push(first.clone());
    }
    let last = owners.last().cloned().unwrap_or_default();
    if answers
        .iter()
        .any(|r| r.rtype == DNS_TYPE_CNAME && r.owner == last)
    {
        return Err(format!(
            "DNS CNAME chain for '{}' exceeded {} hops",
            qname, DNS_MAX_CNAME_CHAIN
        ));
    }
    Ok(owners)
}

/// Records of `rtype` that answer `qname` (directly or via its CNAME chain).
fn relevant_records(qname: &str, rtype: u16, answers: &[DnsRecord]) -> Result<Vec<DnsRecord>, String> {
    let owners = dns_answer_owners(qname, answers)?;
    Ok(answers
        .iter()
        .filter(|r| r.rtype == rtype && owners.contains(&r.owner))
        .cloned()
        .collect())
}

/// RFC 1035 `TXT` lookup for `dns-01` (RFC 8555 §8.4): multi-chunk character-strings inside each
/// TXT RR are concatenated; only records owned by `qname` (or its CNAME chain) count.
pub fn query_dns_txt_records(resolver_addr: &str, qname: &str) -> Result<Vec<String>, String> {
    let resp = dns_query(resolver_addr, qname, DNS_TYPE_TXT)?;
    let mut out = Vec::new();
    for rec in relevant_records(qname, DNS_TYPE_TXT, &resp.answers)? {
        let rdata = &rec.rdata;
        let mut rpos = 0usize;
        let mut joined = Vec::new();
        while rpos < rdata.len() {
            let slen = rdata[rpos] as usize;
            rpos += 1;
            let chunk = rdata
                .get(rpos..rpos + slen)
                .ok_or("truncated DNS TXT character-string")?;
            joined.extend_from_slice(chunk);
            rpos += slen;
        }
        if let Ok(txt) = String::from_utf8(joined) {
            out.push(txt);
        }
    }
    Ok(out)
}

/// One parsed CAA property (RFC 8659 §4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaaProperty {
    pub critical: bool,
    pub tag: String,
    pub value: String,
}

pub(crate) fn parse_caa_rdata(rdata: &[u8]) -> Result<CaaProperty, String> {
    let flags = *rdata.first().ok_or("empty CAA RDATA")?;
    let tag_len = *rdata.get(1).ok_or("truncated CAA RDATA")? as usize;
    if tag_len == 0 || tag_len > 15 {
        return Err("invalid CAA tag length".into());
    }
    let tag = rdata.get(2..2 + tag_len).ok_or("truncated CAA tag")?;
    if !tag.iter().all(u8::is_ascii_alphanumeric) {
        return Err("invalid CAA tag".into());
    }
    Ok(CaaProperty {
        critical: flags & 0x80 != 0,
        tag: String::from_utf8_lossy(tag).to_ascii_lowercase(),
        value: String::from_utf8_lossy(&rdata[2 + tag_len..]).into_owned(),
    })
}

/// Applies RFC 8659 §4.2/§4.3 to the relevant CAA RRset of a domain.
pub fn evaluate_caa_rrset(
    props: &[CaaProperty],
    wildcard: bool,
    issuer_domain: &str,
) -> Result<(), String> {
    if let Some(p) = props
        .iter()
        .find(|p| p.critical && !matches!(p.tag.as_str(), "issue" | "issuewild" | "iodef"))
    {
        return Err(format!(
            "CAA_FORBIDDEN: unknown critical CAA property '{}'",
            p.tag
        ));
    }
    let issuewild: Vec<&CaaProperty> = props.iter().filter(|p| p.tag == "issuewild").collect();
    let issue: Vec<&CaaProperty> = props.iter().filter(|p| p.tag == "issue").collect();
    let relevant = if wildcard && !issuewild.is_empty() {
        issuewild
    } else {
        issue
    };
    if relevant.is_empty() {
        return Ok(()); // only iodef / unrecognized non-critical properties: unrestricted
    }
    // RFC 8659 §4.2 / RFC 8657: this verifier does not yet evaluate CAA parameters (such as
    // `accounturi=` or `validationmethods=`), so fail closed and treat any record carrying
    // non-empty parameters after `;` as non-authorizing rather than silently ignoring them.
    let permitted = relevant.iter().any(|p| {
        let mut parts = p.value.splitn(2, ';');
        let issuer = parts.next().unwrap_or_default().trim();
        let params = parts.next().unwrap_or_default().trim();
        issuer.eq_ignore_ascii_case(issuer_domain) && params.is_empty()
    });
    if permitted {
        Ok(())
    } else {
        Err(format!(
            "CAA_FORBIDDEN: CAA records do not authorize '{}' to issue{}",
            issuer_domain,
            if wildcard { " wildcard certificates" } else { "" }
        ))
    }
}

/// RFC 8659 CAA check for `domain` (`*.example.com` checks `issuewild` at `example.com`): climbs
/// from the name towards (but excluding) the root, evaluating the first non-empty CAA RRset.
/// Lookup failures (timeouts, SERVFAIL, malformed answers) DENY issuance (fail closed).
pub fn check_caa_issuance(
    resolver_addr: &str,
    domain: &str,
    issuer_domain: &str,
) -> Result<(), String> {
    let (base, wildcard) = match domain.strip_prefix("*.") {
        Some(b) => (b, true),
        None => (domain, false),
    };
    let base = base.trim_end_matches('.').to_ascii_lowercase();
    if !is_safe_dns_name(&base) {
        return Err(format!("CAA check rejected: invalid domain '{}'", domain));
    }
    let mut name = base.as_str();
    loop {
        let resp = dns_query(resolver_addr, name, DNS_TYPE_CAA)
            .map_err(|e| format!("CAA_LOOKUP_FAILED for '{}': {}", name, e))?;
        let matched = relevant_records(name, DNS_TYPE_CAA, &resp.answers)
            .map_err(|e| format!("CAA_LOOKUP_FAILED for '{}': {}", name, e))?;
        let props: Vec<CaaProperty> = matched
            .iter()
            .map(|r| parse_caa_rdata(&r.rdata))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("CAA_LOOKUP_FAILED for '{}': {}", name, e))?;
        if !props.is_empty() {
            return evaluate_caa_rrset(&props, wildcard, issuer_domain);
        }
        match name.split_once('.') {
            Some((_, parent)) if !parent.is_empty() => name = parent,
            _ => return Ok(()), // no CAA anywhere up the tree: issuance unrestricted
        }
    }
}

/// First `nameserver` from `/etc/resolv.conf` as `ip:53` (used for CAA when no `--dns-resolver`).
pub fn system_dns_resolver() -> Option<String> {
    let conf = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    conf.lines().find_map(|line| {
        let mut it = line.split_whitespace();
        if it.next()? != "nameserver" {
            return None;
        }
        let ip: IpAddr = it.next()?.split('%').next()?.parse().ok()?;
        Some(SocketAddr::new(ip, 53).to_string())
    })
}

/// Compaction threshold (`TS-09`) for single-host replica WAL tombstone files.
pub(super) const WAL_COMPACT_MIN_LINES: usize = 4_096;
