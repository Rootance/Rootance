//! Small record client for isolated deployments. Keep application data validation
//! separate from consensus and authenticate every read against local pins.
use rta_core::{
    chain_kernel::{AccountId, SignedPasskeyTx, SystemPrimitivePayload},
    light_client::{verify_app_master_wire, AppMasterUse, SimplexVerifierTrust},
    pq_tkd::{PqTransportPublicKey, TransportKeyRef, TkdEnvelope, TkdIdentityScope},
    records::*,
    wire_codec::{
        to_json_value, AdmissionResponse, ApiError, GasQuoteView, ValidatorStatusResponse,
        WireFormat,
    },
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, VecDeque},
    io::{ErrorKind, Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{Mutex, OnceLock},
    time::Duration,
};

pub mod dmsg;
#[cfg(feature = "mobile")]
pub mod mobile;
pub mod pq_auth;
#[cfg(feature = "mobile")]
uniffi::setup_scaffolding!();

const MAX_KEEPALIVE_ADDRS: usize = 32;
const MAX_KEEPALIVE_PER_ADDR: usize = 4;
const MAX_CACHED_VERIFIED_ANCHORS: usize = 16;

fn keepalive_pool() -> &'static Mutex<BTreeMap<SocketAddr, Vec<TcpStream>>> {
    static POOL: OnceLock<Mutex<BTreeMap<SocketAddr, Vec<TcpStream>>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn checkout_keepalive(addr: &SocketAddr) -> Option<TcpStream> {
    let mut guard = keepalive_pool().lock().ok()?;
    guard.get_mut(addr).and_then(Vec::pop)
}

fn checkin_keepalive(addr: SocketAddr, stream: TcpStream) {
    let Ok(mut guard) = keepalive_pool().lock() else {
        return;
    };
    if !guard.contains_key(&addr) && guard.len() >= MAX_KEEPALIVE_ADDRS {
        if let Some(first_key) = guard.keys().next().copied() {
            guard.remove(&first_key);
        }
    }
    let bucket = guard.entry(addr).or_default();
    if bucket.len() < MAX_KEEPALIVE_PER_ADDR {
        bucket.push(stream);
    }
}

type VerifiedAnchorCacheEntry = (([u8; 32], [u8; 32]), (u64, u64, [u8; 32]));

fn verified_anchor_cache() -> &'static Mutex<VecDeque<VerifiedAnchorCacheEntry>> {
    static CACHE: OnceLock<Mutex<VecDeque<VerifiedAnchorCacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_CACHED_VERIFIED_ANCHORS)))
}

fn compute_trust_fingerprint(chain_id: &str, trust: &SimplexVerifierTrust<'_>) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"RTA-SDK-TRUST-FP-V1|");
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    h.update([u8::from(trust.allow_unpinned)]);
    match trust.pinned_validator_set_digest {
        Some(d) => {
            h.update([1]);
            h.update(d);
        }
        None => h.update([0]),
    }
    match trust.pinned_wots_validator_root {
        Some(r) => {
            h.update([1]);
            h.update(r);
        }
        None => h.update([0]),
    }
    match trust.cached_validator_pks {
        Some(pks) => {
            h.update([1]);
            h.update((pks.len() as u32).to_be_bytes());
            for pk in pks {
                h.update(pk);
            }
        }
        None => h.update([0]),
    }
    match trust.trusted_landmarks {
        Some(lms) => {
            h.update([1]);
            h.update((lms.len() as u32).to_be_bytes());
            for (&id, lm) in lms {
                h.update(id.to_be_bytes());
                h.update((lm.chain_id.len() as u32).to_be_bytes());
                h.update(lm.chain_id.as_bytes());
                h.update(lm.landmark_id.to_be_bytes());
                h.update(lm.tree_size.to_be_bytes());
                h.update(*lm.post_header_log_root);
            }
        }
        None => h.update([0]),
    }
    h.finalize().into()
}

enum HttpAttemptError {
    Retryable(String),
    Fatal(String),
}

fn exchange_over_stream(
    conn: &mut TcpStream,
    addr: SocketAddr,
    path: &str,
    payload: Option<&[u8]>,
    cbor: bool,
) -> Result<(Vec<u8>, bool), HttpAttemptError> {
    if path
        .bytes()
        .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return Err(HttpAttemptError::Fatal(
            "invalid control character in HTTP path".into(),
        ));
    }
    let method = if payload.is_some() { "POST" } else { "GET" };
    let body = payload.unwrap_or_default();
    let fmt = if cbor {
        WireFormat::Cbor
    } else {
        WireFormat::Json
    };
    let accept = fmt.content_type();
    let ct_header = if payload.is_some() {
        format!("Content-Type: {accept}\r\n")
    } else {
        String::new()
    };
    let head = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Accept: {accept}\r\n\
         {ct_header}\
         Content-Length: {}\r\n\
         Connection: keep-alive\r\n\r\n",
        body.len()
    );
    conn.write_all(head.as_bytes())
        .map_err(|e| HttpAttemptError::Retryable(e.to_string()))?;
    if !body.is_empty() {
        conn.write_all(body)
            .map_err(|e| HttpAttemptError::Retryable(e.to_string()))?;
    }
    conn.flush()
        .map_err(|e| HttpAttemptError::Retryable(e.to_string()))?;

    const MAX_HEADER_BYTES: usize = 64 * 1024;
    const LIMIT: usize = 16 * 1024 * 1024;
    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        match conn.read(&mut chunk) {
            Ok(0) => {
                if raw.is_empty() {
                    return Err(HttpAttemptError::Retryable(
                        "idle keep-alive socket closed by server".into(),
                    ));
                }
                return Err(HttpAttemptError::Fatal(
                    "invalid HTTP response (EOF before headers)".into(),
                ));
            }
            Ok(n) => {
                let search_from = raw.len().saturating_sub(3);
                raw.extend_from_slice(&chunk[..n]);
                if let Some(pos) = raw[search_from..].windows(4).position(|s| s == b"\r\n\r\n") {
                    break search_from + pos;
                }
                if raw.len() > MAX_HEADER_BYTES {
                    return Err(HttpAttemptError::Fatal(
                        "HTTP response headers exceeded 64 KiB".into(),
                    ));
                }
            }
            Err(e) => {
                // After a timeout the server may still be working on the request.
                let timed_out = matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut);
                if raw.is_empty() && !timed_out {
                    return Err(HttpAttemptError::Retryable(e.to_string()));
                }
                return Err(HttpAttemptError::Fatal(e.to_string()));
            }
        }
    };

    let header_str =
        std::str::from_utf8(&raw[..header_end]).map_err(|e| HttpAttemptError::Fatal(e.to_string()))?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| HttpAttemptError::Fatal("missing HTTP status".into()))?;
    let code = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| HttpAttemptError::Fatal("missing HTTP status".into()))?
        .to_string();

    let mut content_length: Option<usize> = None;
    let mut conn_close = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
            if kt.eq_ignore_ascii_case("transfer-encoding") {
                return Err(HttpAttemptError::Fatal(
                    "unsupported Transfer-Encoding in HTTP response".into(),
                ));
            } else if kt.eq_ignore_ascii_case("content-length") {
                if content_length.is_some() {
                    return Err(HttpAttemptError::Fatal(
                        "duplicate Content-Length in HTTP response".into(),
                    ));
                }
                let parsed = vt
                    .parse::<usize>()
                    .map_err(|_| HttpAttemptError::Fatal("invalid Content-Length".into()))?;
                content_length = Some(parsed);
            } else if kt.eq_ignore_ascii_case("connection") {
                conn_close = vt.to_ascii_lowercase().contains("close");
            }
        }
    }

    let body_start = header_end + 4;
    let (resp_bytes, can_recycle) = if let Some(cl) = content_length {
        if cl > LIMIT {
            return Err(HttpAttemptError::Fatal("oversized reply".into()));
        }
        let already = raw.len().saturating_sub(body_start);
        if already > cl {
            return Err(HttpAttemptError::Fatal(
                "unexpected trailing bytes past Content-Length".into(),
            ));
        }
        let target_total = body_start + cl;
        while raw.len() < target_total {
            let need = (target_total - raw.len()).min(chunk.len());
            match conn.read(&mut chunk[..need]) {
                Ok(0) => {
                    return Err(HttpAttemptError::Fatal(
                        "truncated HTTP response body".into(),
                    ))
                }
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
                Err(e) => return Err(HttpAttemptError::Fatal(e.to_string())),
            }
        }
        (raw[body_start..target_total].to_vec(), !conn_close)
    } else {
        loop {
            match conn.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if (raw.len() - body_start).saturating_add(n) > LIMIT {
                        return Err(HttpAttemptError::Fatal("oversized reply".into()));
                    }
                    raw.extend_from_slice(&chunk[..n]);
                }
                Err(e) => return Err(HttpAttemptError::Fatal(e.to_string())),
            }
        }
        (raw[body_start..].to_vec(), false)
    };

    if !matches!(code.as_str(), "200" | "202") {
        let reason = fmt
            .decode::<ApiError>(&resp_bytes)
            .and_then(|e| to_json_value(&e))
            .map(|v| v.to_string())
            .unwrap_or_else(|_| String::from_utf8_lossy(&resp_bytes).into_owned());
        return Err(HttpAttemptError::Fatal(format!("HTTP {code} {reason}")));
    }
    Ok((resp_bytes, can_recycle))
}

/// Local test transport. Remote deployments can use their own authenticated
/// transport with the same canonical CBOR requests and AppProof verifier.
pub struct LocalClient<'a> {
    pub addr: SocketAddr,
    pub chain_id: &'a str,
    pub trust: SimplexVerifierTrust<'a>,
}

impl LocalClient<'_> {
    fn decorate_app_path(&self, base_path: &str, min_height: u64) -> String {
        let mut params = Vec::new();
        if self.trust.cached_validator_pks.is_some() {
            params.push("omit_pks=1".to_string());
        }
        if let Some(lms) = self.trust.trusted_landmarks {
            if let Some((&lm_id, lm)) = lms.last_key_value() {
                if min_height <= lm.tree_size {
                    params.push(format!("known_landmark={lm_id}"));
                }
            }
        }
        if params.is_empty() {
            base_path.to_string()
        } else {
            let sep = if base_path.contains('?') { '&' } else { '?' };
            format!("{base_path}{sep}{}", params.join("&"))
        }
    }

    fn verify_proof_batch_cached(
        &self,
        proof: &AppProof,
        queries: &[AppQuery],
    ) -> Result<Vec<VerifiedAppView>, String> {
        let anchor_bytes = cbor2::to_canonical_vec(&proof.anchor).map_err(|e| e.to_string())?;
        let anchor_digest: [u8; 32] = Sha256::digest(&anchor_bytes).into();
        let trust_fp = compute_trust_fingerprint(self.chain_id, &self.trust);
        let key = (trust_fp, anchor_digest);
        let cached_meta = verified_anchor_cache()
            .lock()
            .ok()
            .and_then(|guard| guard.iter().rev().find(|(k, _)| *k == key).map(|(_, m)| *m));
        let meta = match cached_meta {
            Some(m) => m,
            None => {
                let verified = proof.anchor.verify_anchor(self.chain_id, &self.trust)?;
                if let Ok(mut guard) = verified_anchor_cache().lock() {
                    if !guard.iter().any(|(k, _)| *k == key) {
                        if guard.len() >= MAX_CACHED_VERIFIED_ANCHORS {
                            guard.pop_front();
                        }
                        guard.push_back((key, verified));
                    }
                }
                verified
            }
        };
        proof.verify_batch_at_verified_anchor(queries, meta)
    }

    fn exchange(&self, path: &str, payload: Option<&[u8]>, cbor: bool) -> Result<Vec<u8>, String> {
        if !self.addr.ip().is_loopback() {
            return Err("local records client requires loopback".into());
        }
        let timeout = Duration::from_secs(20);
        let io = |e: std::io::Error| e.to_string();
        if let Some(mut pooled) = checkout_keepalive(&self.addr) {
            let _ = pooled.set_read_timeout(Some(timeout));
            let _ = pooled.set_write_timeout(Some(timeout));
            match exchange_over_stream(&mut pooled, self.addr, path, payload, cbor) {
                Ok((bytes, can_recycle)) => {
                    if can_recycle {
                        checkin_keepalive(self.addr, pooled);
                    }
                    return Ok(bytes);
                }
                Err(HttpAttemptError::Retryable(_)) => {}
                Err(HttpAttemptError::Fatal(e)) => return Err(e),
            }
        }
        let mut conn = TcpStream::connect_timeout(&self.addr, timeout).map_err(io)?;
        let _ = conn.set_nodelay(true);
        conn.set_read_timeout(Some(timeout)).map_err(io)?;
        conn.set_write_timeout(Some(timeout)).map_err(io)?;
        match exchange_over_stream(&mut conn, self.addr, path, payload, cbor) {
            Ok((bytes, can_recycle)) => {
                if can_recycle {
                    checkin_keepalive(self.addr, conn);
                }
                Ok(bytes)
            }
            Err(HttpAttemptError::Retryable(e) | HttpAttemptError::Fatal(e)) => Err(e),
        }
    }
    pub fn submit(&self, tx: &SignedPasskeyTx) -> Result<Value, String> {
        let supported = match &tx.payload {
            SystemPrimitivePayload::Records { .. }
            | SystemPrimitivePayload::RegisterAccount { .. }
            | SystemPrimitivePayload::RotateOrAddPasskey { .. }
            | SystemPrimitivePayload::RevokePasskey { .. }
            | SystemPrimitivePayload::SetGuardianRecovery { .. }
            | SystemPrimitivePayload::StageAccountRecovery { .. }
            | SystemPrimitivePayload::VetoAccountRecovery { .. }
            | SystemPrimitivePayload::ExecuteAccountRecovery { .. }
            | SystemPrimitivePayload::SetInlinePqAuthAnchor { .. }
            | SystemPrimitivePayload::BatchRegisterAccounts { .. } => true,
            SystemPrimitivePayload::RequestThresholdX509Cert {
                org_claim_ref: Some(claim),
                validity_days_override,
                shortlived,
                profile,
                ..
            } => {
                certificate_days(*shortlived, *validity_days_override, Some(claim), *profile)?;
                true
            }
            SystemPrimitivePayload::DeriveTkdIdentityKey {
                scope: TkdIdentityScope::AccountPrivate { owner },
                dacme_attestations,
                app_read_deps,
                ..
            } => *owner == tx.sender && dacme_attestations.is_empty() && app_read_deps.is_empty(),
            SystemPrimitivePayload::DeriveTkdByKey {
                scope,
                app_read_deps,
                transport: TransportKeyRef::Inline { .. },
                ..
            } => {
                scope.validate_app_deps(app_read_deps)?;
                scope.app_reference()?.is_some()
                    || matches!(scope,TkdIdentityScope::AccountPrivate{owner} if *owner==tx.sender)
            }
            _ => false,
        };
        if tx.chain_id != self.chain_id || !supported {
            return Err("unexpected chain or action".into());
        }
        let bytes = cbor2::to_canonical_vec(tx).map_err(|e| e.to_string())?;
        let resp_bytes = self.exchange("/chain/tx", Some(&bytes), true)?;
        let adm: AdmissionResponse = WireFormat::Cbor.decode(&resp_bytes)?;
        to_json_value(&adm)
    }
    /// Authenticate the current identity master before writing a new envelope.
    /// The key id can come from discovery. The directory proof must select it.
    pub fn seal_app(
        &self,
        master: [u8; 32],
        min_height: u64,
        target: CollectionRef,
        suffix: &str,
        plaintext: &[u8],
    ) -> Result<TkdEnvelope, String> {
        let scope = TkdIdentityScope::from(target);
        scope.extraction_input(self.chain_id, suffix)?;
        let (_, _, mpk) = self.app_master(&master, min_height, AppMasterUse::Encrypt)?;
        mpk.seal(
            self.chain_id,
            scope,
            suffix,
            plaintext,
            &mut rta_core::ring::os_seeded_rng(),
        )
    }

    /// Return a payload to sign. Retain the transport secret for local recovery.
    pub fn app_order(
        &self,
        envelope: &[u8],
        min_height: u64,
        tpk: PqTransportPublicKey,
        deps: Vec<[u8; 32]>,
    ) -> Result<SystemPrimitivePayload, String> {
        let e = TkdEnvelope::from_canonical_bytes(envelope)?;
        if e.chain_id != self.chain_id || e.scope.app_reference()?.is_none() {
            return Err("wrong application envelope".into());
        }
        let app_read_deps = deps.into_iter().map(Into::into).collect::<Vec<_>>();
        e.scope.validate_app_deps(&app_read_deps)?;
        tpk.validate()?;
        self.app_master(&e.master_key_id, min_height, AppMasterUse::Extract)?;
        Ok(SystemPrimitivePayload::DeriveTkdByKey {
            master_key_id: e.master_key_id,
            scope: e.scope,
            sub_identity: e.identity,
            transport: TransportKeyRef::Inline { tpk },
            app_read_deps,
        })
    }

    fn app_master(
        &self,
        key: &[u8; 32],
        min_height: u64,
        usage: AppMasterUse,
    ) -> Result<rta_core::light_client::VerifiedTkdMaster, String> {
        let path = format!("/pki/tkd/keys/{}", hex::encode(key));
        let raw = self.exchange(&path, None, true)?;
        verify_app_master_wire(
            WireFormat::Cbor,
            &raw,
            self.chain_id,
            min_height,
            &self.trust,
            key,
            usage,
        )
    }

    /// Live next-block prices, as reported by the node. Use them as signed spending limits.
    pub fn gas_quote(&self) -> Result<GasQuoteView, String> {
        let raw = self.exchange("/chain/status", None, true)?;
        WireFormat::Cbor
            .decode::<ValidatorStatusResponse>(&raw)?
            .gas_quote
            .ok_or_else(|| "node does not publish a Gas quote".into())
    }

    /// Check both record responses before signing the CSR-derived payload.
    /// Both claims share one archive read and one finality anchor. The payload's `max_gas` is the
    /// live [`Self::gas_quote`], so a later congestion rise is refused instead of charged.
    pub fn organization_order(
        &self,
        subscriber: AccountId,
        claim: OrgClaimInputRef,
        min_height: u64,
        profile: &str,
        csr_der: &[u8],
        attestations: Vec<rta_core::pki_chain::DAcmeReplicaAttestation>,
    ) -> Result<SystemPrimitivePayload, String> {
        claim.state_keys()?;
        let query = |r: &CollectionRef, key: &[u8]| AppQuery {
            owner: r.ns_owner.clone(),
            slug: r.collection_slug.clone(),
            key: Some(key.to_vec().into()),
        };
        let queries = [
            query(&claim.accreditation_ref, claim.ra_slug.as_bytes()),
            query(&claim.org_claims, &claim.claim_key),
        ];
        let pair = self
            .proofs_at(&queries, min_height)?
            .0
            .split_batch(&queries)?;
        let verified = verify_organization_claim(
            self.chain_id,
            &self.trust,
            min_height,
            &claim,
            subscriber,
            &pair[0],
            &pair[1],
        )?;
        let max_gas = self
            .gas_quote()?
            .threshold_x509(organization_shortlived(profile)?);
        let payload =
            organization_request_from_csr(profile, claim, csr_der, attestations, max_gas)?;
        if let SystemPrimitivePayload::RequestThresholdX509Cert {
            profile,
            dns_sans,
            uri_sans,
            ..
        } = &payload
        {
            verified.check_sans(subscriber, *profile, dns_sans, uri_sans)?;
        }
        Ok(payload)
    }

    fn proofs_at(&self, queries: &[AppQuery], min_height: u64) -> Result<(AppProof, usize), String> {
        let base = AppQuery::batch_path(queries)?;
        let path = self.decorate_app_path(&base, min_height);
        for attempt in 0..3 {
            match self.exchange(&path, None, true) {
                Err(e) if attempt < 2 && e.starts_with("HTTP 503 ") => continue,
                result => {
                    let batch: AppProof = cbor2::from_slice(&result?).map_err(|e| e.to_string())?;
                    return Ok((batch, attempt + 1));
                }
            }
        }
        unreachable!()
    }
    pub fn read_many(
        &self,
        queries: &[AppQuery],
        min_height: u64,
    ) -> Result<Vec<VerifiedAppView>, String> {
        self.read_many_with_attempts(queries, min_height)
            .map(|(views, _)| views)
    }
    /// Return verified views and the number of complete HTTP attempts, including retries.
    pub fn read_many_with_attempts(
        &self,
        queries: &[AppQuery],
        min_height: u64,
    ) -> Result<(Vec<VerifiedAppView>, usize), String> {
        let (proofs, attempts) = self.proofs_at(queries, min_height)?;
        let views = self.verify_proof_batch_cached(&proofs, queries)?;
        if views.iter().any(|view| view.height < min_height) {
            return Err("stale record batch".into());
        }
        Ok((views, attempts))
    }
    /// Fetches a complete, self-contained proof (`validator_pks` included, no landmark elision)
    /// suitable for offline archiving or forwarding to verifiers without local session caches.
    pub fn proof(&self, query: &AppQuery, cbor: bool) -> Result<Vec<u8>, String> {
        self.exchange(&query.path()?, None, cbor)
    }

    /// Fetches a complete, self-contained batch proof suitable for standalone offline verification.
    pub fn proofs(&self, queries: &[AppQuery], cbor: bool) -> Result<Vec<u8>, String> {
        self.exchange(&AppQuery::batch_path(queries)?, None, cbor)
    }

    /// Fetches a compact session-decorated proof (`?omit_pks=1` and/or `known_landmark=<id>` when
    /// configured in [`Self::trust`]) for immediate verification against `self.trust`.
    pub fn proof_compact(
        &self,
        query: &AppQuery,
        min_height: u64,
        cbor: bool,
    ) -> Result<Vec<u8>, String> {
        let path = self.decorate_app_path(&query.path()?, min_height);
        self.exchange(&path, None, cbor)
    }

    pub fn read(&self, query: &AppQuery, min_height: u64) -> Result<VerifiedAppView, String> {
        let proof: AppProof =
            cbor2::from_slice(&self.proof_compact(query, min_height, true)?)
                .map_err(|e| e.to_string())?;
        let view = self
            .verify_proof_batch_cached(&proof, std::slice::from_ref(query))?
            .pop()
            .ok_or_else(|| "missing record view".to_string())?;
        if view.height < min_height {
            return Err("stale record proof".into());
        }
        Ok(view)
    }
}

pub fn reference(owner: AccountId, slug: &str, instance: u64, policy: u64) -> CollectionRef {
    CollectionRef {
        ns_owner: NamespaceOwner::Account {
            owner_account: owner,
        },
        collection_slug: slug.into(),
        expected_instance_id: instance,
        expected_policy_seq: policy,
    }
}

pub fn request(target: CollectionRef, action: RecordAction, max_debit_gas: u64) -> RecordRequest {
    RecordRequest {
        target,
        action,
        max_debit_gas,
        projection: Default::default(),
        read_collections: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rta_core::{light_client::TrustedLandmarkAnchor, ring::PK_BYTES};
    use serde_bytes::ByteArray;
    use std::net::TcpListener;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    #[test]
    fn records_phase4_sdk_rejects_truncated_body_reuses_keepalive_and_decorates_queries() {
        // 1. Verify query parameter decoration (`?omit_pks=1` + `known_landmark=<max_id>`).
        let dummy_pks = [[0x11u8; PK_BYTES]];
        let mut lms = BTreeMap::new();
        lms.insert(
            3,
            TrustedLandmarkAnchor {
                chain_id: "rta-test".into(),
                landmark_id: 3,
                tree_size: 64,
                post_header_log_root: ByteArray::new([0x22; 32]),
            },
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = LocalClient {
            addr,
            chain_id: "rta-test",
            trust: SimplexVerifierTrust {
                cached_validator_pks: Some(&dummy_pks),
                trusted_landmarks: Some(&lms),
                ..Default::default()
            },
        };
        assert_eq!(
            client.decorate_app_path("/chain/app/collection/sys:gov/config/proof", 50),
            "/chain/app/collection/sys:gov/config/proof?omit_pks=1&known_landmark=3"
        );
        // Above landmark tree_size (65 > 64), known_landmark is omitted so tip reads avoid redundant lookup.
        assert_eq!(
            client.decorate_app_path("/chain/app/collection/sys:gov/config/proof", 65),
            "/chain/app/collection/sys:gov/config/proof?omit_pks=1"
        );

        // 2. Verify HTTP/1.1 Keep-Alive socket reuse across two requests + truncated Content-Length rejection (`R-05`).
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = Arc::clone(&accepts);
        let srv = std::thread::spawn(move || {
            let (mut s1, _) = listener.accept().unwrap();
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 1024];
            for idx in 0..2 {
                let mut head = Vec::new();
                loop {
                    let n = s1.read(&mut buf).unwrap();
                    assert!(n > 0);
                    head.extend_from_slice(&buf[..n]);
                    if head.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let body = format!("{{\"req\":{idx}}}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                    body.len()
                );
                s1.write_all(resp.as_bytes()).unwrap();
            }
            // Drop s1 so the next request triggers transparent Keep-Alive reconnect onto s2!
            drop(s1);

            let (mut s2, _) = listener.accept().unwrap();
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            let mut head = Vec::new();
            loop {
                let n = s2.read(&mut buf).unwrap();
                assert!(n > 0);
                head.extend_from_slice(&buf[..n]);
                if head.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            // Declare Content-Length: 64, but close after 10 bytes (`R-05`).
            s2.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 64\r\nConnection: keep-alive\r\n\r\n0123456789",
            )
            .unwrap();
        });

        let r0 = client.exchange("/test/0", None, false).unwrap();
        assert_eq!(r0, br#"{"req":0}"#);
        let r1 = client.exchange("/test/1", None, false).unwrap();
        assert_eq!(r1, br#"{"req":1}"#);
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "second request must reuse pooled Keep-Alive socket"
        );

        let err = client.exchange("/test/truncated", None, true).unwrap_err();
        assert!(
            err.contains("truncated HTTP response body"),
            "expected truncated body rejection, got: {err}"
        );
        assert_eq!(accepts.load(Ordering::SeqCst), 2);
        srv.join().unwrap();
    }

    /// The server may still process the request, so it must not get the same request again.
    #[test]
    fn a_read_timeout_is_not_retryable() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut conn = TcpStream::connect(addr).unwrap();
        conn.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let result = exchange_over_stream(&mut conn, addr, "/chain/tx", Some(b"tx"), true);
        assert!(matches!(result, Err(HttpAttemptError::Fatal(_))));
    }

    #[test]
    fn rejected_requests_report_the_decoded_api_error() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            // Drain the whole request, or closing the socket resets the connection.
            let (mut seen, mut buf) = (Vec::new(), [0u8; 1024]);
            while !seen.ends_with(b"\r\n\r\ntx") {
                let n = s.read(&mut buf).unwrap();
                assert!(n > 0);
                seen.extend_from_slice(&buf[..n]);
            }
            let body = WireFormat::Cbor.encode(&ApiError::new("BAD_NONCE")).unwrap();
            write!(
                s,
                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            s.write_all(&body).unwrap();
        });
        let mut conn = TcpStream::connect(addr).unwrap();
        match exchange_over_stream(&mut conn, addr, "/chain/tx", Some(b"tx"), true) {
            Err(HttpAttemptError::Fatal(e)) => assert_eq!(e, r#"HTTP 400 {"error":"BAD_NONCE"}"#),
            _ => panic!("expected a fatal HTTP error"),
        }
        srv.join().unwrap();
    }

    #[test]
    fn proof_exports_standalone_path_while_proof_compact_decorates() {
        let dummy_pks = [[0x11u8; PK_BYTES]];
        let mut lms = BTreeMap::new();
        lms.insert(
            3,
            TrustedLandmarkAnchor {
                chain_id: "rta-test".into(),
                landmark_id: 3,
                tree_size: 64,
                post_header_log_root: ByteArray::new([0x22; 32]),
            },
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = LocalClient {
            addr,
            chain_id: "rta-test",
            trust: SimplexVerifierTrust {
                cached_validator_pks: Some(&dummy_pks),
                trusted_landmarks: Some(&lms),
                ..Default::default()
            },
        };
        let query = AppQuery {
            owner: NamespaceOwner::gov(),
            slug: "config".into(),
            key: None,
        };
        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut seen_paths = Vec::new();
            let mut buf = [0u8; 1024];
            for _ in 0..2 {
                let mut head = Vec::new();
                loop {
                    let n = s.read(&mut buf).unwrap();
                    assert!(n > 0);
                    head.extend_from_slice(&buf[..n]);
                    if head.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let first_line = String::from_utf8_lossy(&head)
                    .lines()
                    .next()
                    .unwrap()
                    .to_string();
                seen_paths.push(first_line);
                s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\nContent-Length: 1\r\nConnection: keep-alive\r\n\r\n\xa0",
                )
                .unwrap();
            }
            seen_paths
        });

        let _ = client.proof(&query, true).unwrap();
        let _ = client.proof_compact(&query, 50, true).unwrap();
        let seen = srv.join().unwrap();
        assert_eq!(
            seen[0],
            "GET /chain/app/collection/sys:gov/config/proof HTTP/1.1"
        );
        assert_eq!(
            seen[1],
            "GET /chain/app/collection/sys:gov/config/proof?omit_pks=1&known_landmark=3 HTTP/1.1"
        );
    }
}
