//! `rta-cli` (`v0.5.0`) — Zero-Dependency User & Developer CLI for Rootance.
//!
//! Supports:
//! - Post-quantum `ML-DSA-65` (`COSE -49`, RFC 9964) & classical `ES256` (`COSE -7`, P-256) keygen
//! - High-speed parallel zero-private-key vanity `AccountId` mining (`vanity`, `keygen --prefix/--suffix`)
//! - Devnet faucet funding & account inspection (balances, pure-BME `Gas`, `COSE_Key`)
//! - Signed `COSE_Sign1` on-chain transactions via **CBOR (`application/cbor`, `cbor2`)** or JSON:
//!   `burn-gas`, `transfer-gas`, `transfer`, `bond`, `unbond`, `claim`, `delegate`, `undelegate`,
//!   `add-key`, `revoke-key`, `register-account`, `set-guardian`
//! - Track B **`PQ-ICCSA`** register / rotate / get / revoke (JWS authenticated)
//! - Track B **Module-MP12 Offline `PQ-TKD` V3** (`tkd keygen-tpk|register-tpk|reserve-use|encrypt|request-key|extract-key|recover-key|decrypt|derive`)
//! - Dual-Track **IETF PLANTS MTC** (`draft-ietf-plants-merkle-tree-certs-09`) `C2SP mtc-tlog` fetch
//! - Offline cryptographic **`verify cert`** (RFC 9881 `ML-DSA-65`) and **`mtc-verify` / `verify mtc`**
//!   (mandatory clock-anchored 12-step IETF PLANTS verifier for Standalone & 0-sig Landmark-Relative MTCs)

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use cbor2::Cbor;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner};
use p256::ecdsa::signature::Signer as P256Signer;
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey};
use rta_core::account_id::{
    canonicalize_public_key_bytes, mine_vanity_account_id, parse_u128_nonce_str,
    try_derive_user_account_id, VanityFilter,
};
use rta_core::acme_server::{
    AcmeJwk, FaucetHttpRequest, IccsaRegisterRequest, IccsaRevokeRequest,
    KeyedTkdDeriveHttpRequest, MtcDualTrackTreeHead, TkdDeriveHttpRequest,
};
use rta_core::block::{L1LandmarkAuthProof, L1LandmarkRecord};
use rta_core::chain_kernel::{
    sign_account_registration_pop, sign_passkey_tx_for_chain, AccountId, CosePasskeyAlg,
    PasskeyCredential, SystemPrimitivePayload, DEFAULT_CHAIN_ID, MICRO_RTA,
};
use rta_core::csr::{parse_x509_cert_serial_and_pk, verify_and_extract_x509_cert_serial_and_pk};
use rta_core::light_client::{
    compute_simplex_validator_set_digest, sha3_256_digest, verify_account_proof_wire,
    verify_app_master_wire, verify_l1_landmark_record, verify_randomness_beacon_proof_wire,
    verify_timestamp_token_wire, verify_tkd_legacy_key_status_wire, verify_tkd_master_wire,
    AppMasterUse, PublicTimelockKeyResponse, SimplexStateProofCbor, SimplexVerifierTrust,
    StateProofEnvelope, ThresholdStatusResponse, TrustedLandmarkAnchor,
};
use rta_core::mtc_plants::tiled_log::MtcCheckpoint;
use rta_core::mtc_plants::{
    extract_mtc_x509_serial_and_spki, is_valid_subtree_in_tree,
    parse_unsigned_mtc_ca_certificate_der, verify_mtc_certificate,
    verify_mtc_revocation_status_signature, verify_subtree_consistency_proof, MtcAuthMode,
    MtcCaTrack, MtcCosignerPolicy, MtcVerifierContext, RevokedSerialRange, TrustedCosignerKey,
    TrustedLandmarkSubtree,
};
use rta_core::pq_tkd::{
    client_decrypt_with_tkd_share, client_recover_and_verify_identity_key,
    derive_public_transport_keypair, generate_transport_keypair, try_pq_tkd_encrypt,
    tkd_ibe_decrypt, AggregatedEncryptedTkdShare, PqTransportPublicKey, PqTransportSecretKey,
    PqTkdCiphertext, PqTkdMasterPublicKey, TransportKeyRef, ValidatedTkdMpk,
    TkdDerivedIdentityKeyV3, TkdEnvelope, TkdIdentityScope, DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
};
use rta_core::wire_codec::{
    self, AdmissionResponse, ApiError, ChainAccountView, ChainBlocksPage, IccsaRevokeResponse,
    L1LandmarksPage, ValidatorsRosterResponse, TkdAsyncPendingResponse, WireFormat,
};
use zeroize::{Zeroize, Zeroizing};
use rta_core::ring::os_seeded_rng;
use rta_core::time_util::unix_now_secs;
use rta_core::x509::from_pem;
use rand::RngExt;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_bytes::ByteBuf;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{IsTerminal, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::{Duration, Instant};

mod beacon;
mod chain;
mod iccsa;
mod keys;
mod mtc;
mod threshold;
mod verify;
mod tkd;
mod gov;
mod ov_ev;
mod tkd_delivery;
mod tkd_inputs;

const DEFAULT_URL: &str = "http://127.0.0.1:18880";

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct KeyFile {
    #[cbor(key = 1)]
    version: u32,
    #[cbor(key = 2)]
    cred_id: String,
    #[cbor(key = 3)]
    alg: String, // "ML-DSA-65" | "ES256"
    #[cbor(key = 4)]
    account_id: String,
    #[cbor(key = 5)]
    derivation_nonce: String,
    #[cbor(key = 6)]
    #[serde(alias = "public_key_hex")]
    public_key: ByteBuf,
    #[cbor(key = 7)]
    #[serde(alias = "secret_key_hex")]
    secret_key: ByteBuf,
    #[cbor(key = 8)]
    jwk: AcmeJwk,
}

impl Drop for KeyFile {
    fn drop(&mut self) {
        self.secret_key.as_mut_slice().zeroize();
    }
}

impl KeyFile {
    fn load(path: &str) -> Result<Self, String> {
        let raw = Zeroizing::new(
            fs::read(path).map_err(|e| format!("read key file {}: {}", path, e))?,
        );
        let fmt = detect_input_wire_format(path, &raw);
        if fmt == WireFormat::Json {
            if let Ok(raw_val) = serde_json::from_slice::<Value>(&raw) {
                if let Some(v) = raw_val.get("version").and_then(Value::as_u64) {
                    if v != 5 {
                        return Err(format!(
                            "unsupported keyfile {} version {} (expected 5 for unified AccountId; re-generate with `rta-cli keygen`)",
                            path, v
                        ));
                    }
                }
            }
        }
        let kf: Self = fmt
            .decode(&raw)
            .map_err(|e| format!("parse key file {}: {}", path, e))?;
        if kf.version != 5 {
            return Err(format!(
                "unsupported keyfile {} version {} (expected 5 for unified AccountId; re-generate with `rta-cli keygen`)",
                path, kf.version
            ));
        }
        Ok(kf)
    }

    #[cfg(test)]
    fn save(&self, path: &str) -> Result<(), String> {
        self.save_with_args(&[], path)
    }

    fn save_with_args(&self, args: &[String], path: &str) -> Result<(), String> {
        let _ = write_wire_file(args, path, self, true)?;
        Ok(())
    }

    fn account_id(&self) -> Result<AccountId, String> {
        AccountId::from_base64url(&self.account_id).map_err(|e| e.to_string())
    }

    fn derivation_nonce(&self) -> Result<u128, String> {
        parse_u128_nonce_str(&self.derivation_nonce)
    }

    fn acme_kid(&self, base_url: &str) -> String {
        format!("{}/acme/acct/{}", base_url.trim_end_matches('/'), self.account_id)
    }

    fn sign_registration_pop(&self, chain_id: &str, pq_lock: bool) -> Result<Vec<u8>, String> {
        let acct_id = self.account_id()?;
        let dnonce = self.derivation_nonce()?;
        let pop = match self.alg.as_str() {
            "ML-DSA-65" => {
                if self.secret_key.len() != ml_dsa_65::SK_LEN {
                    return Err("invalid ML-DSA-65 secret key length".into());
                }
                let mut sk_arr = Zeroizing::new([0u8; ml_dsa_65::SK_LEN]);
                sk_arr.copy_from_slice(&self.secret_key);
                let sk = ml_dsa_65::PrivateKey::try_from_bytes(*sk_arr)
                    .map_err(|_| "malformed ML-DSA-65 secret key")?;
                sign_account_registration_pop(
                    chain_id,
                    acct_id,
                    dnonce,
                    &self.cred_id,
                    pq_lock,
                    Some(&sk),
                    None,
                )
            }
            "ES256" => {
                let sk = P256SigningKey::from_slice(&self.secret_key)
                    .map_err(|_| "malformed NIST P-256 secret key")?;
                sign_account_registration_pop(
                    chain_id,
                    acct_id,
                    dnonce,
                    &self.cred_id,
                    pq_lock,
                    None,
                    Some(&sk),
                )
            }
            other => return Err(format!("unsupported alg '{}'", other)),
        };
        Ok(pop)
    }

    fn cose_alg(&self) -> Result<CosePasskeyAlg, String> {
        match self.alg.as_str() {
            "ML-DSA-65" => Ok(CosePasskeyAlg::MlDsa65PostQuantum),
            "ES256" => Ok(CosePasskeyAlg::Es256Classical),
            other => Err(format!("unsupported key alg '{}'", other)),
        }
    }

    fn to_credential(&self) -> Result<PasskeyCredential, String> {
        Ok(PasskeyCredential {
            webauthn_rp_id_sha256: None,
            cred_id: self.cred_id.clone(),
            alg: self.cose_alg()?,
            public_key_bytes: self.public_key.clone(),
        })
    }

    fn sign_ml_dsa_bytes(&self, input: &[u8], context: &[u8]) -> Result<Vec<u8>, String> {
        if self.alg != "ML-DSA-65" {
            return Err("expected ML-DSA-65 credential".into());
        }
        if self.secret_key.len() != ml_dsa_65::SK_LEN {
            return Err("invalid ML-DSA-65 secret key length".into());
        }
        let mut secret = Zeroizing::new([0u8; ml_dsa_65::SK_LEN]);
        secret.copy_from_slice(&self.secret_key);
        let key = ml_dsa_65::PrivateKey::try_from_bytes(*secret).map_err(|e| e.to_string())?;
        Ok(key
            .try_sign(input, context)
            .map_err(|_| "ML-DSA-65 sign failed")?
            .to_vec())
    }

    fn sign_jws_bytes(&self, signing_input: &[u8]) -> Result<Vec<u8>, String> {
        match self.alg.as_str() {
            "ML-DSA-65" => self.sign_ml_dsa_bytes(signing_input, b""),
            "ES256" => {
                let sk = P256SigningKey::from_slice(&self.secret_key)
                    .map_err(|_| "malformed NIST P-256 secret key")?;
                let sig: P256Signature = sk.sign(signing_input);
                Ok(sig.to_bytes().to_vec())
            }
            other => Err(format!("unsupported alg '{}'", other)),
        }
    }

    fn sign_passkey_tx_payload(
        &self,
        chain_id: &str,
        nonce: u64,
        payload: SystemPrimitivePayload,
    ) -> Result<rta_core::chain_kernel::SignedPasskeyTx, String> {
        let sender = self.account_id()?;
        let tx = match self.alg.as_str() {
            "ML-DSA-65" => {
                if self.secret_key.len() != ml_dsa_65::SK_LEN {
                    return Err("invalid ML-DSA-65 secret key length".into());
                }
                let mut sk_arr = Zeroizing::new([0u8; ml_dsa_65::SK_LEN]);
                sk_arr.copy_from_slice(&self.secret_key);
                let sk = ml_dsa_65::PrivateKey::try_from_bytes(*sk_arr)
                    .map_err(|_| "malformed ML-DSA-65 secret key")?;
                sign_passkey_tx_for_chain(
                    chain_id,
                    sender,
                    &self.cred_id,
                    nonce,
                    payload,
                    Some(&sk),
                    None,
                )
            }
            "ES256" => {
                let sk = P256SigningKey::from_slice(&self.secret_key)
                    .map_err(|_| "malformed NIST P-256 secret key")?;
                sign_passkey_tx_for_chain(
                    chain_id,
                    sender,
                    &self.cred_id,
                    nonce,
                    payload,
                    None,
                    Some(&sk),
                )
            }
            other => return Err(format!("unsupported alg '{}'", other)),
        };
        Ok(tx)
    }
}

struct HttpResp {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

const HTTP_ROUTING_HINT: &str = "For HTTPS, pass --url http://<host:port> (or --log-prefix http://...) to route via a local gateway or TLS terminator";

fn parse_http_url(url: &str) -> Result<(String, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("rta-cli supports http:// URLs. {HTTP_ROUTING_HINT}"))?;
    match rest.split_once('/') {
        Some((host, path)) => Ok((host.to_string(), format!("/{}", path))),
        None => Ok((rest.to_string(), "/".to_string())),
    }
}

fn http_request(
    method: &str,
    url: &str,
    content_type: Option<&str>,
    accept: Option<&str>,
    body: &[u8],
) -> Result<HttpResp, String> {
    http_until(
        method,
        url,
        content_type,
        accept,
        body,
        Instant::now() + Duration::from_secs(90),
    )
}
fn submit_idempotent_tkd_derive_jws(
    kf: &KeyFile,
    base_url: &str,
    url: &str,
    payload_json: &[u8],
    prefer_async: bool,
    resp_fmt: WireFormat,
) -> Result<Vec<u8>, String> {
    let mut idem_preimage = Vec::with_capacity(22 + payload_json.len());
    idem_preimage.extend_from_slice(b"RTA-CLI-TKD-IDEM-V1|");
    idem_preimage.extend_from_slice(payload_json);
    let idem_key = hex::encode(sha3_256_digest(&idem_preimage));
    let deadline = Instant::now() + Duration::from_secs(240);
    let accept_ct = resp_fmt.content_type();

    let mut last_err = String::new();
    for attempt in 0..2 {
        let nonce = fetch_acme_nonce(base_url)?;
        let jws = make_jws_with_base(kf, base_url, url, &nonce, false, payload_json)?;
        let mut extra = vec![("Idempotency-Key", idem_key.as_str())];
        if prefer_async {
            extra.push(("Prefer", "respond-async"));
        }
        match http_until_with_headers(
            "POST",
            url,
            Some("application/jose+json"),
            Some(accept_ct),
            &extra,
            &jws,
            deadline,
        ) {
            Ok(resp) if resp.status == 200 => return Ok(resp.body),
            Ok(resp) if resp.status == 202 => {
                let poll_path = resp
                    .headers
                    .get("location")
                    .cloned()
                    .or_else(|| {
                        resp_fmt
                            .decode::<TkdAsyncPendingResponse>(&resp.body)
                            .ok()
                            .map(|p| p.poll_url)
                    })
                    .or_else(|| {
                        serde_json::from_slice::<Value>(&resp.body)
                            .ok()
                            .and_then(|v| {
                                v.get("poll_url")
                                    .or_else(|| v.get("pollUrl"))
                                    .and_then(Value::as_str)
                                    .map(ToOwned::to_owned)
                            })
                    })
                    .ok_or_else(|| "202 Accepted missing Location / poll_url".to_string())?;
                let poll_url = if poll_path.starts_with("http://") || poll_path.starts_with("https://") {
                    poll_path
                } else {
                    format!("{}{}", base_url.trim_end_matches('/'), poll_path)
                };
                let mut wait_ms = 200u64;
                loop {
                    if Instant::now() >= deadline {
                        return Err("tkd async derivation polling timed out".into());
                    }
                    std::thread::sleep(Duration::from_millis(wait_ms));
                    wait_ms = (wait_ms * 2).min(1_000);
                    let pr = http_until_with_headers(
                        "GET",
                        &poll_url,
                        None,
                        Some(accept_ct),
                        &[],
                        &[],
                        deadline,
                    )?;
                    if pr.status == 200 {
                        return Ok(pr.body);
                    }
                    if pr.status != 202 {
                        return Err(format!(
                            "tkd derive poll failed HTTP {}: {}",
                            pr.status,
                            format_http_error_body(resp_fmt, &pr.body)
                        ));
                    }
                }
            }
            Ok(resp) if matches!(resp.status, 502..=504) && attempt == 0 => {
                last_err = format!(
                    "HTTP {}: {}",
                    resp.status,
                    format_http_error_body(resp_fmt, &resp.body)
                );
                std::thread::sleep(Duration::from_millis(250));
            }
            Ok(resp) => {
                return Err(format!(
                    "HTTP {}: {}",
                    resp.status,
                    format_http_error_body(resp_fmt, &resp.body)
                ));
            }
            Err(e) if attempt == 0 => {
                last_err = e;
                std::thread::sleep(Duration::from_millis(250));
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err)
}

fn http_until(
    method: &str,
    url: &str,
    content_type: Option<&str>,
    accept: Option<&str>,
    body: &[u8],
    deadline: Instant,
) -> Result<HttpResp, String> {
    http_until_with_headers(method, url, content_type, accept, &[], body, deadline)
}

fn http_until_with_headers(
    method: &str,
    url: &str,
    content_type: Option<&str>,
    accept: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    deadline: Instant,
) -> Result<HttpResp, String> {
    const LIMIT: usize = 16 * 1024 * 1024 + 16384;
    let left = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| "HTTP deadline expired".to_string())
    };
    if url.bytes().any(|b| b <= 32 || b == 127) {
        return Err("invalid HTTP URL".into());
    }
    let (host_port, path) = parse_http_url(url)?;
    let addr = if host_port.contains(':') {
        host_port.clone()
    } else {
        format!("{}:80", host_port)
    };
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .spawn(move || {
            let _ = tx.send(
                addr.to_socket_addrs()
                    .map(|addresses| addresses.collect::<Vec<_>>()),
            );
        })
        .map_err(|e| e.to_string())?;
    let addresses = rx
        .recv_timeout(left()?)
        .map_err(|_| "DNS timeout")?
        .map_err(|e| e.to_string())?;
    let mut conn = None;
    for socket in addresses {
        if let Ok(s) = TcpStream::connect_timeout(&socket, left()?) {
            conn = Some(s);
            break;
        }
    }
    let mut stream = conn.ok_or("HTTP connection failed")?;
    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: rta-cli/0.5.0\r\nConnection: close\r\n",
        method, path, host_port
    );
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {}\r\n", ct));
    }
    if let Some(ac) = accept {
        req.push_str(&format!("Accept: {}\r\n", ac));
    }
    for (hk, hv) in extra_headers {
        req.push_str(&format!("{}: {}\r\n", hk, hv));
    }
    if !body.is_empty() || method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    for mut part in [req.as_bytes(), body] {
        while !part.is_empty() {
            stream
                .set_write_timeout(Some(left()?))
                .map_err(|e| e.to_string())?;
            let n = match stream.write(part) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.to_string()),
            };
            if n == 0 {
                return Err("short HTTP write".into());
            }
            part = &part[n..];
        }
    }
    let mut raw = Vec::new();
    let mut chunk = [0; 8192];
    loop {
        stream
            .set_read_timeout(Some(left()?))
            .map_err(|e| e.to_string())?;
        let n = match stream.read(&mut chunk) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        };
        if n == 0 {
            break;
        }
        if raw.len() + n > LIMIT {
            return Err("oversized HTTP response".into());
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed HTTP response")?;
    if sep > 16384 || raw.len() - sep - 4 > 16 * 1024 * 1024 {
        return Err("oversized HTTP message".into());
    }
    let head_str = String::from_utf8_lossy(&raw[..sep]);
    let mut lines = head_str.lines();
    let status_line = lines.next().ok_or("empty HTTP response")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("bad HTTP status line: {}", status_line))?;
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }
    Ok(HttpResp {
        status,
        headers,
        body: raw[sep + 4..].to_vec(),
    })
}

fn fetch_acme_nonce(base_url: &str) -> Result<String, String> {
    let r = http_request("HEAD", &format!("{}/acme/new-nonce", base_url), None, None, &[])?;
    r.headers
        .get("replay-nonce")
        .cloned()
        .ok_or("server omitted Replay-Nonce header".into())
}

fn make_jws_with_base(
    key: &KeyFile,
    base_url: &str,
    url: &str,
    nonce: &str,
    use_jwk: bool,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let prot = if use_jwk {
        json!({
            "alg": key.alg,
            "nonce": nonce,
            "url": url,
            "jwk": key.jwk,
        })
    } else {
        json!({
            "alg": key.alg,
            "nonce": nonce,
            "url": url,
            "kid": key.acme_kid(base_url),
        })
    };
    let prot_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&prot).unwrap());
    let pay_b64 = if payload.is_empty() {
        String::new()
    } else {
        URL_SAFE_NO_PAD.encode(payload)
    };
    let signing_input = format!("{}.{}", prot_b64, pay_b64);
    let sig = key.sign_jws_bytes(signing_input.as_bytes())?;
    let body = json!({
        "protected": prot_b64,
        "payload": pay_b64,
        "signature": URL_SAFE_NO_PAD.encode(sig),
    });
    Ok(serde_json::to_vec(&body).unwrap())
}

fn ensure_acme_account(key: &KeyFile, base_url: &str) -> Result<String, String> {
    let nonce = fetch_acme_nonce(base_url)?;
    let url = format!("{}/acme/new-account", base_url);
    let payload = serde_json::to_vec(&json!({
        "termsOfServiceAgreed": true,
        "accountNonce": key.derivation_nonce,
        "accountId": key.account_id,
    }))
    .unwrap();
    let jws = make_jws_with_base(key, base_url, &url, &nonce, true, &payload)?;
    let r = http_request("POST", &url, Some("application/jose+json"), None, &jws)?;
    if r.status != 200 && r.status != 201 {
        return Err(format!(
            "new-account failed ({}): {}",
            r.status,
            String::from_utf8_lossy(&r.body)
        ));
    }
    let kid = r
        .headers
        .get("location")
        .cloned()
        .ok_or("new-account missing Location header")?;
    Ok(kid)
}

fn parse_account_id(s: &str) -> Result<AccountId, String> {
    AccountId::from_base64url(s.trim()).map_err(|e| e.to_string())
}

fn parse_rta_to_urta(s: &str) -> Result<u64, String> {
    let trimmed = s.trim();
    if let Some((whole_s, frac_s)) = trimmed.split_once('.') {
        let whole: u64 = if whole_s.is_empty() {
            0
        } else {
            whole_s.parse().map_err(|_| format!("bad RTA amount '{}'", s))?
        };
        if frac_s.len() > 6 || !frac_s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("RTA supports at most 6 decimal places: '{}'", s));
        }
        let padded = format!("{:0<6}", frac_s);
        let frac: u64 = padded.parse().unwrap();
        whole
            .checked_mul(MICRO_RTA)
            .and_then(|v| v.checked_add(frac))
            .ok_or("RTA amount overflow".into())
    } else {
        let whole: u64 = trimmed.parse().map_err(|_| format!("bad RTA amount '{}'", s))?;
        whole.checked_mul(MICRO_RTA).ok_or("RTA amount overflow".into())
    }
}

/// Supports both `--flag value` (including values starting with `-`, such as Base64URL AccountIds)
/// and `--flag=value`.
fn get_opt(args: &[String], flag: &str) -> Option<String> {
    let eq_prefix = format!("{}=", flag);
    for i in 0..args.len() {
        if let Some(val) = args[i].strip_prefix(&eq_prefix) {
            return Some(val.to_string());
        }
        if args[i] == flag {
            if let Some(next) = args.get(i + 1) {
                return Some(next.clone());
            }
        }
    }
    None
}

/// Strict variant of [`get_opt`]: fails when `flag` is given at the end of `argv` without a
/// value, so security flags such as `--consensus-pk-digest` can never silently downgrade to `None`.
fn get_opt_checked(args: &[String], flag: &str) -> Result<Option<String>, String> {
    let eq_prefix = format!("{}=", flag);
    for i in 0..args.len() {
        if let Some(val) = args[i].strip_prefix(&eq_prefix) {
            if val.is_empty() {
                return Err(format!("flag '{}' requires a non-empty value", flag));
            }
            return Ok(Some(val.to_string()));
        }
        if args[i] == flag {
            return match args.get(i + 1) {
                Some(next) => Ok(Some(next.clone())),
                None => Err(format!("flag '{}' requires a value", flag)),
            };
        }
    }
    Ok(None)
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn cli_explicit_wire_format(args: &[String]) -> Result<Option<WireFormat>, String> {
    if args
        .iter()
        .filter(|a| *a == "--format" || a.starts_with("--format="))
        .count()
        > 1
    {
        return Err("duplicate --format option".into());
    }
    let fmt_opt = match get_opt_checked(args, "--format")? {
        Some(s) => Some(WireFormat::from_name(&s)?),
        None => None,
    };
    let flag_json = has_flag(args, "--json");
    let flag_cbor = has_flag(args, "--cbor");
    if flag_json && flag_cbor {
        return Err("conflicting wire format flags (--json and --cbor)".into());
    }
    let flag_fmt = if flag_cbor {
        Some(WireFormat::Cbor)
    } else if flag_json {
        Some(WireFormat::Json)
    } else {
        None
    };
    match (fmt_opt, flag_fmt) {
        (Some(a), Some(b)) if a != b => {
            Err("conflicting wire format flags (choose either json or cbor)".into())
        }
        (Some(a), _) => Ok(Some(a)),
        (None, b) => Ok(b),
    }
}

fn cli_wire_format(args: &[String]) -> Result<WireFormat, String> {
    if let Some(f) = cli_explicit_wire_format(args)? {
        return Ok(f);
    }
    if let Ok(env_s) = env::var("RTA_FORMAT") {
        let trimmed = env_s.trim();
        if !trimmed.is_empty() {
            return WireFormat::from_name(trimmed);
        }
    }
    Ok(WireFormat::Json)
}

fn detect_input_wire_format(path: &str, raw: &[u8]) -> WireFormat {
    if let Some(f) = WireFormat::from_path_extension(path) {
        return f;
    }
    match raw.iter().copied().find(|b| !b.is_ascii_whitespace()) {
        Some(b'{' | b'[' | b'"') => WireFormat::Json,
        _ => WireFormat::Cbor,
    }
}

fn resolve_output_wire_format(args: &[String], path: &str) -> Result<WireFormat, String> {
    let ext = WireFormat::from_path_extension(path);
    if let Some(cli_fmt) = cli_explicit_wire_format(args)? {
        if let Some(ext_fmt) = ext {
            if ext_fmt != cli_fmt {
                return Err(format!(
                    "wire format '{}' conflicts with file extension of '{}'",
                    cli_fmt.as_str(),
                    path
                ));
            }
        }
        return Ok(cli_fmt);
    }
    if let Some(ext_fmt) = ext {
        return Ok(ext_fmt);
    }
    if path.ends_with(".ct") || path.ends_with(".envelope") {
        return Ok(WireFormat::Cbor);
    }
    cli_wire_format(args)
}

fn check_input_extension_conflict(args: &[String], path: &str) -> Result<(), String> {
    let explicit = cli_explicit_wire_format(args)?;
    let _ = cli_wire_format(args)?;
    if let (Some(cli_fmt), Some(ext_fmt)) = (explicit, WireFormat::from_path_extension(path)) {
        if cli_fmt != ext_fmt {
            return Err(format!(
                "wire format '{}' conflicts with file extension of '{}'",
                cli_fmt.as_str(),
                path
            ));
        }
    }
    Ok(())
}

fn resolve_input_wire_format_with_env(
    args: &[String],
    env_format: Option<&str>,
    path: &str,
    file_fmt: WireFormat,
) -> Result<WireFormat, String> {
    let explicit = cli_explicit_wire_format(args)?;
    let env_fmt = match env_format.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => Some(WireFormat::from_name(s)?),
        None => None,
    };
    if let Some(cli_fmt) = explicit {
        if cli_fmt != file_fmt {
            return Err(format!(
                "wire format '{}' conflicts with {} input '{}'",
                cli_fmt.as_str(),
                file_fmt.as_str(),
                path
            ));
        }
        return Ok(cli_fmt);
    }
    if WireFormat::from_path_extension(path).is_none() {
        if let Some(ef) = env_fmt {
            if ef != file_fmt {
                return Err(format!(
                    "RTA_FORMAT '{}' conflicts with {} input '{}'",
                    ef.as_str(),
                    file_fmt.as_str(),
                    path
                ));
            }
        }
    }
    Ok(file_fmt)
}

fn resolve_input_wire_format(
    args: &[String],
    path: &str,
    file_fmt: WireFormat,
) -> Result<WireFormat, String> {
    let env_val = env::var("RTA_FORMAT").ok();
    resolve_input_wire_format_with_env(args, env_val.as_deref(), path, file_fmt)
}

fn read_wire_file<T: DeserializeOwned>(path: &str) -> Result<(WireFormat, T), String> {
    let raw = fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
    let fmt = detect_input_wire_format(path, &raw);
    let val = fmt
        .decode(&raw)
        .map_err(|e| format!("decode {path} ({}): {e}", fmt.as_str()))?;
    Ok((fmt, val))
}

fn read_canonical_wire_file<T: DeserializeOwned + Serialize>(
    path: &str,
) -> Result<(WireFormat, T), String> {
    let raw = fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
    let fmt = detect_input_wire_format(path, &raw);
    let val = match fmt {
        WireFormat::Cbor => wire_codec::from_canonical_cbor_slice(&raw)
            .map_err(|e| format!("decode canonical CBOR {path}: {e}"))?,
        WireFormat::Json => fmt
            .decode(&raw)
            .map_err(|e| format!("decode JSON {path}: {e}"))?,
    };
    Ok((fmt, val))
}

fn write_wire_file<T: Serialize>(
    args: &[String],
    path: &str,
    val: &T,
    secret_0600: bool,
) -> Result<(WireFormat, usize), String> {
    let fmt = resolve_output_wire_format(args, path)?;
    let encoded = Zeroizing::new(match fmt {
        WireFormat::Json => fmt.encode_pretty(val)?,
        WireFormat::Cbor => fmt.encode(val)?,
    });
    if secret_0600 {
        write_secret_0600(path, &encoded)?;
    } else {
        if let Some(parent) = Path::new(path).parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
        fs::write(path, &*encoded).map_err(|e| format!("write {path}: {e}"))?;
    }
    Ok((fmt, encoded.len()))
}

fn format_http_error_body(fmt: WireFormat, body: &[u8]) -> String {
    if let Ok(err) = fmt.decode::<ApiError>(body) {
        // Keep the detail, unlock time and retry hints when the server sent any.
        if err == ApiError::new(err.error.clone()) {
            return err.error;
        }
        if let Ok(v) = wire_codec::to_json_value(&err) {
            return v.to_string();
        }
    }
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        return v.to_string();
    }
    String::from_utf8_lossy(body).into_owned()
}

/// The verifiers reject a proof without a trust anchor. Tell the user how to supply one.
fn explain_unpinned(e: String) -> String {
    if !e.ends_with("_UNPINNED") {
        return e;
    }
    format!(
        "{e}: pass --consensus-pk-digest <64-hex> or --trusted-pk <file> obtained out of band (--wots-root <64-hex> for STARK proofs), or --allow-unpinned for explicit TOFU."
    )
}

fn print_json_pretty<T: Serialize>(val: &T) -> Result<(), String> {
    let bytes = WireFormat::Json.encode_pretty(val)?;
    println!("{}", String::from_utf8_lossy(&bytes));
    Ok(())
}

fn fetch_next_nonce_with_format(
    base_url: &str,
    account_id: &str,
    fmt: WireFormat,
) -> Result<(String, u64), String> {
    let chain_id = chain::chain_id(base_url, fmt)?;
    let ac_r = http_request(
        "GET",
        &format!("{}/chain/account/{}", base_url, account_id),
        None,
        Some(fmt.content_type()),
        &[],
    )?;
    if ac_r.status != 200 {
        return Err(format!(
            "account {} not found on chain (fund first via `rta-cli faucet`): {}",
            account_id,
            format_http_error_body(fmt, &ac_r.body)
        ));
    }
    let ac_v: ChainAccountView = fmt.decode(&ac_r.body)?;
    Ok((
        chain_id,
        ac_v.tx_nonce
            .checked_add(1)
            .ok_or("account nonce overflow")?,
    ))
}

fn submit_signed_tx_with_format(
    base_url: &str,
    chain_id: &str,
    nonce: u64,
    key: &KeyFile,
    payload: SystemPrimitivePayload,
    fmt: WireFormat,
) -> Result<(), String> {
    let tx = key.sign_passkey_tx_payload(chain_id, nonce, payload)?;
    submit_prepared_tx_with_format(base_url, &tx, fmt)
}

fn submit_prepared_tx_with_format(
    base_url: &str,
    tx: &rta_core::chain_kernel::SignedPasskeyTx,
    fmt: WireFormat,
) -> Result<(), String> {
    let path = match &tx.payload {
        SystemPrimitivePayload::DeriveTkdByKey { .. } => "/pki/tkd/derive",
        _ => "/chain/tx",
    };
    let url = format!("{base_url}{path}");
    let body = fmt.encode(tx)?;
    let ct = fmt.content_type();
    let resp = http_request("POST", &url, Some(ct), Some(ct), &body)?;
    if !matches!(resp.status, 200 | 202) {
        return Err(format!(
            "transaction rejected (HTTP {}): {}",
            resp.status,
            format_http_error_body(fmt, &resp.body)
        ));
    }
    let adm: AdmissionResponse = fmt.decode(&resp.body)?;
    print_json_pretty(&adm)
}

fn print_help() {
    let use_color = std::io::stdout().is_terminal() && env::var_os("NO_COLOR").is_none();
    let (gold, dim, bold, reset) = if use_color {
        ("\x1b[38;2;217;164;65m", "\x1b[2m", "\x1b[1m", "\x1b[0m")
    } else {
        ("", "", "", "")
    };
    let version = env!("CARGO_PKG_VERSION");
    println!(
        "  ■ ■ ■ ■   {bold}Rootance{reset}  {dim}rta-cli v{version}{reset}\n  \
         ■ {dim}□ □{reset} ■   Sovereign Post-Quantum PKI & Key-Derivation CLI\n  \
         ■ ■ {gold}◆{reset} {dim}□{reset}   {dim}FIPS 204 ML-DSA-65 · 11-of-16 Root G1 · COSE -49{reset}\n  \
         ■ {dim}□ □{reset} {gold}◆{reset}   {dim}CAA: 0 issue \"rootance.org\"{reset}\n"
    );
    println!(
        r#"GLOBAL FLAGS:
  --url <URL>          Node HTTP base URL (default: http://127.0.0.1:18880)
  --format <json|cbor> Wire & artifact format (default: json; aliases: --json, --cbor, RTA_FORMAT)

NOTE ON ACCOUNT IDS:
  Every account uses a single unified 16-byte AccountId encoded as 22 canonical Base64URL
  characters (no padding, 22nd char in {{A, Q, g, w}}). System IDs 0..=u32::MAX start with
  AAAAAAAAAAAAAAAA and cannot be registered. Values starting with '-' can also be passed as
  --id=-xxx or --to=-xxx.

COMMANDS:
  genesis set-target-gas --snapshot <in.cbor> --out <out.cbor> --target-gas-per-window <gas>
  genesis set-min-bonds --snapshot <in.cbor> --out <out.cbor> --min-l1-bond <RTA> --min-l2-bond <RTA>
      Pin the L1 validator and L2 signer self-bond minimums that keep applying after genesis.
  genesis validate-mainnet [--genesis <PublicGenesis.cbor>] [--snapshot <in.cbor>] --allocations <allocations.json>
      Check genesis economics before signing. Supply at least one input. With both, the snapshot
      must match exactly. Use genesisDigestHex for rta-signer --expect-digest. Votes are not verified.
  pq-auth vectors    Print public cross-platform PQ-Auth test vectors
  ov-ev create-claims --key <ra.json> --chain-id <id> --ra-slug <slug> --vault-gas <n> --max-gas <n>
  ov-ev claim-prepare --key <ra.json> --chain-id <id> --instance <n> --ra-slug <slug> --subscriber <id> --subscriber-cred <name> --tier <1|2|4|8> --claim-key <hex> --dn-cbor <file> --dossier-sha3 <hex> --expires-ms <n> --max-gas <n> --out <request.cbor>
  ov-ev claim-inspect --tx <request.cbor>
  ov-ev claim-cosign --tx <request.cbor> --chain-id <id> --key <subscriber.json> --expect-id <hex> --out <signed.cbor>
  ov-ev claim-submit --chain-id <id> --tx <signed.cbor>
  ov-ev claim-verify --chain-id <id> --ra-account <id> --claim-key <hex> --subscriber <id> --proof-cbor <file> --ra-proof-cbor <file> --min-height <n> --trusted-pk <file> --out <ref.cbor>
  ov-ev revoke-claim --chain-id <id> --key <key.json> --ra-account <id> --instance <n> --claim-key <hex> --seq <n> --reason <n>
  ov-ev request-cert --chain-id <id> --key <subscriber.json> --claim-ref <ref.cbor> --profile <name> --csr-der <file> [--evidence-cbor <file>] [--max-gas <n>]
      --max-gas defaults to the live next-block quote. The order is refused if the price rises above it.
  threshold status --call-id <id> --url <gateway> [--aggregate-out <agg.cbor>] [--delivery-out <proof.json>] [--validator-keys <keys.json> --chain-id <chain> [--dev]]
      Fetch the pending order or receipt and its unverified QMDB proof.
  threshold order --cbor-file <order.cbor> [--url <gateway>]
      Submit a signed protocol 21 GatewayOrder. HTTP 202 only confirms queue admission.
  keygen --alg mldsa65|es256 --out <key.json> [--cred-id <id>] [--prefix <pat>] [--suffix <pat>] [--ignore-case] [--threads <n>]
      Generate a FIPS 204 ML-DSA-65 (COSE -49, RFC 9964) or NIST P-256 ES256 (COSE -7) Passkey.
      Optionally mines a vanity AccountId (single Keccak-f[1600] per attempt for both algorithms).

  vanity (--key <key.json> [--out <key.json>] | --alg mldsa65|es256 --pubkey <hex>) [--prefix <pat>] [--suffix <pat>] [--ignore-case] [--threads <n>]
      Parallel zero-private-key vanity AccountId miner (finds derivation_nonce: u128).

  status
      Print live PoS-BFT chain status, E-RoT emission/burn totals, reward pools, and P2P health.

  reserve-votes
      Inspect active validator reserve Gas rate (r_reserve) votes and stake-weighted median.

  faucet --key <key.json> [--liquid 100] [--bond 20] [--gas 0] [--pq-lock]
      Register (verifying derivation_nonce) or fund an account on a local devnet node.

  account (--key <key.json> | --id <22-b64url>)
      Inspect RTA balances, prepaid Gas balance, nonce, pq_lock, delegations, and COSE_Key CBOR.

  blocks [--from 0] [--limit 20]
      List finalized PoS-BFT block summaries.

  audit-smt
      Dump the Sparse Merkle CT transparency tree & revocation history.

  gov sample-config --ns self:<team> [--sealed] --out <config.cbor>
  gov propose|propose-upgrade|propose-committee ... --sealed --master-key-id <hex> --unlock-utc <secs> --slots <n> [--reveal-ms <ms>]
  gov vote ... --sealed --choice <choice> --mpk <file> --projection <cbor> --ciphertext <path> --out <tx.cbor>
  gov sign-approval ... --proposal-proof <cbor> --ciphertext <path> --mirror-dir <directory>
  gov audit-mirror|submit-sealed --tx <cbor> --chain-id <id> --expect-digest <hex> --proposal-proof <cbor> [--mirror-dir <directory> | --approvals <sig1,sig2>]
  gov request-pulse ... --archive-proof <cbor>
  gov reveal ... --voter <id> --role <role> --ballot-proof <cbor> --archive-proof <cbor>
      (--opening <cbor> | --auto-decrypt-from-beacon --mpk <file> --ciphertext <path>)
  gov report-outage ... --evidence <digest> --projection <cbor>
  gov install|create-roster|member|propose|inspect|vote|execute|veto|prune|vault|uninstall
  gov propose-upgrade --spec <cbor> --deposit <gas> [--hotfix]
  gov propose-committee --slot <root|ica|tkd> --source-epoch <n> --members <cbor|json> --threshold <n> --deposit 1000 [--ttl-ms <ms>]
  gov complete-dacme-roster --roster <cbor>
  gov complete-cred-rotation --creds <cbor>
  gov review|complete-roster|complete-rotation|restrict
      --chain-id <id> --ns self:<team>|sys:gov --instance <slug>|core [--key <file> --max-gas <n>]
      Existing modules require --config-proof <cbor> --min-height <h> and pinned trust.
      For proposal operations use --proposal <id> --proposal-proof <cbor>.
      Inspect first and pass --expect-action <digest> when acting on a proposal.
      Use --projection <cbor> --nonce <n> --out <tx.cbor> for detached signing.
      Pair read dependencies with --read-collections <cbor> in the same slot order.
  gov sign-approval|sign-pop --tx <cbor> --expect-digest <hex> --chain-id <id> --key <file> [--index <i>] --out <sig>
  gov verify-binary --proof <cbor> --chain-id <id> --platform <target> --binary <path> --min-height <h> [--landmark <cbor>] [pinned trust]

  tx <SUBCOMMAND> --key <key.json> [--cbor]
      Sign & submit a COSE_Sign1 transaction (use --cbor for compact RFC 8949 binary CBOR):
        replenish-tkd  --cbor-file <pool.cbor> (committee-approved capacity change)
        submit-tkd-dispute --cbor-file <dispute.cbor> (submit staged post-delivery TKD dispute STARK proof)
        burn-gas         --gas <UNITS> [--to <22-b64url>] [--max-rta <RTA>] [--slippage-bps 1250]
                         (100% permanent RTA burn -> 1-hop minted_gas; works even at 0 Gas balance!)
        transfer-gas     --to <22-b64url> --gas <UNITS>
                         (1-hop transfer: sender.minted_gas -> recipient.received_gas, non-retransferable)
        set-reserve-rate --rate <RTA>
                         (validator Passkey vote on next 24h epoch r_reserve floor, in RTA per 1 Gas)
        transfer         --to <22-b64url> --amount <RTA>
        bond             --amount <RTA>
        bond-l2          --amount <RTA> (L2 signer collateral)
        unbond-l2        --amount <RTA> (L2 signer 28-day cooldown)
        redelegate       --validator <from> --to-validator <to> --amount <RTA> [--max-commission-bps <n>]
        register-l2-signer --file <payload.cbor> (from `rta-signer --register-l2`, submit within a minute)
        unbond           --amount <RTA>
        claim            (withdraw matured unbonding stake)
        claim-rewards    (withdraw pending validator / L2 signer staking rewards)
        delegate         --validator <22-b64url> --amount <RTA> [--max-commission-bps <n>]
                         (defaults to the validator's current commission)
        undelegate       --validator <22-b64url> --amount <RTA>
        add-key          --new-key <new.json> [--enable-pq-lock]
        revoke-key       --cred-id <id>
        set-guardian     --guardian <22-b64url | none>
        register-account --new-key <new.json> [--bond <RTA>] [--liquid <RTA>] [--pq-lock]
                         (automatically attaches mandatory COSE_Sign1 PoP signed by --new-key)

    iccsa <register|rotate|get|revoke>
      register --key <key.json> --uri <uri> --spki-hash <64-hex>
      rotate   --key <key.json> --uri <uri> --spki-hash <64-hex>
      get      --uri <uri>
      revoke   --key <key.json> --uri <uri> [--reason 0]

  mtc <tree-head|ca|cosigners|checkpoint|landmarks>
      tree-head  [--out <file>]
      ca         [--track track-a|track-b] [--out <ca.pem>]
      cosigners  [--track track-a|track-b] [--out <cosigners.json>]
      checkpoint [--track track-a|track-b] [--log <number>] [--out <checkpoint.txt>]
      landmarks  [--track track-a|track-b] [--log <number>] [--out <landmarks.txt>]

  mtc-verify --cert <mtc.pem|der> --ca <ca.pem|der> --cosigners <cosigners.json> [--revocation-status <status.json>] [--save-evidence <file> | --evidence <file>] [--track track-a|track-b] [--now <unix>] [--allow-unpinned] [--allow-missing-revocation]
      Mandatory clock-anchored 12-step IETF PLANTS (`draft-ietf-plants-merkle-tree-certs-09`)
      verifier for both Standalone cosigned MTCs and 0-signature Landmark-Relative MTCs.
      Requires locally pinned `--ca` and `--cosigners`, verifies `c2sp.org/signed-note` checkpoints
      & `/consistency` proofs before trusting any Landmark (`§7.4`), and enforces CA-signed fresh
      revocation & retired-generation status.

  tkd <keygen-tpk|register-tpk|reserve-use|verify-key|encrypt|request-key|extract-key|recover-key|decrypt|derive|timelock-encrypt|timelock-decrypt>
      verify-key       --chain-id <id> --key-id <64-hex> --min-height <h> (--trusted-pk <file> | --consensus-pk-digest <64-hex> | --validator-set-digest <64-hex> | --wots-root <64-hex> | --landmarks <landmarks.cbor|json>) [--known-landmark <id>] [--omit-pks] --out <mpk.cbor> [--record-out <record.cbor>]
      keygen-tpk       --out-tpk <tpk.cbor> --out-tsk <tsk.cbor>
      register-tpk     --key <key.json> --tpk <tpk.cbor> [--periods 1..12] [--chain-id <id>]
      reserve-use      --key <key.json> --master-key-id <64-hex> [--periods 1..36] [--from-recovery] [--chain-id <id>]
      encrypt          [--mpk <mpk.cbor|json>] [--key <key.json>] [--scope-account <id> | --scope-domain <uri> | --scope-timelock <h> | --scope-timelock-utc <secs>] --suffix <id> --message <text> --out <ct.json|cbor>
                       [--envelope --chain-id <id>] (explicit typed scope, canonical CBOR)
      extract-key      --key <key.json> [--suffix <id>] [--scope-account <id> | --scope-domain <uri> | --scope-timelock <h> | --scope-timelock-utc <secs>] --out <sk_id.cbor>
                       [--tpk <tpk.cbor> --tsk <tsk.cbor> | --tpk-id <64-hex> --tsk <tsk.cbor> | --public-tpk]
                       (1-round RLWE-blinded extraction with zero ciphertext uploaded + 0-STARK algebraic check)
      recover-key      --mpk <mpk.cbor|json> --tsk <tsk.cbor> (--agg-share <agg.cbor|json> | --delivery <proof.json> --validator-keys <keys.json> --chain-id <chain> --call-id <id> [--dev]) --scope <str> --identity <str> --out <sk_id.cbor>
      decrypt          --mpk <mpk.cbor|json> --sk-id <sk_id.cbor> --ct <ct.json|cbor>
                       [--envelope --chain-id <id>] (requires a matching MPK and identity key)
      derive           --key <key.json> --ct <ct.json> [--tpk-id <64-hex> --tsk <tsk.cbor>]
      verify-key       --app-use encrypt|extract --key-id <hex> --chain-id <chain> --min-height <h> --trusted-pk <file> --out <mpk.cbor> --record-out <record.cbor>
      encrypt          --scope-app self:<account>:<slug>:<instance>:<policy> --chain-id <chain> --envelope --mpk <mpk.cbor> --master-record <record.cbor> --suffix <id> --message <text> --out <envelope.cbor>
      request-key      --app-envelope <envelope.cbor> [--app-read-deps <hex32,...>] --chain-id <chain> --mpk <mpk.cbor> (--tpk <public.cbor> | --tpk-id <64-hex>) --key <passkey.json>
      request-key --key <passkey.json> --mpk <pinned.cbor> [--master-key-id <hex>] [--scope-account <id> | --scope-timelock-utc <secs>] [--suffix <id>] (--tpk <public.cbor> | --tpk-id <64-hex> | --public-tpk)
      timelock-encrypt --mpk <mpk.cbor|json> --unlock-utc <unix_secs> [--public-pulse] [--master-record <record.cbor> | --legacy-k0] [--envelope | --master-key-id <hex>] [--chain-id <id>] [--identity <id>] (--in <plain> | --message <text>) --out <ct.cbor|json>
                       [--envelope] [--master-key-id <64hex>] (either selects canonical CBOR)
      timelock-decrypt --mpk <mpk.cbor|json> [--key <tl_key.cbor|json>] --in <ct.cbor|json> [--out <plain>]
                       [--chain-id <id>] [--envelope] [--master-key-id <64hex>] (auto-detects envelopes, fetches public key material if --key is omitted)

  beacon <landmarks|get|verify|tsa|tsa-get|verify-tsa>
      landmarks  [--cbor] [--out <landmarks.cbor|json>] [--trusted-pk <validators.json>] [--wots-root <64-hex>] [--allow-unpinned]
      get        [--height <h> | --round <r>] [--known-landmark <id>] [--cbor] [--out <proof.cbor|json>]
      verify     --proof <proof.cbor|json> [--landmarks <landmarks.cbor|json>] [--trusted-pk <pk.cbor|validators.json> | --consensus-pk-digest <64-hex> | --validator-set-digest <64-hex>] [--wots-root <64-hex>] [--allow-unpinned] [--domain <str>] [--context-hex <hex>]
      tsa        --key <key.json> (--file <doc> | --digest-hex <64-hex>) [--multi-host] [--known-landmark <id>] [--cbor] [--out <token.cbor|json>]
      tsa-get    (--file <doc> | --digest-hex <64-hex>) [--known-landmark <id>] [--cbor] [--out <token.cbor|json>]
      verify-tsa --token <token.cbor|json> [--landmarks <landmarks.cbor|json>] [--file <doc> | --digest-hex <64-hex>] [--trusted-pk <pk.cbor|validators.json> | --consensus-pk-digest <64-hex> | --validator-set-digest <64-hex>] [--wots-root <64-hex>] [--allow-unpinned]

  verify <cert|mtc|account-proof|timestamp-token>
      cert            --cert <leaf.pem|der> --issuer <ica.pem|der>
      mtc             --cert <mtc.pem|der> [--ca <ca.pem|der>] [--cosigners <cosigners.json>] [--track track-a|track-b] [--now <unix>]
      account-proof   [--id <22-b64url>] [--proof <proof.cbor|json>] [--cbor] [--known-landmark <id>] [--omit-pks]
                      [--trusted-pk <pk.cbor|validators.json> | --consensus-pk-digest <64-hex> | --validator-set-digest <64-hex>]
                      [--wots-root <64-hex>] [--landmarks <landmarks.cbor|json>] [--allow-unpinned]
      timestamp-token --token <token.json> [--file <doc> | --digest-hex <64-hex>] [--trusted-pk <pk.cbor|validators.json> | --consensus-pk-digest <64-hex> | --validator-set-digest <64-hex>] [--allow-unpinned]"#
    );
}

fn write_secret_0600(path: &str, body: &[u8]) -> Result<(), String> {
    if let Some(parent) = Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let tmp = format!("{}.tmp", path);
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(|e| format!("create {}: {}", tmp, e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod {}: {}", tmp, e))?;
        }
        f.write_all(body).map_err(|e| format!("write {}: {}", tmp, e))?;
        f.sync_all().map_err(|e| format!("fsync {}: {}", tmp, e))?;
    }
    fs::rename(&tmp, path).map_err(|e| format!("rename {} -> {}: {}", tmp, path, e))?;
    Ok(())
}

fn tkd_chain_id(args: &[String], base_url: &str, offline: bool) -> Result<String, String> {
    let explicit = get_opt_checked(args, "--chain-id")?;
    if let Some(id) = explicit.as_deref() {
        rta_core::pq_tkd::tkd_bind_chain_scope(id, "check")?;
        if offline {
            return Ok(id.to_owned());
        }
    } else if offline && get_opt_checked(args, "--mpk")?.is_some() {
        return Ok(DEFAULT_CHAIN_ID.to_owned());
    }
    let live = chain::chain_id(base_url, cli_wire_format(args)?)?;
    if let Some(expected) = explicit {
        if expected != live {
            return Err(format!(
                "--chain-id '{}' does not match gateway chain '{}'",
                expected, live
            ));
        }
    }
    Ok(live)
}

fn load_tkd_mpk(args: &[String], base_url: &str) -> Result<PqTkdMasterPublicKey, String> {
    if has_flag(args, "--envelope") && get_opt_checked(args, "--mpk")?.is_none() {
        return Err("--envelope requires an authenticated local --mpk file".into());
    }
    let mpk: PqTkdMasterPublicKey = if let Some(p) = get_opt(args, "--mpk") {
        read_wire_file(&p)?.1
    } else {
        let fmt = cli_wire_format(args)?;
        let mpk_r = http_request(
            "GET",
            &format!("{}/pki/tkd/mpk", base_url),
            None,
            Some(fmt.content_type()),
            &[],
        )?;
        if mpk_r.status != 200 {
            return Err(format!("GET /pki/tkd/mpk failed HTTP {}", mpk_r.status));
        }
        fmt.decode(&mpk_r.body)?
    };
    mpk.validate()?;
    Ok(mpk)
}

/// A typed ciphertext never selects an unauthenticated MPK from the gateway.
/// A caller-supplied pin also requires the typed format, even on decryption.
fn timelock_mpk(
    args: &[String],
    base_url: &str,
    detected_envelope: bool,
) -> Result<(PqTkdMasterPublicKey, Option<[u8; 32]>), String> {
    let pin = get_opt_checked(args, "--master-key-id")?;
    let typed = detected_envelope
        || has_flag(args, "--envelope")
        || pin.is_some()
        || get_opt_checked(args, "--master-record")?.is_some();
    if typed && get_opt_checked(args, "--mpk")?.is_none() {
        return Err("timelock envelope requires an authenticated local --mpk file".into());
    }
    let mpk = load_tkd_mpk(args, base_url)?;
    if !typed {
        return Ok((mpk, None));
    }
    let id = mpk.master_key_id()?;
    if let Some(hex_id) = pin {
        let mut expected = [0; 32];
        hex::decode_to_slice(hex_id, &mut expected)
            .map_err(|_| "--master-key-id requires 64 hex digits")?;
        if id != expected {
            return Err("--master-key-id does not match --mpk".into());
        }
    }
    Ok((mpk, Some(id)))
}

enum TimelockCiphertext {
    Envelope(TkdEnvelope),
    Legacy(PqTkdCiphertext),
}

impl TimelockCiphertext {
    fn decode(raw: &[u8]) -> Result<Self, String> {
        // The first byte is the CBOR map length. 0x51 is the value of field 1.
        // Never retry a failed envelope parse as a legacy ciphertext.
        match raw.first() {
            Some(0xa9) => TkdEnvelope::from_canonical_bytes(raw).map(Self::Envelope),
            Some(0xa6) => cbor2::from_slice(raw)
                .map(Self::Legacy)
                .map_err(|e| e.to_string()),
            _ => {
                let mut value: Value = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
                if value.get("magic").is_some() || value.get("master_key_id").is_some() {
                    let raw_env: TkdEnvelope = WireFormat::Json.decode(raw)?;
                    let canon = cbor2::to_canonical_vec(&raw_env).map_err(|e| e.to_string())?;
                    return TkdEnvelope::from_canonical_bytes(&canon).map(Self::Envelope);
                }
                let ct = value
                    .get_mut("ciphertext")
                    .map(Value::take)
                    .unwrap_or(value);
                let ct_bytes = serde_json::to_vec(&ct).map_err(|e| e.to_string())?;
                WireFormat::Json.decode(&ct_bytes).map(Self::Legacy)
            }
        }
    }

    fn route(&self, chain: &str, master: Option<[u8; 32]>) -> Result<(u64, &str), String> {
        match self {
            Self::Envelope(env) => {
                if env.chain_id != chain || Some(*env.master_key_id) != master {
                    return Err("TKD_ENVELOPE_CONTEXT_MISMATCH".into());
                }
                let TkdIdentityScope::TimeLockUnixSec { unlock_unix_secs } = &env.scope else {
                    return Err("expected a UTC timelock envelope".into());
                };
                Ok((*unlock_unix_secs, &env.identity))
            }
            Self::Legacy(ct) => {
                if master.is_some() {
                    return Err("expected a UTC timelock envelope".into());
                }
                let unlock_unix_secs = ct
                    .canister_scope
                    .strip_prefix(&format!("chain:{chain}|timelock-utc:"))
                    .and_then(|s| s.parse().ok())
                    .ok_or("expected a UTC timelock on the selected chain")?;
                let scope = TkdIdentityScope::TimeLockUnixSec { unlock_unix_secs };
                let (tag, identity) = scope.extraction_input(chain, &ct.identity)?;
                ct.validate_structure(&tag, identity)?;
                Ok((unlock_unix_secs, identity))
            }
        }
    }
}

fn resolve_cli_tkd_scope(args: &[String]) -> Result<Option<TkdIdentityScope>, String> {
    if let Some(app) = get_opt_checked(args, "--scope-app")? {
        return TkdIdentityScope::parse_app_scope("cli", &format!("chain:cli|app:{app}"));
    }
    if let Some(acct_s) = get_opt(args, "--scope-account") {
        let owner = parse_account_id(&acct_s)?;
        Ok(Some(TkdIdentityScope::AccountPrivate { owner }))
    } else if let Some(uri) = get_opt(args, "--scope-domain") {
        Ok(Some(TkdIdentityScope::VerifiedDomain { identity_uri: uri }))
    } else if let Some(h_s) = get_opt(args, "--scope-timelock") {
        let unlock_height = h_s
            .parse::<u64>()
            .map_err(|_| format!("invalid --scope-timelock height '{}'", h_s))?;
        Ok(Some(TkdIdentityScope::TimeLock { unlock_height }))
    } else if let Some(utc_s) = get_opt(args, "--scope-timelock-utc") {
        let unlock_unix_secs = utc_s
            .parse::<u64>()
            .map_err(|_| format!("invalid --scope-timelock-utc UNIX timestamp '{}'", utc_s))?;
        Ok(Some(TkdIdentityScope::TimeLockUnixSec { unlock_unix_secs }))
    } else {
        Ok(None)
    }
}

fn parse_trusted_roster_bytes(
    raw: &[u8],
) -> Result<(Option<[u8; 32]>, Option<Vec<[u8; 1952]>>, Option<[u8; 32]>), String> {
    if let Ok(s) = std::str::from_utf8(raw) {
        if let Ok(bytes) = hex::decode(s.trim()) {
            if let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
                return Ok((Some(arr), None, None));
            }
            if let Ok(pk) = cbor2::from_slice::<rta_core::fast_plane::ConsensusPublicKey>(&bytes) {
                return Ok((Some(pk.digest()), None, None));
            }
        }
    }
    if let Ok(roster) = WireFormat::Cbor.decode::<ValidatorsRosterResponse>(raw) {
        return roster_to_pins(roster);
    }
    if let Ok(raw_list) = WireFormat::Cbor.decode::<Vec<ByteBuf>>(raw) {
        if !raw_list.is_empty() {
            let mut pks = Vec::with_capacity(raw_list.len());
            for b in raw_list {
                let arr: [u8; 1952] = b
                    .into_vec()
                    .try_into()
                    .map_err(|_| "validator ML-DSA-65 public key must be 1952 bytes".to_string())?;
                pks.push(arr);
            }
            pks.sort();
            pks.dedup();
            let digest = compute_simplex_validator_set_digest(&pks);
            return Ok((Some(digest), Some(pks), None));
        }
    }
    if let Ok(pk) = WireFormat::Cbor.decode::<rta_core::fast_plane::ConsensusPublicKey>(raw) {
        return Ok((Some(pk.digest()), None, None));
    }
    if let Ok(pk) = WireFormat::Json.decode::<rta_core::fast_plane::ConsensusPublicKey>(raw) {
        return Ok((Some(pk.digest()), None, None));
    }
    if let Ok(roster) = WireFormat::Json.decode::<ValidatorsRosterResponse>(raw) {
        if !roster.validator_public_keys.is_empty() {
            return roster_to_pins(roster);
        }
    }
    if let Ok(v) = serde_json::from_slice::<Value>(raw) {
        let mut pinned_digest = None;
        if let Some(hex_d) = v
            .get("consensus_pk_digest")
            .or_else(|| v.get("consensusPkDigestHex"))
            .or_else(|| v.get("consensus_pk_digest_hex"))
            .or_else(|| v.get("validatorSetDigestHex"))
            .or_else(|| v.get("validator_set_digest_hex"))
            .and_then(Value::as_str)
        {
            let bytes =
                hex::decode(hex_d.trim()).map_err(|e| format!("decode pinned digest hex: {e}"))?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "pinned digest hex must be 32 bytes")?;
            pinned_digest = Some(arr);
        }
        let mut wots_root = None;
        if let Some(wh) = v
            .get("wots_validator_set_root")
            .or_else(|| v.get("wots_validator_set_root_hex"))
            .or_else(|| v.get("wotsValidatorSetRootHex"))
            .and_then(Value::as_str)
        {
            if let Ok(arr) = hex::decode(wh.trim())
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or(())
            {
                wots_root = Some(arr);
            }
        }
        let maybe_pks = v
            .as_array()
            .or_else(|| v.get("validator_public_keys").and_then(Value::as_array))
            .or_else(|| v.get("validator_public_keys_hex").and_then(Value::as_array))
            .or_else(|| v.get("validatorPublicKeysHex").and_then(Value::as_array))
            .or_else(|| v.get("validatorPksHex").and_then(Value::as_array))
            .or_else(|| v.get("validators").and_then(Value::as_array));
        if let Some(arr) = maybe_pks {
            let mut pks: Vec<[u8; 1952]> = Vec::with_capacity(arr.len());
            for item in arr {
                let hex_s = item
                    .as_str()
                    .or_else(|| item.get("publicKeyHex").and_then(Value::as_str))
                    .or_else(|| item.get("public_key").and_then(Value::as_str))
                    .or_else(|| item.get("pkHex").and_then(Value::as_str))
                    .ok_or("validator list entry missing hex public key")?;
                let raw_pk =
                    hex::decode(hex_s.trim()).map_err(|e| format!("decode validator pk hex: {e}"))?;
                let pk_arr: [u8; 1952] = raw_pk.try_into().map_err(|_| {
                    "validator ML-DSA-65 public key must be 1952 bytes".to_string()
                })?;
                pks.push(pk_arr);
            }
            if !pks.is_empty() {
                pks.sort();
                pks.dedup();
                let digest = compute_simplex_validator_set_digest(&pks);
                if pinned_digest.is_some_and(|pin| pin != digest) {
                    return Err("validator public keys do not match the pinned digest".into());
                }
                return Ok((Some(digest), Some(pks), wots_root));
            }
        }
        if pinned_digest.is_some() || wots_root.is_some() {
            return Ok((pinned_digest, None, wots_root));
        }
    }
    Err("unable to decode trusted validator key / roster file".into())
}

fn roster_to_pins(
    roster: ValidatorsRosterResponse,
) -> Result<(Option<[u8; 32]>, Option<Vec<[u8; 1952]>>, Option<[u8; 32]>), String> {
    let mut pks = Vec::with_capacity(roster.validator_public_keys.len());
    for b in roster.validator_public_keys {
        let arr: [u8; 1952] = b
            .into_vec()
            .try_into()
            .map_err(|_| "validator ML-DSA-65 public key must be 1952 bytes".to_string())?;
        pks.push(arr);
    }
    pks.sort();
    pks.dedup();
    let digest = compute_simplex_validator_set_digest(&pks);
    if *roster.consensus_pk_digest != digest {
        return Err("validator public keys do not match the pinned digest".into());
    }
    Ok((
        Some(digest),
        Some(pks),
        roster.wots_validator_set_root.map(|w| *w),
    ))
}

#[derive(Default)]
struct CliSimplexTrustOwned {
    allow_unpinned: bool,
    pinned_digest: Option<[u8; 32]>,
    validator_pks: Option<Vec<[u8; 1952]>>,
    wots_root: Option<[u8; 32]>,
    trusted_landmarks: BTreeMap<u64, TrustedLandmarkAnchor>,
    unpinned_landmarks: bool,
}

impl CliSimplexTrustOwned {
    fn verifier(&self) -> SimplexVerifierTrust<'_> {
        SimplexVerifierTrust {
            allow_unpinned: self.allow_unpinned,
            pinned_validator_set_digest: self.pinned_digest.as_ref(),
            cached_validator_pks: self.validator_pks.as_deref(),
            pinned_wots_validator_root: self.wots_root.as_ref(),
            trusted_landmarks: Some(&self.trusted_landmarks),
        }
    }

    fn read_landmark(
        &mut self,
        record: &L1LandmarkRecord,
        allow_unpinned: bool,
    ) -> Result<TrustedLandmarkAnchor, String> {
        match &record.auth {
            L1LandmarkAuthProof::QuorumCert { .. } => {
                if self.validator_pks.is_some() {
                    return verify_l1_landmark_record(
                        record,
                        self.validator_pks.as_deref(),
                        self.wots_root.as_ref(),
                    );
                }
                if !allow_unpinned {
                    return Err("L1_LANDMARK_UNPINNED: quorum certificates require --trusted-pk <validators.json>, STARK proofs require --wots-root <64-hex>".into());
                }
                record.verify_frontier_step()?;
                self.unpinned_landmarks = true;
                Ok(TrustedLandmarkAnchor {
                    chain_id: record.header.chain_id.clone(),
                    landmark_id: record.landmark_id,
                    tree_size: record.tree_size,
                    post_header_log_root: record.post_header_log_root,
                })
            }
            L1LandmarkAuthProof::Stark { statement, .. } => {
                if let Some(ref pin) = self.wots_root {
                    return verify_l1_landmark_record(
                        record,
                        self.validator_pks.as_deref(),
                        Some(pin),
                    );
                }
                if !allow_unpinned {
                    return Err("L1_LANDMARK_UNPINNED: quorum certificates require --trusted-pk <validators.json>, STARK proofs require --wots-root <64-hex>".into());
                }
                // TOFU (`--allow-unpinned`) still verifies the 58-query STARK proof, checkpoint
                // digest, slot binding, and BFT quorum bound against the self-declared anchor.
                let unpinned_anchor = rta_core::light_client::compute_simplex_wots_anchor(
                    &statement.validator_set_root,
                    statement.validator_count,
                );
                let anchor = verify_l1_landmark_record(
                    record,
                    self.validator_pks.as_deref(),
                    Some(&unpinned_anchor),
                )?;
                self.unpinned_landmarks = true;
                Ok(anchor)
            }
        }
    }
}

fn decode_landmarks_wire(fmt: WireFormat, raw: &[u8]) -> Result<Vec<L1LandmarkRecord>, String> {
    if let Ok(page) = fmt.decode::<L1LandmarksPage>(raw) {
        return Ok(page.landmarks);
    }
    fmt.decode::<Vec<L1LandmarkRecord>>(raw)
}

/// Returns the request URL and the format to ask for, which also decodes the reply.
fn proof_request(mut path: String, args: &[String]) -> Result<(String, WireFormat), String> {
    let mut query = Vec::new();
    if let Some(id) = get_opt_checked(args, "--known-landmark")? {
        let id = id.parse::<u64>().map_err(|_| "invalid --known-landmark")?;
        query.push(format!("known_landmark={id}"));
    }
    if has_flag(args, "--omit-pks") {
        query.push("omit_pks=1".into());
    }
    if !query.is_empty() {
        path.push('?');
        path.push_str(&query.join("&"));
    }
    let fmt = match get_opt_checked(args, "--out")? {
        Some(ref p) => resolve_output_wire_format(args, p)?,
        None => cli_wire_format(args)?,
    };
    Ok((path, fmt))
}

fn output_proof(body: &[u8], args: &[String]) -> Result<(), String> {
    let out = get_opt_checked(args, "--out")?;
    let fmt = if let Some(ref name) = out {
        let resolved = resolve_output_wire_format(args, name)?;
        fs::write(name, body).map_err(|e| format!("write {name}: {e}"))?;
        resolved
    } else {
        cli_wire_format(args)?
    };
    if fmt == WireFormat::Cbor {
        println!(
            "{}",
            json!({"format": "application/cbor", "bytes": body.len(), "out": out})
        );
    } else {
        println!("{}", String::from_utf8_lossy(body));
    }
    Ok(())
}

fn load_cli_simplex_trust_bundle(args: &[String]) -> Result<CliSimplexTrustOwned, String> {
    let mut out = CliSimplexTrustOwned {
        allow_unpinned: has_flag(args, "--allow-unpinned"),
        pinned_digest: None,
        ..Default::default()
    };
    if let Some(h) = get_opt_checked(args, "--consensus-pk-digest")?
        .or(get_opt_checked(args, "--validator-set-digest")?)
    {
        let arr: [u8; 32] = hex::decode(h.trim())
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or("--consensus-pk-digest / --validator-set-digest must be 64 hex characters")?;
        out.pinned_digest = Some(arr);
    }
    if let Some(w_hex) = get_opt_checked(args, "--wots-root")? {
        let arr: [u8; 32] = hex::decode(w_hex.trim())
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or("--wots-root must be 64 hex characters")?;
        out.wots_root = Some(arr);
    }
    if let Some(pk_path) =
        get_opt_checked(args, "--trusted-pk")?.or(get_opt_checked(args, "--validator-keys")?)
    {
        let raw = fs::read(&pk_path).map_err(|e| format!("read {}: {}", pk_path, e))?;
        let (digest_opt, pks_opt, wots_opt) =
            parse_trusted_roster_bytes(&raw).map_err(|e| format!("{pk_path}: {e}"))?;
        if out.wots_root.is_none() {
            out.wots_root = wots_opt;
        }
        if let Some(digest) = digest_opt {
            if out.pinned_digest.is_some_and(|pin| pin != digest) {
                return Err("validator public keys do not match the pinned digest".into());
            }
            out.pinned_digest = Some(digest);
        }
        if let Some(pks) = pks_opt {
            out.validator_pks = Some(pks);
        }
    }
    if let Some(lm_path) = get_opt_checked(args, "--landmarks")? {
        let raw = fs::read(&lm_path).map_err(|e| format!("read {}: {}", lm_path, e))?;
        let fmt = detect_input_wire_format(&lm_path, &raw);
        if let Ok(anchors) = fmt.decode::<Vec<TrustedLandmarkAnchor>>(&raw) {
            for a in anchors {
                out.trusted_landmarks.insert(a.landmark_id, a);
            }
        } else {
            let records = decode_landmarks_wire(fmt, &raw)?;
            for r in &records {
                let anchor = out.read_landmark(r, has_flag(args, "--allow-unpinned"))?;
                out.trusted_landmarks.insert(anchor.landmark_id, anchor);
            }
        }
    }
    Ok(out)
}

fn account_summary(a: &rta_core::chain_kernel::AccountState) -> Value {
    json!({
        "liquidUrta": a.liquid_urta,
        "stake": a.stake,
        "vesting": a.vesting,
        "lockedGovernanceGas": a.locked_governance_gas,
        "l1SelfBondUrta": a.validator_bond(),
        "l2SignerBondUrta": a.signer_bond(),
        "outboundDelegatedUrta": a.outbound_delegated(),
        "inboundDelegatedUrta": a.inbound_delegated(),
        "unbondingTotalUrta": a.unbonding_total(),
        "mintedGas": a.minted_gas,
        "receivedGas": a.received_gas,
        "txNonce": a.tx_nonce,
        "keyEpoch": a.key_epoch,
        "pqLock": a.pq_lock,
        "l2RewardActive": a.l2_reward_active(),
        "credentials": a.credentials.len(),
    })
}

fn verify_cli_account_proof(args: &[String], base_url: &str) -> Result<Value, String> {
    use rta_core::state_delta::{
        acct_state_key, decode_acct_value, decode_state_db_entry, DecodedStateEntry,
    };
    let expected = get_opt_checked(args, "--id")?
        .map(|i| parse_account_id(&i))
        .transpose()?;
    let (fmt, raw) = if let Some(path) = get_opt_checked(args, "--proof")? {
        let bytes = fs::read(&path).map_err(|e| format!("read {path}: {e}"))?;
        (detect_input_wire_format(&path, &bytes), bytes)
    } else {
        let id =
            expected.ok_or("verify account-proof requires --proof <file> or --id <22-b64url>")?;
        let (url, fmt) = proof_request(format!("{base_url}/chain/account/{id}/proof"), args)?;
        let response = http_request("GET", &url, None, Some(fmt.content_type()), &[])?;
        if response.status != 200 {
            return Err(format!(
                "proof fetch failed (HTTP {}): {}",
                response.status,
                format_http_error_body(fmt, &response.body)
            ));
        }
        (fmt, response.body)
    };
    let owned = load_cli_simplex_trust_bundle(args)?;
    let trust = owned.verifier();
    let is_account_resp = match fmt {
        WireFormat::Json => serde_json::from_slice::<Value>(&raw)
            .ok()
            .is_some_and(|v| v.get("account_id").is_some() && v.get("proof").is_some()),
        WireFormat::Cbor => fmt
            .decode::<rta_core::light_client::AccountProofResponse>(&raw)
            .is_ok(),
    };
    if is_account_resp {
        let verified = verify_account_proof_wire(fmt, &raw, expected.as_ref(), &trust)?;
        let pinned = verified.consensus_pk_pinned && !owned.unpinned_landmarks;
        return Ok(json!({
            "status": if pinned { "VALID" } else { "UNPINNED" },
            "accountId": verified.account_id.to_string(),
            "chainId": verified.chain_id,
            "provenAtHeight": verified.height,
            "blockTimestampUnixMs": verified.timestamp_unix_ms,
            "blockStateRootHex": hex::encode(verified.block_state_root),
            "stateRootHex": hex::encode(verified.state_root),
            "consensusPkDigestHex": hex::encode(verified.consensus_pk_digest),
            "consensusKeyPinned": pinned,
            "exists": verified.account.is_some(),
            "account": verified.account.as_ref().map(account_summary),
        }));
    }
    let env: StateProofEnvelope = if let Ok(e) = fmt.decode::<StateProofEnvelope>(&raw) {
        e
    } else {
        let simplex: SimplexStateProofCbor = fmt.decode(&raw)?;
        StateProofEnvelope::Simplex(simplex)
    };
    let key = expected
        .as_ref()
        .map(acct_state_key)
        .unwrap_or_else(|| env.state_key());
    let (
        chain_id,
        height,
        timestamp_unix_ms,
        state_root,
        block_state_root,
        digest,
        pinned_raw,
        value,
    ) = env.verify_raw(Some(&key), &trust)?;
    let pinned = pinned_raw && !owned.unpinned_landmarks;
    let (id, account) = match (expected, value) {
        (Some(id), Some(bytes)) => (id, Some(decode_acct_value(&id, &bytes)?)),
        (None, Some(bytes)) => {
            let DecodedStateEntry::Account(a) = decode_state_db_entry(&key, &bytes)? else {
                return Err("ACCOUNT_PROOF_INVALID: expected an ACCT record".into());
            };
            (a.account_id, Some(a))
        }
        (Some(id), None) => (id, None),
        (None, None) => return Err("account exclusion proof requires --id".into()),
    };
    Ok(json!({
        "status": if pinned { "VALID" } else { "UNPINNED" },
        "accountId": id.to_string(),
        "chainId": chain_id,
        "provenAtHeight": height,
        "blockTimestampUnixMs": timestamp_unix_ms,
        "blockStateRootHex": hex::encode(block_state_root),
        "stateRootHex": hex::encode(state_root),
        "consensusPkDigestHex": hex::encode(digest),
        "consensusKeyPinned": pinned,
        "exists": account.is_some(),
        "account": account.as_ref().map(account_summary),
    }))
}

fn verify_cli_tkd_key(args: &[String], base_url: &str) -> Result<Value, String> {
    if has_flag(args, "--allow-unpinned") {
        return Err(
            "verify-key writes a trusted local MPK and does not accept --allow-unpinned".into(),
        );
    }
    let chain = get_opt_checked(args, "--chain-id")?.ok_or("missing --chain-id")?;
    let key: [u8; 32] = hex::decode(get_opt_checked(args, "--key-id")?.ok_or("missing --key-id")?)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or("--key-id requires 64 hex digits")?;
    let minimum = get_opt_checked(args, "--min-height")?
        .ok_or("missing --min-height")?
        .parse::<u64>()
        .map_err(|_| "invalid --min-height")?;
    let trust_bundle = load_cli_simplex_trust_bundle(args)?;
    if trust_bundle.pinned_digest.is_none()
        && trust_bundle.wots_root.is_none()
        && trust_bundle.trusted_landmarks.is_empty()
    {
        return Err(
            "verify-key requires a pinned trust anchor (--trusted-pk, --consensus-pk-digest, --validator-set-digest, --wots-root, or --landmarks)"
                .into(),
        );
    }
    let out = get_opt_checked(args, "--out")?.ok_or("verify-key requires --out <mpk.json|cbor>")?;
    let out_fmt = resolve_output_wire_format(args, &out)?;
    if let Some(ref rec_file) = get_opt_checked(args, "--record-out")? {
        if rec_file == &out {
            return Err("--record-out and --out must be distinct".into());
        }
        let _ = resolve_output_wire_format(args, rec_file)?;
    }
    let req_fmt = cli_explicit_wire_format(args)?.unwrap_or(out_fmt);
    let mut path = format!("{base_url}/pki/tkd/keys/{}", hex::encode(key));
    let mut query = Vec::new();
    if let Some(id) = get_opt_checked(args, "--known-landmark")? {
        let id = id.parse::<u64>().map_err(|_| "invalid --known-landmark")?;
        query.push(format!("known_landmark={id}"));
    }
    if has_flag(args, "--omit-pks") {
        query.push("omit_pks=1".into());
    }
    if !query.is_empty() {
        path.push('?');
        path.push_str(&query.join("&"));
    }
    let response = http_request("GET", &path, None, Some(req_fmt.content_type()), &[])?;
    if response.status != 200 {
        return Err(format!("TKD key directory HTTP {}", response.status));
    }
    let decoded_resp: rta_core::light_client::TkdKeysResponse =
        req_fmt.decode(&response.body)?;
    let trust = trust_bundle.verifier();
    let app_use = match get_opt_checked(args, "--app-use")?.as_deref() {
        None => None,
        Some("encrypt") => Some(AppMasterUse::Encrypt),
        Some("extract") => Some(AppMasterUse::Extract),
        _ => return Err("--app-use expects encrypt or extract".into()),
    };
    let (height, mpk, status_str) = if decoded_resp.master_key_id.is_some() || app_use.is_some() {
        let (h, rec, validated) = if let Some(usage) = app_use {
            verify_app_master_wire(
                req_fmt,
                &response.body,
                &chain,
                minimum,
                &trust,
                &key,
                usage,
            )?
        } else {
            verify_tkd_master_wire(req_fmt, &response.body, &chain, minimum, &trust, &key)?
        };
        let st = format!("{:?}", rec.status);
        if let Some(file) = get_opt_checked(args, "--record-out")? {
            write_wire_file(args, &file, &rec, false)?;
        }
        (h, validated, st)
    } else {
        if get_opt_checked(args, "--record-out")?.is_some() {
            return Err("legacy K0 has no registered master record".into());
        }
        let (h, retired, validated) = verify_tkd_legacy_key_status_wire(
            req_fmt,
            &response.body,
            &chain,
            minimum,
            &trust,
            &key,
        )?;
        let st = if retired { "Retired" } else { "Active" }.to_string();
        (h, validated, st)
    };
    let (saved_fmt, _) = write_wire_file(args, &out, mpk.raw_mpk(), false)?;
    Ok(json!({
        "masterKeyId": hex::encode(key),
        "status": status_str,
        "chainId": chain,
        "height": height,
        "format": saved_fmt.as_str(),
        "out": out,
    }))
}

const GENESIS_USAGE: &str = "usage: rta-cli genesis set-target-gas --snapshot <in.cbor> --out <out.cbor> --target-gas-per-window <gas>
       rta-cli genesis set-min-bonds --snapshot <in.cbor> --out <out.cbor> --min-l1-bond <RTA> --min-l2-bond <RTA>
       rta-cli genesis validate-mainnet [--genesis <PublicGenesis.cbor>] [--snapshot <in.cbor>] --allocations <allocations.json>";

fn run_genesis_cli(args: &[String]) -> Result<(), String> {
    use rta_core::chain_kernel::{ChainLedgerSnapshot, MainnetGenesisAllocation};
    let sub = args.get(1).map_or("", String::as_str);
    if !matches!(sub, "set-target-gas" | "set-min-bonds" | "validate-mainnet") {
        return Err(GENESIS_USAGE.into());
    }
    let required = |flag: &str| {
        get_opt_checked(args, flag)?.ok_or_else(|| format!("missing {flag}\n{GENESIS_USAGE}"))
    };
    let read_file = |path: &str| fs::read(path).map_err(|e| format!("read {path}: {e}"));
    let genesis = get_opt_checked(args, "--genesis")?;
    if sub == "validate-mainnet" {
        let snapshot = get_opt_checked(args, "--snapshot")?;
        let (_, alloc): (_, MainnetGenesisAllocation) =
            read_canonical_wire_file(&required("--allocations")?)?;
        let (snap, mut report) = if let Some(path) = genesis {
            let g = rta_core::genesis::PublicGenesis::decode(&read_file(&path)?)?;
            if let Some(path) = snapshot {
                if read_file(&path)? != g.snapshot.as_slice() {
                    return Err(
                        "GENESIS_SNAPSHOT_MISMATCH: --snapshot differs from PublicGenesis".into(),
                    );
                }
            }
            let snap = g.validate_mainnet_economics(&alloc)?;
            (
                snap,
                json!({
                    "genesisDigestHex": hex::encode(g.digest()?),
                    "validatorVoteDigestHex": hex::encode(g.validator_vote_digest()?),
                    "votesVerified": false,
                }),
            )
        } else {
            let raw = read_file(&snapshot.ok_or(GENESIS_USAGE)?)?;
            let snap: ChainLedgerSnapshot = rta_core::stable_codec::from_compact_slice(&raw)?;
            snap.validate_mainnet_genesis_economics(&alloc)?;
            (snap, json!({}))
        };
        report["scope"] = json!("mainnet-economics");
        report["chainId"] = json!(snap.chain_id);
        report["valid"] = json!(true);
        report["totalSupplyUrta"] = json!(snap.total_liquid_and_locked_supply_urta);
        report["accounts"] = json!(snap.accounts.len());
        report["l1Validators"] = json!(snap.beacon_l1_validators.len());
        println!("{report}");
        return Ok(());
    }
    if genesis.is_some() {
        return Err("--genesis is read-only and only supported by validate-mainnet".into());
    }
    let input = required("--snapshot")?;
    let raw = read_file(&input)?;
    let mut snap: ChainLedgerSnapshot = rta_core::stable_codec::from_compact_slice(&raw)?;
    let output = required("--out")?;
    if Path::new(&input) == Path::new(&output) {
        return Err("--snapshot and --out must refer to distinct files".into());
    }
    let mut report = if sub == "set-target-gas" {
        let raw = required("--target-gas-per-window")?;
        let target = raw
            .parse()
            .map_err(|_| format!("invalid --target-gas-per-window '{raw}'"))?;
        let previous = snap.gas_rate.x509_target_gas_per_window;
        snap.set_target_gas_per_window(target)?;
        json!({
            "previousTargetGasPerWindow": previous,
            "targetGasPerWindow": snap.gas_rate.x509_target_gas_per_window,
        })
    } else {
        let l1 = parse_rta_to_urta(&required("--min-l1-bond")?)?;
        let l2 = parse_rta_to_urta(&required("--min-l2-bond")?)?;
        snap.set_genesis_min_bonds(l1, l2)?;
        json!({ "minL1ValidatorBondUrta": l1, "minL2SignerBondUrta": l2 })
    };
    let encoded = rta_core::stable_codec::to_canonical_compact_vec(&snap)?;
    if let Some(parent) = Path::new(&output).parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let tmp = format!("{output}.tmp");
    fs::write(&tmp, &encoded).map_err(|e| format!("write {tmp}: {e}"))?;
    fs::rename(&tmp, &output).map_err(|e| format!("rename {tmp} -> {output}: {e}"))?;
    report["chainId"] = json!(snap.chain_id);
    report["out"] = json!(output);
    report["bytes"] = json!(encoded.len());
    println!("{report}");
    Ok(())
}

fn load_cert_der(path: &str) -> Result<Vec<u8>, String> {
    let raw = fs::read(path).map_err(|e| format!("read {}: {}", path, e))?;
    if raw.starts_with(b"-----BEGIN ") {
        let s = String::from_utf8(raw).map_err(|_| "invalid UTF-8 PEM")?;
        Ok(from_pem(&s)?.1)
    } else {
        Ok(raw)
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        print_help();
        return Ok(());
    }
    if args[0] == "--version" || args[0] == "-V" {
        println!("rta-cli {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let base_url = get_opt(&args, "--url")
        .unwrap_or_else(|| DEFAULT_URL.to_string())
        .trim_end_matches('/')
        .to_string();

    match args[0].as_str() {
        "genesis" => run_genesis_cli(&args)?,
        "pq-auth" if args.len() == 2 && args[1] == "vectors" => {
            println!("{}", rta_core::records::pq_auth_vectors()?);
        }
        "gov" => gov::run(&args, &base_url)?,
        "ov-ev" => ov_ev::run(&args, &base_url)?,
        "threshold" => threshold::run(&args, &base_url)?,
        "keygen" => keys::keygen(&args)?,
        "vanity" => keys::vanity(&args)?,
        "status" => chain::status(&args, &base_url)?,
        "faucet" => chain::faucet(&args, &base_url)?,
        "account" => chain::account(&args, &base_url)?,
        "blocks" => chain::blocks(&args, &base_url)?,
        "audit-smt" => chain::audit_smt(&args, &base_url)?,
        "reserve-votes" => chain::reserve_votes(&args, &base_url)?,
        "tx" => chain::tx(&args, &base_url)?,
        "iccsa" => iccsa::run(&args, &base_url)?,
        "mtc" => mtc::fetch(&args, &base_url)?,
        "mtc-verify" => mtc::verify(&args, &base_url)?,
        "tkd-keygen-tpk" | "tkd-encrypt" | "tkd-recover-key" | "tkd-decrypt" | "tkd" => tkd::run(&args, &base_url)?,
        "beacon" => beacon::run(&args, &base_url)?,
        "verify" => verify::run(&args, &base_url)?,
        other => return Err(format!("unknown command '{}' (run `rta-cli --help`)", other)),
    }
    Ok(())
}

#[cfg(test)]
mod tests;

fn main() {
    if let Err(e) = run() {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }
}

#[test]
fn records_q4_cli_interop_vectors() {
    let expected: serde_json::Value =
        serde_json::from_str(include_str!("../../../sdks/pq-auth-vectors.json")).unwrap();
    assert_eq!(rta_core::records::pq_auth_vectors().unwrap(), expected);
}

#[test]
fn genesis_cli_sets_target_gas_and_protects_source_snapshot() {
    let snap = rta_core::chain_kernel::ChainLedgerSnapshot::empty_unsealed_genesis(
        "rta-cli-gen",
        [0x33; 32],
    );
    let dir = std::env::temp_dir().join(format!("rta-cli-gen-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let in_path = dir.join("in.cbor");
    let out_path = dir.join("out.cbor");
    let in_bytes = rta_core::stable_codec::to_canonical_compact_vec(&snap).unwrap();
    fs::write(&in_path, &in_bytes).unwrap();

    // Rejects overwriting `--snapshot` in place.
    let same_args = vec![
        "genesis".to_string(),
        "set-target-gas".to_string(),
        "--snapshot".to_string(),
        in_path.to_str().unwrap().to_string(),
        "--out".to_string(),
        in_path.to_str().unwrap().to_string(),
        "--target-gas-per-window".to_string(),
        "250000".to_string(),
    ];
    assert!(run_genesis_cli(&same_args).is_err());

    // Rejects `0`.
    let zero_args = vec![
        "genesis".to_string(),
        "set-target-gas".to_string(),
        "--snapshot".to_string(),
        in_path.to_str().unwrap().to_string(),
        "--out".to_string(),
        out_path.to_str().unwrap().to_string(),
        "--target-gas-per-window".to_string(),
        "0".to_string(),
    ];
    assert!(run_genesis_cli(&zero_args).is_err());

    // Valid target writes canonical compact CBOR snapshot with updated `target_gas_per_window`.
    let ok_args = vec![
        "genesis".to_string(),
        "set-target-gas".to_string(),
        "--snapshot".to_string(),
        in_path.to_str().unwrap().to_string(),
        "--out".to_string(),
        out_path.to_str().unwrap().to_string(),
        "--target-gas-per-window".to_string(),
        "250000".to_string(),
    ];
    run_genesis_cli(&ok_args).unwrap();
    assert_eq!(fs::read(&in_path).unwrap(), in_bytes);
    let updated: rta_core::chain_kernel::ChainLedgerSnapshot =
        rta_core::stable_codec::from_compact_slice(&fs::read(&out_path).unwrap()).unwrap();
    assert_eq!(updated.gas_rate.x509_target_gas_per_window, 250_000);

    // Minimum bonds live in the G2 parameters, which this bare snapshot does not have.
    let genesis = |tail: &[&str]| {
        let mut args = vec!["genesis".to_string()];
        args.extend(tail.iter().map(|s| s.to_string()));
        run_genesis_cli(&args).unwrap_err()
    };
    let (input, output) = (in_path.to_str().unwrap(), out_path.to_str().unwrap());
    assert!(genesis(&[
        "set-min-bonds", "--snapshot", input, "--out", output, "--min-l1-bond", "10000",
        "--min-l2-bond", "100000",
    ])
    .contains("G2 schedule"));

    // The mainnet check reads a JSON manifest and refuses this empty ledger.
    let alloc = dir.join("allocations.json");
    let id = rta_core::chain_kernel::AccountId::from_u128(1 << 70);
    let manifest = json!({
        "ecosystem": [id], "foundation": [], "team": [], "supporters": [], "liquidity": []
    });
    fs::write(&alloc, manifest.to_string()).unwrap();
    let alloc = alloc.to_str().unwrap();
    let e = genesis(&["validate-mainnet", "--snapshot", input, "--allocations", alloc]);
    assert!(e.contains("MAINNET_GENESIS_SUPPLY_MISMATCH"), "{e}");
    assert!(genesis(&["validate-mainnet", "--snapshot", input]).contains("--allocations"));
    let _ = fs::remove_dir_all(&dir);
}
