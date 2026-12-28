//! Consensus WebAuthn profile. The registered HTTPS origin and exact RP host
//! are pinned at genesis. We never consult DNS or host-local origin settings.
use super::*;
use crate::chain_kernel::PasskeyCredential;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};

pub const PRIMARY_CONTEXT: &[u8] = b"RTA-WEBAUTHN-TX-V1";
pub const REGISTER_CONTEXT: &[u8] = b"RTA-WEBAUTHN-REGISTER-V1";
pub const POP_CONTEXT: &[u8] = b"RTA-CREDENTIAL-POP-V1";

/// Classified WebAuthn / native mobile Passkey assertion origin (`RFC-005` §8.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorizedOriginKind<'a> {
    /// Canonical `https://<host>[:<port>]` web origin (primary portal or W3C Level 3 Related Origin).
    HttpsWeb { host: &'a str },
    /// Android Digital Asset Links native app origin `android:apk-key-hash:<base64url_sha256>`.
    AndroidApkKeyHash { b64_sha256: &'a str },
    /// Apple iOS / macOS native app origin `ios:bundle-id:<reverse.dns.app>`.
    AppleAppOrigin { bundle_id: &'a str },
}

/// Validates canonical syntax for WebAuthn HTTPS origins, W3C Related Origins, Android
/// `android:apk-key-hash:<base64url_sha256>`, and iOS `ios:bundle-id:<app_id>` (`RFC-005` §8.1).
pub fn validate_authorized_passkey_origin(origin: &str) -> Result<AuthorizedOriginKind<'_>, String> {
    if let Some(b64) = origin.strip_prefix("android:apk-key-hash:") {
        let decoded = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|_| "invalid Android apk-key-hash base64url")?;
        if decoded.len() != 32
            || decoded.iter().all(|&b| b == 0)
            || URL_SAFE_NO_PAD.encode(&decoded) != b64
        {
            return Err("noncanonical Android apk-key-hash origin".into());
        }
        return Ok(AuthorizedOriginKind::AndroidApkKeyHash { b64_sha256: b64 });
    }
    if let Some(bundle_id) = origin.strip_prefix("ios:bundle-id:") {
        if !(3..=128).contains(&bundle_id.len())
            || !bundle_id.contains('.')
            || bundle_id.split('.').any(|seg| {
                seg.is_empty()
                    || seg.len() > 63
                    || seg.starts_with('-')
                    || seg.ends_with('-')
                    || !seg
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err("invalid iOS bundle-id Passkey origin".into());
        }
        return Ok(AuthorizedOriginKind::AppleAppOrigin { bundle_id });
    }
    let host = https_host(origin)?;
    Ok(AuthorizedOriginKind::HttpsWeb { host })
}

pub fn https_host(origin: &str) -> Result<&str, String> {
    let authority = origin
        .strip_prefix("https://")
        .ok_or("HTTPS origin required")?;
    let host = if let Some((h, port)) = authority.split_once(':') {
        let n = port.parse::<u16>().map_err(|_| "invalid HTTPS port")?;
        if n == 0 || n == 443 || n.to_string() != port {
            return Err("noncanonical HTTPS port".into());
        }
        h
    } else {
        authority
    };
    if host.len() > 253
        || !host.contains('.')
        || !host
            .rsplit('.')
            .next()
            .unwrap_or("")
            .bytes()
            .any(|b| b.is_ascii_lowercase())
        || host.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
    {
        return Err("invalid registered HTTPS hostname".into());
    }
    Ok(host)
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct WebAuthnAssertion {
    #[cbor(key = 1)]
    pub authenticator_data: ByteBuf,
    #[cbor(key = 2)]
    pub client_data_json: ByteBuf,
    #[cbor(key = 3)]
    pub signature_der: ByteBuf,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<ByteBuf>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default)]
    cross_origin: bool,
    top_origin: Option<serde_json::Value>,
}

impl CosePasskeyAlg {
    pub fn is_pq(self) -> bool {
        matches!(self, Self::MlDsa65PostQuantum | Self::HybridBiometricPq)
    }
    pub(super) fn raw_binding(self, rp: bool) -> bool {
        match self {
            Self::MlDsa65PostQuantum => !rp,
            Self::Es256Classical | Self::HybridBiometricPq => rp,
        }
    }
}

impl PasskeyCredential {
    pub(crate) fn check_rp(&self, q4: Option<Q4Schedule>) -> Result<(), String> {
        if let Some(rp) = self.webauthn_rp_id_sha256 {
            if q4.is_none_or(|c| c.rp_id_sha256 != rp) {
                return Err("WebAuthn RP unavailable".into());
            }
        }
        Ok(())
    }

    pub(crate) fn check_binding(&self) -> Result<(), String> {
        match (self.alg, self.webauthn_rp_id_sha256) {
            (CosePasskeyAlg::MlDsa65PostQuantum, None) | (CosePasskeyAlg::Es256Classical, _) => {
                Ok(())
            }
            (CosePasskeyAlg::HybridBiometricPq, Some(hash))
                if self.public_key_bytes.get(1985..) == Some(hash.as_ref()) =>
            {
                Ok(())
            }
            _ => Err("invalid WebAuthn credential binding".into()),
        }
    }

    pub(crate) fn subkeys(&self) -> impl Iterator<Item = &[u8]> {
        let k = self.public_key_bytes.as_ref();
        let parts = if self.alg == CosePasskeyAlg::HybridBiometricPq && k.len() == 2017 {
            [Some(&k[..33]), Some(&k[33..1985])]
        } else {
            [Some(k), None]
        };
        parts.into_iter().flatten()
    }

    /// Both components sign the same challenge. The whole credential, role,
    /// signed operation and position are bound, including for registration.
    pub fn challenge(&self, role: &[u8], digest: &Hash256, index: u8) -> Result<Hash256, String> {
        let mut h = Sha256::new();
        h.update(role);
        h.update([index]);
        h.update(digest);
        h.update(encode(self)?);
        Ok(h.finalize().into())
    }

    pub(crate) fn verify_assertion(
        &self,
        q4: Option<Q4Schedule>,
        role: &[u8],
        digest: &Hash256,
        index: u8,
        wire: &[u8],
    ) -> Result<(), String> {
        self.verify_assertion_mode(q4, role, digest, index, wire, false)
    }

    pub(crate) fn verify_assertion_once(
        &self,
        q4: Option<Q4Schedule>,
        role: &[u8],
        digest: &Hash256,
        index: u8,
        wire: &[u8],
    ) -> Result<(), String> {
        self.verify_assertion_mode(q4, role, digest, index, wire, true)
    }

    fn verify_assertion_mode(
        &self,
        q4: Option<Q4Schedule>,
        role: &[u8],
        digest: &Hash256,
        index: u8,
        wire: &[u8],
        raw_once: bool,
    ) -> Result<(), String> {
        self.check_binding()?;
        self.check_rp(q4)?;
        let config = q4.ok_or("Q4 inactive")?;
        let rp = self.webauthn_rp_id_sha256.ok_or("missing RP binding")?;
        if wire.len() > 5120 {
            return Err("oversized WebAuthn assertion".into());
        }
        let a: WebAuthnAssertion =
            cbor2::from_slice(wire).map_err(|_| "invalid WebAuthn assertion")?;
        let data = &a.authenticator_data;
        // UP + UV, no attested credential data or unparsed extensions.
        // BE/BS are allowed only in a consistent combination.
        if data.len() != 37
            || data[..32] != *rp
            || data[32] & 0xe7 != 5
            || data[32] & 24 == 16
            || a.client_data_json.len() > 1024
            || encode(&a)? != wire
        {
            return Err("invalid WebAuthn flags, RP or wire".into());
        }
        let challenge = self.challenge(role, digest, index)?;
        let client: ClientData = serde_json::from_slice(&a.client_data_json)
            .map_err(|_| "invalid WebAuthn client data")?;
        if client.kind != "webauthn.get"
            || client.cross_origin
            || client.top_origin.is_some()
            || client.challenge != URL_SAFE_NO_PAD.encode(challenge)
        {
            return Err("WebAuthn challenge, type or origin mismatch".into());
        }
        let origin_kind = validate_authorized_passkey_origin(&client.origin)?;
        let origin_hash = Hash256::from(Sha256::digest(client.origin.as_bytes()));
        let matches_primary = origin_hash == *config.origin_sha256
            && matches!(
                origin_kind,
                AuthorizedOriginKind::HttpsWeb { host }
                    if Hash256::from(Sha256::digest(host.as_bytes())) == *rp
            );
        if !matches_primary && !config.allows_extra_origin(&origin_hash) {
            return Err("WebAuthn challenge, type or origin mismatch".into());
        }
        let mut msg = data.to_vec();
        msg.extend_from_slice(&Sha256::digest(&a.client_data_json));
        let mut keys = self.subkeys();
        let vk = VerifyingKey::from_sec1_bytes(keys.next().ok_or("missing P-256 key")?)
            .map_err(|_| "invalid WebAuthn key")?;
        let sig =
            Signature::from_der(&a.signature_der).map_err(|_| "invalid WebAuthn signature")?;
        vk.verify(&msg, &sig)
            .map_err(|_| "WebAuthn verification failed")?;
        match (self.alg, keys.next(), a.pq_signature) {
            (CosePasskeyAlg::Es256Classical, None, None) => Ok(()),
            (CosePasskeyAlg::HybridBiometricPq, Some(pk), Some(sig)) => {
                if raw_once {
                    super::transaction::verify_raw_sig_once(pk, &sig, &challenge, role)
                } else {
                    super::transaction::verify_sig(pk, &sig, &challenge, role)
                }
            }
            _ => Err("WebAuthn signature set mismatch".into()),
        }
    }

    pub(super) fn verify_pop(
        &self,
        config: Option<Q4Schedule>,
        digest: &Hash256,
        index: u8,
        wire: &[u8],
    ) -> Result<(), String> {
        if self.webauthn_rp_id_sha256.is_some() {
            return self.verify_assertion(config, POP_CONTEXT, digest, index, wire);
        }
        let challenge = self.challenge(POP_CONTEXT, digest, index)?;
        match self.alg {
            CosePasskeyAlg::MlDsa65PostQuantum => super::transaction::verify_sig(
                &self.public_key_bytes,
                wire,
                &challenge,
                POP_CONTEXT,
            ),
            CosePasskeyAlg::Es256Classical => {
                let vk = VerifyingKey::from_sec1_bytes(&self.public_key_bytes)
                    .map_err(|_| "bad recovery PK")?;
                let sig = Signature::from_slice(wire).map_err(|_| "bad recovery signature")?;
                vk.verify(&challenge, &sig)
                    .map_err(|_| "invalid recovery PoP".into())
            }
            _ => Err("missing RP".into()),
        }
    }
}
