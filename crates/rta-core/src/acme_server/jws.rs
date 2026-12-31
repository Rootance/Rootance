use super::*;

pub(super) enum VerifiedJwsCaller {
    NewOrJwk {
        jwk: AcmeJwk,
        decoded: DecodedAcmeKey,
    },
    CertKeyMlDsa44([u8; ML_DSA_44_PK_BYTES]),
    ExistingAccount(AcmeAccount),
}

pub(super) fn verify_acme_jws(
    state: &mut AcmeGatewayState,
    expected_path: &str,
    raw_body: &[u8],
    allow_jwk: bool,
) -> Result<(VerifiedJwsCaller, Vec<u8>), (u16, String, String)> {
    verify_acme_jws_inner(state, expected_path, raw_body, allow_jwk, false)
}

pub(super) fn verify_acme_jws_with_cert_keys(
    state: &mut AcmeGatewayState,
    expected_path: &str,
    raw_body: &[u8],
) -> Result<(VerifiedJwsCaller, Vec<u8>), (u16, String, String)> {
    verify_acme_jws_inner(state, expected_path, raw_body, true, true)
}

fn verify_acme_jws_inner(
    state: &mut AcmeGatewayState,
    expected_path: &str,
    raw_body: &[u8],
    allow_jwk: bool,
    allow_mldsa44_cert_key: bool,
) -> Result<(VerifiedJwsCaller, Vec<u8>), (u16, String, String)> {
    let jws: JwsFlattened = serde_json::from_slice(raw_body).map_err(|e| {
        (
            400,
            "urn:ietf:params:acme:error:malformed".into(),
            format!("invalid JWS JSON: {}", e),
        )
    })?;

    let prot_bytes = URL_SAFE_NO_PAD.decode(&jws.protected).map_err(|_| {
        (
            400,
            "urn:ietf:params:acme:error:malformed".into(),
            "bad protected b64url".into(),
        )
    })?;
    let hdr: JwsProtectedHeader = serde_json::from_slice(&prot_bytes).map_err(|e| {
        (
            400,
            "urn:ietf:params:acme:error:malformed".into(),
            format!("bad protected JSON: {}", e),
        )
    })?;

    let alg_allowed = hdr.alg == "ML-DSA-65"
        || hdr.alg == "ES256"
        || (allow_mldsa44_cert_key && hdr.alg == "ML-DSA-44");
    if !alg_allowed {
        return Err((
            400,
            "urn:ietf:params:acme:error:badSignatureAlgorithm".into(),
            "supported JWS algorithms: 'ML-DSA-65' (RFC 9964) and 'ES256' (NIST P-256)".into(),
        ));
    }

    let expected_url = format!("{}{}", state.base_url, expected_path);
    if hdr.url != expected_url {
        return Err((
            400,
            "urn:ietf:params:acme:error:unauthorized".into(),
            format!("JWS url mismatch: expected {}, got {}", expected_url, hdr.url),
        ));
    }

    let nonce = hdr.nonce.ok_or_else(|| {
        (
            400,
            "urn:ietf:params:acme:error:badNonce".into(),
            "missing ACME Replay-Nonce".into(),
        )
    })?;
    if !state.active_nonces.remove(&nonce) {
        return Err((
            400,
            "urn:ietf:params:acme:error:badNonce".into(),
            "missing, expired, or replayed ACME Replay-Nonce".into(),
        ));
    }

    enum JwsVerifyTarget {
        UncachedInline(UncachedJwkVerifier),
        CachedAccount(DecodedAcmeKey),
    }

    let (caller, verify_target) = match (hdr.jwk, hdr.kid) {
        (Some(jwk), None) if allow_jwk && allow_mldsa44_cert_key && hdr.alg == "ML-DSA-44" => {
            let (pk, verifier) = jwk
                .decode_mldsa44_cert_key_uncached()
                .map_err(|e| (400, "urn:ietf:params:acme:error:badPublicKey".into(), e))?;
            (
                VerifiedJwsCaller::CertKeyMlDsa44(pk),
                JwsVerifyTarget::UncachedInline(verifier),
            )
        }
        (Some(jwk), None) if allow_jwk => {
            let (dk, verifier) = jwk
                .decode_key_uncached()
                .map_err(|e| (400, "urn:ietf:params:acme:error:badPublicKey".into(), e))?;
            if dk.jws_alg_name() != hdr.alg {
                return Err((
                    400,
                    "urn:ietf:params:acme:error:badSignatureAlgorithm".into(),
                    format!("JWS alg '{}' does not match JWK key type", hdr.alg),
                ));
            }
            (
                VerifiedJwsCaller::NewOrJwk {
                    jwk,
                    decoded: dk,
                },
                JwsVerifyTarget::UncachedInline(verifier),
            )
        }
        (None, Some(kid)) => {
            if hdr.alg == "ML-DSA-44" {
                return Err((
                    400,
                    "urn:ietf:params:acme:error:badSignatureAlgorithm".into(),
                    "ML-DSA-44 JWS is only valid with certificate JWK self-revocation".into(),
                ));
            }
            let expected_prefix = format!("{}/acme/acct/", state.base_url);
            let Some(raw_id) = kid.strip_prefix(&expected_prefix) else {
                return Err((
                    400,
                    "urn:ietf:params:acme:error:accountDoesNotExist".into(),
                    format!("malformed account kid: {}", kid),
                ));
            };
            let acct_id = AccountId::from_base64url(raw_id).map_err(|e| {
                (
                    400,
                    "urn:ietf:params:acme:error:accountDoesNotExist".into(),
                    format!("invalid canonical AccountId in kid '{}': {}", kid, e),
                )
            })?;
            let acct = state.accounts.get(&acct_id).cloned().ok_or_else(|| {
                (
                    400,
                    "urn:ietf:params:acme:error:accountDoesNotExist".into(),
                    format!("unknown account kid: {}", kid),
                )
            })?;
            if acct.status != AcmeAccountStatus::Valid {
                return Err((
                    403,
                    "urn:ietf:params:acme:error:unauthorized".into(),
                    format!("ACME account '{}' is {}", acct_id, acct.status.as_str()),
                ));
            }
            // Single source of truth: read authoritative `pq_lock` and credential directly from L1 state!
            let chain_acct = state.chain.accounts.get(&acct_id).ok_or_else(|| {
                (
                    500,
                    "urn:ietf:params:acme:error:serverInternal".into(),
                    format!("missing on-chain state for account '{}'", acct_id),
                )
            })?;
            if chain_acct.pq_lock && hdr.alg == "ES256" {
                return Err((
                    403,
                    "urn:ietf:params:acme:error:unauthorized".into(),
                    "QUANTUM_RATCHET_REJECTED: pq_lock active on chain; classical ES256 barred"
                        .into(),
                ));
            }
            let active_cred = chain_acct
                .credentials
                .get(&acct.active_cred_id)
                .ok_or_else(|| {
                    (
                        403,
                        "urn:ietf:params:acme:error:unauthorized".into(),
                        format!(
                            "ACME active credential '{}' has been revoked on chain",
                            acct.active_cred_id
                        ),
                    )
                })?;
            if active_cred.webauthn_rp_id_sha256.is_some() {
                return Err((
                    403,
                    "urn:ietf:params:acme:error:unauthorized".into(),
                    "WebAuthn credentials cannot authorize ACME JWS".into(),
                ));
            }
            let dk = DecodedAcmeKey::from_credential(active_cred)
                .map_err(|e| (500, "urn:ietf:params:acme:error:serverInternal".into(), e))?;
            if dk.jws_alg_name() != hdr.alg {
                return Err((
                    400,
                    "urn:ietf:params:acme:error:badSignatureAlgorithm".into(),
                    format!(
                        "JWS alg '{}' does not match registered account key '{}'",
                        hdr.alg,
                        dk.jws_alg_name()
                    ),
                ));
            }
            (
                VerifiedJwsCaller::ExistingAccount(acct),
                JwsVerifyTarget::CachedAccount(dk),
            )
        }
        _ => {
            return Err((
                400,
                "urn:ietf:params:acme:error:malformed".into(),
                "JWS must specify exactly one of jwk or kid".into(),
            ))
        }
    };

    let sig_vec = URL_SAFE_NO_PAD.decode(&jws.signature).map_err(|_| {
        (
            400,
            "urn:ietf:params:acme:error:malformed".into(),
            "bad JWS signature b64url".into(),
        )
    })?;
    let signing_input = format!("{}.{}", jws.protected, jws.payload);
    match verify_target {
        JwsVerifyTarget::UncachedInline(verifier) => {
            verifier
                .verify(signing_input.as_bytes(), &sig_vec)
                .map_err(|e| (403, "urn:ietf:params:acme:error:unauthorized".into(), e))?;
        }
        JwsVerifyTarget::CachedAccount(dk) => {
            dk.verify_jws_signature(signing_input.as_bytes(), &sig_vec)
                .map_err(|e| (403, "urn:ietf:params:acme:error:unauthorized".into(), e))?;
        }
    }

    let payload_bytes = if jws.payload.is_empty() {
        Vec::new()
    } else {
        URL_SAFE_NO_PAD.decode(&jws.payload).map_err(|_| {
            (
                400,
                "urn:ietf:params:acme:error:malformed".into(),
                "bad JWS payload b64url".into(),
            )
        })?
    };

    Ok((caller, payload_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fast_mldsa::{
        cached_ml_dsa_44_contains, cached_ml_dsa_65_contains, PreparedMlDsa44PrivateKey,
        PreparedMlDsa65PrivateKey,
    };

    #[test]
    fn inline_jwk_decoding_and_verification_do_not_pollute_global_pk_caches() {
        let (pk65, sk65) = PreparedMlDsa65PrivateKey::keygen_from_seed(&[0x61; 32]);
        let (pk44, sk44) = PreparedMlDsa44PrivateKey::keygen_from_seed(&[0x44; 32]);
        assert!(!cached_ml_dsa_65_contains(pk65.as_bytes()));
        assert!(!cached_ml_dsa_44_contains(pk44.as_bytes()));

        let jwk65 = AcmeJwk::from_mldsa65_pk(pk65.as_bytes());
        let (dk65, ver65) = jwk65.decode_key_uncached().unwrap();
        assert!(!cached_ml_dsa_65_contains(pk65.as_bytes()));
        let sig65 = sk65
            .try_sign_with_seed(&[0u8; 32], b"hdr.payload", b"")
            .unwrap();
        ver65.verify(b"hdr.payload", &sig65).unwrap();
        dk65.verify_jws_signature_uncached(b"hdr.payload", &sig65)
            .unwrap();
        assert!(ver65.verify(b"hdr.tampered", &sig65).is_err());
        assert!(!cached_ml_dsa_65_contains(pk65.as_bytes()));

        let jwk44 = AcmeJwk {
            kty: "AKP".into(),
            alg: Some("ML-DSA-44".into()),
            pub_b64: Some(URL_SAFE_NO_PAD.encode(pk44.as_bytes())),
            crv: None,
            x: None,
            y: None,
        };
        let (_, ver44) = jwk44.decode_mldsa44_cert_key_uncached().unwrap();
        assert!(!cached_ml_dsa_44_contains(pk44.as_bytes()));
        let sig44 = sk44
            .try_sign_with_seed(&[0u8; 32], b"cert.revoke", b"")
            .unwrap();
        ver44.verify(b"cert.revoke", &sig44).unwrap();
        assert!(ver44.verify(b"cert.tampered", &sig44).is_err());
        assert!(!cached_ml_dsa_44_contains(pk44.as_bytes()));
    }
}
