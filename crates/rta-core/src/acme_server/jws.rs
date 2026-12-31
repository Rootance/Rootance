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

    let (caller, decoded_key, cert_mldsa44_pk) = match (hdr.jwk, hdr.kid) {
        (Some(jwk), None) if allow_jwk && allow_mldsa44_cert_key && hdr.alg == "ML-DSA-44" => {
            let pk = jwk
                .decode_mldsa44_cert_key()
                .map_err(|e| (400, "urn:ietf:params:acme:error:badPublicKey".into(), e))?;
            (VerifiedJwsCaller::CertKeyMlDsa44(pk), None, Some(pk))
        }
        (Some(jwk), None) if allow_jwk => {
            let dk = jwk
                .decode_key()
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
                    decoded: dk.clone(),
                },
                Some(dk),
                None,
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
            (VerifiedJwsCaller::ExistingAccount(acct), Some(dk), None)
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
    if let Some(dk) = decoded_key {
        dk.verify_jws_signature(signing_input.as_bytes(), &sig_vec)
            .map_err(|e| (403, "urn:ietf:params:acme:error:unauthorized".into(), e))?;
    } else if let Some(pk_arr) = cert_mldsa44_pk {
        let sig_arr: [u8; ML_DSA_44_SIG_BYTES] = sig_vec.as_slice().try_into().map_err(|_| {
            (
                403,
                "urn:ietf:params:acme:error:unauthorized".into(),
                "invalid ML-DSA-44 JWS signature length (expected 2420 B)".into(),
            )
        })?;
        let pk = crate::fast_mldsa::cached_ml_dsa_44_pk(&pk_arr).map_err(|_| {
            (
                403,
                "urn:ietf:params:acme:error:unauthorized".into(),
                "malformed ML-DSA-44 public key".into(),
            )
        })?;
        if !pk.verify(signing_input.as_bytes(), &sig_arr, b"") {
            return Err((
                403,
                "urn:ietf:params:acme:error:unauthorized".into(),
                "ML-DSA-44 JWS signature verification failed".into(),
            ));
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
