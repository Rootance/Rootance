use super::*;

pub(super) fn run(args: &[String], base_url: &str) -> Result<(), String> {
    let sub = args
        .get(1)
        .ok_or("verify requires cert|mtc|account-proof")?;
    match sub.as_str() {
        "cert" => {
            let cert_p = get_opt(args, "--cert").ok_or("verify cert requires --cert")?;
            let issuer_p = get_opt(args, "--issuer").ok_or("verify cert requires --issuer")?;
            let cert_der = load_cert_der(&cert_p)?;
            let issuer_der = load_cert_der(&issuer_p)?;
            let (_, issuer_pk) = parse_x509_cert_serial_and_pk(&issuer_der)?;
            let (serial_be, subj_pk) =
                verify_and_extract_x509_cert_serial_and_pk(&cert_der, &issuer_pk)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "status": "VALID",
                    "signatureAlgorithm": "ML-DSA-65 (RFC 9881, 2.16.840.1.101.3.4.3.18)",
                    "serialHex": hex::encode(&serial_be),
                    "serialBytes": serial_be.len(),
                    "subjectPublicKeyBytes": subj_pk.len(),
                }))
                .unwrap()
            );
        }
        "mtc" => {
            mtc::verify(args, base_url)?;
        }
        "account-proof" => {
            let report = verify_cli_account_proof(args, base_url)?;
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            if report["consensusKeyPinned"] != true && !has_flag(args, "--allow-unpinned") {
                let digest = report["consensusPkDigestHex"].as_str().unwrap_or_default();
                return Err(format!(
                    "ACCOUNT_PROOF_UNPINNED: consensus key / validator set {digest} is not pinned. Re-run with --consensus-pk-digest {digest} (or --trusted-pk <file>) after confirming out of band, or pass --allow-unpinned for explicit TOFU.",
                ));
            }
        }
        "timestamp-token" => {
            let token_path = get_opt(args, "--token")
                .ok_or("verify timestamp-token requires --token <token.cbor|json>")?;
            let raw_token =
                fs::read(&token_path).map_err(|e| format!("read {}: {}", token_path, e))?;
            let expected_digest: Option<[u8; 32]> = if let Some(fp) = get_opt(args, "--file") {
                let data = fs::read(&fp).map_err(|e| format!("read {}: {}", fp, e))?;
                Some(sha3_256_digest(&data))
            } else if let Some(dh) = get_opt(args, "--digest-hex") {
                Some(
                    hex::decode(dh.trim())
                        .ok()
                        .and_then(|b| b.try_into().ok())
                        .ok_or("--digest-hex must be 64 hex characters")?,
                )
            } else {
                None
            };
            let allow_unpinned = has_flag(args, "--allow-unpinned");
            let v = if !has_flag(args, "--cbor")
                && serde_json::from_slice::<Value>(&raw_token).is_ok()
            {
                let bundle: Value =
                    serde_json::from_slice(&raw_token).map_err(|e| e.to_string())?;
                let pin = resolve_cli_pinned_consensus_digest(args)?;
                verify_timestamp_token_json(&bundle, expected_digest.as_ref(), pin.as_ref())?
            } else {
                let owned_trust = load_cli_simplex_trust_bundle(args)?;
                let mut verified = verify_timestamp_token_cbor(
                    &raw_token,
                    expected_digest.as_ref(),
                    &owned_trust.verifier(),
                )?;
                verified.consensus_pk_pinned &= !owned_trust.unpinned_landmarks;
                verified
            };
            let status = if v.consensus_pk_pinned {
                "VALID"
            } else {
                "UNPINNED"
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "status": status,
                    "digestHex": hex::encode(v.digest),
                    "submitter": v.submitter.to_string(),
                    "anchoredHeight": v.anchored_height,
                    "anchoredTimestampUnixMs": v.anchored_timestamp_unix_ms,
                    "fastBeaconHex": hex::encode(v.fast_beacon),
                    "latestStrongBeaconHex": hex::encode(v.latest_strong_beacon),
                    "chainId": v.chain_id,
                    "provenAtHeight": v.proven_at_height,
                    "consensusPkDigestHex": hex::encode(v.consensus_pk_digest),
                    "consensusKeyPinned": v.consensus_pk_pinned,
                }))
                .unwrap()
            );
            if !v.consensus_pk_pinned && !allow_unpinned {
                return Err(format!(
                    "TSA_TOKEN_UNPINNED: consensus key / validator set {} is not pinned. Re-run with --consensus-pk-digest {} (or --trusted-pk <file>) after confirming out of band, or pass --allow-unpinned for explicit TOFU.",
                    hex::encode(v.consensus_pk_digest),
                    hex::encode(v.consensus_pk_digest),
                ));
            }
        }
        other => return Err(format!("unknown verify subcommand '{}'", other)),
    }
    Ok(())
}
