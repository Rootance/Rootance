use super::*;

fn is_keys_cli_flag(token: &str) -> bool {
    let name = token.split_once('=').map_or(token, |(k, _)| k);
    matches!(
        name,
        "--out"
            | "--key"
            | "--alg"
            | "--prefix"
            | "--suffix"
            | "--ignore-case"
            | "--threads"
            | "--cred-id"
            | "--pubkey"
            | "--format"
            | "--cbor"
            | "--json"
            | "--url"
    )
}

/// Like [`get_opt_checked`], and also rejects space-separated `--flag --other-flag` where a
/// missing option value would otherwise consume the next CLI flag as a path or parameter.
fn get_keys_opt(args: &[String], flag: &str) -> Result<Option<String>, String> {
    let eq_prefix = format!("{flag}=");
    for i in 0..args.len() {
        if let Some(val) = args[i].strip_prefix(&eq_prefix) {
            if val.is_empty() {
                return Err(format!("flag '{flag}' requires a non-empty value"));
            }
            return Ok(Some(val.to_string()));
        }
        if args[i] == flag {
            return match args.get(i + 1) {
                Some(next) if !is_keys_cli_flag(next) => Ok(Some(next.clone())),
                _ => Err(format!("flag '{flag}' requires a value")),
            };
        }
    }
    Ok(None)
}

pub(super) fn keygen(args: &[String]) -> Result<(), String> {
    let alg_in = get_keys_opt(args, "--alg")?.unwrap_or_else(|| "mldsa65".to_string());
    let out = get_keys_opt(args, "--out")?.ok_or("keygen requires --out <key.json>")?;
    let saved_fmt = resolve_output_wire_format(args, &out)?;
    let prefix = get_opt_checked(args, "--prefix")?.unwrap_or_default();
    let suffix = get_opt_checked(args, "--suffix")?.unwrap_or_default();
    let ignore_case = has_flag(args, "--ignore-case");
    let threads: usize = match get_keys_opt(args, "--threads")? {
        Some(v) => v
            .parse()
            .map_err(|_| format!("invalid --threads '{v}'"))?,
        None => 0,
    };
    let vanity_filter = if !prefix.is_empty() || !suffix.is_empty() {
        Some(VanityFilter::new(&prefix, &suffix, ignore_case)?)
    } else {
        None
    };
    let mut rng = os_seeded_rng();
    let (cose_alg, alg_label, cred_id, pk_bytes, sk_bytes, jwk) = match alg_in.to_lowercase().as_str()
    {
        "mldsa65" | "ml-dsa-65" | "-49" => {
            let mut xi = Zeroizing::new([0u8; 32]);
            rng.fill(xi.as_mut_slice());
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&xi);
            let pk_b = pk.into_bytes();
            let sk_b = Zeroizing::new(sk.into_bytes().to_vec());
            let cred_id = get_keys_opt(args, "--cred-id")?.unwrap_or_else(|| "pq-key-1".into());
            (
                CosePasskeyAlg::MlDsa65PostQuantum,
                "ML-DSA-65".to_string(),
                cred_id,
                pk_b.to_vec(),
                sk_b,
                AcmeJwk::from_mldsa65_pk(&pk_b),
            )
        }
        "es256" | "p256" | "-7" => {
            let sk = loop {
                let mut b = Zeroizing::new([0u8; 32]);
                rng.fill(b.as_mut_slice());
                if let Ok(k) = P256SigningKey::from_slice(&*b) {
                    break k;
                }
            };
            let pk_sec1 = sk.verifying_key().to_sec1_point(true).as_bytes().to_vec();
            let sk_b = Zeroizing::new(sk.to_bytes().to_vec());
            let cred_id =
                get_keys_opt(args, "--cred-id")?.unwrap_or_else(|| "es256-key-1".into());
            let jwk = AcmeJwk::from_p256_sec1(&pk_sec1)?;
            (
                CosePasskeyAlg::Es256Classical,
                "ES256".to_string(),
                cred_id,
                pk_sec1,
                sk_b,
                jwk,
            )
        }
        other => {
            return Err(format!(
                "unsupported --alg '{}' (use mldsa65 or es256)",
                other
            ))
        }
    };
    let cred = PasskeyCredential {
        webauthn_rp_id_sha256: None,
        cred_id: cred_id.clone(),
        alg: cose_alg,
        public_key_bytes: pk_bytes.clone().into(),
    };
    let cose_key_len = cred.to_cose_key_cbor()?.len();
    let t0 = Instant::now();
    let (acct_id, dnonce, attempts) = if let Some(ref filter) = vanity_filter {
        mine_vanity_account_id(cose_alg, &pk_bytes, filter, threads)?
    } else {
        let id = try_derive_user_account_id(cose_alg, &pk_bytes, 0).map_err(|e| e.to_string())?;
        (id, 0u128, 1u64)
    };
    let elapsed_ms = t0.elapsed().as_millis() as u64;
    let kf = KeyFile {
        version: 5,
        cred_id,
        alg: alg_label,
        account_id: acct_id.to_base64url(),
        derivation_nonce: dnonce.to_string(),
        public_key: ByteBuf::from(pk_bytes),
        secret_key: ByteBuf::from(sk_bytes.to_vec()),
        jwk,
    };
    kf.save_with_args(args, &out)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "savedTo": out,
            "format": saved_fmt.as_str(),
            "alg": kf.alg,
            "credId": kf.cred_id,
            "accountId": kf.account_id,
            "accountIdU128": acct_id.to_u128().to_string(),
            "accountIdHex": hex::encode(acct_id.to_bytes()),
            "uxChecksum": acct_id.ux_checksum(),
            "derivationNonce": kf.derivation_nonce,
            "vanityAttempts": attempts,
            "elapsedMs": elapsed_ms,
            "jwkThumbprint": kf.jwk.rfc7638_thumbprint(),
            "coseKeyCborBytes": cose_key_len,
        }))
        .unwrap()
    );
    Ok(())
}

pub(super) fn vanity(args: &[String]) -> Result<(), String> {
    let prefix = get_opt_checked(args, "--prefix")?.unwrap_or_default();
    let suffix = get_opt_checked(args, "--suffix")?.unwrap_or_default();
    let ignore_case = has_flag(args, "--ignore-case");
    let threads: usize = match get_keys_opt(args, "--threads")? {
        Some(v) => v
            .parse()
            .map_err(|_| format!("invalid --threads '{v}'"))?,
        None => 0,
    };
    let filter = VanityFilter::new(&prefix, &suffix, ignore_case)?;

    if let Some(kp) = get_keys_opt(args, "--key")? {
        let out_path = get_keys_opt(args, "--out")?.unwrap_or_else(|| kp.clone());
        let _ = resolve_output_wire_format(args, &out_path)?;
        let mut kf = KeyFile::load(&kp)?;
        let alg = kf.cose_alg()?;
        let t0 = Instant::now();
        let (acct_id, dnonce, attempts) =
            mine_vanity_account_id(alg, &kf.public_key, &filter, threads)?;
        let elapsed_ms = t0.elapsed().as_millis() as u64;
        kf.account_id = acct_id.to_base64url();
        kf.derivation_nonce = dnonce.to_string();
        kf.save_with_args(args, &out_path)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "savedTo": out_path,
                "alg": kf.alg,
                "accountId": kf.account_id,
                "derivationNonce": kf.derivation_nonce,
                "expectedAttempts": filter.expected_attempts() as u64,
                "attempts": attempts,
                "elapsedMs": elapsed_ms,
            }))
            .unwrap()
        );
    } else if let Some(pk_hex) = get_keys_opt(args, "--pubkey")? {
        let alg_in = get_keys_opt(args, "--alg")?.unwrap_or_else(|| "mldsa65".to_string());
        let alg = match alg_in.to_lowercase().as_str() {
            "mldsa65" | "ml-dsa-65" | "-49" => CosePasskeyAlg::MlDsa65PostQuantum,
            "es256" | "p256" | "-7" => CosePasskeyAlg::Es256Classical,
            other => {
                return Err(format!(
                    "unsupported --alg '{}' (use mldsa65 or es256)",
                    other
                ))
            }
        };
        let pk_raw = hex::decode(pk_hex.trim()).map_err(|e| e.to_string())?;
        let canonical_pk =
            canonicalize_public_key_bytes(alg, &pk_raw).map_err(|e| e.to_string())?;
        let t0 = Instant::now();
        let (acct_id, dnonce, attempts) =
            mine_vanity_account_id(alg, &canonical_pk, &filter, threads)?;
        let elapsed_ms = t0.elapsed().as_millis() as u64;
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "mode": "zero-private-key",
                "alg": if alg == CosePasskeyAlg::MlDsa65PostQuantum { "ML-DSA-65" } else { "ES256" },
                "accountId": acct_id.to_base64url(),
                "derivationNonce": dnonce.to_string(),
                "expectedAttempts": filter.expected_attempts() as u64,
                "attempts": attempts,
                "elapsedMs": elapsed_ms,
            }))
            .unwrap()
        );
    } else {
        return Err("vanity requires --key <key.json> or --pubkey <hex>".into());
    }
    Ok(())
}
