use super::*;

pub(super) fn run(args: &[String], base_url: &str) -> Result<(), String> {
    let sub = args
        .get(1)
        .ok_or("beacon requires landmarks|get|verify|tsa|tsa-get|verify-tsa")?;
    match sub.as_str() {
        "landmarks" => landmarks(args, base_url)?,
        "get" => get(args, base_url)?,
        "verify" => verify(args)?,
        "tsa" => tsa(args, base_url)?,
        "tsa-get" => tsa_get(args, base_url)?,
        "verify-tsa" => verify_tsa(args)?,
        other => return Err(format!("unknown beacon subcommand '{}'", other)),
    }
    Ok(())
}

fn landmarks(args: &[String], base_url: &str) -> Result<(), String> {
    let out = get_opt_checked(args, "--out")?;
    let fmt = if let Some(ref p) = out {
        resolve_output_wire_format(args, p)?
    } else {
        cli_wire_format(args)?
    };
    let accept = fmt.content_type();
    let mut trust = load_cli_simplex_trust_bundle(args)?;
    let allow_unpinned = has_flag(args, "--allow-unpinned");
    let mut verified_anchors = Vec::new();
    let mut raw_records = Vec::new();
    let mut after = 0;
    loop {
        let url = format!("{base_url}/chain/tlog/landmarks?after={after}");
        let r = http_request("GET", &url, None, Some(accept), &[])?;
        if r.status != 200 {
            return Err(format!(
                "beacon landmarks failed HTTP {}: {}",
                r.status,
                format_http_error_body(fmt, &r.body)
            ));
        }
        let records = decode_landmarks_wire(fmt, &r.body)?;
        if records.is_empty() {
            break;
        }
        for rec in &records {
            if rec.landmark_id <= after {
                return Err("landmark ids must increase between pages".into());
            }
            after = rec.landmark_id;
            verified_anchors.push(trust.read_landmark(rec, allow_unpinned)?);
        }
        if out.is_some() {
            raw_records.extend(records);
        }
    }
    let pinned =
        !trust.unpinned_landmarks && (trust.validator_pks.is_some() || trust.wots_root.is_some());
    if let Some(ref out_path) = out {
        // Verified anchors are compact reusable trust anchors; TOFU preserves full records.
        if pinned {
            write_wire_file(args, out_path, &verified_anchors, false)?;
        } else {
            let page = L1LandmarksPage {
                count: raw_records.len(),
                landmarks: raw_records,
            };
            write_wire_file(args, out_path, &page, false)?;
        }
    }
    let summary: Vec<Value> = verified_anchors
        .iter()
        .map(|a| {
            json!({
                "landmarkId": a.landmark_id,
                "chainId": a.chain_id,
                "treeSize": a.tree_size,
                "postHeaderLogRootHex": hex::encode(*a.post_header_log_root),
            })
        })
        .collect();
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "status": if pinned { "VALID" } else { "UNPINNED" },
            "format": fmt.as_str(),
            "count": summary.len(),
            "landmarks": summary,
        }))
        .unwrap()
    );
    Ok(())
}

fn get(args: &[String], base_url: &str) -> Result<(), String> {
    let path = if let Some(r) = get_opt(args, "--round") {
        format!("{}/chain/randomness/round/{}", base_url, r)
    } else if let Some(h) = get_opt(args, "--height") {
        format!("{}/chain/randomness/{}", base_url, h)
    } else {
        format!("{}/chain/randomness/latest", base_url)
    };
    let (path, accept) = proof_request(path, args)?;
    let r = http_request("GET", &path, None, Some(accept), &[])?;
    if r.status != 200 {
        return Err(format!(
            "beacon get failed HTTP {}: {}",
            r.status,
            String::from_utf8_lossy(&r.body)
        ));
    }
    output_proof(&r.body, args)?;
    Ok(())
}

fn verify(args: &[String]) -> Result<(), String> {
    let proof_path =
        get_opt(args, "--proof").ok_or("beacon verify requires --proof <proof.json|cbor>")?;
    let raw_proof = fs::read(&proof_path).map_err(|e| format!("read {}: {}", proof_path, e))?;
    let fmt = detect_input_wire_format(&proof_path, &raw_proof);
    let allow_unpinned = has_flag(args, "--allow-unpinned");
    let domain_opt = get_opt(args, "--domain");
    let ctx_bytes = if let Some(h) = get_opt(args, "--context-hex") {
        hex::decode(h.trim()).map_err(|e| format!("context-hex: {e}"))?
    } else if let Some(c) = get_opt(args, "--context") {
        c.into_bytes()
    } else {
        Vec::new()
    };
    let derive_arg = domain_opt.as_deref().map(|d| (d, ctx_bytes.as_slice()));
    let owned_trust = load_cli_simplex_trust_bundle(args)?;
    let mut v = verify_randomness_beacon_proof_wire(
        fmt,
        &raw_proof,
        &owned_trust.verifier(),
        derive_arg,
    )?;
    v.consensus_pk_pinned &= !owned_trust.unpinned_landmarks;
    let status = if v.consensus_pk_pinned {
        "VALID"
    } else {
        "UNPINNED"
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "status": status,
            "beaconKind": v.kind,
            "chainId": v.chain_id,
            "height": v.height,
            "proofHeight": v.proof_height,
            "timestampUnixMs": v.timestamp_unix_ms,
            "fastBeaconHex": hex::encode(v.fast_beacon),
            "latestStrongBeaconHex": v.strong_beacon_verified.then(|| hex::encode(v.latest_strong_beacon)),
            "strongBeaconRound": v.strong_beacon_round,
            "strongBeaconVerified": v.strong_beacon_verified,
            "weak": v.weak,
            "contributorCount": v.contributor_count,
            "minContributors": v.min_contributors,
            "derivedRandomnessHex": v.derived_randomness.map(hex::encode),
            "stateRootHex": hex::encode(v.state_root),
            "blockStateRootHex": hex::encode(v.block_state_root),
            "consensusPkDigestHex": hex::encode(v.consensus_pk_digest),
            "consensusKeyPinned": v.consensus_pk_pinned,
        }))
        .unwrap()
    );
    if !v.consensus_pk_pinned && !allow_unpinned {
        return Err(format!(
            "BEACON_PROOF_UNPINNED: consensus key / validator set {} is not pinned. Re-run with --consensus-pk-digest {} (or --trusted-pk <file>) after confirming out of band, or pass --allow-unpinned for explicit TOFU.",
            hex::encode(v.consensus_pk_digest),
            hex::encode(v.consensus_pk_digest),
        ));
    }
    Ok(())
}

fn tsa(args: &[String], base_url: &str) -> Result<(), String> {
    let kp = get_opt(args, "--key").ok_or("beacon tsa requires --key <key.json|cbor>")?;
    let kf = KeyFile::load(&kp)?;
    let digest: [u8; 32] = if let Some(fp) = get_opt(args, "--file") {
        let data = fs::read(&fp).map_err(|e| format!("read {}: {}", fp, e))?;
        sha3_256_digest(&data)
    } else if let Some(dh) = get_opt(args, "--digest-hex") {
        hex::decode(dh.trim())
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or("--digest-hex must be 64 hex characters")?
    } else {
        return Err("beacon tsa requires --file <doc> or --digest-hex <64-hex>".into());
    };
    let digest_hex = hex::encode(digest);
    let fmt = match get_opt_checked(args, "--out")? {
        Some(ref p) => resolve_output_wire_format(args, p)?,
        None => cli_wire_format(args)?,
    };
    if has_flag(args, "--multi-host") {
        let (chain_id, nonce) = fetch_next_nonce_with_format(base_url, &kf.account_id, fmt)?;
        let payload = SystemPrimitivePayload::AnchorTimestampDigest {
            digest: digest.into(),
        };
        submit_signed_tx_with_format(base_url, &chain_id, nonce, &kf, payload, fmt)?;
        // Poll GET /pki/tsa/timestamp/{digestHex} until the finalized block anchors it (`B11`).
        let (poll_url, accept) =
            proof_request(format!("{base_url}/pki/tsa/timestamp/{digest_hex}"), args)?;
        let mut token_body: Option<Vec<u8>> = None;
        for _ in 0..30 {
            let r = http_request("GET", &poll_url, None, Some(accept), &[])?;
            if r.status == 200 {
                token_body = Some(r.body);
                break;
            }
            if r.status != 404 {
                return Err(format!(
                    "beacon tsa poll failed HTTP {}: {}",
                    r.status,
                    String::from_utf8_lossy(&r.body)
                ));
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        let body = token_body.ok_or_else(|| {
            format!(
                "timed out waiting for finalized timestamp token at {}",
                poll_url
            )
        })?;
        output_proof(&body, args)?;
    } else {
        ensure_acme_account(&kf, base_url)?;
        let url = format!("{}/pki/tsa/timestamp", base_url);
        let nonce = fetch_acme_nonce(base_url)?;
        let pay = serde_json::to_vec(&json!({
            "digestHex": digest_hex,
        }))
        .unwrap();
        let jws = make_jws_with_base(&kf, base_url, &url, &nonce, false, &pay)?;
        let r = http_request(
            "POST",
            &url,
            Some("application/jose+json"),
            Some(fmt.content_type()),
            &jws,
        )?;
        if r.status != 200 {
            return Err(format!(
                "beacon tsa failed HTTP {}: {}",
                r.status,
                format_http_error_body(fmt, &r.body)
            ));
        }
        output_proof(&r.body, args)?;
    }
    Ok(())
}

fn tsa_get(args: &[String], base_url: &str) -> Result<(), String> {
    let digest: [u8; 32] = if let Some(fp) = get_opt(args, "--file") {
        let data = fs::read(&fp).map_err(|e| format!("read {}: {}", fp, e))?;
        sha3_256_digest(&data)
    } else if let Some(dh) = get_opt(args, "--digest-hex") {
        hex::decode(dh.trim())
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or("--digest-hex must be 64 hex characters")?
    } else {
        return Err("beacon tsa-get requires --file <doc> or --digest-hex <64-hex>".into());
    };
    let url = format!("{}/pki/tsa/timestamp/{}", base_url, hex::encode(digest));
    let (url, accept) = proof_request(url, args)?;
    let r = http_request("GET", &url, None, Some(accept), &[])?;
    if r.status != 200 {
        return Err(format!(
            "beacon tsa-get failed HTTP {}: {}",
            r.status,
            String::from_utf8_lossy(&r.body)
        ));
    }
    output_proof(&r.body, args)?;
    Ok(())
}

pub(super) fn verify_tsa(args: &[String]) -> Result<(), String> {
    let token_path =
        get_opt(args, "--token").ok_or("beacon verify-tsa requires --token <token.json|cbor>")?;
    let raw_token = fs::read(&token_path).map_err(|e| format!("read {}: {}", token_path, e))?;
    let fmt = detect_input_wire_format(&token_path, &raw_token);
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
    let owned_trust = load_cli_simplex_trust_bundle(args)?;
    let mut v = verify_timestamp_token_wire(
        fmt,
        &raw_token,
        expected_digest.as_ref(),
        &owned_trust.verifier(),
    )?;
    v.consensus_pk_pinned &= !owned_trust.unpinned_landmarks;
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
    Ok(())
}
