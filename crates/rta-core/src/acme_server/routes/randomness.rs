use super::*;

pub(in crate::acme_server) fn latest(
    stream: &mut ResponseBuf,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let snap = {
        let st = shared_state.lock().unwrap();
        let c = &st.chain;
        let meta = (
            c.chain_id.clone(),
            c.height,
            c.last_block_timestamp_ms,
            c.fast_beacon,
            c.latest_strong_beacon,
            c.latest_strong_beacon_round,
            c.beacon_window_blocks,
            c.beacon_window_slots,
            c.latest_strong_beacon_round > 0 && c.latest_strong_beacon != [0u8; 32],
        );
        (st.get_or_build_v8_proof_index(), meta)
    };
    let (
        idx_res,
        (
            chain_id,
            height,
            last_ts,
            fast_beacon,
            latest_strong,
            strong_round,
            win_blocks,
            win_slots,
            threshold_entropy,
        ),
    ) = snap;
    let (code, reason, body) = match idx_res
        .and_then(|idx| state_proof_json_from_index(&idx, &crate::state_delta::global_state_key()))
    {
        Ok(mut bundle) => {
            bundle["beaconKind"] = json!("latest");
            bundle["chainId"] = json!(chain_id);
            bundle["height"] = json!(height);
            bundle["timestampUnixMs"] = json!(last_ts);
            bundle["fastBeaconHex"] = json!(hex::encode(fast_beacon));
            bundle["latestStrongBeaconHex"] = json!(hex::encode(latest_strong));
            bundle["strongBeaconRound"] = json!(strong_round);
            bundle["beaconWindowBlocks"] = json!(win_blocks);
            bundle["beaconWindowSlots"] = json!(win_slots);
            bundle["thresholdEntropy"] = json!(threshold_entropy);
            (200, "OK", bundle)
        }
        Err((409, e)) => (409, "Conflict", json!({ "error": e })),
        Err((code, e)) => (code, "Internal Server Error", json!({ "error": e })),
    };
    let bytes = serde_json::to_vec_pretty(&body).unwrap();
    write_http_response(stream, code, reason, "application/json", &[], &bytes);
}

pub(in crate::acme_server) fn round(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let round_str = req
        .path
        .strip_prefix("/chain/randomness/round/")
        .unwrap_or("");
    let Ok(round) = round_str.parse::<u64>().ok().filter(|r| *r > 0).ok_or(()) else {
        let body =
            serde_json::to_vec_pretty(&json!({ "error": "round must be a positive integer" }))
                .unwrap();
        write_http_response(stream, 400, "Bad Request", "application/json", &[], &body);
        return;
    };
    let round_key = crate::state_delta::beacon_round_state_key(round);
    let fetched = {
        let st = shared_state.lock().unwrap();
        let c = &st.chain;
        match c.beacon_entries.get(&round_key) {
            Some(crate::state_delta::BeaconNamespaceEntry::StrongBeacon { strong_beacon }) => Ok((
                c.chain_id.clone(),
                strong_beacon.clone(),
                st.get_or_build_v8_proof_index(),
            )),
            _ => Err(c.latest_strong_beacon_round),
        }
    };
    let (chain_id, strong_beacon, idx_res) = match fetched {
        Ok(v) => v,
        Err(latest_round) => {
            let body = serde_json::to_vec_pretty(&json!({
                "error": format!("StrongBeacon round {} not yet resolved", round),
                "latestStrongBeaconRound": latest_round,
            }))
            .unwrap();
            write_http_response(stream, 404, "Not Found", "application/json", &[], &body);
            return;
        }
    };
    let (code, reason, body) =
        match idx_res.and_then(|idx| state_proof_json_from_index(&idx, &round_key)) {
            Ok(mut bundle) => {
                bundle["beaconKind"] = json!("round");
                bundle["chainId"] = json!(chain_id);
                bundle["strongBeaconRound"] = json!(strong_beacon.round);
                bundle["targetHeight"] = json!(strong_beacon.target_height);
                bundle["resolvedHeight"] = json!(strong_beacon.resolved_height);
                bundle["resolvedTimestampUnixMs"] = json!(strong_beacon.resolved_timestamp_unix_ms);
                bundle["strongBeaconHex"] = json!(hex::encode(*strong_beacon.beacon_output));
                bundle["contributorCount"] = json!(strong_beacon.contributor_count);
                bundle["minContributors"] = json!(strong_beacon.min_contributors);
                bundle["weak"] = json!(strong_beacon.weak);
                bundle["thresholdEntropy"] =
                    json!(!strong_beacon.weak && strong_beacon.contributor_count > 0);
                bundle["seedSetRootHex"] = json!(hex::encode(*strong_beacon.seed_set_root));
                bundle["slashedCount"] = json!(strong_beacon.slashed_contributors.len());
                bundle["slashedContributors"] = json!(strong_beacon.slashed_contributors);
                bundle["skDigestHex"] = json!(hex::encode(*strong_beacon.sk_digest));
                (200, "OK", bundle)
            }
            Err((409, e)) => (409, "Conflict", json!({ "error": e })),
            Err((code, e)) => (code, "Internal Server Error", json!({ "error": e })),
        };
    let bytes = serde_json::to_vec_pretty(&body).unwrap();
    write_http_response(stream, code, reason, "application/json", &[], &bytes);
}

pub(in crate::acme_server) fn by_height(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let h_str = req.path.strip_prefix("/chain/randomness/").unwrap_or("");
    let Ok(target_h) = h_str.parse::<u64>().ok().filter(|h| *h > 0).ok_or(()) else {
        let body =
            serde_json::to_vec_pretty(&json!({ "error": "height must be a positive integer" }))
                .unwrap();
        write_http_response(stream, 400, "Bad Request", "application/json", &[], &body);
        return;
    };
    let fetched = {
        let st = shared_state.lock().unwrap();
        let c = &st.chain;
        match c.finalized_chain.iter().find(|b| b.height == target_h) {
            Some(blk) => {
                let is_tip = blk.height == c.height;
                let tip_idx = if is_tip {
                    st.get_or_build_v8_proof_index().ok()
                } else {
                    None
                };
                Ok((
                    c.chain_id.clone(),
                    blk.clone(),
                    c.fast_consensus.pk.clone(),
                    is_tip,
                    c.latest_strong_beacon,
                    c.latest_strong_beacon_round,
                    tip_idx,
                ))
            }
            None => Err(c.height),
        }
    };
    let (chain_id, blk, consensus_pk, is_tip, tip_strong, tip_round, tip_idx) = match fetched {
        Ok(v) => v,
        Err(current_h) => {
            let body = serde_json::to_vec_pretty(&json!({
                "error": format!("finalized block #{} not found", target_h),
                "currentHeight": current_h,
            }))
            .unwrap();
            write_http_response(stream, 404, "Not Found", "application/json", &[], &body);
            return;
        }
    };
    let sig_cbor = cbor2::to_canonical_vec(&blk.fast_plane_finality_sig).unwrap_or_default();
    let pk_cbor = cbor2::to_canonical_vec(&consensus_pk).unwrap_or_default();
    let block_json = finalized_block_proof_header_json(&blk);
    // `B02` / `R2-TB-04`: NEVER attach current tip's `latestStrongBeaconHex` to a historical
    // block without a matching `GLOBAL` state proof!
    let mut bundle = json!({
        "proofFormat": "standalone-v8",
        "beaconKind": "height",
        "chainId": chain_id,
        "height": blk.height,
        "timestampUnixMs": blk.timestamp_unix_ms,
        "fastBeaconHex": hex::encode(blk.block_entropy),
        "randaoRevealHex": hex::encode(*blk.pos_seal.randao_reveal),
        "nextRandaoCommitHex": hex::encode(*blk.pos_seal.next_randao_commit),
        "strongBeaconIncluded": false,
        "block": block_json,
        "finalitySignatureCborHex": hex::encode(sig_cbor),
        "consensusPublicKeyCborHex": hex::encode(pk_cbor),
        "consensusPkDigestHex": hex::encode(consensus_pk.digest()),
    });
    if is_tip {
        if let Some(idx) = tip_idx {
            if let Ok(tip_proof) =
                state_proof_json_from_index(&idx, &crate::state_delta::global_state_key())
            {
                bundle["strongBeaconIncluded"] = json!(true);
                bundle["latestStrongBeaconHex"] = json!(hex::encode(tip_strong));
                bundle["strongBeaconRound"] = json!(tip_round);
                bundle["stateKeyHex"] = tip_proof["stateKeyHex"].clone();
                bundle["stateProofCborHex"] = tip_proof["stateProofCborHex"].clone();
            }
        }
    }
    let bytes = serde_json::to_vec_pretty(&bundle).unwrap();
    write_http_response(stream, 200, "OK", "application/json", &[], &bytes);
}

pub(in crate::acme_server) fn timelock(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let scoped_master: Option<[u8; 32]> = if let Some(requested) = req.query.get("key_id") {
        let st = shared_state.lock().unwrap();
        let legacy_key = *st.chain.threshold_accounting.master.master_key_id;
        if requested == &hex::encode(legacy_key) {
            None
        } else {
            let parsed = hex::decode(requested)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok());
            match parsed {
                Some(kid) if st.chain.vetkd_masters.contains_key(&kid) => Some(kid),
                _ => {
                    write_http_response(
                        stream,
                        404,
                        "Not Found",
                        "application/json",
                        &[],
                        br#"{"error":"UNKNOWN_MASTER"}"#,
                    );
                    return;
                }
            }
        }
    } else {
        None
    };
    let raw_secs = req
        .path
        .strip_prefix("/chain/timelock/utc/")
        .or_else(|| req.path.strip_prefix("/chain/timelock/"))
        .unwrap_or("");
    let Ok(unlock_unix_secs) = raw_secs.parse::<u64>() else {
        let body = serde_json::to_vec_pretty(&json!({
            "error": "unlock_unix_secs must be an unsigned integer"
        }))
        .unwrap();
        write_http_response(stream, 400, "Bad Request", "application/json", &[], &body);
        return;
    };
    let tl_key = match scoped_master {
        Some(kid) => crate::state_delta::timelock_utc_key_scoped_state_key(&kid, unlock_unix_secs),
        None => crate::state_delta::timelock_utc_state_key(unlock_unix_secs),
    };
    let fetched = {
        let st = shared_state.lock().unwrap();
        let c = &st.chain;
        if let Some(crate::state_delta::BeaconNamespaceEntry::PublicTimelockKey { timelock_key }) =
            c.beacon_entries.get(&tl_key)
        {
            Ok((
                c.chain_id.clone(),
                timelock_key.clone(),
                st.get_or_build_v8_proof_index().ok(),
            ))
        } else {
            Err(c.last_block_timestamp_ms)
        }
    };
    if let Ok((chain_id, timelock_key, idx_opt)) = fetched {
        let wants_cbor = req.query.get("format").is_some_and(|f| f == "cbor")
            || req
                .headers
                .get("accept")
                .is_some_and(|a| a.contains("application/cbor"));
        if wants_cbor {
            // `B18`: Only the write-once raw CBOR key bytes carry `immutable` + `Vary: Accept`.
            let cbor_hdrs = [
                (
                    "Cache-Control",
                    "public, max-age=31536000, immutable".to_string(),
                ),
                ("Vary", "Accept".to_string()),
            ];
            write_http_response(
                stream,
                200,
                "OK",
                "application/cbor",
                &cbor_hdrs,
                &timelock_key.packed_sk_cbor,
            );
            return;
        }
        let enforced_scope = VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs }
            .canonical_scope_for_chain(&chain_id);
        let mut body = idx_opt
            .and_then(|idx| state_proof_json_from_index(&idx, &tl_key).ok())
            .unwrap_or_else(|| json!({}));
        body["status"] = json!("unlocked");
        body["unlockUnixSecs"] = json!(unlock_unix_secs);
        body["extractedHeight"] = json!(timelock_key.resolved_height);
        body["extractedTimestampUnixMs"] = json!(timelock_key.resolved_timestamp_unix_ms);
        body["mpkDigestHex"] = json!(hex::encode(*timelock_key.mpk_digest));
        body["enforcedScope"] = json!(enforced_scope);
        body["identity"] = json!(crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY);
        body["packedSkBytes"] = json!(timelock_key.packed_sk_cbor.len());
        body["packedSkCborHex"] = json!(hex::encode(&timelock_key.packed_sk_cbor));
        let bytes = serde_json::to_vec_pretty(&body).unwrap();
        // `B18`: Dynamic proof JSON varies with chain tip height, so use short cache + `Vary: Accept`.
        let json_hdrs = [
            ("Cache-Control", "public, max-age=60".to_string()),
            ("Vary", "Accept".to_string()),
        ];
        write_http_response(stream, 200, "OK", "application/json", &json_hdrs, &bytes);
        return;
    }
    // `B08`: Gate 425 strictly on finalized chain BFT timestamp (matching multi-host validator_rpc!).
    let bft_ts_ms = fetched.unwrap_err();
    let bft_secs = bft_ts_ms / 1_000;
    if bft_secs < unlock_unix_secs {
        let retry_after = unlock_unix_secs - bft_secs;
        let body = serde_json::to_vec_pretty(&json!({
            "status": "locked",
            "error": "TIMELOCK_LOCKED",
            "unlockUnixSecs": unlock_unix_secs,
            "bftTimestampUnixMs": bft_ts_ms,
            "retryAfterSecs": retry_after,
        }))
        .unwrap();
        write_http_response(
            stream,
            425,
            "Too Early",
            "application/json",
            &[("Retry-After", retry_after.to_string())],
            &body,
        );
        return;
    }
    let body = serde_json::to_vec_pretty(&json!({
        "status": "awaiting_extraction",
        "error": "TIMELOCK_NOT_ARCHIVED_YET",
        "unlockUnixSecs": unlock_unix_secs,
        "bftTimestampUnixMs": bft_ts_ms,
        "detail": "timelock UTC reached; extract once via POST /pki/vetkd/derive with public tpk to archive permanently",
    }))
    .unwrap();
    write_http_response(stream, 404, "Not Found", "application/json", &[], &body);
}
