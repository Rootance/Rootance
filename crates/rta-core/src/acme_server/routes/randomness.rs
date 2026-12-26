use super::*;
use crate::light_client::{
    BeaconProofEnvelope, PublicTimelockKeyResponse, StandaloneBeaconProof,
    StandaloneFinalityAnchor,
};
use crate::pq_vetkd::PackedVetKdIdentityKeyV3;
use crate::wire_codec::ApiError;

pub(in crate::acme_server) fn latest(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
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
    match idx_res {
        Ok(idx) => {
            let key = crate::state_delta::global_state_key();
            let env = BeaconProofEnvelope::Standalone(StandaloneBeaconProof {
                beacon_kind: "latest".to_string(),
                chain_id,
                height,
                timestamp_unix_ms: last_ts,
                fast_beacon: Some(ByteArray::new(fast_beacon)),
                strong_beacon_included: true,
                latest_strong_beacon: Some(ByteArray::new(latest_strong)),
                strong_beacon_round: Some(strong_round),
                randao_reveal: None,
                next_randao_commit: None,
                strong_beacon: None,
                beacon_window_blocks: Some(win_blocks),
                beacon_window_slots: Some(win_slots),
                threshold_entropy,
                finality: idx.finality.clone(),
                state_key: Some(ByteArray::new(key)),
                state_proof: Some(idx.tree.prove(&key)),
            });
            write_wire_response(stream, fmt, 200, "OK", &[], &env);
        }
        Err((409, e)) => write_wire_error(stream, fmt, 409, "Conflict", &[], &ApiError::new(e)),
        Err((code, e)) => write_wire_error(
            stream,
            fmt,
            code,
            "Internal Server Error",
            &[],
            &ApiError::new(e),
        ),
    }
}

pub(in crate::acme_server) fn round(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let round_str = req
        .path
        .strip_prefix("/chain/randomness/round/")
        .unwrap_or("");
    let Ok(round) = round_str.parse::<u64>().ok().filter(|r| *r > 0).ok_or(()) else {
        write_wire_error(
            stream,
            fmt,
            400,
            "Bad Request",
            &[],
            &ApiError::new("round must be a positive integer"),
        );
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
            let mut err = ApiError::new(format!("StrongBeacon round {round} not yet resolved"));
            err.latest_strong_beacon_round = Some(latest_round);
            write_wire_error(stream, fmt, 404, "Not Found", &[], &err);
            return;
        }
    };
    match idx_res {
        Ok(idx) => {
            let threshold_entropy = !strong_beacon.weak && strong_beacon.contributor_count > 0;
            let env = BeaconProofEnvelope::Standalone(StandaloneBeaconProof {
                beacon_kind: "round".to_string(),
                chain_id,
                height: strong_beacon.resolved_height,
                timestamp_unix_ms: strong_beacon.resolved_timestamp_unix_ms,
                fast_beacon: None,
                strong_beacon_included: true,
                latest_strong_beacon: Some(strong_beacon.beacon_output),
                strong_beacon_round: Some(strong_beacon.round),
                randao_reveal: None,
                next_randao_commit: None,
                strong_beacon: Some(strong_beacon),
                beacon_window_blocks: None,
                beacon_window_slots: None,
                threshold_entropy,
                finality: idx.finality.clone(),
                state_key: Some(ByteArray::new(round_key)),
                state_proof: Some(idx.tree.prove(&round_key)),
            });
            write_wire_response(stream, fmt, 200, "OK", &[], &env);
        }
        Err((409, e)) => write_wire_error(stream, fmt, 409, "Conflict", &[], &ApiError::new(e)),
        Err((code, e)) => write_wire_error(
            stream,
            fmt,
            code,
            "Internal Server Error",
            &[],
            &ApiError::new(e),
        ),
    }
}

pub(in crate::acme_server) fn by_height(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let h_str = req.path.strip_prefix("/chain/randomness/").unwrap_or("");
    let Ok(target_h) = h_str.parse::<u64>().ok().filter(|h| *h > 0).ok_or(()) else {
        write_wire_error(
            stream,
            fmt,
            400,
            "Bad Request",
            &[],
            &ApiError::new("height must be a positive integer"),
        );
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
            let mut err = ApiError::new(format!("finalized block #{target_h} not found"));
            err.current_height = Some(current_h);
            write_wire_error(stream, fmt, 404, "Not Found", &[], &err);
            return;
        }
    };
    // `B02` / `R2-TB-04`: NEVER attach current tip's `latest_strong_beacon` to a historical
    // block without a matching `GLOBAL` state proof!
    let mut proof = StandaloneBeaconProof {
        beacon_kind: "height".to_string(),
        chain_id,
        height: blk.height,
        timestamp_unix_ms: blk.timestamp_unix_ms,
        fast_beacon: Some(ByteArray::new(blk.block_entropy)),
        strong_beacon_included: false,
        latest_strong_beacon: None,
        strong_beacon_round: None,
        randao_reveal: Some(blk.pos_seal.randao_reveal),
        next_randao_commit: Some(blk.pos_seal.next_randao_commit),
        strong_beacon: None,
        beacon_window_blocks: None,
        beacon_window_slots: None,
        threshold_entropy: false,
        finality: StandaloneFinalityAnchor::from_chain_block(&blk, &consensus_pk),
        state_key: None,
        state_proof: None,
    };
    if is_tip {
        if let Some(idx) = tip_idx {
            let gkey = crate::state_delta::global_state_key();
            proof.strong_beacon_included = true;
            proof.latest_strong_beacon = Some(ByteArray::new(tip_strong));
            proof.strong_beacon_round = Some(tip_round);
            proof.threshold_entropy = tip_round > 0 && tip_strong != [0u8; 32];
            proof.state_key = Some(ByteArray::new(gkey));
            proof.state_proof = Some(idx.tree.prove(&gkey));
        }
    }
    let env = BeaconProofEnvelope::Standalone(proof);
    write_wire_response(stream, fmt, 200, "OK", &[], &env);
}

pub(in crate::acme_server) fn timelock(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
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
                    write_wire_error(
                        stream,
                        fmt,
                        404,
                        "Not Found",
                        &[],
                        &ApiError::new("UNKNOWN_MASTER"),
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
        write_wire_error(
            stream,
            fmt,
            400,
            "Bad Request",
            &[],
            &ApiError::new("unlock_unix_secs must be an unsigned integer"),
        );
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
        let Ok(packed_sk) = cbor2::from_slice::<PackedVetKdIdentityKeyV3>(&timelock_key.packed_sk_cbor) else {
            write_wire_error(
                stream,
                fmt,
                500,
                "Internal Server Error",
                &[],
                &ApiError::new("corrupt archived PublicTimelockKey payload"),
            );
            return;
        };
        let enforced_scope = VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs }
            .canonical_scope_for_chain(&chain_id);
        let resp = PublicTimelockKeyResponse {
            status: "unlocked".to_string(),
            unlock_unix_secs,
            master_key_id: scoped_master.map(ByteArray::new),
            extracted_height: timelock_key.resolved_height,
            extracted_timestamp_unix_ms: timelock_key.resolved_timestamp_unix_ms,
            mpk_digest: timelock_key.mpk_digest,
            enforced_scope,
            identity: crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY.to_string(),
            packed_sk,
            proof: idx_opt.map(|idx| state_proof_envelope_from_index(&idx, &tl_key)),
        };
        // Never let a shared cache keep a reply that is missing its state proof.
        let cache_ctl = if fmt == crate::wire_codec::WireFormat::Cbor && resp.proof.is_some() {
            "public, max-age=31536000, immutable"
        } else {
            "public, max-age=60"
        };
        write_wire_response(
            stream,
            fmt,
            200,
            "OK",
            &[("Cache-Control", cache_ctl.to_string())],
            &resp,
        );
        return;
    }
    // `B08`: Gate 425 strictly on finalized chain BFT timestamp (matching multi-host validator_rpc!).
    let bft_ts_ms = fetched.unwrap_err();
    let bft_secs = bft_ts_ms / 1_000;
    if bft_secs < unlock_unix_secs {
        let retry_after = unlock_unix_secs - bft_secs;
        let err = ApiError {
            error: "TIMELOCK_LOCKED".to_string(),
            status: Some("locked".to_string()),
            unlock_unix_secs: Some(unlock_unix_secs),
            bft_timestamp_unix_ms: Some(bft_ts_ms),
            retry_after_secs: Some(retry_after),
            ..Default::default()
        };
        write_wire_error(
            stream,
            fmt,
            425,
            "Too Early",
            &[("Retry-After", retry_after.to_string())],
            &err,
        );
        return;
    }
    let err = ApiError {
        error: "TIMELOCK_NOT_ARCHIVED_YET".to_string(),
        status: Some("awaiting_extraction".to_string()),
        detail: Some(
            "timelock UTC reached; extract once via POST /pki/vetkd/derive with public tpk to archive permanently"
                .to_string(),
        ),
        unlock_unix_secs: Some(unlock_unix_secs),
        bft_timestamp_unix_ms: Some(bft_ts_ms),
        ..Default::default()
    };
    write_wire_error(stream, fmt, 404, "Not Found", &[], &err);
}
