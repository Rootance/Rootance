use super::*;

pub(super) fn summary(
    stream: &mut TcpStream,
    state: &Arc<Mutex<QtnConsensusState>>,
    validator_pk_hex: &str,
) {
    let summary = state.lock().unwrap().status_summary();
    let (jumps, drift) = qtn_core::clock::clock_health();
    let commit_json = summary.last_storage_commit.map(|c| {
        json!({
            "height": c.height,
            "state_root_hex": hex::encode(c.state_root),
            "block_mmb_root_hex": hex::encode(c.block_mmb_root),
            "block_mmb_leaves": c.block_mmb_leaves,
            "ct_mmb_root_hex": hex::encode(c.ct_mmb_root),
            "ct_mmb_leaves": c.ct_mmb_leaves,
        })
    });
    write_json(
        stream,
        200,
        "OK",
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "role": "qtn-validator",
            "protocol_version": 21,
            "storage_schema_version": qtn_core::storage::STORAGE_SCHEMA_VERSION,
            "chain_id": summary.chain_id,
            "height": summary.height,
            "finalized_count": summary.finalized_count,
            "genesis_unix_ms": summary.genesis_unix_ms,
            "last_block_timestamp_ms": summary.last_block_timestamp_ms,
            "validator_pk_hex": validator_pk_hex,
            "last_block_header_hash_hex": hex::encode(summary.last_block_header_hash),
            "fast_beacon_hex": hex::encode(summary.fast_beacon),
            "latest_strong_beacon_hex": hex::encode(summary.latest_strong_beacon),
            "latest_strong_beacon_round": summary.latest_strong_beacon_round,
            "beacon_window_blocks": summary.beacon_window_blocks,
            "beacon_window_slots": summary.beacon_window_slots,
            "beacon_buffer_count": summary.beacon_buffer_count,
            "clock_jump_events_total": jumps,
            "last_clock_drift_ms": drift,
            "proposal_lag_warnings_total": summary.proposal_lag_warnings_total,
            "total_supply_uqtn": summary.total_supply_uqtn,
            "total_gas_supply": summary.total_gas_supply,
            "observed_equivocations": summary.observed_equivocations,
            "last_storage_commit": commit_json,
        }),
    );
}

pub(super) fn finalized(stream: &mut TcpStream, state: &Arc<Mutex<QtnConsensusState>>) {
    let (finalized_count, entries) = {
        let st = state.lock().unwrap();
        (st.finalized_count(), st.finalized_tail(32))
    };
    let blocks: Vec<serde_json::Value> = entries
        .iter()
        .map(|e| {
            json!({
                "height": e.height,
                "epoch": e.epoch,
                "view": e.view,
                "digest_hex": hex::encode(e.digest.as_ref()),
                "block_state_root_hex": hex::encode(e.ledger_block.block_state_root),
                "state_root_hex": hex::encode(e.ledger_block.state_root),
                "block_mmb_root_hex": hex::encode(e.ledger_block.block_mmb_root),
                "ct_mmb_root_hex": hex::encode(e.ledger_block.ct_mmb_root),
                "header_hash_hex": hex::encode(e.ledger_block.header_hash()),
                "tx_count": e.ledger_block.tx_count,
                "certificate_signers": e.certificate.signers.count(),
            })
        })
        .collect();
    write_json(
        stream,
        200,
        "OK",
        json!({
            "finalized_count": finalized_count,
            "blocks": blocks,
        }),
    );
}

pub(super) fn validators(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<QtnConsensusState>>,
) {
    let (chain_id, pks, wots_root) = {
        let st = state.lock().unwrap();
        (
            st.status_summary().chain_id,
            st.validator_pks_sorted(),
            st.wots_validator_set_root(),
        )
    };
    let pk_digest = compute_simplex_validator_set_digest(&pks);
    let quorum = qtn_core::committee::bft_quorum(pks.len());
    if wants_cbor(req) {
        let pk_bufs: Vec<serde_bytes::ByteBuf> = pks
            .iter()
            .map(|k| serde_bytes::ByteBuf::from(k.to_vec()))
            .collect();
        let wots_opt = wots_root.map(serde_bytes::ByteArray::new);
        let Ok(bytes) = cbor2::to_canonical_vec(&(
            chain_id,
            serde_bytes::ByteArray::new(pk_digest),
            wots_opt,
            quorum as u64,
            pk_bufs,
        )) else {
            write_json(
                stream,
                500,
                "Internal Server Error",
                json!({"error":"encode validators CBOR failed"}),
            );
            return;
        };
        write_http_response_with_cache(
            stream,
            200,
            "OK",
            "application/cbor",
            Some("public, max-age=3600"),
            &bytes,
        );
    } else {
        let pk_hexes: Vec<String> = pks.iter().map(hex::encode).collect();
        let body = serde_json::to_vec(&json!({
            "chain_id": chain_id,
            "validator_count": pks.len(),
            "quorum": quorum,
            "consensus_pk_digest_hex": hex::encode(pk_digest),
            "wots_validator_set_root_hex": wots_root.map(hex::encode),
            "validator_public_keys_hex": pk_hexes,
        }))
        .unwrap_or_default();
        write_http_response_with_cache(
            stream,
            200,
            "OK",
            "application/json",
            Some("public, max-age=3600"),
            &body,
        );
    }
}
