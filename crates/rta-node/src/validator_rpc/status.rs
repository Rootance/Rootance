use super::*;
use rta_core::wire_codec::{StorageCommitSummaryView, ValidatorStatusResponse};

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct FinalizedTailBlockView {
    #[cbor(key = 1)]
    pub height: u64,
    #[cbor(key = 2)]
    pub epoch: u64,
    #[cbor(key = 3)]
    pub view: u64,
    #[cbor(key = 4)]
    pub digest: ByteArray<32>,
    #[cbor(key = 5)]
    pub block_state_root: ByteArray<32>,
    #[cbor(key = 6)]
    pub state_root: ByteArray<32>,
    #[cbor(key = 7)]
    pub block_mmb_root: ByteArray<32>,
    #[cbor(key = 8)]
    pub ct_mmb_root: ByteArray<32>,
    #[cbor(key = 9)]
    pub header_hash: ByteArray<32>,
    #[cbor(key = 10)]
    pub tx_count: usize,
    #[cbor(key = 11)]
    pub certificate_signers: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct FinalizedTailResponse {
    #[cbor(key = 1)]
    pub finalized_count: usize,
    #[cbor(key = 2)]
    pub blocks: Vec<FinalizedTailBlockView>,
}

pub(super) fn summary(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
    validator_pk_hex: &str,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let summary = state.lock().unwrap().status_summary();
    let (jumps, drift) = rta_core::clock::clock_health();
    let commit_view = summary.last_storage_commit.map(|c| {
        let sr: [u8; 32] = c.state_root.as_ref().try_into().unwrap_or([0u8; 32]);
        let br: [u8; 32] = c.block_mmb_root.as_ref().try_into().unwrap_or([0u8; 32]);
        let cr: [u8; 32] = c.ct_mmb_root.as_ref().try_into().unwrap_or([0u8; 32]);
        StorageCommitSummaryView {
            height: c.height,
            state_root: ByteArray::new(sr),
            block_mmb_root: ByteArray::new(br),
            block_mmb_leaves: c.block_mmb_leaves,
            ct_mmb_root: ByteArray::new(cr),
            ct_mmb_leaves: c.ct_mmb_leaves,
        }
    });
    let pk_bytes = hex::decode(validator_pk_hex).unwrap_or_default();
    let resp = ValidatorStatusResponse {
        version: env!("CARGO_PKG_VERSION").to_string(),
        role: "rta-validator".to_string(),
        protocol_version: 21,
        storage_schema_version: rta_core::storage::STORAGE_SCHEMA_VERSION,
        chain_id: summary.chain_id,
        height: summary.height,
        finalized_count: summary.finalized_count,
        genesis_unix_ms: summary.genesis_unix_ms,
        last_block_timestamp_ms: summary.last_block_timestamp_ms,
        validator_pk: ByteBuf::from(pk_bytes),
        last_block_header_hash: ByteArray::new(summary.last_block_header_hash),
        fast_beacon: ByteArray::new(summary.fast_beacon),
        latest_strong_beacon: ByteArray::new(summary.latest_strong_beacon),
        latest_strong_beacon_round: summary.latest_strong_beacon_round,
        beacon_window_blocks: summary.beacon_window_blocks,
        beacon_window_slots: summary.beacon_window_slots,
        beacon_buffer_count: summary.beacon_buffer_count,
        clock_jump_events_total: jumps,
        last_clock_drift_ms: drift,
        proposal_lag_warnings_total: summary.proposal_lag_warnings_total,
        total_supply_urta: summary.total_supply_urta,
        total_gas_supply: summary.total_gas_supply,
        observed_equivocations: summary.observed_equivocations,
        last_storage_commit: commit_view,
        gas_quote: summary.gas_quote,
    };
    write_wire(stream, fmt, 200, "OK", &resp);
}

pub(super) fn finalized(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let (finalized_count, entries) = {
        let st = state.lock().unwrap();
        (st.finalized_count(), st.finalized_tail(32))
    };
    let blocks: Vec<FinalizedTailBlockView> = entries
        .iter()
        .map(|e| {
            let dig: [u8; 32] = e.digest.as_ref().try_into().unwrap_or([0u8; 32]);
            FinalizedTailBlockView {
                height: e.height,
                epoch: e.epoch,
                view: e.view,
                digest: ByteArray::new(dig),
                block_state_root: ByteArray::new(e.ledger_block.block_state_root),
                state_root: ByteArray::new(e.ledger_block.state_root),
                block_mmb_root: ByteArray::new(e.ledger_block.block_mmb_root),
                ct_mmb_root: ByteArray::new(e.ledger_block.ct_mmb_root),
                header_hash: ByteArray::new(e.ledger_block.header_hash()),
                tx_count: e.ledger_block.tx_count,
                certificate_signers: e.certificate.signers.count(),
            }
        })
        .collect();
    let resp = FinalizedTailResponse {
        finalized_count,
        blocks,
    };
    write_wire(stream, fmt, 200, "OK", &resp);
}

pub(super) fn validators(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let (chain_id, pks, wots_root) = {
        let st = state.lock().unwrap();
        (
            st.status_summary().chain_id,
            st.validator_pks_sorted(),
            st.wots_validator_set_root(),
        )
    };
    let pk_digest = compute_simplex_validator_set_digest(&pks);
    let quorum = rta_core::committee::bft_quorum(pks.len());
    let pk_bufs: Vec<ByteBuf> = pks.iter().map(|k| ByteBuf::from(k.to_vec())).collect();
    let resp = rta_core::wire_codec::ValidatorsRosterResponse {
        chain_id,
        validator_count: pks.len(),
        quorum,
        consensus_pk_digest: ByteArray::new(pk_digest),
        wots_validator_set_root: wots_root.map(ByteArray::new),
        validator_public_keys: pk_bufs,
    };
    write_wire_with_cache(
        stream,
        fmt,
        200,
        "OK",
        Some("public, max-age=3600"),
        &resp,
    );
}
