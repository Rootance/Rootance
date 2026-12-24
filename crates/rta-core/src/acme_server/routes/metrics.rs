use super::*;

pub(in crate::acme_server) fn render(
    stream: &mut ResponseBuf,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let st = shared_state.lock().unwrap();
    let active = st.chain.cert_registry.active_count() as usize;
    let revoked = st.chain.cert_registry.revoked_count() as usize;
    let min_vetkd_slots = st
        .chain
        .p2p_cluster
        .query_cluster_health()
        .into_iter()
        .filter(|h| h.vetkd_enabled)
        .map(|h| h.available_vetkd_slots)
        .min()
        .unwrap_or(0);
    let out = format!(
        "# HELP qtn_block_height Current finalized PoS-BFT block height\n\
         # TYPE qtn_block_height gauge\n\
         qtn_block_height {}\n\
         # HELP qtn_mtc_window_id Current rolling SignedMtcTreeHead window ID\n\
         # TYPE qtn_mtc_window_id gauge\n\
         qtn_mtc_window_id {}\n\
         # HELP qtn_active_certificates Number of active SMT-CT records\n\
         # TYPE qtn_active_certificates gauge\n\
         qtn_active_certificates {}\n\
         # HELP qtn_revoked_certificates Number of revoked SMT-CT records\n\
         # TYPE qtn_revoked_certificates gauge\n\
         qtn_revoked_certificates {}\n\
         # HELP qtn_presig_bundles_available Ready 9-of-13 pre-signature bundles\n\
         # TYPE qtn_presig_bundles_available gauge\n\
         qtn_presig_bundles_available {}\n\
         # HELP qtn_presig_refills_total Auto-replenished pre-signature bundles\n\
         # TYPE qtn_presig_refills_total counter\n\
         qtn_presig_refills_total {}\n\
         # HELP qtn_total_supply_uqtn Total QTN supply in micro-QTN\n\
         # TYPE qtn_total_supply_uqtn gauge\n\
         qtn_total_supply_uqtn {}\n\
         # HELP qtn_cumulative_burned_uqtn Total permanently burned micro-QTN\n\
         # TYPE qtn_cumulative_burned_uqtn counter\n\
         qtn_cumulative_burned_uqtn {}\n\
         # HELP qtn_gas_mint_rate_uqtn Active pure-BME QTN-to-Gas burn rate (uQTN per 1 Gas)\n\
         # TYPE qtn_gas_mint_rate_uqtn gauge\n\
         qtn_gas_mint_rate_uqtn {}\n\
         # HELP qtn_gas_reserve_rate_uqtn Active BFT validator-median reserve floor rate (uQTN per 1 Gas)\n\
         # TYPE qtn_gas_reserve_rate_uqtn gauge\n\
         qtn_gas_reserve_rate_uqtn {}\n\
         # HELP qtn_base_block_reward_uqtn Current smooth exponential base block reward (uQTN)\n\
         # TYPE qtn_base_block_reward_uqtn gauge\n\
         qtn_base_block_reward_uqtn {}\n\
         # HELP qtn_burn_recycled_per_block_uqtn Additional per-block reward from 30d EMA burn recycling (uQTN)\n\
         # TYPE qtn_burn_recycled_per_block_uqtn gauge\n\
         qtn_burn_recycled_per_block_uqtn {}\n\
         # HELP qtn_ema_daily_burned_uqtn Smoothed 30-day EMA daily Gas-mint burned uQTN\n\
         # TYPE qtn_ema_daily_burned_uqtn gauge\n\
         qtn_ema_daily_burned_uqtn {}\n\
         # HELP qtn_gas_supply_total Total unspent Gas supply (minted_gas + received_gas)\n\
         # TYPE qtn_gas_supply_total gauge\n\
         qtn_gas_supply_total {}\n\
         # HELP qtn_gas_minted_total Cumulative Gas minted via QTN burn or devnet faucet\n\
         # TYPE qtn_gas_minted_total counter\n\
         qtn_gas_minted_total {}\n\
         # HELP qtn_gas_consumed_total Cumulative Gas consumed across finalized blocks\n\
         # TYPE qtn_gas_consumed_total counter\n\
         qtn_gas_consumed_total {}\n\
         # HELP qtn_active_stake_uqtn Total actively bonded and delegated micro-QTN\n\
         # TYPE qtn_active_stake_uqtn gauge\n\
         qtn_active_stake_uqtn {}\n\
         # HELP qtn_accounts_total Registered Passkey chain accounts\n\
         # TYPE qtn_accounts_total gauge\n\
         qtn_accounts_total {}\n\
         # HELP qtn_http_requests_total Total HTTP requests handled\n\
         # TYPE qtn_http_requests_total counter\n\
         qtn_http_requests_total {}\n\
         # HELP qtn_certs_issued_total Certificates issued via ACME finalize\n\
         # TYPE qtn_certs_issued_total counter\n\
         qtn_certs_issued_total {}\n\
         # HELP qtn_certs_revoked_total Certificates revoked via ACME revoke-cert\n\
         # TYPE qtn_certs_revoked_total counter\n\
         qtn_certs_revoked_total {}\n\
         # HELP qtn_vetkd_derived_total Successful PQ-vetKD derivations\n\
         # TYPE qtn_vetkd_derived_total counter\n\
         qtn_vetkd_derived_total {}\n\
         # HELP qtn_vetkd_perturbation_slots_available Minimum available PQ-vetKD perturbation slots across active replicas\n\
         # TYPE qtn_vetkd_perturbation_slots_available gauge\n\
         qtn_vetkd_perturbation_slots_available {}\n",
        st.chain.height,
        st.mtc_window_id,
        active,
        revoked,
        st.chain.public_bundle_queue.len(),
        st.chain.presig_bundles_generated,
        st.chain.total_liquid_and_locked_supply_uqtn,
        st.chain.cumulative_burned_uqtn,
        st.chain.gas_rate.mint_rate_uqtn,
        st.chain.gas_rate.reserve_rate_uqtn,
        block_base_emission_uqtn(st.chain.height.saturating_add(1)),
        st.chain.emission_ema.per_block_recycle_uqtn(),
        st.chain.emission_ema.ema_daily_burned_uqtn,
        st.chain.total_gas_supply,
        st.chain.cumulative_gas_minted,
        st.chain.cumulative_gas_consumed,
        st.chain.total_active_stake_uqtn(),
        st.chain.accounts.len(),
        st.metrics_http_requests,
        st.metrics_certs_issued,
        st.metrics_certs_revoked,
        st.metrics_vetkd_derived,
        min_vetkd_slots,
    );
    write_http_response(
        stream,
        200,
        "OK",
        "text/plain; version=0.0.4; charset=utf-8",
        &[],
        out.as_bytes(),
    );
}
