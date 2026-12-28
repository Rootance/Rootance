use super::*;

pub(in crate::acme_server) fn render(
    stream: &mut ResponseBuf,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let st = shared_state.lock().unwrap();
    let active = st.chain.cert_registry.active_count() as usize;
    let revoked = st.chain.cert_registry.revoked_count() as usize;
    let min_tkd_slots = st
        .chain
        .p2p_cluster
        .query_cluster_health()
        .into_iter()
        .filter(|h| h.tkd_enabled)
        .map(|h| h.available_tkd_slots)
        .min()
        .unwrap_or(0);
    let out = format!(
        "# HELP rta_block_height Current finalized PoS-BFT block height\n\
         # TYPE rta_block_height gauge\n\
         rta_block_height {}\n\
         # HELP rta_mtc_window_id Current rolling SignedMtcTreeHead window ID\n\
         # TYPE rta_mtc_window_id gauge\n\
         rta_mtc_window_id {}\n\
         # HELP rta_active_certificates Number of active SMT-CT records\n\
         # TYPE rta_active_certificates gauge\n\
         rta_active_certificates {}\n\
         # HELP rta_revoked_certificates Number of revoked SMT-CT records\n\
         # TYPE rta_revoked_certificates gauge\n\
         rta_revoked_certificates {}\n\
         # HELP rta_presig_bundles_available Ready 9-of-13 pre-signature bundles\n\
         # TYPE rta_presig_bundles_available gauge\n\
         rta_presig_bundles_available {}\n\
         # HELP rta_presig_refills_total Auto-replenished pre-signature bundles\n\
         # TYPE rta_presig_refills_total counter\n\
         rta_presig_refills_total {}\n\
         # HELP rta_total_supply_urta Total RTA supply in micro-RTA\n\
         # TYPE rta_total_supply_urta gauge\n\
         rta_total_supply_urta {}\n\
         # HELP rta_cumulative_burned_urta Total permanently burned micro-RTA\n\
         # TYPE rta_cumulative_burned_urta counter\n\
         rta_cumulative_burned_urta {}\n\
         # HELP rta_gas_mint_rate_urta Active pure-BME RTA-to-Gas burn rate (uRTA per 1 Gas)\n\
         # TYPE rta_gas_mint_rate_urta gauge\n\
         rta_gas_mint_rate_urta {}\n\
         # HELP rta_gas_reserve_rate_urta Active BFT validator-median reserve floor rate (uRTA per 1 Gas)\n\
         # TYPE rta_gas_reserve_rate_urta gauge\n\
         rta_gas_reserve_rate_urta {}\n\
         # HELP rta_base_block_reward_urta Current smooth exponential base block reward (uRTA)\n\
         # TYPE rta_base_block_reward_urta gauge\n\
         rta_base_block_reward_urta {}\n\
         # HELP rta_burn_recycled_per_block_urta Additional per-block reward from 30d EMA burn recycling (uRTA)\n\
         # TYPE rta_burn_recycled_per_block_urta gauge\n\
         rta_burn_recycled_per_block_urta {}\n\
         # HELP rta_ema_daily_burned_urta Smoothed 30-day EMA daily Gas-mint burned uRTA\n\
         # TYPE rta_ema_daily_burned_urta gauge\n\
         rta_ema_daily_burned_urta {}\n\
         # HELP rta_gas_supply_total Total unspent Gas supply (minted_gas + received_gas)\n\
         # TYPE rta_gas_supply_total gauge\n\
         rta_gas_supply_total {}\n\
         # HELP rta_gas_minted_total Cumulative Gas minted via RTA burn or devnet faucet\n\
         # TYPE rta_gas_minted_total counter\n\
         rta_gas_minted_total {}\n\
         # HELP rta_gas_consumed_total Cumulative Gas consumed across finalized blocks\n\
         # TYPE rta_gas_consumed_total counter\n\
         rta_gas_consumed_total {}\n\
         # HELP rta_active_stake_urta Total actively bonded and delegated micro-RTA\n\
         # TYPE rta_active_stake_urta gauge\n\
         rta_active_stake_urta {}\n\
         # HELP rta_accounts_total Registered Passkey chain accounts\n\
         # TYPE rta_accounts_total gauge\n\
         rta_accounts_total {}\n\
         # HELP rta_http_requests_total Total HTTP requests handled\n\
         # TYPE rta_http_requests_total counter\n\
         rta_http_requests_total {}\n\
         # HELP rta_certs_issued_total Certificates issued via ACME finalize\n\
         # TYPE rta_certs_issued_total counter\n\
         rta_certs_issued_total {}\n\
         # HELP rta_certs_revoked_total Certificates revoked via ACME revoke-cert\n\
         # TYPE rta_certs_revoked_total counter\n\
         rta_certs_revoked_total {}\n\
         # HELP rta_tkd_derived_total Successful PQ-TKD derivations\n\
         # TYPE rta_tkd_derived_total counter\n\
         rta_tkd_derived_total {}\n\
         # HELP rta_tkd_perturbation_slots_available Minimum available PQ-TKD perturbation slots across active replicas\n\
         # TYPE rta_tkd_perturbation_slots_available gauge\n\
         rta_tkd_perturbation_slots_available {}\n",
        st.chain.height,
        st.mtc_window_id,
        active,
        revoked,
        st.chain.public_bundle_queue.len(),
        st.chain.presig_bundles_generated,
        st.chain.total_liquid_and_locked_supply_urta,
        st.chain.cumulative_burned_urta,
        st.chain.gas_rate.mint_rate_urta,
        st.chain.gas_rate.reserve_rate_urta,
        block_base_emission_urta(st.chain.height.saturating_add(1)),
        st.chain.emission_ema.per_block_recycle_urta(),
        st.chain.emission_ema.ema_daily_burned_urta,
        st.chain.total_gas_supply,
        st.chain.cumulative_gas_minted,
        st.chain.cumulative_gas_consumed,
        st.chain.total_active_stake_urta(),
        st.chain.accounts.len(),
        st.metrics_http_requests,
        st.metrics_certs_issued,
        st.metrics_certs_revoked,
        st.metrics_tkd_derived,
        min_tkd_slots,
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
