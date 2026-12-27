use super::*;

pub(in crate::acme_server) fn root(
    stream: &mut ResponseBuf,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let pem = to_pem(
        "CERTIFICATE",
        &shared_state.lock().unwrap().chain.root_cert_der,
    );
    write_http_response(
        stream,
        200,
        "OK",
        "application/x-pem-file",
        &[],
        pem.as_bytes(),
    );
}

pub(in crate::acme_server) fn ica(
    stream: &mut ResponseBuf,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let pem = to_pem(
        "CERTIFICATE",
        &shared_state.lock().unwrap().chain.ica_cert_der,
    );
    write_http_response(
        stream,
        200,
        "OK",
        "application/x-pem-file",
        &[],
        pem.as_bytes(),
    );
}

pub(in crate::acme_server) fn crl(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let mut st = shared_state.lock().unwrap();
    let der = if req.path == "/pki/crl.pem" {
        st.refresh_ica_crl_if_stale();
        &st.latest_crl_der
    } else {
        st.refresh_root_crl_if_stale();
        &st.latest_root_crl_der
    };
    let pem = to_pem("X509 CRL", der);
    drop(st);
    write_http_response(
        stream,
        200,
        "OK",
        "application/pkix-crl",
        &[],
        pem.as_bytes(),
    );
}

pub(in crate::acme_server) fn consensus_key(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let pk = shared_state.lock().unwrap().chain.fast_consensus.pk.clone();
    write_wire_response(stream, fmt, 200, "OK", &[], &pk);
}

pub(in crate::acme_server) fn status(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let (health, height, smt_root, active, revoked, q_len, mtc_win, persisted, burned) = {
        let st = shared_state.lock().unwrap();
        let h = st.chain.p2p_cluster.query_cluster_health();
        let act = st.chain.cert_registry.active_count() as usize;
        let rev = st.chain.cert_registry.revoked_count() as usize;
        (
            h,
            st.chain.height,
            hex::encode(st.chain.cert_registry.root()),
            act,
            rev,
            st.chain.public_bundle_queue.len(),
            st.mtc_window_id,
            st.config.data_dir.is_some(),
            st.chain.cumulative_burned_uqtn,
        )
    };
    let payload = json!({
        "version": "0.5.0-devnet-prototype",
        "blockHeight": height,
        "smtCtStateRoot": smt_root,
        "mtcWindowId": mtc_win,
        "activeCertificates": active,
        "revokedCertificates": revoked,
        "availablePreSigBundles": q_len,
        "autoReplenishEnabled": true,
        "persistentStorageEnabled": persisted,
        "cumulativeBurnedUqtn": burned,
        "gatewayHoldsZeroSecretShares": true,
        "p2pRpcAuthEnforced": true,
        "onlineP2pNodes": health.len(),
        "nodes": health,
    });
    write_wire_response(stream, fmt, 200, "OK", &[], &payload);
}
