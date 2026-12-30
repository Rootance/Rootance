use super::*;

/// The auth snapshot holds no rewards, votes or delegations, so those fields are omitted
/// rather than reported as zero.
fn account_state_to_view(
    a: &rta_core::chain_kernel::AccountState,
    timestamp_ms: u64,
) -> rta_core::wire_codec::ChainAccountView {
    let creds: Vec<rta_core::chain_kernel::PasskeyCredential> =
        a.credentials.values().cloned().collect();
    rta_core::wire_codec::ChainAccountView {
        account_id: a.account_id,
        is_system_reserved: a.account_id.is_system_reserved(),
        system_id: a.account_id.as_system_u32(),
        pq_lock: a.pq_lock,
        l2_reward_active: a.l2_reward_active(),
        key_epoch: a.key_epoch,
        tx_nonce: a.tx_nonce,
        liquid_urta: a.liquid_urta,
        spendable_liquid_urta: a.spendable_liquid_urta(timestamp_ms).ok(),
        l1_self_bond_urta: a.validator_bond(),
        l2_signer_bond_urta: a.signer_bond(),
        stake: a.stake.clone(),
        outbound_delegated_urta: a.outbound_delegated(),
        inbound_delegated_urta: a.inbound_delegated(),
        unbonding_total_urta: a.unbonding_total(),
        vesting: a.vesting.clone(),
        minted_gas: a.minted_gas,
        received_gas: a.received_gas,
        locked_governance_gas: a.locked_governance_gas,
        locked_storage_gas: a.locked_storage_gas,
        total_gas: a.total_gas(),
        guardian_account: a.guardian_account(),
        guardian_policy_ref: a.guardian_policy_ref(),
        pending_recovery: a.pending_recovery().map(|p| Box::new(p.clone())),
        recovery_frozen_until_unix_ms: a.recovery_frozen_until_unix_ms(),
        reserve_rate_vote_urta: None,
        pending_validator_rewards_urta: None,
        pending_signer_rewards_urta: None,
        credential_count: creds.len(),
        credentials: creds,
        delegations: Vec::new(),
    }
}

pub(super) fn account_proof(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let id_str = &p["/rpc/account/".len()..p.len() - "/proof".len()];
    let acct_id = match AccountId::from_base64url(id_str) {
        Ok(a) => a,
        Err(e) => {
            write_wire_error(
                stream,
                fmt,
                400,
                "Bad Request",
                format!("invalid AccountId: {e}"),
            );
            return;
        }
    };
    let state_key = acct_state_key(&acct_id);
    let Some(anchored) =
        query_archive_blocking(archive, |tx| ArchiveRequest::ProveState(state_key, tx))
    else {
        write_wire_error(
            stream,
            fmt,
            503,
            "Service Unavailable",
            "storage proof engine unavailable",
        );
        return;
    };
    let proof_env = match build_simplex_state_proof_envelope(req, state, archive, &anchored) {
        Ok(env) => env,
        Err((code, reason, msg)) => {
            write_wire_error(stream, fmt, code, reason, msg);
            return;
        }
    };
    let opt_acct = match &anchored.proof {
        VerifiableStateProof::Inclusion { encoded_value, .. } => {
            match decode_acct_value(&acct_id, encoded_value.as_slice()) {
                Ok(a) => Some(a),
                Err(e) => {
                    write_wire_error(
                        stream,
                        fmt,
                        500,
                        "Internal Server Error",
                        format!("corrupt AccountState entry: {e}"),
                    );
                    return;
                }
            }
        }
        VerifiableStateProof::Exclusion { .. } => None,
    };
    let resp = rta_core::light_client::AccountProofResponse {
        account_id: acct_id,
        exists: opt_acct.is_some(),
        account_state_hash: opt_acct
            .as_ref()
            .map(|a| ByteArray::new(a.canonical_hash())),
        account: opt_acct,
        proof: proof_env,
    };
    write_wire(stream, fmt, 200, "OK", &resp);
}

pub(super) fn account(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    auth_handle: &RwLock<Arc<ChainAuthSnapshot>>,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let id_str = &p["/rpc/account/".len()..];
    let acct_id = match AccountId::from_base64url(id_str) {
        Ok(a) => a,
        Err(e) => {
            write_wire_error(
                stream,
                fmt,
                400,
                "Bad Request",
                format!("invalid AccountId: {e}"),
            );
            return;
        }
    };
    let auth_snap = auth_handle.read().unwrap().clone();
    if let Some(a) = auth_snap.get_account_arc(&acct_id) {
        let view = account_state_to_view(&a, auth_snap.last_block_timestamp_ms);
        write_wire(stream, fmt, 200, "OK", &view);
        return;
    }
    if auth_snap.is_paged() {
        let Some(rows) = query_archive_blocking(archive, |reply| {
            ArchiveRequest::AuthAccountsAt(auth_snap.height, vec![acct_id], reply)
        }) else {
            write_wire_error(stream, fmt, 503, "Service Unavailable", "account state unavailable at finalized height");
            return;
        };
        auth_snap.seed_cold_accounts(&rows);
        if let Some((_, Some(a))) = rows.first() {
            let view = account_state_to_view(a, auth_snap.last_block_timestamp_ms);
            write_wire(stream, fmt, 200, "OK", &view);
            return;
        }
    }
    write_wire_error(stream, fmt, 404, "Not Found", "account not found");
}

pub(super) fn certificate(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let smt_hex = &p["/rpc/cert/".len()..p.len() - "/proof".len()];
    let smt_key = match parse_hex_32(smt_hex, "smt_key") {
        Ok(k) => k,
        Err(e) => {
            write_wire_error(stream, fmt, 400, "Bad Request", e);
            return;
        }
    };
    let state_key = cert_state_key(&smt_key);
    let Some(anchored) =
        query_archive_blocking(archive, |tx| ArchiveRequest::ProveState(state_key, tx))
    else {
        write_wire_error(
            stream,
            fmt,
            503,
            "Service Unavailable",
            "storage proof engine unavailable",
        );
        return;
    };
    let proof_env = match build_simplex_state_proof_envelope(req, state, archive, &anchored) {
        Ok(env) => env,
        Err((code, reason, msg)) => {
            write_wire_error(stream, fmt, code, reason, msg);
            return;
        }
    };
    let decoded_cert = match &anchored.proof {
        VerifiableStateProof::Inclusion { encoded_value, .. } => {
            match decode_cert_value(&smt_key, encoded_value.as_slice()) {
                Ok(cs) => Some(cs),
                Err(e) => {
                    write_wire_error(
                        stream,
                        fmt,
                        500,
                        "Internal Server Error",
                        format!("corrupt PersistedCertState entry: {e}"),
                    );
                    return;
                }
            }
        }
        VerifiableStateProof::Exclusion { .. } => None,
    };
    let resp = if let Some(cs) = decoded_cert {
        let (status, reason_code) = match cs.record.status {
            CertLifecycleStatus::PendingIssuance { .. } => ("pending", None),
            CertLifecycleStatus::CanceledIssuance { reason_code, .. } => {
                ("canceled", Some(reason_code))
            }
            CertLifecycleStatus::Active => ("active", None),
            CertLifecycleStatus::Revoked { reason_code } => ("revoked", Some(reason_code)),
        };
        rta_core::light_client::CertProofResponse {
            smt_key: ByteArray::new(smt_key),
            status: status.to_string(),
            revocation_reason_code: reason_code,
            owner_account_id: cs.owner,
            record: Some(cs.record),
            revocation_date: cs.revocation_date,
            proof: proof_env,
        }
    } else {
        rta_core::light_client::CertProofResponse {
            smt_key: ByteArray::new(smt_key),
            status: "never_issued".to_string(),
            revocation_reason_code: None,
            owner_account_id: None,
            record: None,
            revocation_date: None,
            proof: proof_env,
        }
    };
    write_wire(stream, fmt, 200, "OK", &resp);
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct AppAnchorCacheKey {
    height: u64,
    simplex_digest: [u8; 32],
    state_root: [u8; 32],
    known_landmark: Option<u64>,
    omit_pks: bool,
}

/// Bounded 4-height finalized `AppAnchor` cache (`Task 4.2`) so repeated `/rpc/app/*` single and
/// batch queries within the same 2s block reuse the built `(SimplexHeader, SimplexProofAuthCbor)`
/// without acquiring `Mutex<ConsensusState>`, querying `ArchiveRequest`, or decoding `MlDsa65Certificate`.
#[derive(Default)]
pub(super) struct TipAppAnchorCache {
    entries: Mutex<std::collections::VecDeque<(AppAnchorCacheKey, Arc<rta_core::records::AppAnchor>)>>,
}

impl TipAppAnchorCache {
    fn get(&self, key: &AppAnchorCacheKey) -> Option<Arc<rta_core::records::AppAnchor>> {
        let guard = self.entries.lock().unwrap();
        guard
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| Arc::clone(v))
    }

    fn insert(&self, key: AppAnchorCacheKey, anchor: Arc<rta_core::records::AppAnchor>) {
        const MAX_ENTRIES: usize = 16;
        const MAX_HEIGHT_SPAN: u64 = 4;
        let mut guard = self.entries.lock().unwrap();
        if guard.iter().any(|(k, _)| *k == key) {
            return;
        }
        let top_h = guard
            .iter()
            .map(|(k, _)| k.height)
            .max()
            .unwrap_or(key.height)
            .max(key.height);
        let floor_h = top_h.saturating_sub(MAX_HEIGHT_SPAN.saturating_sub(1));
        guard.retain(|(k, _)| k.height >= floor_h);
        if key.height < floor_h {
            return;
        }
        if guard.len() >= MAX_ENTRIES {
            guard.pop_front();
        }
        guard.push_back((key, anchor));
    }
}

pub(super) fn app(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
    archive: Option<&ArchiveSender>,
    app_anchors: &TipAppAnchorCache,
    p: &str,
) {
    use rta_core::records::{AppAnchor, AppProof, AppProofPath, AppQuery};
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let path = p.split_once("/app/").unwrap().1;
    let keys = match AppQuery::proof_keys(path) {
        Ok(keys) => keys,
        Err(e) => return write_wire_error(stream, fmt, 400, "Bad Request", e),
    };
    let known = match parse_query_u64(&req.query, "known_landmark") {
        Ok(v) => v,
        Err(e) => return write_wire_error(stream, fmt, 400, "Bad Request", e),
    };
    let omit_pks = wants_omit_pks(req);
    let cbor = fmt == WireFormat::Cbor;
    let result = (|| -> Result<Vec<u8>, String> {
        let (a, rows) = query_archive_blocking(archive, |tx| {
            ArchiveRequest::ProveStateManyLight(keys.clone(), tx)
        })
        .ok_or("state proof unavailable")?;
        if rows.len() != keys.len() {
            return Err("incomplete record batch".into());
        }
        let mut paths = Vec::with_capacity(keys.len());
        for (key, (rk, proof)) in keys.into_iter().zip(rows) {
            if rk != key {
                return Err("record commit changed during proof assembly".into());
            }
            paths.push(AppProofPath::Qmdb(proof.to_qmdb_proof()));
        }
        let cache_key = AppAnchorCacheKey {
            height: a.height,
            simplex_digest: *a.simplex_digest,
            state_root: *a.state_root,
            known_landmark: known,
            omit_pks,
        };
        let anchor = if let Some(hit) = app_anchors.get(&cache_key) {
            (*hit).clone()
        } else {
            let (header, auth) = build_simplex_header_and_auth_with_tip(
                state,
                archive,
                a.height,
                known,
                omit_pks,
                true,
                true,
            )
            .filter(|(h, _)| {
                h.height == a.height
                    && h.state_root == a.state_root
                    && h.simplex_digest() == *a.simplex_digest
            })
            .ok_or("records finality unavailable")?;
            let built = AppAnchor::Simplex {
                header: Box::new(header),
                auth: Box::new(auth),
            };
            app_anchors.insert(cache_key, Arc::new(built.clone()));
            built
        };
        AppProof { anchor, paths }.response(cbor)
    })();
    match result {
        Ok(bytes) => write_http_response(stream, 200, "OK", fmt.content_type(), &bytes),
        Err(e) => write_wire_error(stream, fmt, 503, "Service Unavailable", e),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct CollectionListWireItem {
    #[cbor(key = 1)]
    record_key: ByteBuf,
    #[cbor(key = 2)]
    state_key: ByteArray<32>,
    #[cbor(key = 3)]
    proof: rta_core::light_client::QmdbStateProof,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct CollectionListWireResponse {
    #[cbor(key = 1)]
    anchor: rta_core::records::AppAnchor,
    #[cbor(key = 2)]
    slot: u8,
    #[cbor(key = 3)]
    items: Vec<CollectionListWireItem>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_cursor: Option<ByteBuf>,
}

pub(super) fn app_list(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
    archive: Option<&ArchiveSender>,
    app_anchors: &TipAppAnchorCache,
    p: &str,
) {
    use rta_core::records::{AppAnchor, NamespaceOwner, FORMAL_SLOT};
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let tail = p.split_once("/app-list/").unwrap().1;
    let Some((owner_str, slug_str)) = tail.split_once('/') else {
        return write_wire_error(
            stream,
            fmt,
            400,
            "Bad Request",
            "expected /app-list/{owner}/{collection_slug}",
        );
    };
    if slug_str.contains('/') || slug_str.is_empty() {
        return write_wire_error(stream, fmt, 400, "Bad Request", "invalid collection_slug");
    }
    let ns_owner = if let Some(auth_slug) = owner_str.strip_prefix("sys:") {
        NamespaceOwner::SystemAuthority {
            authority_slug: auth_slug.to_string(),
        }
    } else {
        match AccountId::from_base64url(owner_str) {
            Ok(owner_account) => NamespaceOwner::Account { owner_account },
            Err(e) => {
                return write_wire_error(
                    stream,
                    fmt,
                    400,
                    "Bad Request",
                    format!("invalid namespace owner: {e}"),
                )
            }
        }
    };
    let slot = match parse_query_u64(&req.query, "slot") {
        Ok(Some(s)) if s <= 1 => s as u8,
        Ok(Some(_)) => {
            return write_wire_error(stream, fmt, 400, "Bad Request", "slot must be 0 or 1")
        }
        Ok(None) => FORMAL_SLOT,
        Err(e) => return write_wire_error(stream, fmt, 400, "Bad Request", e),
    };
    let limit = match parse_query_usize(&req.query, "limit") {
        Ok(Some(n)) => n.clamp(1, 256),
        Ok(None) => 32,
        Err(e) => return write_wire_error(stream, fmt, 400, "Bad Request", e),
    };
    let cursor_after = match parse_query_str(&req.query, "after_hex") {
        Some(hex_str) if !hex_str.is_empty() => match hex::decode(hex_str) {
            Ok(bytes) if bytes.len() <= 128 => Some(bytes),
            Ok(_) => {
                return write_wire_error(
                    stream,
                    fmt,
                    400,
                    "Bad Request",
                    "after_hex exceeds 128 bytes",
                )
            }
            Err(e) => {
                return write_wire_error(
                    stream,
                    fmt,
                    400,
                    "Bad Request",
                    format!("invalid after_hex: {e}"),
                )
            }
        },
        _ => None,
    };
    let known = match parse_query_u64(&req.query, "known_landmark") {
        Ok(v) => v,
        Err(e) => return write_wire_error(stream, fmt, 400, "Bad Request", e),
    };
    let omit_pks = wants_omit_pks(req);

    let Some(page_res) = query_archive_blocking(archive, |tx| {
        ArchiveRequest::ListCollectionRecords {
            ns_owner: ns_owner.clone(),
            collection_slug: slug_str.to_string(),
            slot,
            cursor_after: cursor_after.clone(),
            limit,
            reply: tx,
        }
    }) else {
        return write_wire_error(
            stream,
            fmt,
            503,
            "Service Unavailable",
            "storage collection index unavailable",
        );
    };
    let page = match page_res {
        Ok(p) => p,
        Err(e) if e.starts_with("COLLECTION_INDEX_DISABLED") => {
            return write_wire_error(stream, fmt, 503, "Service Unavailable", e)
        }
        Err(e) => return write_wire_error(stream, fmt, 400, "Bad Request", e),
    };
    let a = &page.anchor;
    let cache_key = AppAnchorCacheKey {
        height: a.height,
        simplex_digest: *a.simplex_digest,
        state_root: *a.state_root,
        known_landmark: known,
        omit_pks,
    };
    let anchor = if let Some(hit) = app_anchors.get(&cache_key) {
        (*hit).clone()
    } else {
        let Some((header, auth)) = build_simplex_header_and_auth_with_tip(
            state,
            archive,
            a.height,
            known,
            omit_pks,
            true,
            true,
        )
        .filter(|(h, _)| {
            h.height == a.height
                && h.state_root == a.state_root
                && h.simplex_digest() == *a.simplex_digest
        }) else {
            return write_wire_error(
                stream,
                fmt,
                503,
                "Service Unavailable",
                "records finality unavailable",
            );
        };
        let built = AppAnchor::Simplex {
            header: Box::new(header),
            auth: Box::new(auth),
        };
        app_anchors.insert(cache_key, Arc::new(built.clone()));
        built
    };
    let items = page
        .items
        .into_iter()
        .map(|it| CollectionListWireItem {
            record_key: it.record_key,
            state_key: it.state_key,
            proof: it.proof.to_qmdb_proof(),
        })
        .collect();
    let resp = CollectionListWireResponse {
        anchor,
        slot: page.slot,
        items,
        next_cursor: page.next_cursor,
    };
    write_wire(stream, fmt, 200, "OK", &resp);
}

pub(super) fn archive_retrievability(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    archive: Option<&ArchiveSender>,
) {
    use crate::storage_engine::retrievability::ArchiveRetrievabilityChallenge;
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let req_fmt = if req.content_type.contains("application/cbor") {
        WireFormat::Cbor
    } else {
        WireFormat::Json
    };
    let challenge: ArchiveRetrievabilityChallenge =
        match rta_core::wire_codec::decode(req_fmt, &req.body) {
            Ok(c) => c,
            Err(e) => {
                return write_wire_error(
                    stream,
                    fmt,
                    400,
                    "Bad Request",
                    format!("invalid ArchiveRetrievabilityChallenge: {e}"),
                )
            }
        };
    if let Err(e) = challenge.validate() {
        return write_wire_error(stream, fmt, 400, "Bad Request", e);
    }
    let Some(res) = query_archive_blocking(archive, |tx| {
        ArchiveRequest::ProveArchiveRetrievability {
            challenge,
            reply: tx,
        }
    }) else {
        return write_wire_error(
            stream,
            fmt,
            503,
            "Service Unavailable",
            "storage archive engine unavailable",
        );
    };
    match res {
        Ok(proof) => write_wire(stream, fmt, 200, "OK", &proof),
        Err(e) if e.starts_with("ARCHIVE_POR_DISABLED") => {
            write_wire_error(stream, fmt, 503, "Service Unavailable", e)
        }
        Err(e) => write_wire_error(stream, fmt, 422, "Unprocessable Entity", e),
    }
}

pub(super) fn state_proof(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<ConsensusState>>,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let key_hex = &p["/rpc/state/proof/".len()..];
    let state_key = match parse_hex_32(key_hex, "state_key") {
        Ok(k) => k,
        Err(e) => {
            write_wire_error(stream, fmt, 400, "Bad Request", e);
            return;
        }
    };
    let Some(anchored) =
        query_archive_blocking(archive, |tx| ArchiveRequest::ProveState(state_key, tx))
    else {
        write_wire_error(
            stream,
            fmt,
            503,
            "Service Unavailable",
            "storage proof engine unavailable",
        );
        return;
    };
    match build_simplex_state_proof_envelope(req, state, archive, &anchored) {
        Ok(env) => write_wire(stream, fmt, 200, "OK", &env),
        Err((code, reason, msg)) => write_wire_error(stream, fmt, code, reason, msg),
    }
}

pub(super) fn block_mmb(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    archive: Option<&ArchiveSender>,
    p: &str,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let idx_str = &p["/rpc/mmb/block/".len()..p.len() - "/proof".len()];
    let Ok(leaf_idx) = idx_str.parse::<u64>() else {
        write_wire_error(stream, fmt, 400, "Bad Request", "invalid BlockMmb leaf_idx");
        return;
    };
    let Some(anchored) =
        query_archive_blocking(archive, |tx| ArchiveRequest::ProveBlockMmb(leaf_idx, tx))
    else {
        write_wire_error(
            stream,
            fmt,
            404,
            "Not Found",
            format!("BlockMmb leaf {leaf_idx} proof not found"),
        );
        return;
    };
    let resp = build_anchored_mmb_proof_response(&anchored);
    write_wire(stream, fmt, 200, "OK", &resp);
}
