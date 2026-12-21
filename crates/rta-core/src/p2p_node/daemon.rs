use super::*;

pub fn spawn_replica_tcp_daemon(
    transcript: PqKeyTranscript,
    replica_state: ReplicaState,
    vetkd_share: Option<ReplicaVetKdShare>,
    coordinator_pk_bytes: [u8; PK_BYTES],
    tombstone_wal_path: Option<PathBuf>,
) -> (SocketAddr, [u8; PK_BYTES]) {
    spawn_replica_tcp_daemon_on(
        "127.0.0.1:0",
        transcript,
        replica_state,
        vetkd_share,
        coordinator_pk_bytes,
        tombstone_wal_path,
    )
}

pub fn spawn_replica_tcp_daemon_on(
    bind_addr: &str,
    transcript: PqKeyTranscript,
    replica_state: ReplicaState,
    vetkd_share: Option<ReplicaVetKdShare>,
    coordinator_pk_bytes: [u8; PK_BYTES],
    tombstone_wal_path: Option<PathBuf>,
) -> (SocketAddr, [u8; PK_BYTES]) {
    try_spawn_replica_tcp_daemon_on(
        bind_addr,
        transcript,
        replica_state,
        vetkd_share,
        coordinator_pk_bytes,
        tombstone_wal_path,
    )
    .expect("spawn replica TCP daemon with intact WAL")
}

/// Fallible replica startup that refuses to serve if an existing WAL is unreadable, truncated,
/// or contains corrupt tombstone records (`T10`).
pub fn try_spawn_replica_tcp_daemon_on(
    bind_addr: &str,
    transcript: PqKeyTranscript,
    replica_state: ReplicaState,
    vetkd_share: Option<ReplicaVetKdShare>,
    coordinator_pk_bytes: [u8; PK_BYTES],
    tombstone_wal_path: Option<PathBuf>,
) -> Result<(SocketAddr, [u8; PK_BYTES]), String> {
    // `R2-TS-06`: When backed by a WAL path, load or stably persist the replica's transport
    // identity (`0o600`) so restarts preserve its pinned transport key and cleanly rejoin.
    let identity = match tombstone_wal_path.as_deref() {
        Some(wal) => ReplicaTransportIdentity::load_or_create_for_wal(wal)?,
        None => ReplicaTransportIdentity::generate()?,
    };
    try_spawn_replica_tcp_daemon_with_identity_on(
        bind_addr,
        transcript,
        replica_state,
        vetkd_share,
        identity,
        coordinator_pk_bytes,
        tombstone_wal_path,
    )
}

/// Spawns an isolated replica TCP daemon using a pre-loaded [`ReplicaTransportIdentity`] (reloaded
/// from that replica's own `0o600` vault file across cold restarts, `T01`).
pub fn try_spawn_replica_tcp_daemon_with_identity_on(
    bind_addr: &str,
    transcript: PqKeyTranscript,
    replica_state: ReplicaState,
    vetkd_share: Option<ReplicaVetKdShare>,
    identity: ReplicaTransportIdentity,
    coordinator_pk_bytes: [u8; PK_BYTES],
    tombstone_wal_path: Option<PathBuf>,
) -> Result<(SocketAddr, [u8; PK_BYTES]), String> {
    try_spawn_replica_tcp_daemon_inner(
        bind_addr,
        transcript,
        replica_state,
        vetkd_share,
        identity,
        coordinator_pk_bytes,
        BTreeMap::new(),
        tombstone_wal_path,
        false,
    )
}

/// Spawns an isolated replica TCP daemon with locally pre-pinned peer `ML-DSA-65` transport keys (`TS-08`).
#[allow(clippy::too_many_arguments)]
pub fn try_spawn_replica_tcp_daemon_with_pinned_peers_on(
    bind_addr: &str,
    transcript: PqKeyTranscript,
    replica_state: ReplicaState,
    vetkd_share: Option<ReplicaVetKdShare>,
    identity: ReplicaTransportIdentity,
    coordinator_pk_bytes: [u8; PK_BYTES],
    pinned_peer_auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
    tombstone_wal_path: Option<PathBuf>,
) -> Result<(SocketAddr, [u8; PK_BYTES]), String> {
    try_spawn_replica_tcp_daemon_inner(
        bind_addr,
        transcript,
        replica_state,
        vetkd_share,
        identity,
        coordinator_pk_bytes,
        pinned_peer_auth_pks,
        tombstone_wal_path,
        false,
    )
}

#[cfg(test)]
pub(crate) fn spawn_test_legacy_vault_replica_tcp_daemon(
    transcript: PqKeyTranscript,
    replica_state: ReplicaState,
    coordinator_pk_bytes: [u8; PK_BYTES],
) -> (SocketAddr, [u8; PK_BYTES]) {
    let identity = ReplicaTransportIdentity::generate().expect("generate test replica identity");
    try_spawn_replica_tcp_daemon_inner(
        "127.0.0.1:0",
        transcript,
        replica_state,
        None,
        identity,
        coordinator_pk_bytes,
        BTreeMap::new(),
        None,
        true,
    )
    .expect("spawn test vault replica daemon")
}

fn poke_listener_addr(addr: SocketAddr) {
    let target = match addr {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v4.port())
        }
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), v6.port())
        }
        other => other,
    };
    let _ = TcpStream::connect_timeout(&target, Duration::from_millis(50));
}

pub(super) struct ReplicaDaemonHandle {
    stop_flag: Arc<AtomicBool>,
    rpc_addr: SocketAddr,
    peer_addr: SocketAddr,
    vault: Weak<Mutex<ReplicaVault>>,
}

impl ReplicaDaemonHandle {
    /// Write-once pinning of peer `ML-DSA-65` transport keys on a locally spawned daemon (`TS-08`).
    pub(super) fn pin_peer_auth_pks_write_once(&self, peer_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>) {
        if let Some(vault_arc) = self.vault.upgrade() {
            if let Ok(mut v) = vault_arc.lock() {
                for (&id, &pk) in peer_pks {
                    v.pinned_peer_auth_pks.entry(id).or_insert(pk);
                }
            }
        }
    }
}

impl Drop for ReplicaDaemonHandle {
    fn drop(&mut self) {
        if !self.stop_flag.swap(true, Ordering::SeqCst) {
            poke_listener_addr(self.rpc_addr);
            poke_listener_addr(self.peer_addr);
        }
    }
}

#[derive(Default)]
struct LocalReplicaRegistry {
    pending: BTreeMap<SocketAddr, Arc<ReplicaDaemonHandle>>,
    active: BTreeMap<SocketAddr, Weak<ReplicaDaemonHandle>>,
}

static LOCAL_REPLICA_REGISTRY: OnceLock<Mutex<LocalReplicaRegistry>> = OnceLock::new();

fn local_replica_registry() -> &'static Mutex<LocalReplicaRegistry> {
    LOCAL_REPLICA_REGISTRY.get_or_init(|| Mutex::new(LocalReplicaRegistry::default()))
}

fn register_local_replica_daemon(rpc_addr: SocketAddr, handle: Arc<ReplicaDaemonHandle>) {
    let mut reg = local_replica_registry()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    reg.active.retain(|_, w| w.strong_count() > 0);
    reg.active.insert(rpc_addr, Arc::downgrade(&handle));
    reg.pending.insert(rpc_addr, handle);
}

pub(super) fn claim_local_replica_daemons(
    addrs: impl IntoIterator<Item = SocketAddr>,
) -> Vec<Arc<ReplicaDaemonHandle>> {
    let mut reg = local_replica_registry()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let mut claimed = Vec::new();
    for addr in addrs {
        if let Some(h) = reg.pending.remove(&addr) {
            claimed.push(h);
        } else if let Some(h) = reg.active.get(&addr).and_then(Weak::upgrade) {
            claimed.push(h);
        }
    }
    reg.active.retain(|_, w| w.strong_count() > 0);
    claimed
}

#[allow(clippy::too_many_arguments)]
fn try_spawn_replica_tcp_daemon_inner(
    bind_addr: &str,
    transcript: PqKeyTranscript,
    replica_state: ReplicaState,
    vetkd_share: Option<ReplicaVetKdShare>,
    identity: ReplicaTransportIdentity,
    coordinator_pk_bytes: [u8; PK_BYTES],
    mut pinned_peer_auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
    tombstone_wal_path: Option<PathBuf>,
    allow_legacy_direct_share_rpc: bool,
) -> Result<(SocketAddr, [u8; PK_BYTES]), String> {
    let (consumed_bundle_ids, consumed_vetkd_sessions, consumed_vetkd_slots) =
        match tombstone_wal_path.as_ref() {
            Some(p) => load_wal_tombstones(p)?,
            None => (BTreeSet::new(), BTreeSet::new(), BTreeSet::new()),
        };

    let listener =
        TcpListener::bind(bind_addr).map_err(|e| format!("bind replica TCP socket: {e}"))?;
    let listen_addr = listener.local_addr().map_err(|e| e.to_string())?;
    let peer_listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("bind replica peer-MPC TCP socket: {e}"))?;
    let peer_listen_addr = peer_listener.local_addr().map_err(|e| e.to_string())?;
    let node_id = replica_state.node_id;
    let stop_flag = Arc::new(AtomicBool::new(false));

    let auth_pk_bytes = identity.auth_pk_bytes;
    let auth_sk_bytes = identity.auth_sk_bytes;
    let kem_ek_bytes = identity.kem_ek_bytes;
    let kem_dk_bytes = identity.kem_dk_bytes;
    pinned_peer_auth_pks.entry(node_id).or_insert(auth_pk_bytes);
    let my_peer_endpoint = PeerMpcEndpoint {
        node_id,
        peer_addr: peer_listen_addr.to_string(),
        auth_pk: ByteArray::new(auth_pk_bytes),
        kem_ek: ByteBuf::from(kem_ek_bytes.to_vec()),
    };
    let peer_mailbox: PeerStreamMailbox = Arc::new((Mutex::new(BTreeMap::new()), Condvar::new()));
    {
        let mb = Arc::clone(&peer_mailbox);
        let peer_stop = Arc::clone(&stop_flag);
        thread::spawn(move || {
            for mut peer_stream in peer_listener.incoming().flatten() {
                if peer_stop.load(Ordering::Acquire) {
                    break;
                }
                let _ = peer_stream.set_read_timeout(Some(Duration::from_secs(10)));
                let mut hdr = [0u8; 36];
                if peer_stream.read_exact(&mut hdr).is_ok() {
                    let mut sid = [0u8; 32];
                    sid.copy_from_slice(&hdr[..32]);
                    let from_id = u32::from_be_bytes(hdr[32..36].try_into().unwrap());
                    let (lock, cvar) = &*mb;
                    if let Ok(mut guard) = lock.lock() {
                        guard.insert((sid, from_id), peer_stream);
                        cvar.notify_all();
                    }
                }
            }
        });
    }

    let initial_derivations = consumed_vetkd_sessions.len().max(consumed_vetkd_slots.len()) as u64;
    let vault = Arc::new(Mutex::new(ReplicaVault {
        transcript,
        replica_state,
        vetkd_share,
        vetkd_derivations: initial_derivations,
        coordinator_pk_bytes,
        node_auth_sk_bytes: auth_sk_bytes,
        node_kem_dk_bytes: kem_dk_bytes,
        my_peer_endpoint,
        peer_mailbox,
        pinned_peer_auth_pks,
        allow_legacy_direct_share_rpc,
        test_poison_slot0_delta: None,
        nonce_vault: BTreeMap::new(),
        active_slot_session: None,
        active_sample_g_sessions: BTreeMap::new(),
        completed_sample_g_sessions: BTreeMap::new(),
        consumed_bundle_ids,
        consumed_vetkd_sessions,
        consumed_vetkd_slots,
        wal_appends_since_compact: 0,
        rpc_nonces: RpcNonceWindow::default(),
        tombstone_wal_path,
        rng: os_seeded_rng(),
    }));
    let daemon_handle = Arc::new(ReplicaDaemonHandle {
        stop_flag: Arc::clone(&stop_flag),
        rpc_addr: listen_addr,
        peer_addr: peer_listen_addr,
        vault: Arc::downgrade(&vault),
    });
    let active_conns = Arc::new(AtomicUsize::new(0));
    let rpc_stop = Arc::clone(&stop_flag);
    register_local_replica_daemon(listen_addr, daemon_handle);

    thread::spawn(move || {
        for incoming in listener.incoming().flatten() {
            if rpc_stop.load(Ordering::Acquire) {
                break;
            }
            if active_conns.fetch_add(1, Ordering::AcqRel) >= MAX_REPLICA_CONNS {
                active_conns.fetch_sub(1, Ordering::AcqRel);
                continue;
            }
            let vault_ref = Arc::clone(&vault);
            let conns_ref = Arc::clone(&active_conns);
            let addr_str = listen_addr.to_string();
            thread::spawn(move || {
                let _guard = ConnGuard(conns_ref);
                let mut stream = incoming;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

                let Ok(env) = recv_frame::<AuthenticatedP2pRpcEnvelope>(&mut stream) else {
                    return;
                };

                // Enforce ML-DSA-65 coordinator authentication & anti-replay rpc_nonce
                let req = {
                    let mut v = match vault_ref.lock() {
                        Ok(g) => g,
                        Err(_) => return,
                    };
                    if let Err(e) = v.rpc_nonces.check(env.rpc_nonce) {
                        let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e.into()));
                        return;
                    }
                    match env.verify(&v.coordinator_pk_bytes) {
                        Ok(r) => {
                            v.rpc_nonces.record(env.rpc_nonce);
                            r
                        }
                        Err(e) => {
                            let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                            return;
                        }
                    }
                };

                let resp = match req {
                    P2pRpcRequest::ProvisionNonceShare(wire_sh) => {
                        if !vault_ref.lock().unwrap().allow_legacy_direct_share_rpc {
                            P2pRpcResponse::Error(
                                "SECURITY_ABORT: coordinator-dealt ProvisionNonceShare disabled (T01); use dealerless ParticipateDealerlessPresig".into(),
                            )
                        } else {
                            let native = match wire_sh.try_into_native() {
                                Ok(n) => n,
                                Err(e) => {
                                    let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                    return;
                                }
                            };
                            let mut v = vault_ref.lock().unwrap();
                            if v.consumed_bundle_ids.contains(&native.bundle_id) {
                                P2pRpcResponse::Error(
                                    "SECURITY_ABORT: cannot re-provision consumed bundle_id".into(),
                                )
                            } else if v.nonce_vault.contains_key(&native.bundle_id) {
                                P2pRpcResponse::Error(
                                    "SECURITY_ABORT: cannot overwrite existing provisioned bundle_id"
                                        .into(),
                                )
                            } else if v.nonce_vault.len() >= MAX_REPLICA_NONCE_VAULT
                                && v.nonce_vault
                                    .first_key_value()
                                    .is_some_and(|(&oldest, _)| native.bundle_id <= oldest)
                            {
                                P2pRpcResponse::Error(
                                    "replica nonce_vault full; cannot insert older bundle_id".into(),
                                )
                            } else {
                                while v.nonce_vault.len() >= MAX_REPLICA_NONCE_VAULT {
                                    if let Some((evicted_id, _)) = v.nonce_vault.pop_first() {
                                        v.consumed_bundle_ids.insert(evicted_id);
                                    }
                                }
                                v.nonce_vault.insert(native.bundle_id, native);
                                P2pRpcResponse::Ack
                            }
                        }
                    }
                    P2pRpcRequest::VerifyHttp01 {
                        order_id,
                        domain,
                        http_target_addr,
                        token,
                        expected_key_auth,
                        allow_loopback,
                    } => match fetch_http01_token(&http_target_addr, &domain, &token, allow_loopback) {
                        Ok(actual_body) if actual_body == expected_key_auth => {
                            let sk_bytes = vault_ref.lock().unwrap().node_auth_sk_bytes;
                            let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_bytes).unwrap();
                            let msg =
                                dacme_statement_bytes(node_id, &order_id, &domain, &actual_body);
                            let sig = sk
                                .try_sign(&msg, b"qtn-dacme-v3")
                                .expect("ML-DSA-65 node attestation sign");
                            P2pRpcResponse::Http01Verified(SignedNodeAcmeAttestation {
                                node_id,
                                order_id,
                                domain,
                                verified_key_auth: actual_body,
                                node_sig_hex: hex::encode(sig),
                            })
                        }
                        Ok(other) => P2pRpcResponse::Error(format!(
                            "HTTP-01 keyAuthorization mismatch: got '{}'",
                            other
                        )),
                        Err(e) => P2pRpcResponse::Error(e),
                    },
                    P2pRpcRequest::VerifyDns01 {
                        order_id,
                        domain,
                        resolver_addr,
                        expected_txt_digest,
                    } => {
                        if !is_safe_acme_dns_identifier(&domain) {
                            P2pRpcResponse::Error("DNS-01 rejected: invalid domain identifier".into())
                        } else {
                            let base_domain = domain.strip_prefix("*.").unwrap_or(&domain);
                            let qname = format!("_acme-challenge.{}", base_domain);
                            match query_dns_txt_records(&resolver_addr, &qname) {
                                Ok(records) if records.iter().any(|r| r.trim() == expected_txt_digest) => {
                                    let sk_bytes = vault_ref.lock().unwrap().node_auth_sk_bytes;
                                    let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_bytes).unwrap();
                                    let msg = dacme_statement_bytes(
                                        node_id,
                                        &order_id,
                                        &domain,
                                        &expected_txt_digest,
                                    );
                                    let sig = sk
                                        .try_sign(&msg, b"qtn-dacme-v3")
                                        .expect("ML-DSA-65 node DNS-01 attestation sign");
                                    P2pRpcResponse::Http01Verified(SignedNodeAcmeAttestation {
                                        node_id,
                                        order_id,
                                        domain,
                                        verified_key_auth: expected_txt_digest,
                                        node_sig_hex: hex::encode(sig),
                                    })
                                }
                                Ok(records) => P2pRpcResponse::Error(format!(
                                    "DNS-01 TXT mismatch for {}: expected '{}', saw {:?}",
                                    qname, expected_txt_digest, records
                                )),
                                Err(e) => P2pRpcResponse::Error(e),
                            }
                        }
                    }
                    P2pRpcRequest::SignThresholdTbs {
                        pub_bundle,
                        signer_set,
                        tbs_der,
                    } => {
                        if !vault_ref.lock().unwrap().allow_legacy_direct_share_rpc {
                            let _ = send_frame(
                                &mut stream,
                                &P2pRpcResponse::Error(
                                    "SECURITY_ABORT: pre-rejection z-share export disabled (T02); use peer-MPC ParticipatePrivateOnlineSign".into(),
                                ),
                            );
                            return;
                        }
                        let slots_w1: Result<Vec<[u8; W1_BYTES]>, String> = pub_bundle
                            .slots_w1_encoded
                            .iter()
                            .map(|w| {
                                w.as_ref()
                                    .try_into()
                                    .map_err(|_| "invalid w1 slot length (expected 768 B)".into())
                            })
                            .collect();
                        let slots_w1_encoded = match slots_w1 {
                            Ok(s) if s.len() == pub_bundle.bundle_width && !s.is_empty() => s,
                            Ok(_) => {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error("bundle_width mismatch".into()),
                                );
                                return;
                            }
                            Err(e) => {
                                let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                return;
                            }
                        };

                        let (transcript_cl, rep_cl, nonce_sh, mut replica_sk_bytes) = {
                            let mut v = vault_ref.lock().unwrap();
                            if let Err(e) = validate_signer_set(&signer_set, v.transcript.threshold)
                            {
                                let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                return;
                            }
                            if !signer_set.contains(&node_id) {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(format!(
                                        "replica #{} not in signer_set",
                                        node_id
                                    )),
                                );
                                return;
                            }
                            if v.consumed_bundle_ids.contains(&pub_bundle.bundle_id) {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(format!(
                                        "SECURITY_ABORT: duplicate bundle_id {} rejected by replica #{}",
                                        pub_bundle.bundle_id, node_id
                                    )),
                                );
                                return;
                            }
                            let Some(peek) = v.nonce_vault.get(&pub_bundle.bundle_id) else {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(format!(
                                        "{}{} on replica #{}",
                                        MISSING_BUNDLE_ERR_PREFIX, pub_bundle.bundle_id, node_id
                                    )),
                                );
                                return;
                            };
                            if peek.y_shares.len() != pub_bundle.bundle_width {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(
                                        "bundle_width does not match provisioned nonce share".into(),
                                    ),
                                );
                                return;
                            }
                            if let Some(ref wal) = v.tombstone_wal_path {
                                if let Err(e) =
                                    append_wal_tombstone(wal, &format!("B:{}", pub_bundle.bundle_id))
                                {
                                    let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                    return;
                                }
                            }
                            let sh = v.nonce_vault.remove(&pub_bundle.bundle_id).unwrap();
                            v.consumed_bundle_ids.insert(pub_bundle.bundle_id);
                            (
                                v.transcript.clone(),
                                v.replica_state.clone(),
                                sh,
                                v.node_auth_sk_bytes,
                            )
                        };

                        let reconstructed_pub = PreSignatureBundlePublic {
                            bundle_id: pub_bundle.bundle_id,
                            bundle_width: pub_bundle.bundle_width,
                            slots_w1_encoded,
                            slots_w1_polys: Vec::new(),
                            nonce_poseidon_commitments: Vec::new(),
                        };

                        let mut masked_z_shares = Vec::with_capacity(reconstructed_pub.bundle_width);
                        let mut err_opt = None;
                        for s_idx in 0..reconstructed_pub.bundle_width {
                            match replica_create_single_slot_share(
                                &transcript_cl,
                                &rep_cl,
                                &reconstructed_pub,
                                &nonce_sh,
                                &signer_set,
                                s_idx,
                                &tbs_der,
                                b"",
                            ) {
                                Ok(s) => masked_z_shares.push(s.masked_z),
                                Err(e) => {
                                    err_opt = Some(format!("{:?}", e));
                                    break;
                                }
                            }
                        }
                        if let Some(e) = err_opt {
                            replica_sk_bytes.zeroize();
                            P2pRpcResponse::Error(e)
                        } else {
                            let share_bundle = ThresholdSigShareBundle {
                                node_id,
                                bundle_id: pub_bundle.bundle_id,
                                masked_z_shares,
                            };
                            let signed_res = WireSigShareBundle::from_signed(
                                &share_bundle,
                                &signer_set,
                                &tbs_der,
                                &reconstructed_pub.slots_w1_encoded,
                                &[],
                                &[],
                                &replica_sk_bytes,
                            );
                            replica_sk_bytes.zeroize();
                            match signed_res {
                                Ok(wire) => P2pRpcResponse::ThresholdSigShare(wire),
                                Err(e) => P2pRpcResponse::Error(e),
                            }
                        }
                    }
                    P2pRpcRequest::SignThresholdSingleSlot {
                        pub_bundle,
                        slot_idx,
                        signer_set,
                        tbs_der,
                    } => {
                        if !vault_ref.lock().unwrap().allow_legacy_direct_share_rpc {
                            let _ = send_frame(
                                &mut stream,
                                &P2pRpcResponse::Error(
                                    "SECURITY_ABORT: pre-rejection z-share export disabled (T02); use peer-MPC ParticipatePrivateOnlineSign".into(),
                                ),
                            );
                            return;
                        }
                        let slots_w1: Result<Vec<[u8; W1_BYTES]>, String> = pub_bundle
                            .slots_w1_encoded
                            .iter()
                            .map(|w| {
                                w.as_ref()
                                    .try_into()
                                    .map_err(|_| "invalid w1 slot length (expected 768 B)".into())
                            })
                            .collect();
                        let slots_w1_encoded = match slots_w1 {
                            Ok(s)
                                if s.len() == pub_bundle.bundle_width
                                    && slot_idx < s.len() =>
                            {
                                s
                            }
                            Ok(_) => {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error("slot_idx or bundle_width invalid".into()),
                                );
                                return;
                            }
                            Err(e) => {
                                let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                return;
                            }
                        };
                        let tbs_sha3: [u8; 32] = Sha3_256::digest(&tbs_der).into();
                        let mut sorted_set = signer_set.clone();
                        sorted_set.sort_unstable();

                        let (transcript_cl, rep_cl, nonce_sh, mut replica_sk_bytes) = {
                            let mut v = vault_ref.lock().unwrap();
                            if let Err(e) = validate_signer_set(&signer_set, v.transcript.threshold)
                            {
                                let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                return;
                            }
                            if !signer_set.contains(&node_id) {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(format!(
                                        "replica #{} not in signer_set",
                                        node_id
                                    )),
                                );
                                return;
                            }
                            let reusing_locked = v
                                .active_slot_session
                                .as_ref()
                                .is_some_and(|s| s.bundle_id == pub_bundle.bundle_id);
                            if !reusing_locked {
                                if v.consumed_bundle_ids.contains(&pub_bundle.bundle_id) {
                                    let _ = send_frame(
                                        &mut stream,
                                        &P2pRpcResponse::Error(format!(
                                            "SECURITY_ABORT: duplicate bundle_id {} rejected by replica #{}",
                                            pub_bundle.bundle_id, node_id
                                        )),
                                    );
                                    return;
                                }
                                let Some(peek) = v.nonce_vault.get(&pub_bundle.bundle_id) else {
                                    let _ = send_frame(
                                        &mut stream,
                                        &P2pRpcResponse::Error(format!(
                                            "{}{} on replica #{}",
                                            MISSING_BUNDLE_ERR_PREFIX, pub_bundle.bundle_id, node_id
                                        )),
                                    );
                                    return;
                                };
                                if peek.y_shares.len() != pub_bundle.bundle_width {
                                    let _ = send_frame(
                                        &mut stream,
                                        &P2pRpcResponse::Error(
                                            "bundle_width does not match provisioned nonce share".into(),
                                        ),
                                    );
                                    return;
                                }
                                if let Some(ref wal) = v.tombstone_wal_path {
                                    if let Err(e) = append_wal_tombstone(
                                        wal,
                                        &format!("B:{}:S:{}", pub_bundle.bundle_id, slot_idx),
                                    ) {
                                        let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                        return;
                                    }
                                }
                                let sh = v.nonce_vault.remove(&pub_bundle.bundle_id).unwrap();
                                v.consumed_bundle_ids.insert(pub_bundle.bundle_id);
                                v.active_slot_session = Some(ActiveSlotSession {
                                    bundle_id: pub_bundle.bundle_id,
                                    signer_set: sorted_set,
                                    tbs_sha3,
                                    next_min_slot: slot_idx + 1,
                                    nonce_share: sh.clone(),
                                });
                                (
                                    v.transcript.clone(),
                                    v.replica_state.clone(),
                                    sh,
                                    v.node_auth_sk_bytes,
                                )
                            } else {
                                let sess_ok = {
                                    let sess = v.active_slot_session.as_ref().unwrap();
                                    sess.signer_set == sorted_set
                                        && sess.tbs_sha3 == tbs_sha3
                                        && slot_idx >= sess.next_min_slot
                                };
                                if !sess_ok {
                                    v.active_slot_session = None;
                                    let _ = send_frame(
                                        &mut stream,
                                        &P2pRpcResponse::Error(format!(
                                            "SECURITY_ABORT: slot replay or context mutation on bundle {}",
                                            pub_bundle.bundle_id
                                        )),
                                    );
                                    return;
                                }
                                if let Some(ref wal) = v.tombstone_wal_path {
                                    if let Err(e) = append_wal_tombstone(
                                        wal,
                                        &format!("B:{}:S:{}", pub_bundle.bundle_id, slot_idx),
                                    ) {
                                        let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                        return;
                                    }
                                }
                                let sess = v.active_slot_session.as_mut().unwrap();
                                sess.next_min_slot = slot_idx + 1;
                                let sh = sess.nonce_share.clone();
                                if sess.next_min_slot >= pub_bundle.bundle_width {
                                    v.active_slot_session = None;
                                }
                                (
                                    v.transcript.clone(),
                                    v.replica_state.clone(),
                                    sh,
                                    v.node_auth_sk_bytes,
                                )
                            }
                        };

                        let reconstructed_pub = PreSignatureBundlePublic {
                            bundle_id: pub_bundle.bundle_id,
                            bundle_width: pub_bundle.bundle_width,
                            slots_w1_encoded,
                            slots_w1_polys: Vec::new(),
                            nonce_poseidon_commitments: Vec::new(),
                        };
                        match replica_create_single_slot_share(
                            &transcript_cl,
                            &rep_cl,
                            &reconstructed_pub,
                            &nonce_sh,
                            &signer_set,
                            slot_idx,
                            &tbs_der,
                            b"",
                        ) {
                            Ok(single) => {
                                let one_bundle = ThresholdSigShareBundle {
                                    node_id,
                                    bundle_id: pub_bundle.bundle_id,
                                    masked_z_shares: vec![single.masked_z],
                                };
                                let signed_res = WireSigShareBundle::from_signed(
                                    &one_bundle,
                                    &signer_set,
                                    &tbs_der,
                                    &[reconstructed_pub.slots_w1_encoded[slot_idx]],
                                    &[],
                                    &[],
                                    &replica_sk_bytes,
                                );
                                replica_sk_bytes.zeroize();
                                match signed_res {
                                    Ok(wire) => P2pRpcResponse::ThresholdSigShare(wire),
                                    Err(e) => P2pRpcResponse::Error(e),
                                }
                            }
                            Err(e) => {
                                replica_sk_bytes.zeroize();
                                P2pRpcResponse::Error(format!("{:?}", e))
                            }
                        }
                    }
                    P2pRpcRequest::OpenDisputedSlotMask {
                        bundle_id,
                        slot_idx,
                        signer_set,
                    } => {
                        let v = vault_ref.lock().unwrap();
                        if !v.consumed_bundle_ids.contains(&bundle_id) {
                            P2pRpcResponse::Error(
                                "can only open ephemeral mask for an already-consumed bundle_id"
                                    .into(),
                            )
                        } else if let Err(e) =
                            validate_signer_set(&signer_set, v.transcript.threshold)
                        {
                            P2pRpcResponse::Error(e)
                        } else {
                            let mask_z = v.replica_state.open_disputed_slot_mask(
                                &signer_set,
                                bundle_id,
                                slot_idx as u32,
                            );
                            let opening = SlotMaskOpening {
                                node_id,
                                bundle_id,
                                slot_idx,
                                mask_z,
                            };
                            match WireSlotMaskOpening::from_signed(
                                &opening,
                                &signer_set,
                                &v.node_auth_sk_bytes,
                            ) {
                                Ok(wire) => P2pRpcResponse::DisputedSlotMask(wire),
                                Err(e) => P2pRpcResponse::Error(e),
                            }
                        }
                    }
                    P2pRpcRequest::OpenPairwiseSlotMasks {
                        bundle_id,
                        slot_idx,
                        signer_set,
                    } => {
                        let v = vault_ref.lock().unwrap();
                        if !v.consumed_bundle_ids.contains(&bundle_id) {
                            P2pRpcResponse::Error(
                                "can only open pairwise masks for an already-consumed bundle_id"
                                    .into(),
                            )
                        } else if let Err(e) =
                            validate_signer_set(&signer_set, v.transcript.threshold)
                        {
                            P2pRpcResponse::Error(e)
                        } else {
                            let mut pairwise_z = BTreeMap::new();
                            let mut missing_peer = None;
                            for &peer_id in &signer_set {
                                if peer_id == node_id {
                                    continue;
                                }
                                if let Some(m) = v
                                    .replica_state
                                    .prf_book
                                    .derive_single_pair_slot_mask::<L>(
                                        node_id,
                                        peer_id,
                                        &signer_set,
                                        b"online-z-resp",
                                        bundle_id,
                                        slot_idx as u32,
                                    )
                                {
                                    pairwise_z.insert(peer_id, m);
                                } else {
                                    missing_peer = Some(peer_id);
                                    break;
                                }
                            }
                            if let Some(peer) = missing_peer {
                                P2pRpcResponse::Error(format!(
                                    "missing pairwise PRF seed for peer #{}",
                                    peer
                                ))
                            } else {
                                match WirePairwiseMaskOpening::from_signed(
                                    node_id,
                                    bundle_id,
                                    slot_idx as u32,
                                    &signer_set,
                                    &pairwise_z,
                                    &v.node_auth_sk_bytes,
                                ) {
                                    Ok(wire) => P2pRpcResponse::PairwiseSlotMasks(wire),
                                    Err(e) => P2pRpcResponse::Error(e),
                                }
                            }
                        }
                    }
                    P2pRpcRequest::VetKdSampleGBegin {
                        session_id,
                        slot_id,
                        enforced_scope,
                        enforced_identity,
                        signer_set,
                    } => {
                        let mut v = vault_ref.lock().unwrap();
                        if v.consumed_vetkd_sessions.contains(&session_id)
                            || v.active_sample_g_sessions.contains_key(&session_id)
                        {
                            P2pRpcResponse::Error(format!(
                                "SECURITY_ABORT: duplicate vetKD session_id {} rejected",
                                session_id
                            ))
                        } else if v.active_sample_g_sessions.len() >= 8 {
                            // `V10`: Reject busy BEFORE writing WAL tombstones or evicting live sessions!
                            P2pRpcResponse::Error("WORKER_VETKD_BUSY: active SampleG cap reached".into())
                        } else if v.consumed_vetkd_sessions.len() >= MAX_VETKD_DERIVATIONS_PER_KEY {
                            P2pRpcResponse::Error(format!(
                                "VETKD_QUERY_CAP_REACHED: {} derivations served under this vetKD key share; rotate the master key",
                                MAX_VETKD_DERIVATIONS_PER_KEY
                            ))
                        } else if let Some(vet_sh) = v.vetkd_share.clone() {
                            if v.consumed_vetkd_slots.contains(&(vet_sh.epoch, slot_id)) {
                                P2pRpcResponse::Error(format!(
                                    "SECURITY_ABORT: duplicate vetKD physical perturbation slot ({}, {}) rejected",
                                    vet_sh.epoch, slot_id
                                ))
                            } else if !vet_sh.has_available_slot(slot_id) {
                                P2pRpcResponse::Error(format!(
                                    "VETKD_PERTURBATION_POOL_EXHAUSTED: slot_id={} unavailable",
                                    slot_id
                                ))
                            } else {
                                if let Some(ref wal) = v.tombstone_wal_path {
                                    if let Err(e) = append_wal_tombstone(
                                        wal,
                                        &format!("VS:{}:{}", vet_sh.epoch, slot_id),
                                    )
                                    .and_then(|_| {
                                        append_wal_tombstone(wal, &format!("V:{}", session_id))
                                    }) {
                                        let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                        return;
                                    }
                                }
                                v.consumed_vetkd_slots.insert((vet_sh.epoch, slot_id));
                                v.consumed_vetkd_sessions.insert(session_id);
                                let peer_pks = if signer_set
                                    .iter()
                                    .all(|id| v.pinned_peer_auth_pks.contains_key(id))
                                {
                                    Some(v.pinned_peer_auth_pks.clone())
                                } else {
                                    None
                                };
                                match InteractiveObliviousSampleG::start(
                                    &vet_sh,
                                    &signer_set,
                                    session_id,
                                    slot_id,
                                    &enforced_scope,
                                    &enforced_identity,
                                    Some(v.node_auth_sk_bytes),
                                    peer_pks,
                                ) {
                                    Ok((st, round0_msg)) => {
                                        v.active_sample_g_sessions.insert(session_id, (slot_id, st));
                                        P2pRpcResponse::VetKdSampleGRound {
                                            mpk_digest: vet_sh.mpk.mpk_digest,
                                            epoch: vet_sh.epoch,
                                            msg: round0_msg,
                                        }
                                    }
                                    Err(e) => P2pRpcResponse::Error(e),
                                }
                            }
                        } else {
                            P2pRpcResponse::Error("PQ-vetKD share not provisioned on replica".into())
                        }
                    }
                    P2pRpcRequest::VetKdSampleGStep {
                        session_id,
                        incoming,
                    } => {
                        let mut v = vault_ref.lock().unwrap();
                        let Some(vet_sh) = v.vetkd_share.clone() else {
                            let _ = send_frame(
                                &mut stream,
                                &P2pRpcResponse::Error(
                                    "PQ-vetKD share not provisioned on replica".into(),
                                ),
                            );
                            return;
                        };
                        let Some((bound_slot_id, st)) =
                            v.active_sample_g_sessions.get_mut(&session_id)
                        else {
                            let _ = send_frame(
                                &mut stream,
                                &P2pRpcResponse::Error("UNKNOWN_SAMPLEG_SESSION".into()),
                            );
                            return;
                        };
                        let bound_slot_id = *bound_slot_id;
                        match st.step(incoming) {
                            Ok(ObliviousSampleGStepOut::NextRound(msg)) => {
                                P2pRpcResponse::VetKdSampleGRound {
                                    mpk_digest: vet_sh.mpk.mpk_digest,
                                    epoch: vet_sh.epoch,
                                    msg,
                                }
                            }
                            Ok(ObliviousSampleGStepOut::Done {
                                delta_z_packed,
                                delta_z_digest,
                                final_transcript_digest,
                            }) => {
                                v.active_sample_g_sessions.remove(&session_id);
                                if v.completed_sample_g_sessions.len() >= 64 {
                                    if let Some(&oldest) =
                                        v.completed_sample_g_sessions.keys().next()
                                    {
                                        v.completed_sample_g_sessions.remove(&oldest);
                                    }
                                }
                                v.completed_sample_g_sessions
                                    .insert(session_id, (bound_slot_id, delta_z_digest));
                                P2pRpcResponse::VetKdSampleGDone {
                                    delta_z_packed: ByteBuf::from(delta_z_packed),
                                    delta_z_digest: ByteArray::new(delta_z_digest),
                                    final_transcript_digest: ByteArray::new(final_transcript_digest),
                                }
                            }
                            Err(e) => {
                                v.active_sample_g_sessions.remove(&session_id);
                                P2pRpcResponse::Error(e)
                            }
                        }
                    }
                    P2pRpcRequest::DeriveEncryptedVetKdShare {
                        session_id,
                        enforced_scope,
                        enforced_identity,
                        signer_set,
                        ciphertext,
                        tpk,
                        slot_id,
                        delta_z_packed,
                        prove_dispute_stark,
                    } => {
                        let mut v = vault_ref.lock().unwrap();
                        let expected_delta_digest =
                            crate::pq_vetkd::compute_vetkd_delta_z_digest(&delta_z_packed);
                        if !v.consumed_vetkd_sessions.contains(&session_id)
                            || v.completed_sample_g_sessions.get(&session_id).copied()
                                != Some((slot_id, expected_delta_digest))
                        {
                            P2pRpcResponse::Error(
                                "VETKD_SAMPLEG_NOT_COMPLETED_FOR_SESSION".into(),
                            )
                        } else if let Some(vet_sh) = v.vetkd_share.clone() {
                            if !v.consumed_vetkd_slots.contains(&(vet_sh.epoch, slot_id)) {
                                P2pRpcResponse::Error(
                                    "VETKD_SAMPLEG_SLOT_MISMATCH_FOR_SESSION".into(),
                                )
                            } else {
                                if !prove_dispute_stark {
                                    v.vetkd_derivations += 1;
                                }
                                let derive_res = if prove_dispute_stark {
                                    replica_prove_standalone_vetkd_share_with_delta(
                                        &vet_sh,
                                        &signer_set,
                                        session_id,
                                        slot_id,
                                        &enforced_scope,
                                        &enforced_identity,
                                        ciphertext.as_ref(),
                                        &tpk,
                                        &delta_z_packed,
                                        &mut v.rng,
                                    )
                                } else {
                                    replica_derive_encrypted_vetkd_share_with_delta(
                                        &vet_sh,
                                        &signer_set,
                                        session_id,
                                        slot_id,
                                        &enforced_scope,
                                        &enforced_identity,
                                        ciphertext.as_ref(),
                                        &tpk,
                                        &delta_z_packed,
                                    )
                                    .and_then(|mut s| {
                                        s.anchor_opening =
                                            Some(vet_sh.public_anchor.open_slot(slot_id)?);
                                        Ok(s)
                                    })
                                };
                                match derive_res {
                                    Ok(mut enc_sh) => {
                                        let sk = ml_dsa_65::PrivateKey::try_from_bytes(
                                            v.node_auth_sk_bytes,
                                        )
                                        .unwrap();
                                        let s_bytes = enc_sh
                                            .signing_bytes(&enforced_scope, &enforced_identity);
                                        let sig = sk
                                            .try_sign(&s_bytes, VETKD_SHARE_SIG_CTX)
                                            .expect("sign vetKD share");
                                        enc_sh.replica_sig = ByteBuf::from(sig.to_vec());
                                        P2pRpcResponse::VetKdEncryptedShare(enc_sh)
                                    }
                                    Err(e) => P2pRpcResponse::Error(e),
                                }
                            }
                        } else {
                            P2pRpcResponse::Error("PQ-vetKD share not provisioned on replica".into())
                        }
                    }
                    P2pRpcRequest::GetPeerMpcEndpoint => {
                        let ep = vault_ref.lock().unwrap().my_peer_endpoint.clone();
                        P2pRpcResponse::PeerMpcEndpointInfo(ep)
                    }
                    P2pRpcRequest::SetTestSharePoisonDelta { slot0_delta } => {
                        #[cfg(test)]
                        {
                            vault_ref.lock().unwrap().test_poison_slot0_delta = slot0_delta;
                            P2pRpcResponse::Ack
                        }
                        #[cfg(not(test))]
                        {
                            let _ = slot0_delta;
                            P2pRpcResponse::Error(
                                "SECURITY_ABORT: test fault injection disabled in non-test builds"
                                    .into(),
                            )
                        }
                    }
                    P2pRpcRequest::PinPeerAuthPks { peer_auth_pks } => {
                        let mut v = vault_ref.lock().unwrap();
                        let mut conflict = None;
                        for (&pid, pk) in &peer_auth_pks {
                            if let Some(existing) = v.pinned_peer_auth_pks.get(&pid) {
                                if existing != &**pk {
                                    conflict = Some(pid);
                                    break;
                                }
                            }
                        }
                        if let Some(pid) = conflict {
                            P2pRpcResponse::Error(format!(
                                "SECURITY_ABORT: conflicting peer auth_pk pin override for replica #{pid}"
                            ))
                        } else {
                            for (pid, pk) in peer_auth_pks {
                                v.pinned_peer_auth_pks.insert(pid, pk.into_array());
                            }
                            P2pRpcResponse::Ack
                        }
                    }
                    P2pRpcRequest::ParticipateDealerlessPresig {
                        bundle_id,
                        participants,
                        peer_endpoints,
                    } => {
                        let (tr_cl, mut auth_sk_cl, mut kem_dk_cl, pinned_cl, mb_cl) = {
                            let v = vault_ref.lock().unwrap();
                            if v.consumed_bundle_ids.contains(&bundle_id) {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(
                                        "SECURITY_ABORT: cannot re-provision consumed bundle_id"
                                            .into(),
                                    ),
                                );
                                return;
                            }
                            if v.nonce_vault.contains_key(&bundle_id) {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(
                                        "SECURITY_ABORT: cannot overwrite existing provisioned bundle_id"
                                            .into(),
                                    ),
                                );
                                return;
                            }
                            if !participants.contains(&node_id) {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(format!(
                                        "replica #{node_id} not in presig participants"
                                    )),
                                );
                                return;
                            }
                            (
                                v.transcript.clone(),
                                v.node_auth_sk_bytes,
                                v.node_kem_dk_bytes,
                                v.pinned_peer_auth_pks.clone(),
                                Arc::clone(&v.peer_mailbox),
                            )
                        };

                        let ceremony_res = run_replica_peer_presig_ceremony(
                            bundle_id,
                            &tr_cl,
                            node_id,
                            &auth_sk_cl,
                            &kem_dk_cl,
                            &participants,
                            &peer_endpoints,
                            &pinned_cl,
                            &mb_cl,
                        );
                        auth_sk_cl.zeroize();
                        kem_dk_cl.zeroize();

                        match ceremony_res {
                            Ok((pub_b, local_sh)) => {
                                let mut v = vault_ref.lock().unwrap();
                                if v.consumed_bundle_ids.contains(&bundle_id)
                                    || v.nonce_vault.contains_key(&bundle_id)
                                {
                                    P2pRpcResponse::Error(
                                        "SECURITY_ABORT: concurrent bundle_id collision".into(),
                                    )
                                } else {
                                    while v.nonce_vault.len() >= MAX_REPLICA_NONCE_VAULT {
                                        if let Some((evicted_id, _)) = v.nonce_vault.pop_first() {
                                            v.consumed_bundle_ids.insert(evicted_id);
                                        }
                                    }
                                    v.nonce_vault.insert(bundle_id, local_sh);
                                    P2pRpcResponse::PresigBundlePublicReady(WirePublicBundle::from(
                                        &pub_b,
                                    ))
                                }
                            }
                            Err(e) => P2pRpcResponse::Error(e),
                        }
                    }
                    P2pRpcRequest::PrepareOnlineSignSession {
                        bundle_id,
                        bundle_width,
                    } => {
                        let v = vault_ref.lock().unwrap();
                        if v.consumed_bundle_ids.contains(&bundle_id) {
                            P2pRpcResponse::Error(format!(
                                "SECURITY_ABORT: duplicate bundle_id {} rejected by replica #{}",
                                bundle_id, node_id
                            ))
                        } else if let Some(sh) = v.nonce_vault.get(&bundle_id) {
                            if sh.y_shares.len() != bundle_width {
                                P2pRpcResponse::Error(
                                    "bundle_width does not match provisioned nonce share".into(),
                                )
                            } else {
                                P2pRpcResponse::OnlineSignPrepared(v.my_peer_endpoint.clone())
                            }
                        } else {
                            P2pRpcResponse::Error(format!(
                                "{}{} on replica #{}",
                                MISSING_BUNDLE_ERR_PREFIX, bundle_id, node_id
                            ))
                        }
                    }
                    P2pRpcRequest::ParticipatePrivateOnlineSign {
                        pub_bundle,
                        signer_set,
                        tbs_der,
                        peer_endpoints,
                        ctx,
                    } => {
                        let native_pub = match pub_bundle.try_into_native() {
                            Ok(p) => p,
                            Err(e) => {
                                let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                return;
                            }
                        };
                        let (
                            tr_cl,
                            rep_cl,
                            nonce_sh,
                            mut auth_sk_cl,
                            mut kem_dk_cl,
                            pinned_cl,
                            mb_cl,
                            wal_path_opt,
                            poison_delta,
                        ) = {
                            let mut v = vault_ref.lock().unwrap();
                            if let Err(e) = validate_signer_set(&signer_set, v.transcript.threshold)
                            {
                                let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                return;
                            }
                            if !signer_set.contains(&node_id) {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(format!(
                                        "replica #{node_id} not in signer_set"
                                    )),
                                );
                                return;
                            }
                            if v.consumed_bundle_ids.contains(&native_pub.bundle_id) {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(format!(
                                        "SECURITY_ABORT: duplicate bundle_id {} rejected by replica #{}",
                                        native_pub.bundle_id, node_id
                                    )),
                                );
                                return;
                            }
                            let Some(peek) = v.nonce_vault.get(&native_pub.bundle_id) else {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(format!(
                                        "{}{} on replica #{}",
                                        MISSING_BUNDLE_ERR_PREFIX, native_pub.bundle_id, node_id
                                    )),
                                );
                                return;
                            };
                            if peek.y_shares.len() != native_pub.bundle_width {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(
                                        "bundle_width does not match provisioned nonce share".into(),
                                    ),
                                );
                                return;
                            }
                            // Durable `fsync`ed WAL reservation BEFORE any network packet (`T08`, `T10`)!
                            if let Some(ref wal) = v.tombstone_wal_path {
                                if let Err(e) = append_wal_tombstone(
                                    wal,
                                    &format!("B:{}", native_pub.bundle_id),
                                ) {
                                    let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                    return;
                                }
                            }
                            let sh = v.nonce_vault.remove(&native_pub.bundle_id).unwrap();
                            v.consumed_bundle_ids.insert(native_pub.bundle_id);
                            v.wal_appends_since_compact += 1;
                            if v.wal_appends_since_compact >= WAL_COMPACT_MIN_LINES {
                                if let Some(ref wal) = v.tombstone_wal_path {
                                    let _ = compact_wal_tombstones_atomic(
                                        wal,
                                        &v.consumed_bundle_ids,
                                        &v.consumed_vetkd_sessions,
                                        &v.consumed_vetkd_slots,
                                    );
                                }
                                v.wal_appends_since_compact = 0;
                            }
                            (
                                v.transcript.clone(),
                                v.replica_state.clone(),
                                sh,
                                v.node_auth_sk_bytes,
                                v.node_kem_dk_bytes,
                                v.pinned_peer_auth_pks.clone(),
                                Arc::clone(&v.peer_mailbox),
                                v.tombstone_wal_path.clone(),
                                v.test_poison_slot0_delta,
                            )
                        };

                        let bid = native_pub.bundle_id;
                        let sign_res = run_replica_peer_online_sign(
                            &tr_cl,
                            &rep_cl,
                            &native_pub,
                            &nonce_sh,
                            &auth_sk_cl,
                            &kem_dk_cl,
                            &signer_set,
                            &tbs_der,
                            &ctx,
                            poison_delta,
                            &peer_endpoints,
                            &pinned_cl,
                            &mb_cl,
                            |rej_slot| {
                                if let Some(ref wal) = wal_path_opt {
                                    append_wal_tombstone(
                                        wal,
                                        &format!("B:{bid}:S:{rej_slot}:REJ"),
                                    )?;
                                }
                                Ok(())
                            },
                            |win_slot| {
                                if let Some(ref wal) = wal_path_opt {
                                    append_wal_tombstone(wal, &format!("W:{bid}:S:{win_slot}"))?;
                                }
                                Ok(())
                            },
                        );
                        kem_dk_cl.zeroize();

                        match sign_res {
                            Ok(ReplicaOnlineSignOutcome::Winner {
                                winning_slot,
                                rejected_slots_zeroized,
                                masked_z,
                                permits,
                            }) => {
                                let one_bundle = ThresholdSigShareBundle {
                                    node_id,
                                    bundle_id: bid,
                                    masked_z_shares: vec![masked_z],
                                };
                                let signed_res = WireSigShareBundle::from_signed(
                                    &one_bundle,
                                    &signer_set,
                                    &tbs_der,
                                    &[native_pub.slots_w1_encoded[winning_slot]],
                                    &[],
                                    &[],
                                    &auth_sk_cl,
                                );
                                auth_sk_cl.zeroize();
                                match signed_res {
                                    Ok(share) => P2pRpcResponse::PrivateSignWinner {
                                        winning_slot,
                                        rejected_slots_zeroized,
                                        share,
                                        permits,
                                    },
                                    Err(e) => P2pRpcResponse::Error(e),
                                }
                            }
                            Ok(ReplicaOnlineSignOutcome::AllRejected { evaluated_slots }) => {
                                auth_sk_cl.zeroize();
                                P2pRpcResponse::PrivateSignAllRejected { evaluated_slots }
                            }
                            Ok(ReplicaOnlineSignOutcome::Dispute {
                                disputed_slot,
                                packet,
                            }) => {
                                auth_sk_cl.zeroize();
                                P2pRpcResponse::PrivateSignDispute {
                                    disputed_slot,
                                    packet,
                                }
                            }
                            Err(e) => {
                                auth_sk_cl.zeroize();
                                P2pRpcResponse::Error(e)
                            }
                        }
                    }
                    P2pRpcRequest::GetHealth => {
                        let v = vault_ref.lock().unwrap();
                        P2pRpcResponse::Health(NodeHealthInfo {
                            node_id,
                            listen_addr: addr_str,
                            generation: v.transcript.generation,
                            available_bundles: v.nonce_vault.len(),
                            consumed_bundles: v.consumed_bundle_ids.len(),
                            persistent_tombstone_wal: v.tombstone_wal_path.is_some(),
                            rpc_auth_enforced: true,
                            vetkd_enabled: v.vetkd_share.is_some(),
                            vetkd_derivations: v.vetkd_derivations,
                            available_vetkd_slots: v
                                .vetkd_share
                                .as_ref()
                                .map_or(0, |s| s.available_perturbation_slots()),
                        })
                    }
                };
                let _ = send_frame(&mut stream, &resp);
            });
        }
    });

    Ok((listen_addr, auth_pk_bytes))
}

struct ConnGuard(Arc<AtomicUsize>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
