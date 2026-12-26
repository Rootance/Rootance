use super::*;
use crate::pki_chain::GenesisAuthorities;

/// Backwards-compatible quick launcher for LOCAL devnet & tests ([`GatewayConfig::devnet_local`]).
pub fn start_networked_qtn_acme_cluster(
    bind_addr: &str,
    default_http01_port: u16,
) -> (SocketAddr, Arc<Mutex<AcmeGatewayState>>) {
    let cfg = GatewayConfig {
        bind_addr: bind_addr.to_string(),
        default_http01_port,
        ..GatewayConfig::devnet_local()
    };
    let (addr, st, _handle) =
        start_gateway_with_config(cfg).expect("start networked qtn acme cluster");
    (addr, st)
}

/// Ensures a cross-process read-only genesis template directory exists under `temp_dir()` so
/// isolated `cargo nextest` test processes reuse the same verified `11-of-16` Root + `9-of-13`
/// ICA/vetKD `0o600` vaults and genesis certificates without repeating DKG and Root MPC ceremonies.
fn ensure_cached_test_genesis_template_dir() -> Result<PathBuf, String> {
    struct LockGuard(PathBuf);
    impl Drop for LockGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    let tag = format!("qtn-test-genesis-s{}-slots16-v1", STORAGE_SCHEMA_VERSION);
    let cache_dir = std::env::temp_dir().join(&tag);
    let ready_marker = cache_dir.join("ready");
    if ready_marker.exists() {
        return Ok(cache_dir);
    }

    let lock_path = std::env::temp_dir().join(format!("{tag}.lock"));
    let deadline = Instant::now() + Duration::from_secs(300);
    loop {
        if ready_marker.exists() {
            return Ok(cache_dir);
        }
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(mut f) => {
                let _ = writeln!(f, "{}", std::process::id());
                let _guard = LockGuard(lock_path.clone());
                if ready_marker.exists() {
                    return Ok(cache_dir);
                }
                let staging = std::env::temp_dir().join(format!(
                    "{tag}.staging-{}",
                    std::process::id()
                ));
                let _ = std::fs::remove_dir_all(&staging);
                std::fs::create_dir_all(&staging)
                    .map_err(|e| format!("create genesis template staging dir: {e}"))?;
                let cfg = GatewayConfig {
                    bind_addr: "127.0.0.1:0".into(),
                    default_http01_port: 19999,
                    data_dir: Some(staging.clone()),
                    initial_presig_bundles: 0,
                    vetkd_pool_slots: 16,
                    eager_initial_crls: false,
                    ..GatewayConfig::devnet_local()
                };
                let (_, _, shutdown) = start_gateway_with_config(cfg)?;
                shutdown.stop();

                // Strip mutable runtime state so only immutable genesis keystore, committee
                // transcripts, and per-replica `0o600` vaults remain in the shared template.
                let _ = std::fs::remove_file(state_snapshot_path(&staging));
                let _ = std::fs::remove_file(staging.join("gateway.wal"));
                let _ = std::fs::remove_dir_all(staging.join("wal"));
                let _ = std::fs::remove_dir_all(staging.join("mtc_tiles"));
                let _ = std::fs::remove_dir_all(staging.join("mirrors"));
                std::fs::write(staging.join("ready"), b"ok\n")
                    .map_err(|e| format!("write template ready marker: {e}"))?;

                if let Err(rename_err) = std::fs::rename(&staging, &cache_dir) {
                    let _ = std::fs::remove_dir_all(&staging);
                    if !ready_marker.exists() {
                        return Err(format!("publish genesis template dir: {rename_err}"));
                    }
                }
                return Ok(cache_dir);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if let Ok(meta) = std::fs::metadata(&lock_path) {
                    if let Ok(modified) = meta.modified() {
                        if modified.elapsed().unwrap_or_default() > Duration::from_secs(240) {
                            let _ = std::fs::remove_file(&lock_path);
                            continue;
                        }
                    }
                }
                if Instant::now() >= deadline {
                    return Err("timed out waiting for cached test genesis template".into());
                }
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(format!("acquire genesis template lock: {e}")),
        }
    }
}

/// Fast test launcher backed by a cross-process read-only genesis template (`11-of-16` Root &
/// `9-of-13` ICA/vetKD live TCP daemons, ephemeral in-memory WAL/state per test process).
#[doc(hidden)]
pub fn start_cached_test_qtn_acme_cluster(
    bind_addr: &str,
    default_http01_port: u16,
    initial_presig_bundles: usize,
    eager_initial_crls: bool,
) -> (SocketAddr, Arc<Mutex<AcmeGatewayState>>) {
    let tpl_dir = ensure_cached_test_genesis_template_dir()
        .expect("prepare cached test genesis template");
    let cfg = GatewayConfig {
        bind_addr: bind_addr.to_string(),
        default_http01_port,
        genesis_template_dir: Some(tpl_dir),
        initial_presig_bundles,
        eager_initial_crls,
        ..GatewayConfig::devnet_local()
    };
    let (addr, st, _handle) =
        start_gateway_with_config(cfg).expect("start cached test qtn acme cluster");
    (addr, st)
}

#[cfg(test)]
#[doc(hidden)]
pub fn seed_cached_test_data_dir(target_dir: &Path) -> Result<(), String> {
    fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
        fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
        for entry in fs::read_dir(src).map_err(|e| format!("readdir {}: {e}", src.display()))? {
            let entry = entry.map_err(|e| e.to_string())?;
            let ty = entry.file_type().map_err(|e| e.to_string())?;
            let dst_path = dst.join(entry.file_name());
            if ty.is_dir() {
                copy_dir_recursive(&entry.path(), &dst_path)?;
            } else if entry.file_name() != "ready" {
                fs::copy(entry.path(), &dst_path)
                    .map_err(|e| format!("copy {} -> {}: {e}", entry.path().display(), dst_path.display()))?;
            }
        }
        Ok(())
    }
    let tpl_dir = ensure_cached_test_genesis_template_dir()?;
    copy_dir_recursive(&tpl_dir, target_dir)?;
    fs::create_dir_all(target_dir.join("wal"))
        .map_err(|e| format!("mkdir {}/wal: {e}", target_dir.display()))
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct PersistedCommitteeTranscriptCbor {
    #[cbor(key = 1)]
    key_id: String,
    #[cbor(key = 2)]
    key_slot_tag: u8,
    #[cbor(key = 3)]
    threshold: usize,
    #[cbor(key = 4)]
    num_parties: usize,
    #[cbor(key = 5)]
    dealer_count: usize,
    #[cbor(key = 6)]
    generation: u64,
    #[cbor(key = 7)]
    rho: ByteArray<32>,
    #[cbor(key = 8)]
    t_full_coeffs: Vec<u64>,
    #[cbor(key = 9)]
    pk_bytes: ByteArray<PK_BYTES>,
    #[cbor(key = 10)]
    s1_poseidon_commitments: BTreeMap<NodeId, ByteArray<32>>,
}

impl PersistedCommitteeTranscriptCbor {
    fn from_native(tr: &PqKeyTranscript) -> Self {
        let mut t_full_coeffs = Vec::with_capacity(K * 256);
        for poly in &tr.t_full {
            for &c in &poly.0 {
                t_full_coeffs.push(crate::ring::mod_q(c as i64) as u64);
            }
        }
        Self {
            key_id: tr.key_id.clone(),
            key_slot_tag: tr.key_slot_tag,
            threshold: tr.threshold,
            num_parties: tr.num_parties,
            dealer_count: tr.dealer_count,
            generation: tr.generation,
            rho: ByteArray::new(tr.rho),
            t_full_coeffs,
            pk_bytes: ByteArray::new(tr.pk_bytes),
            s1_poseidon_commitments: tr
                .s1_poseidon_commitments
                .iter()
                .map(|(&id, &com)| (id, ByteArray::new(com)))
                .collect(),
        }
    }

    fn try_into_native(self) -> Result<PqKeyTranscript, String> {
        if self.t_full_coeffs.len() != K * 256 || self.t_full_coeffs.iter().any(|&c| c >= Q as u64) {
            return Err("CORRUPT_COMMITTEE_TRANSCRIPT: invalid t_full_coeffs".into());
        }
        let t_full: [Poly; K] = core::array::from_fn(|k| {
            Poly(core::array::from_fn(|i| self.t_full_coeffs[k * 256 + i] as i32))
        });
        let rho = *self.rho;
        let (t1, t0) = power2round_vec(&t_full);
        let pk_bytes = pk_encode(&rho, &t1);
        if pk_bytes != *self.pk_bytes {
            return Err("CORRUPT_COMMITTEE_TRANSCRIPT: pk_bytes mismatch".into());
        }
        let tr = compute_tr(&pk_bytes);
        let a_hat = expand_a(&rho);
        Ok(PqKeyTranscript {
            key_id: self.key_id,
            key_slot_tag: self.key_slot_tag,
            threshold: self.threshold,
            num_parties: self.num_parties,
            dealer_count: self.dealer_count,
            generation: self.generation,
            rho,
            a_hat,
            t_full,
            t1,
            t0,
            pk_bytes,
            tr,
            s1_poseidon_commitments: self
                .s1_poseidon_commitments
                .into_iter()
                .map(|(id, com)| (id, *com))
                .collect(),
            pairwise_seed_commitments: BTreeMap::new(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct PersistedCommitteeDirectoryCbor {
    #[cbor(key = 1)]
    schema_version: u32,
    #[cbor(key = 2)]
    root_transcript: PersistedCommitteeTranscriptCbor,
    #[cbor(key = 3)]
    ica_transcript: PersistedCommitteeTranscriptCbor,
    #[cbor(key = 4)]
    vetkd_mpk: VetKdIbeMasterPublicKeyV3,
    #[cbor(key = 5)]
    vetkd_epoch: u64,
    #[cbor(key = 6)]
    vetkd_anchor_comms: BTreeMap<NodeId, ByteArray<32>>,
}

/// Per-replica isolated `0o600` vault file (`<data_dir>/replicas/{root,ica}-replica-{id}.cbor`,
/// `T01`). Holds strictly ONE replica's own key share + transport identity (`Zeroize` on drop).
#[derive(Clone, PartialEq, Eq, Cbor)]
struct PersistedLocalReplicaVaultCbor {
    #[cbor(key = 1)]
    schema_version: u32,
    #[cbor(key = 2)]
    node_id: NodeId,
    #[cbor(key = 3)]
    key_slot_tag: u8,
    #[cbor(key = 4)]
    generation: u64,
    #[cbor(key = 5)]
    auth_pk_bytes: ByteArray<PK_BYTES>,
    #[cbor(key = 6)]
    auth_sk_bytes: ByteBuf,
    #[cbor(key = 7)]
    kem_ek_bytes: ByteBuf,
    #[cbor(key = 8)]
    kem_dk_bytes: ByteBuf,
    #[cbor(key = 9)]
    s1_share_coeffs: Vec<u64>,
    #[cbor(key = 10)]
    s1_salt: ByteArray<32>,
    #[cbor(key = 11)]
    mldsa_pairwise_seeds: BTreeMap<NodeId, ByteArray<32>>,
    #[cbor(key = 12)]
    vetkd_mp12_payload: Option<ByteBuf>,
    #[cbor(key = 13)]
    vetkd_pairwise_seeds: BTreeMap<NodeId, ByteArray<32>>,
}

impl Drop for PersistedLocalReplicaVaultCbor {
    fn drop(&mut self) {
        self.auth_sk_bytes.as_mut().zeroize();
        self.kem_dk_bytes.as_mut().zeroize();
        self.s1_share_coeffs.zeroize();
        (*self.s1_salt).zeroize();
        for s in self.mldsa_pairwise_seeds.values_mut() {
            (**s).zeroize();
        }
        if let Some(ref mut raw) = self.vetkd_mp12_payload {
            raw.as_mut().zeroize();
        }
        for s in self.vetkd_pairwise_seeds.values_mut() {
            (**s).zeroize();
        }
    }
}

impl PersistedLocalReplicaVaultCbor {
    fn from_native(
        key_slot_tag: u8,
        generation: u64,
        rep: &ReplicaState,
        identity: &ReplicaTransportIdentity,
        vetkd: Option<&crate::pq_vetkd::ReplicaVetKdShare>,
    ) -> Self {
        let (vetkd_mp12_payload, vetkd_pairwise_seeds) = match vetkd {
            Some(vs) => {
                let mut raw = vetkd_share_to_vault_bytes(vs);
                let payload = ByteBuf::from(std::mem::take(&mut *raw));
                let seeds = vs
                    .prf_book
                    .peer_seeds
                    .iter()
                    .map(|(&peer, &s)| (peer, ByteArray::new(s)))
                    .collect();
                (Some(payload), seeds)
            }
            None => (None, BTreeMap::new()),
        };
        Self {
            schema_version: STORAGE_SCHEMA_VERSION,
            node_id: rep.node_id,
            key_slot_tag,
            generation,
            auth_pk_bytes: ByteArray::new(identity.auth_pk_bytes),
            auth_sk_bytes: ByteBuf::from(identity.auth_sk_bytes.to_vec()),
            kem_ek_bytes: ByteBuf::from(identity.kem_ek_bytes.to_vec()),
            kem_dk_bytes: ByteBuf::from(identity.kem_dk_bytes.to_vec()),
            s1_share_coeffs: mldsa_share_to_u64(&rep.s1_share),
            s1_salt: ByteArray::new(rep.s1_salt),
            mldsa_pairwise_seeds: rep
                .prf_book
                .peer_seeds
                .iter()
                .map(|(&peer, &s)| (peer, ByteArray::new(s)))
                .collect(),
            vetkd_mp12_payload,
            vetkd_pairwise_seeds,
        }
    }

    fn into_verified_native(
        self,
        expected_node_id: NodeId,
        expected_slot: ThresholdKeySlot,
        transcript: &PqKeyTranscript,
        vetkd_opt: Option<(&VetKdIbeMasterPublicKeyV3, u64, &[u8; 32])>,
    ) -> Result<
        (
            ReplicaState,
            ReplicaTransportIdentity,
            Option<crate::pq_vetkd::ReplicaVetKdShare>,
        ),
        String,
    > {
        if self.schema_version != STORAGE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported replica vault schema_version {} (expected {})",
                self.schema_version, STORAGE_SCHEMA_VERSION
            ));
        }
        if self.node_id != expected_node_id
            || self.key_slot_tag != expected_slot.tag_byte()
            || self.generation != transcript.generation
        {
            return Err(format!(
                "REPLICA_VAULT_HEADER_MISMATCH for node #{}",
                expected_node_id
            ));
        }
        let auth_sk_bytes: [u8; ml_dsa_65::SK_LEN] = self
            .auth_sk_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "REPLICA_VAULT_CORRUPT: invalid auth_sk length".to_string())?;
        let kem_ek_bytes: [u8; rta_zk::ML_KEM_768_EK_BYTES] = self
            .kem_ek_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "REPLICA_VAULT_CORRUPT: invalid kem_ek length".to_string())?;
        let kem_dk_bytes: [u8; rta_zk::ML_KEM_768_DK_BYTES] = self
            .kem_dk_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "REPLICA_VAULT_CORRUPT: invalid kem_dk length".to_string())?;
        let s1_share = mldsa_share_from_u64(&self.s1_share_coeffs)?;
        let s1_salt = *self.s1_salt;
        let actual_com = compute_mldsa_share_commitment(
            expected_slot,
            self.generation,
            expected_node_id,
            &s1_share,
            &s1_salt,
        )?;
        let expected_com = transcript
            .s1_poseidon_commitments
            .get(&expected_node_id)
            .ok_or_else(|| format!("missing commitment for replica #{expected_node_id}"))?;
        if !ct_eq_bytes(&actual_com, expected_com) {
            return Err(format!(
                "REPLICA_VAULT_COMMITMENT_MISMATCH for replica #{}",
                expected_node_id
            ));
        }
        let rep = ReplicaState {
            node_id: expected_node_id,
            s1_share,
            s1_salt,
            prf_book: PairwisePrfBook {
                peer_seeds: self
                    .mldsa_pairwise_seeds
                    .iter()
                    .map(|(&peer, s)| (peer, **s))
                    .collect(),
            },
        };
        let identity = ReplicaTransportIdentity {
            auth_pk_bytes: *self.auth_pk_bytes,
            auth_sk_bytes,
            kem_ek_bytes,
            kem_dk_bytes,
        };
        let vetkd_share = match vetkd_opt {
            Some((mpk, vet_epoch, expected_anchor)) => {
                let raw = self
                    .vetkd_mp12_payload
                    .as_ref()
                    .ok_or_else(|| "REPLICA_VAULT_MISSING_VETKD_PAYLOAD".to_string())?;
                let prf = PairwisePrfBook {
                    peer_seeds: self
                        .vetkd_pairwise_seeds
                        .iter()
                        .map(|(&peer, s)| (peer, **s))
                        .collect(),
                };
                let vs = vetkd_share_from_vault_bytes(
                    expected_node_id,
                    vet_epoch,
                    mpk,
                    raw.as_slice(),
                    prf,
                )?;
                let anchor_com = vs
                    .public_anchor
                    .anchor_commitment(vet_epoch, expected_node_id)?;
                if !ct_eq_bytes(&anchor_com, expected_anchor) {
                    return Err(format!(
                        "REPLICA_VAULT_VETKD_ANCHOR_MISMATCH for replica #{}",
                        expected_node_id
                    ));
                }
                Some(vs)
            }
            None => None,
        };
        Ok((rep, identity, vetkd_share))
    }
}

struct GenesisRegistry {
    ledger: CertRegistryLedger,
    blocks: Vec<PkiBlockHeader>,
    certs: GenesisCertificates,
    authorities: GenesisAuthorities,
}

#[allow(clippy::too_many_arguments)]
fn build_or_restore_genesis_registry(
    root_ski: &[u8; 20],
    root_transcript: &PqKeyTranscript,
    ica_transcript: &PqKeyTranscript,
    persisted: Option<GenesisCertificates>,
    root_p2p_cluster: &Arc<NetworkedP2pCluster>,
    root_bundle_queue: &mut VecDeque<PreSignatureBundlePublic>,
    root_presig_holders: &mut BTreeMap<u64, BTreeSet<NodeId>>,
    root_next_bundle_id: &mut u64,
    root_presig_generated: &mut u64,
) -> Result<GenesisRegistry, String> {
    let (certs, authorities) = match persisted {
        Some(certs) => {
            let authorities = certs.verify(&root_transcript.pk_bytes, &ica_transcript.pk_bytes)?;
            (certs, authorities)
        }
        None => {
            let (root_dn, ica_dn) = PkiBlockchain::genesis_dns();
            let mut serial_rng = hedged_rng("pki/genesis-serials", &[]);
            let rs = generate_random_serial_16(&mut serial_rng);
            let is = generate_random_serial_16(&mut serial_rng);
            let ca_not_before = x509_offset_days_utc(-1);
            let root_not_after = x509_offset_days_utc(10 * 365);
            let ica_not_after = x509_offset_days_utc(5 * 365);

            let root_tbs = build_tbs_certificate_der(&TbsCertParams {
                serial_be: rs.clone(),
                issuer: root_dn.clone(),
                subject: root_dn.clone(),
                not_before_utc: ca_not_before.clone(),
                not_after_utc: root_not_after,
                subject_pk: root_transcript.pk_bytes,
                issuer_ski: *root_ski,
                profile: CertProfile::RootCa { path_len: 1 },
                dns_sans: vec![],
                email_sans: vec![],
                uri_sans: vec![],
                crl_dp_url: None,
                ca_issuers_url: None,
            });
            let ica_tbs = build_tbs_certificate_der(&TbsCertParams {
                serial_be: is.clone(),
                issuer: root_dn.clone(),
                subject: ica_dn.clone(),
                not_before_utc: ca_not_before,
                not_after_utc: ica_not_after,
                subject_pk: ica_transcript.pk_bytes,
                issuer_ski: *root_ski,
                profile: CertProfile::IntermediateCa { path_len: 0 },
                dns_sans: vec![],
                email_sans: vec![],
                uri_sans: vec![],
                crl_dp_url: Some(DEFAULT_PUBLIC_ROOT_CRL_URL.to_string()),
                ca_issuers_url: None,
            });

            let root_quorum: Vec<NodeId> = (1..=root_transcript.threshold as u32).collect();
            let mut root_coord = PresigCoordinator {
                p2p_cluster: root_p2p_cluster,
                ica_transcript: root_transcript,
                public_bundle_queue: root_bundle_queue,
                presig_holders: root_presig_holders,
                next_bundle_id: root_next_bundle_id,
                presig_bundles_generated: root_presig_generated,
            };
            let (root_sig, _) = root_coord.threshold_sign(&root_quorum, &root_tbs)?;
            let (ica_sig, _) = root_coord.threshold_sign(&root_quorum, &ica_tbs)?;
            (
                GenesisCertificates {
                    root_cert_der: assemble_x509_certificate_der(&root_tbs, &root_sig),
                    ica_cert_der: assemble_x509_certificate_der(&ica_tbs, &ica_sig),
                },
                GenesisAuthorities {
                    root_dn,
                    ica_dn,
                    root_serial: rs,
                    ica_serial: is,
                },
            )
        }
    };

    let GenesisAuthorities {
        root_dn,
        ica_dn,
        root_serial,
        ica_serial,
    } = &authorities;
    let root_spki_hash: Hash256 =
        Sha256::digest(encode_spki_ml_dsa_65(&root_transcript.pk_bytes)).into();
    let root_rec = CtCertRecord {
        serial_bytes: ByteBuf::from(root_serial.clone()),
        subject_dn: root_dn.display_dn(),
        spki_sha256: ByteArray::new(root_spki_hash),
        logged_at_height: 1,
        updated_at_height: 1,
        expires_at_height: 1 + 10 * 365 * 43_200,
        status: CertLifecycleStatus::Active,
        expires_at_unix_secs: 0,
    };
    let ica_spki_hash: Hash256 =
        Sha256::digest(encode_spki_ml_dsa_65(&ica_transcript.pk_bytes)).into();
    let ica_rec = CtCertRecord {
        serial_bytes: ByteBuf::from(ica_serial.clone()),
        subject_dn: ica_dn.display_dn(),
        spki_sha256: ByteArray::new(ica_spki_hash),
        logged_at_height: 2,
        updated_at_height: 2,
        expires_at_height: 2 + 5 * 365 * 43_200,
        status: CertLifecycleStatus::Active,
        expires_at_unix_secs: 0,
    };

    let mut cert_registry = CertRegistryLedger::new();
    let r1 = cert_registry.upsert_record(cert_smt_key(root_ski, root_serial), root_rec, 1);
    let r2 = cert_registry.upsert_record(cert_smt_key(root_ski, ica_serial), ica_rec, 2);
    let blocks = vec![
        PkiBlockHeader {
            height: 1,
            smt_ct_state_root: ByteArray::new(r1),
            active_certs: 1,
            revoked_certs: 0,
        },
        PkiBlockHeader {
            height: 2,
            smt_ct_state_root: ByteArray::new(r2),
            active_certs: 2,
            revoked_certs: 0,
        },
    ];
    Ok(GenesisRegistry {
        ledger: cert_registry,
        blocks,
        certs,
        authorities,
    })
}

/// Serves `GET /mtc/*` to the local mirror daemons on a listener separate from public traffic.
fn spawn_mirror_source_listener(
    listener: TcpListener,
    shared: std::sync::Weak<Mutex<AcmeGatewayState>>,
    view: Arc<RwLock<MtcDualTrackTiledStore>>,
    stop: Arc<AtomicBool>,
) {
    let active = Arc::new(());
    thread::spawn(move || {
        for conn in listener.incoming() {
            if stop.load(Ordering::SeqCst) || shared.strong_count() == 0 {
                break;
            }
            let Ok(stream) = conn else { continue };
            if Arc::strong_count(&active) > MAX_MIRROR_CONCURRENT_CONNS {
                continue;
            }
            let slot = Arc::clone(&active);
            let (shared, view, stop) = (shared.clone(), Arc::clone(&view), Arc::clone(&stop));
            thread::spawn(move || {
                let _slot = slot;
                handle_http_connection(stream, shared, view, stop, HttpScope::MirrorSource);
            });
        }
    });
}

/// Launches the full `v0.5.0` Unified ACME v2 + Isolated Root (`11-of-16`) & ICA (`9-of-13`)
/// P2P Replica Clusters + Chain RPC (`T01`, `T02`).
///
/// If `config.data_dir` is set, reloads each replica from its own `0o600` vault file
/// (`<data_dir>/replicas/{root,ica}-replica-{id}.cbor`) + WAL tombstones without re-running DKG
/// from a master seed, and restores the canonical CBOR state snapshot!
pub fn start_gateway_with_config(
    config: GatewayConfig,
) -> Result<(SocketAddr, Arc<Mutex<AcmeGatewayState>>, GatewayShutdownHandle), String> {
    if !config.dev_simulation_acknowledged {
        return Err(
            "SECURITY_BOUNDARY: single-host rta-core simulator derives Root/ICA ML-DSA-65 and PQ-vetKD \
             trapdoor keys from genesis_seed; pass --dev (or GatewayConfig::devnet_local) to acknowledge \
             isolated development simulation"
                .into(),
        );
    }
    eprintln!(
        "[rta-core] [DEV-SIMULATION-ONLY] Single-host simulator active: Root/ICA ML-DSA-65 & PQ-vetKD \
         trapdoor shares in this process derive from genesis_seed. Use multi-host rta-validator + \
         rta-signer + rta-gateway for non-simulation deployments."
    );
    if config.data_dir.is_some() && config.genesis_template_dir.is_some() {
        return Err("GatewayConfig: data_dir and genesis_template_dir are mutually exclusive".into());
    }
    let vault_source_dir = config
        .data_dir
        .as_ref()
        .or(config.genesis_template_dir.as_ref());
    let mut os_rng = os_seeded_rng();
    let (mut keystore, fresh_keystore) = if let Some(ref dir) = config.data_dir {
        load_or_create_devnet_keystore(dir, &mut os_rng)?
    } else if let Some(ref tpl_dir) = config.genesis_template_dir {
        let kp = devnet_keystore_path(tpl_dir);
        let ks = load_compact_cbor_if_exists::<DevnetKeystoreFile>(&kp)?
            .ok_or_else(|| format!("missing genesis template keystore {}", kp.display()))?;
        if ks.schema_version != STORAGE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported template devnet_keys.cbor schema_version {} (expected {})",
                ks.schema_version, STORAGE_SCHEMA_VERSION
            ));
        }
        (ks, false)
    } else {
        let mut s = [0u8; 32];
        os_rng.fill(&mut s);
        let ks = DevnetKeystoreFile {
            schema_version: STORAGE_SCHEMA_VERSION,
            warning: "EPHEMERAL IN-MEMORY DEVNET KEYSTORE".into(),
            genesis_seed: ByteArray::new(s),
            root_cert_der: ByteBuf::new(),
            ica_cert_der: ByteBuf::new(),
        };
        s.zeroize();
        (ks, true)
    };
    let mut genesis_seed: [u8; 32] = *keystore.genesis_seed;
    let persisted_genesis = keystore.genesis_certificates();

    let mut coord_seed = derive_subseed(&genesis_seed, "p2p/coordinator-identity");
    let (coord_pk, coord_sk) = ml_dsa_65::KG::keygen_from_seed(&coord_seed);
    coord_seed.zeroize();
    let coord_pk_bytes = coord_pk.into_bytes();
    let coord_sk_bytes = coord_sk.into_bytes();

    // Load prior snapshot BEFORE provisioning nonce bundles so we skip all WAL-consumed IDs!
    let prior_snap: Option<GatewayPersistentSnapshot> = if let Some(ref dir) = config.data_dir {
        let sp = state_snapshot_path(dir);
        let loaded = load_compact_cbor_if_exists::<GatewayPersistentSnapshot>(&sp)?;
        if let Some(ref s) = loaded {
            if s.schema_version != STORAGE_SCHEMA_VERSION {
                return Err(format!(
                    "unsupported state.cbor schema_version {} (expected {}; clean --data-dir for pure-BME Gas genesis)",
                    s.schema_version, STORAGE_SCHEMA_VERSION
                ));
            }
        }
        loaded
    } else {
        None
    };

    // Either reload each isolated Root (`1..=16`) & ICA (`1..=13`) replica from its own `0o600`
    // vault file on cold restart, OR run multi-contributor DKG once on fresh boot and persist
    // per-replica `0o600` vaults before moving every share into isolated TCP daemons (`T01`).
    let loaded_dir_opt: Option<PersistedCommitteeDirectoryCbor> = match vault_source_dir {
        Some(dir) if !fresh_keystore => {
            let cp = committee_transcripts_path(dir);
            let dir_meta = load_cbor_if_exists::<PersistedCommitteeDirectoryCbor>(&cp)?
                .ok_or_else(|| {
                    format!(
                        "missing isolated committee transcripts {} for existing --data-dir",
                        cp.display()
                    )
                })?;
            if dir_meta.schema_version != STORAGE_SCHEMA_VERSION {
                return Err(format!(
                    "unsupported committee_transcripts.cbor schema_version {} (expected {})",
                    dir_meta.schema_version, STORAGE_SCHEMA_VERSION
                ));
            }
            Some(dir_meta)
        }
        _ => None,
    };

    let (
        root_transcript,
        ica_transcript,
        vetkd_mpk,
        vetkd_epoch,
        vetkd_anchor_comms,
        root_p2p_cluster,
        p2p_cluster,
        min_next_root_bundle_id,
        min_next_ica_bundle_id,
    ) = if let (Some(dir), Some(dir_meta)) = (vault_source_dir, loaded_dir_opt) {
        let root_tr = dir_meta.root_transcript.try_into_native()?;
        let ica_tr = dir_meta.ica_transcript.try_into_native()?;
        let v_mpk = dir_meta.vetkd_mpk;
        let v_epoch = dir_meta.vetkd_epoch;
        let v_anchors: BTreeMap<NodeId, [u8; 32]> = dir_meta
            .vetkd_anchor_comms
            .into_iter()
            .map(|(id, com)| (id, *com))
            .collect();

        let mut root_addrs = BTreeMap::new();
        let mut root_auth_pks = BTreeMap::new();
        let mut min_root_bid = 1u64;
        for id in 1..=(root_tr.num_parties as u32) {
            let vp = replica_vault_path(dir, "root", id);
            let vault_cbor = load_cbor_if_exists::<PersistedLocalReplicaVaultCbor>(&vp)?
                .ok_or_else(|| format!("missing Root replica vault {}", vp.display()))?;
            let (rep_secret, identity, _) =
                vault_cbor.into_verified_native(id, ThresholdKeySlot::Root, &root_tr, None)?;
            let wal_opt = config
                .data_dir
                .as_ref()
                .map(|d| root_replica_wal_path(d, id));
            if let Some(ref wal_p) = wal_opt {
                let (consumed_bids, _, _) = load_wal_tombstones(wal_p)?;
                if let Some(&max_b) = consumed_bids.iter().next_back() {
                    min_root_bid = min_root_bid.max(max_b.saturating_add(1));
                }
            }
            let (sock, auth_pk) = try_spawn_replica_tcp_daemon_with_identity_on(
                "127.0.0.1:0",
                root_tr.clone(),
                rep_secret,
                None,
                identity,
                coord_pk_bytes,
                wal_opt,
            )?;
            root_addrs.insert(id, sock);
            root_auth_pks.insert(id, auth_pk);
        }

        let mut node_addrs = BTreeMap::new();
        let mut node_auth_pks = BTreeMap::new();
        let mut min_ica_bid = 1u64;
        let mut min_next_vetkd_slot = 0u64;
        for id in 1..=(ica_tr.num_parties as u32) {
            let vp = replica_vault_path(dir, "ica", id);
            let vault_cbor = load_cbor_if_exists::<PersistedLocalReplicaVaultCbor>(&vp)?
                .ok_or_else(|| format!("missing ICA replica vault {}", vp.display()))?;
            let expected_anchor = v_anchors
                .get(&id)
                .ok_or_else(|| format!("missing vetKD anchor commitment for replica #{id}"))?;
            let (rep_secret, identity, vet_secret) = vault_cbor.into_verified_native(
                id,
                ThresholdKeySlot::Ica,
                &ica_tr,
                Some((&v_mpk, v_epoch, expected_anchor)),
            )?;
            let wal_opt = config.data_dir.as_ref().map(|d| replica_wal_path(d, id));
            if let Some(ref wal_p) = wal_opt {
                let (consumed_bids, _, slots) = load_wal_tombstones(wal_p)?;
                if let Some(&max_b) = consumed_bids.iter().next_back() {
                    min_ica_bid = min_ica_bid.max(max_b.saturating_add(1));
                }
                for &(_ep, sl) in &slots {
                    min_next_vetkd_slot = min_next_vetkd_slot.max(sl.saturating_add(1));
                }
            }
            let (sock, auth_pk) = try_spawn_replica_tcp_daemon_with_identity_on(
                "127.0.0.1:0",
                ica_tr.clone(),
                rep_secret,
                vet_secret,
                identity,
                coord_pk_bytes,
                wal_opt,
            )?;
            node_addrs.insert(id, sock);
            node_auth_pks.insert(id, auth_pk);
        }

        let root_cluster = Arc::new(NetworkedP2pCluster::new(
            root_addrs,
            root_auth_pks,
            coord_sk_bytes,
        ));
        let ica_cluster = Arc::new(NetworkedP2pCluster::new(
            node_addrs,
            node_auth_pks,
            coord_sk_bytes,
        ));
        ica_cluster.configure_vetkd_verifier(
            v_mpk.clone(),
            v_epoch,
            v_anchors.clone(),
            min_next_vetkd_slot,
        );
        (
            root_tr,
            ica_tr,
            v_mpk,
            v_epoch,
            v_anchors,
            root_cluster,
            ica_cluster,
            min_root_bid,
            min_ica_bid,
        )
    } else {
        let (root_tr, mut root_replicas) = run_distributed_keygen(
            "root-ca-g1",
            11,
            16,
            &mut subseed_rng(&genesis_seed, "pki/root-ca-g1"),
        );
        let (ica_tr, mut ica_replicas) = run_distributed_keygen(
            "ica-apac-g1",
            9,
            13,
            &mut subseed_rng(&genesis_seed, "pki/ica-apac-g1"),
        );
        let vetkd_prf =
            setup_pairwise_prf_network(13, &mut subseed_rng(&genesis_seed, "vetkd/pairwise-prf"));
        let vetkd_ids: Vec<NodeId> = (1..=13).collect();
        let (v_mpk, mut vetkd_rep_shares) = run_pq_vetkd_dkg_with_ids(
            1,
            9,
            &vetkd_ids,
            config.vetkd_pool_slots.max(1),
            &vetkd_prf,
            &mut subseed_rng(&genesis_seed, "vetkd/dkg-9-of-13"),
        )?;

        let mut v_anchors = BTreeMap::new();
        let mut v_epoch = 1u64;
        for (&id, vs) in &vetkd_rep_shares {
            v_epoch = vs.epoch;
            let com = vs
                .public_anchor
                .anchor_commitment(vs.epoch, id)
                .map_err(|e| format!("compute vetKD anchor commitment for replica #{id}: {e}"))?;
            v_anchors.insert(id, com);
        }

        let mut root_addrs = BTreeMap::new();
        let mut root_auth_pks = BTreeMap::new();
        let mut min_root_bid = 1u64;
        for id in 1..=(root_tr.num_parties as u32) {
            let rep_secret = root_replicas.remove(&id).unwrap();
            let identity = ReplicaTransportIdentity::generate()?;
            if let Some(ref dir) = config.data_dir {
                let vault_cbor = PersistedLocalReplicaVaultCbor::from_native(
                    ThresholdKeySlot::Root.tag_byte(),
                    root_tr.generation,
                    &rep_secret,
                    &identity,
                    None,
                );
                save_cbor_atomic(&replica_vault_path(dir, "root", id), &vault_cbor, true)?;
            }
            let wal_opt = config.data_dir.as_ref().map(|d| root_replica_wal_path(d, id));
            if let Some(ref wp) = wal_opt {
                let (consumed_bids, _, _) = load_wal_tombstones(wp)?;
                if let Some(&max_b) = consumed_bids.iter().next_back() {
                    min_root_bid = min_root_bid.max(max_b.saturating_add(1));
                }
            }
            let (sock, auth_pk) = try_spawn_replica_tcp_daemon_with_identity_on(
                "127.0.0.1:0",
                root_tr.clone(),
                rep_secret,
                None,
                identity,
                coord_pk_bytes,
                wal_opt,
            )?;
            root_addrs.insert(id, sock);
            root_auth_pks.insert(id, auth_pk);
        }

        let mut node_addrs = BTreeMap::new();
        let mut node_auth_pks = BTreeMap::new();
        let mut min_ica_bid = 1u64;
        let mut min_next_vetkd_slot = 0u64;
        for id in 1..=(ica_tr.num_parties as u32) {
            let rep_secret = ica_replicas.remove(&id).unwrap();
            let vet_secret = vetkd_rep_shares.remove(&id);
            let identity = ReplicaTransportIdentity::generate()?;
            if let Some(ref dir) = config.data_dir {
                let vault_cbor = PersistedLocalReplicaVaultCbor::from_native(
                    ThresholdKeySlot::Ica.tag_byte(),
                    ica_tr.generation,
                    &rep_secret,
                    &identity,
                    vet_secret.as_ref(),
                );
                save_cbor_atomic(&replica_vault_path(dir, "ica", id), &vault_cbor, true)?;
            }
            let wal_opt = config.data_dir.as_ref().map(|d| replica_wal_path(d, id));
            if let Some(ref wp) = wal_opt {
                let (consumed_bids, _, slots) = load_wal_tombstones(wp)?;
                if let Some(&max_b) = consumed_bids.iter().next_back() {
                    min_ica_bid = min_ica_bid.max(max_b.saturating_add(1));
                }
                for &(_ep, sl) in &slots {
                    min_next_vetkd_slot = min_next_vetkd_slot.max(sl.saturating_add(1));
                }
            }
            let (sock, auth_pk) = try_spawn_replica_tcp_daemon_with_identity_on(
                "127.0.0.1:0",
                ica_tr.clone(),
                rep_secret,
                vet_secret,
                identity,
                coord_pk_bytes,
                wal_opt,
            )?;
            node_addrs.insert(id, sock);
            node_auth_pks.insert(id, auth_pk);
        }

        assert!(
            root_replicas.is_empty() && ica_replicas.is_empty() && vetkd_rep_shares.is_empty(),
            "Gateway MUST hold zero Root CA, zero ICA, and zero PQ-vetKD secret shares"
        );

        if let Some(ref dir) = config.data_dir {
            let dir_meta = PersistedCommitteeDirectoryCbor {
                schema_version: STORAGE_SCHEMA_VERSION,
                root_transcript: PersistedCommitteeTranscriptCbor::from_native(&root_tr),
                ica_transcript: PersistedCommitteeTranscriptCbor::from_native(&ica_tr),
                vetkd_mpk: v_mpk.clone(),
                vetkd_epoch: v_epoch,
                vetkd_anchor_comms: v_anchors
                    .iter()
                    .map(|(&id, &com)| (id, ByteArray::new(com)))
                    .collect(),
            };
            save_cbor_atomic(&committee_transcripts_path(dir), &dir_meta, true)?;
        }

        let root_cluster = Arc::new(NetworkedP2pCluster::new(
            root_addrs,
            root_auth_pks,
            coord_sk_bytes,
        ));
        let ica_cluster = Arc::new(NetworkedP2pCluster::new(
            node_addrs,
            node_auth_pks,
            coord_sk_bytes,
        ));
        ica_cluster.configure_vetkd_verifier(
            v_mpk.clone(),
            v_epoch,
            v_anchors.clone(),
            min_next_vetkd_slot,
        );
        (
            root_tr,
            ica_tr,
            v_mpk,
            v_epoch,
            v_anchors,
            root_cluster,
            ica_cluster,
            min_root_bid,
            min_ica_bid,
        )
    };
    let _ = (vetkd_epoch, vetkd_anchor_comms);

    let root_pk_bytes = root_transcript.pk_bytes;
    let root_ski = compute_ski_20(&root_pk_bytes);
    let ica_ski = compute_ski_20(&ica_transcript.pk_bytes);
    let mut root_bundle_queue = VecDeque::new();
    let mut root_presig_holders = BTreeMap::new();
    let mut root_next_bundle_id = min_next_root_bundle_id.max(1);
    let mut root_presig_generated = 0u64;

    let needs_genesis_certs = persisted_genesis.is_none();
    let GenesisRegistry {
        ledger: genesis_cert_registry,
        blocks: genesis_blocks,
        certs: genesis_certs,
        authorities: GenesisAuthorities {
            root_dn, ica_dn, ..
        },
    } = build_or_restore_genesis_registry(
        &root_ski,
        &root_transcript,
        &ica_transcript,
        persisted_genesis,
        &root_p2p_cluster,
        &mut root_bundle_queue,
        &mut root_presig_holders,
        &mut root_next_bundle_id,
        &mut root_presig_generated,
    )?;
    if needs_genesis_certs {
        if let Some(ref dir) = config.data_dir {
            persist_genesis_certificates(dir, &mut keystore, &genesis_certs)?;
        }
    }

    // Derive Track A (`<PEN>.1`) & Track B (`<PEN>.2`) MTC CA Cosigners (`ML-DSA-44`, `MT-08`);
    // independent Mirror Cosigner daemons use their OWN isolated OS-CSPRNG `0o600` vaults (`M02`)!
    let derive_mtc_ca_mldsa44 =
        |label: &str| -> ([u8; ML_DSA_44_PK_BYTES], Arc<ml_dsa_44::PrivateKey>) {
            let mut xi = derive_subseed(&genesis_seed, label);
            let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&xi);
            xi.zeroize();
            (pk.into_bytes(), Arc::new(sk))
        };
    let (mtc_track_a_ca_pk, mtc_track_a_ca_sk) =
        derive_mtc_ca_mldsa44("mtc/v3/ca-cosigner/track-a");
    let (mtc_track_b_ca_pk, mtc_track_b_ca_sk) =
        derive_mtc_ca_mldsa44("mtc/v3/ca-cosigner/track-b");

    let fast_consensus = FastConsensusPlane::bootstrap(
        43,
        64,
        &mut subseed_rng(&genesis_seed, "consensus/fast-plane-43-of-64"),
    );

    let mut chain = Chain::new(
        genesis_cert_registry,
        fast_consensus,
        p2p_cluster,
        ica_transcript,
        ica_dn,
        ica_ski,
        genesis_certs.root_cert_der,
        genesis_certs.ica_cert_der,
        vetkd_mpk,
        VecDeque::new(),
    );
    chain.next_bundle_id = chain.next_bundle_id.max(min_next_ica_bundle_id);
    chain.set_local_randao_seed_from_genesis(&genesis_seed);

    // Ensure `next_bundle_id` starts strictly past any persisted/WAL-consumed bundle IDs!
    let mut sponsor_accounts: BTreeMap<String, AccountId> = config.sponsor_account_overrides.clone();
    // Wall-clock slot heights on the gateway (a restored snapshot keeps its original genesis).
    let initial_genesis_ms = unix_now_ms();
    chain.clock = ChainClock::WallClock {
        genesis_unix_ms: initial_genesis_ms,
    };
    chain.genesis_unix_ms = initial_genesis_ms;
    chain.beacon_window_blocks = crate::chain_kernel::DEFAULT_STRONG_BEACON_WINDOW_BLOCKS;
    let mut prior_snap = prior_snap;
    if let Some(ref mut snap) = prior_snap {
        // Keep the cryptographically verified genesis certificates loaded from `devnet_keys.cbor`;
        // refuse any snapshot whose stored Root/ICA DER bytes diverge from the verified ceremony.
        if snap.root_cert_der.as_slice() != chain.root_cert_der.as_slice()
            || snap.ica_cert_der.as_slice() != chain.ica_cert_der.as_slice()
        {
            return Err(
                "corrupt state.cbor: Root/ICA certificates do not match verified devnet_keys.cbor"
                    .into(),
            );
        }
        let mtc_dir = config.data_dir.as_ref().map(|d| d.join("mtc_tiles"));
        let disk_pubs = mtc_dir
            .as_deref()
            .map(MtcDualTrackTiledStore::read_disk_publications)
            .unwrap_or_default();
        chain.restore_ledger_snapshot_with_mtc_dir(snap.chain_snapshot.clone(), mtc_dir)?;
        if let Some(ref dir) = config.data_dir {
            replay_gateway_wal_if_exists(dir, &mut chain, snap)?;
        }
        if !disk_pubs.is_empty() {
            chain
                .cert_registry
                .mtc_logs
                .salvage_valid_publications(disk_pubs)?;
        }
        chain.next_bundle_id = chain.next_bundle_id.max(min_next_ica_bundle_id);
        if chain.clock == ChainClock::Manual {
            let g_ms = if chain.genesis_unix_ms > 0 {
                chain.genesis_unix_ms
            } else {
                unix_now_ms()
            };
            chain.clock = ChainClock::WallClock {
                genesis_unix_ms: g_ms,
            };
        }
        if chain.genesis_unix_ms == 0 {
            let clock_g = chain.clock.genesis_unix_ms();
            chain.genesis_unix_ms = if clock_g > 0 {
                clock_g
            } else {
                initial_genesis_ms
            };
        }
        if chain.beacon_window_blocks == 0 {
            chain.beacon_window_blocks = crate::chain_kernel::DEFAULT_STRONG_BEACON_WINDOW_BLOCKS;
        }
        chain.set_local_randao_seed_from_genesis(&genesis_seed);
        for (kid, aid) in &snap.sponsor_accounts {
            sponsor_accounts.entry(kid.clone()).or_insert(*aid);
        }
        root_next_bundle_id = root_next_bundle_id
            .max(min_next_root_bundle_id)
            .max(snap.mtc_window_id.saturating_add(16));
    } else {
        if let Some(target) = config.target_gas_per_window {
            if target == 0
                || target
                    .checked_mul(crate::chain_kernel::GAS_OVERHANG_BUFFER_WINDOWS)
                    .is_none()
            {
                return Err("invalid target_gas_per_window".into());
            }
            chain.gas_rate.target_gas_per_window = target;
        }
        // The slot window is committed in GLOBAL. Set the wall-slot default only
        // at fresh genesis so a restart never changes the committed cadence.
        chain.beacon_window_slots = crate::chain_kernel::DEFAULT_STRONG_BEACON_WINDOW_SLOTS;
        if let Some(ref dir) = config.data_dir {
            chain.cert_registry.mtc_logs =
                MtcDualTrackTiledStore::open_or_init(dir.join("mtc_tiles"), QTN_DEFAULT_PEN)?;
        }
        chain.public_bundle_queue = VecDeque::new();

        // Seed devnet EAB sponsor accounts as standard derived user accounts (10,000 QTN liquid each)
        for kid in config.sponsor_eab_keys.keys() {
            let mut s_seed = derive_subseed(&genesis_seed, &format!("eab/sponsor-account/{}", kid));
            let (spk, _) = ml_dsa_65::KG::keygen_from_seed(&s_seed);
            s_seed.zeroize();
            let pk_bytes = spk.into_bytes();
            let sid = sponsor_accounts
                .get(kid)
                .copied()
                .unwrap_or_else(|| derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, 0));
            sponsor_accounts.insert(kid.clone(), sid);
            if !chain.accounts.contains_key(&sid) {
                // Journaled `RegisterAccount` system operation (sealed into the next block).
                let _ = chain.apply_system_op(SystemOp::SeedSponsorAccount {
                    account: sid,
                    add_bond_uqtn: 100 * MICRO_QTN,
                    add_liquid_uqtn: 10_000 * MICRO_QTN,
                    credential: PasskeyCredential {
                        webauthn_rp_id_sha256: None,
                        cred_id: format!("sponsor-{}", kid),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: ByteBuf::from(pk_bytes.to_vec()),
                    },
                    pq_lock: true,
                });
            }
        }
    }

    genesis_seed.zeroize();
    drop(keystore);

    // Ensure configured dealerless 16-slot pre-signature bundles are warm on startup.
    if config.initial_presig_bundles > 0 {
        chain.ensure_presig_bundles(config.initial_presig_bundles, config.initial_presig_bundles)?;
    }

    let http_listener = TcpListener::bind(&config.bind_addr)
        .map_err(|e| format!("bind ACME HTTP listener {}: {}", config.bind_addr, e))?;
    http_listener
        .set_nonblocking(false)
        .map_err(|e| e.to_string())?;
    let local_http_addr = http_listener.local_addr().map_err(|e| e.to_string())?;
    let base_url = config
        .public_base_url
        .as_deref()
        .map(|s| s.trim_end_matches('/').to_string())
        .unwrap_or_else(|| format!("http://{}", local_http_addr));

    // Embed live `{base_url}/mtc/{track}` in non-critical `1.3.6.1.4.1.64829.2.2` on MTC CA certs (`M07`, `S3`):
    let ca_nb_unix = 1_700_000_000u64;
    let ca_na_unix = 2_050_000_000u64;
    let track_a_prefix = format!("{base_url}/mtc/track-a");
    let track_b_prefix = format!("{base_url}/mtc/track-b");
    let (a_min_serial, a_max_serial) = compute_rolling_mtc_ca_serial_bounds(
        MtcCaTrack::TrackAPublicWebPki,
        chain
            .cert_registry
            .mtc_logs
            .min_active_log_number(MtcCaTrack::TrackAPublicWebPki),
        chain
            .cert_registry
            .mtc_logs
            .current_log_number(MtcCaTrack::TrackAPublicWebPki),
    );
    let (b_min_serial, b_max_serial) = compute_rolling_mtc_ca_serial_bounds(
        MtcCaTrack::TrackBSovereignAgent,
        chain
            .cert_registry
            .mtc_logs
            .min_active_log_number(MtcCaTrack::TrackBSovereignAgent),
        chain
            .cert_registry
            .mtc_logs
            .current_log_number(MtcCaTrack::TrackBSovereignAgent),
    );
    let mtc_track_a_ca_der = build_unsigned_mtc_ca_certificate_der_with_log_prefix(
        &MtcCaCertificateParams {
            ca_id: MtcCaTrack::TrackAPublicWebPki.ca_id(QTN_DEFAULT_PEN),
            cosigner_alg: MtcCosignerSigAlg::MlDsa44,
            cosigner_public_key: mtc_track_a_ca_pk.to_vec(),
            serial_number: 1,
            not_before_unix: ca_nb_unix,
            not_after_unix: ca_na_unix,
            min_serial: a_min_serial,
            max_serial: a_max_serial,
        },
        Some(&track_a_prefix),
    )?;
    let mtc_track_b_ca_der = build_unsigned_mtc_ca_certificate_der_with_log_prefix(
        &MtcCaCertificateParams {
            ca_id: MtcCaTrack::TrackBSovereignAgent.ca_id(QTN_DEFAULT_PEN),
            cosigner_alg: MtcCosignerSigAlg::MlDsa44,
            cosigner_public_key: mtc_track_b_ca_pk.to_vec(),
            serial_number: 2,
            not_before_unix: ca_nb_unix,
            not_after_unix: ca_na_unix,
            min_serial: b_min_serial,
            max_serial: b_max_serial,
        },
        Some(&track_b_prefix),
    )?;

    // Connect to configured external independent Mirror Cosigner services or spawn 2 isolated
    // TCP/HTTP Mirror Cosigner daemons with OS-CSPRNG `0o600` vaults (`M02`, `M03`, `MT-05..08`):
    let mut spawned_mirror_handles = Vec::new();
    let mut mirror_source_listener = None;
    let mtc_mirrors: Vec<ExternalMirrorCosignerEndpoint> = if !config.external_mtc_mirrors.is_empty() {
        config.external_mtc_mirrors.clone()
    } else {
        let mut pinned_ca_pks = BTreeMap::new();
        pinned_ca_pks.insert(MtcCaTrack::TrackAPublicWebPki, mtc_track_a_ca_pk);
        pinned_ca_pks.insert(MtcCaTrack::TrackBSovereignAgent, mtc_track_b_ca_pk);
        let mut eps = Vec::with_capacity(2);
        // Local mirrors pull the log over their own listener. Public clients share the main
        // listener's connection cap, so exhausting it must not also stop checkpoint cosigning.
        let source = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("bind MTC mirror source listener: {e}"))?;
        let source_addr = source.local_addr().map_err(|e| e.to_string())?;
        mirror_source_listener = Some((source, source_addr));
        for (pen_m, org) in [
            (56_556u64, "eu-mirror-1.example"),
            (56_557u64, "us-mirror-1.example"),
        ] {
            let vault_path = config
                .data_dir
                .as_ref()
                .map(|d| d.join("mirrors").join(format!("mirror-{pen_m}.cbor")));
            let (ep, handle) = MtcMirrorCosignerDaemon::spawn(
                "127.0.0.1:0",
                vault_path,
                TrustAnchorId::from_arc_list(&[pen_m, 1])?,
                org,
                QTN_DEFAULT_PEN,
                source_addr,
                pinned_ca_pks.clone(),
            )?;
            eps.push(ep);
            spawned_mirror_handles.push(handle);
        }
        eps
    };

    let mut mtc_checkpoint_trust = BTreeMap::new();
    for (track, der, policy) in [
        (
            MtcCaTrack::TrackAPublicWebPki,
            &mtc_track_a_ca_der,
            MtcCosignerPolicy::track_a_cqrp(),
        ),
        (
            MtcCaTrack::TrackBSovereignAgent,
            &mtc_track_b_ca_der,
            MtcCosignerPolicy::track_b_default(),
        ),
    ] {
        let keys = mtc_mirrors
            .iter()
            .map(|m| TrustedCosignerKey {
                cosigner_id: m.cosigner_id.clone(),
                operator_org_id: m.operator_org.clone(),
                is_ca_cosigner: false,
                sig_alg: MtcCosignerSigAlg::MlDsa44,
                public_key_bytes: m.pk_bytes.to_vec(),
            })
            .collect();
        mtc_checkpoint_trust.insert(
            track,
            Arc::new(MtcVerifierContext::from_ca_certificate_der(
                der,
                track,
                policy,
                track.default_max_lifetime_secs(),
                keys,
                vec![],
                vec![],
            )?),
        );
    }

    let boot_now_unix = unix_now_secs();
    let mut mtc_last_landmark_unix = BTreeMap::new();
    mtc_last_landmark_unix.insert(MtcCaTrack::TrackAPublicWebPki, boot_now_unix);
    mtc_last_landmark_unix.insert(MtcCaTrack::TrackBSovereignAgent, boot_now_unix);
    let mtc_http_view = Arc::new(RwLock::new(chain.cert_registry.mtc_logs.clone()));
    let landmark_interval_secs = config.mtc_landmark_interval_secs;

    let mut state = AcmeGatewayState {
        base_url,
        local_http_addr,
        config,
        chain,
        mtc_http_view: Arc::clone(&mtc_http_view),
        root_p2p_cluster,
        root_transcript,
        root_dn,
        root_ski,
        root_bundle_queue,
        root_presig_holders,
        root_next_bundle_id,
        root_presig_generated,
        root_pk_bytes,
        mtc_track_a_ca_der,
        mtc_track_b_ca_der,
        mtc_track_a_ca_pk,
        mtc_track_b_ca_pk,
        mtc_track_a_ca_sk,
        mtc_track_b_ca_sk,
        mtc_checkpoint_trust,
        mtc_mirrors,
        mtc_last_landmark_unix,
        issued_mtc_certs: BTreeMap::new(),
        pending_settled_mtc_orders: BTreeMap::new(),
        fail_next_mtc_post_settle_step: None,
        mtc_window_id: 1,
        cleaned_retired_generations: 0,
        last_ephemeral_prune_unix: 0,
        mirror_in_flight: Default::default(),
        mtc_checkpoint_singleflight: Default::default(),
        mtc_microbatch: Arc::new(MtcFinalizeBatchCoordinator::default()),
        mtc_revoked_serials: BTreeMap::new(),
        mtc_status_revision: 1,
        mtc_cosigners_cache: Mutex::new(BTreeMap::new()),
        unpersisted_revocations: BTreeSet::new(),
        latest_crl_der: Vec::new(),
        latest_root_crl_der: Vec::new(),
        crl_this_update_unix: 0,
        root_crl_this_update_unix: 0,
        last_crl_number: 0,
        block_consensus_sigs: BTreeMap::new(),
        next_vetkd_session: 1,
        inflight_vetkd_gas: BTreeMap::new(),
        inflight_public_timelocks: BTreeSet::new(),
        vetkd_http_jobs: VetKdHttpJobTable::default(),
        cached_v8_proof_index: Mutex::new(None),
        sponsor_accounts,
        blocks: genesis_blocks,
        active_nonces: BTreeSet::new(),
        nonce_order: VecDeque::new(),
        accounts: BTreeMap::new(),
        orders: BTreeMap::new(),
        authzs: BTreeMap::new(),
        chall_to_authz: BTreeMap::new(),
        issued_certs_pem_chain: BTreeMap::new(),
        cert_id_to_account: BTreeMap::new(),
        cert_ari_by_id: BTreeMap::new(),
        cert_ari_by_serial: BTreeMap::new(),
        metrics_http_requests: 0,
        metrics_certs_issued: 0,
        metrics_certs_revoked: 0,
        metrics_vetkd_derived: 0,
        rng: os_rng,
        wal_tracker: Mutex::new(GatewayWalTracker::default()),
        shutdown_handle: None,
    };

    if let Some(snap) = prior_snap {
        state.latest_crl_der = snap.latest_crl_der.into_vec();
        state.last_crl_number = snap.last_crl_number;
        state.crl_this_update_unix = snap.crl_this_update_unix;
        state.mtc_window_id = snap.mtc_window_id;
        state.next_vetkd_session = snap.next_vetkd_session;
        state
            .chain
            .p2p_cluster
            .advance_min_vetkd_perturb_slot(snap.next_vetkd_session.saturating_sub(1));
        state.blocks = snap.blocks;
        state.accounts = snap
            .accounts
            .into_iter()
            .map(|a| (a.account_id, a))
            .collect();
        state.orders = snap
            .orders
            .into_iter()
            .map(|o| (o.order_id.clone(), o))
            .collect();
        state.authzs = snap
            .authzs
            .into_iter()
            .map(|mut a| {
                // Any in-flight challenge from before a crash/restart is no longer running:
                // reset back to `pending` so it cannot stay permanently wedged.
                if a.status == "pending" {
                    if a.http_chall_status == "processing" {
                        a.http_chall_status = "pending".into();
                    }
                    if a.dns_chall_status == "processing" {
                        a.dns_chall_status = "pending".into();
                    }
                }
                (a.authz_id.clone(), a)
            })
            .collect();
        state.chall_to_authz = snap.chall_to_authz.into_iter().collect();
        state.issued_certs_pem_chain = snap.issued_certs_pem_chain.into_iter().collect();
        state.cert_id_to_account = snap.cert_id_to_account.into_iter().collect();
        for m in snap.cert_ari_meta {
            state
                .cert_ari_by_serial
                .insert(m.serial_be.to_vec(), m.ari_cert_id.clone());
            state.cert_ari_by_id.insert(m.ari_cert_id.clone(), m);
        }
        for mtc_m in snap.issued_mtc_certs {
            state.issued_mtc_certs.insert(mtc_m.cert_id.clone(), mtc_m);
        }
        for (track, ts) in snap.mtc_last_landmark_unix {
            state.mtc_last_landmark_unix.insert(track, ts);
        }
        for prog in snap.pending_settled_mtc_orders {
            state
                .pending_settled_mtc_orders
                .insert(prog.order_id.clone(), prog);
        }
        // A snapshot may have captured an order waiting in the in-memory finalize queue.
        // Only orders with a committed leaf can resume checkpoint collection after restart.
        for (id, order) in &mut state.orders {
            if order.status == "processing"
                && is_mtc_profile_name(&order.profile_name)
                && !state.pending_settled_mtc_orders.contains_key(id)
            {
                order.status = "ready".into();
            }
        }
        state.mtc_window_id = snap.mtc_window_id;
        state.rebuild_mtc_revoked_index();
        state.sync_mtc_http_view();
        // Re-certify latest V8 state root so ICCSA fetches work immediately after restart
        let cur_h = state.chain.height;
        let cur_r = state.chain.v8_state_root();
        state.certify_smt_root(cur_h, cur_r);
    } else {
        state.sync_mtc_http_view();
        let cur_h = state.chain.height;
        let cur_r = state.chain.v8_state_root();
        state.certify_smt_root(cur_h, cur_r);
        if state.config.eager_initial_crls {
            let now_utc = x509_now_utc();
            state.rebuild_and_sign_crl(&now_utc)?;
        }
        state.persist_snapshot();
    }
    // The Root CRL is not persisted: issue it eagerly when enabled and compact `state.cbor` +
    // truncate `gateway.wal` so subsequent operations stream lightweight WAL frames.
    if state.config.eager_initial_crls {
        state.rebuild_and_sign_root_crl()?;
    }
    state.persist_full_compacted_snapshot();

    let shared = Arc::new(Mutex::new(state));
    let shared_srv = Arc::downgrade(&shared);
    let view_srv = Arc::clone(&mtc_http_view);
    let active_conns = Arc::new(AtomicUsize::new(0));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop_flag);
    let shutdown_handle = GatewayShutdownHandle {
        stop_flag: Arc::clone(&stop_flag),
        listen_addr: local_http_addr,
        mirror_source_addr: mirror_source_listener.as_ref().map(|(_, addr)| *addr),
        mirror_daemons: spawned_mirror_handles,
    };
    if let Some((listener, _)) = mirror_source_listener {
        spawn_mirror_source_listener(
            listener,
            shared_srv.clone(),
            Arc::clone(&view_srv),
            Arc::clone(&stop_srv),
        );
    }
    shared.lock().unwrap().shutdown_handle = Some(shutdown_handle.clone());

    // `P3`: Pre-warmed HTTP/1.1 worker pool (`32` persistent workers -> 0 `pthread_create` churn
    // under steady-state Keep-Alive traffic) with bounded overflow up to `MAX_CONCURRENT_HTTP_CONNS`
    // (`128`) so re-entrant mirror callbacks into `/mtc/*` can never deadlock behind finalize calls!
    let (conn_tx, conn_rx) =
        std::sync::mpsc::sync_channel::<TcpStream>(MAX_CONCURRENT_HTTP_CONNS);
    let shared_conn_rx = Arc::new(Mutex::new(conn_rx));
    for _ in 0..GATEWAY_HTTP_POOL_WORKERS {
        let rx_w = Arc::clone(&shared_conn_rx);
        let st_weak = shared_srv.clone();
        let vw = Arc::clone(&view_srv);
        let ctr = Arc::clone(&active_conns);
        let stp = Arc::clone(&stop_srv);
        thread::spawn(move || loop {
            let next = {
                let guard = rx_w.lock().unwrap();
                guard.recv()
            };
            let Ok(stream) = next else { break };
            struct ConnGuard(Arc<AtomicUsize>);
            impl Drop for ConnGuard {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::Relaxed);
                }
            }
            let _guard = ConnGuard(Arc::clone(&ctr));
            // A panicking request must not shrink the fixed pool.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                handle_http_connection(
                    stream,
                    st_weak.clone(),
                    Arc::clone(&vw),
                    Arc::clone(&stp),
                    HttpScope::Public,
                )
            }));
        });
    }

    thread::spawn(move || {
        for conn in http_listener.incoming() {
            if stop_srv.load(Ordering::SeqCst) {
                break;
            }
            if shared_srv.strong_count() == 0 {
                break;
            }
            if let Ok(mut stream) = conn {
                let cur = active_conns.load(Ordering::Relaxed);
                if cur >= MAX_CONCURRENT_HTTP_CONNS {
                    let _ = stream.write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    continue;
                }
                active_conns.fetch_add(1, Ordering::Relaxed);
                if cur + 1 <= GATEWAY_HTTP_POOL_WORKERS {
                    if let Err(err) = conn_tx.try_send(stream) {
                        active_conns.fetch_sub(1, Ordering::Relaxed);
                        if let std::sync::mpsc::TrySendError::Full(mut s) = err {
                            let _ = s.write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        }
                    }
                } else {
                    let st_weak = shared_srv.clone();
                    let vw = Arc::clone(&view_srv);
                    let ctr = Arc::clone(&active_conns);
                    let stp = Arc::clone(&stop_srv);
                    thread::spawn(move || {
                        struct ConnGuard(Arc<AtomicUsize>);
                        impl Drop for ConnGuard {
                            fn drop(&mut self) {
                                self.0.fetch_sub(1, Ordering::Relaxed);
                            }
                        }
                        let _guard = ConnGuard(ctr);
                        handle_http_connection(stream, st_weak, vw, stp, HttpScope::Public);
                    });
                }
            }
        }
        drop(conn_tx);
    });

    // Ensure any uncheckpointed restored MTC leaves are checkpointed now that `http_listener` is live:
    {
        let mut st = shared.lock().unwrap();
        let saved_win = st.mtc_window_id;
        st.roll_mtc_tree_head();
        if st.mtc_window_id < saved_win {
            st.mtc_window_id = saved_win;
        }
        st.sync_mtc_http_view();
    }

    // Background periodic Landmark promotion scheduler (`M06`: advances landmarks strictly up to
    // policy-cosigned checkpoints so clients polling `/acme/cert/{id}/landmark` transition `202 -> 200`
    // automatically without manual operator POSTs):
    if landmark_interval_secs > 0 {
        let sched_state = Arc::downgrade(&shared);
        let sched_stop = Arc::clone(&stop_flag);
        let poll_ms = (landmark_interval_secs.saturating_mul(250)).clamp(200, 1_000);
        thread::spawn(move || {
            while !sched_stop.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(poll_ms));
                if sched_stop.load(Ordering::SeqCst) {
                    break;
                }
                let Some(sched_arc) = sched_state.upgrade() else {
                    break;
                };
                let Ok(mut st) = sched_arc.lock() else {
                    break;
                };
                let interval = st.config.mtc_landmark_interval_secs;
                if interval == 0 {
                    continue;
                }
                let now_unix = unix_now_secs();
                let mut advanced_any = false;
                st.prune_ephemeral_acme_state_if_due(now_unix);
                for track in [
                    MtcCaTrack::TrackAPublicWebPki,
                    MtcCaTrack::TrackBSovereignAgent,
                ] {
                    let last = st.mtc_last_landmark_unix.get(&track).copied().unwrap_or(0);
                    if now_unix < last.saturating_add(interval) {
                        continue;
                    }
                    if let Ok(pruned) = st.prune_expired_mtc_logs_via_block(track, now_unix) {
                        if !pruned.is_empty() {
                            advanced_any = true;
                        }
                    }
                    let (cur_log_no, has_unlandmarked) = {
                        let log = st.chain.cert_registry.mtc_logs.current_log(track);
                        (
                            log.log_number,
                            log.tree_size() > log.landmarks.latest_tree_size(),
                        )
                    };
                    if has_unlandmarked {
                        let (guard, ready) = ensure_checkpoint(
                            &sched_arc,
                            st,
                            CheckpointFor::LandmarkLog {
                                track,
                                log_number: cur_log_no,
                            },
                            now_unix,
                        );
                        st = guard;
                        if let Ok(Some(_)) = ready.and_then(|_| {
                            st.promote_checkpointed_mtc_landmark_for_log(
                                track, cur_log_no, now_unix,
                            )
                        }) {
                            st.persist_snapshot();
                            advanced_any = false;
                        }
                    }
                    // Rotation can leave leaves without a Landmark, so drain those generations too.
                    let current = st.chain.cert_registry.mtc_logs.current_log_number(track);
                    let draining: Vec<u16> = st
                        .chain
                        .cert_registry
                        .mtc_logs
                        .active_logs(track)
                        .filter_map(|(&no, log)| {
                            (no != current && log.tree_size() > log.landmarks.latest_tree_size())
                                .then_some(no)
                        })
                        .collect();
                    if !has_unlandmarked && draining.is_empty() {
                        st.mtc_last_landmark_unix.insert(track, now_unix);
                    }
                    for log_number in draining {
                        let (guard, ready) = ensure_checkpoint(
                            &sched_arc,
                            st,
                            CheckpointFor::LandmarkLog { track, log_number },
                            now_unix,
                        );
                        st = guard;
                        if let Ok(Some(_)) = ready.and_then(|_| {
                            st.promote_checkpointed_mtc_landmark_for_log(
                                track, log_number, now_unix,
                            )
                        }) {
                            st.persist_snapshot();
                            advanced_any = false;
                        }
                    }
                    if st.mtc_log_rotation_due(track, now_unix)
                        && st.rotate_mtc_log_via_block(track).is_ok()
                    {
                        advanced_any = true;
                    }
                }
                if advanced_any {
                    st.persist_snapshot();
                }
            }
        });
    }

    Ok((local_http_addr, shared, shutdown_handle))
}
