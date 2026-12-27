use super::*;

/// Public endpoint metadata for an independent external Mirror Cosigner service (`M02`, `MT-08`:
/// `AcmeGatewayState` holds ONLY `ML-DSA-44` public key + TCP/HTTP address, NEVER mirror private keys!).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalMirrorCosignerEndpoint {
    pub cosigner_id: TrustAnchorId,
    pub operator_org: String,
    pub pk_bytes: [u8; ML_DSA_44_PK_BYTES],
    pub rpc_addr: SocketAddr,
}

/// Authenticated `/cosign` RPC trigger (`MT-05`: carries NO `source_http_addr`, NO `ca_pk_bytes`,
/// and NO caller-supplied `now_unix`, preventing SSRF, TOFU key poisoning, and clock spoofing).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub(super) struct MirrorCosignRpcRequest {
    #[cbor(key = 1)]
    pub(super) track: MtcCaTrack,
    #[cbor(key = 2)]
    pub(super) log_no: u16,
    #[cbor(key = 3)]
    pub(super) request_unix_secs: u64,
    #[cbor(key = 4)]
    pub(super) request_nonce: ByteArray<16>,
    #[cbor(key = 5)]
    pub(super) ca_auth_sig: ByteBuf,
}

pub(super) fn encode_mirror_cosign_auth_msg(
    track: MtcCaTrack,
    log_no: u16,
    request_unix_secs: u64,
    request_nonce: &[u8; 16],
) -> [u8; 54] {
    let mut out = [0u8; 54];
    out[..27].copy_from_slice(b"QTN-MIRROR-COSIGN-AUTH-V2|\x00");
    out[26] = match track {
        MtcCaTrack::TrackAPublicWebPki => 1,
        MtcCaTrack::TrackBSovereignAgent => 2,
    };
    out[27..29].copy_from_slice(&log_no.to_be_bytes());
    out[29..37].copy_from_slice(&request_unix_secs.to_be_bytes());
    out[37..53].copy_from_slice(request_nonce);
    out[53] = 0x44;
    out
}

/// Full checkpoint + covering-subtree cosignature bundle returned by an independent Mirror Cosigner (`M03`, `MT-08`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MirrorCosignBundle {
    #[cbor(key = 1)]
    pub checkpoint_sig: MtcCosignature,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_covering_sig: Option<MtcCosignature>,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right_covering_sig: Option<MtcCosignature>,
    /// Independent witness observation timestamp signed into `checkpoint_sig` (`MT-08`).
    #[cbor(key = 4)]
    pub witness_timestamp_unix: u64,
}

#[derive(Clone, Cbor)]
struct PersistedMirrorFrontierCbor {
    #[cbor(key = 1)]
    track: MtcCaTrack,
    #[cbor(key = 2)]
    log_number: u16,
    #[cbor(key = 3)]
    tree_size: u64,
    #[cbor(key = 4)]
    peaks: Vec<ByteArray<32>>,
}

#[derive(Clone, Cbor)]
struct PersistedMirrorVaultCbor {
    #[cbor(key = 1)]
    schema_version: u32,
    #[cbor(key = 2)]
    cosigner_id: TrustAnchorId,
    #[cbor(key = 3)]
    operator_org: String,
    #[cbor(key = 4)]
    pk_bytes: ByteArray<ML_DSA_44_PK_BYTES>,
    #[cbor(key = 5)]
    sk_bytes: ByteBuf,
    #[cbor(key = 6)]
    frontiers: Vec<PersistedMirrorFrontierCbor>,
}

impl Drop for PersistedMirrorVaultCbor {
    fn drop(&mut self) {
        self.sk_bytes.as_mut().zeroize();
    }
}

/// Lifecycle & availability handle for an isolated independent [`MtcMirrorCosignerDaemon`] (`M02`).
#[derive(Clone)]
pub struct MtcMirrorCosignerDaemonHandle {
    pub cosigner_id: TrustAnchorId,
    pub operator_org: String,
    pub rpc_addr: SocketAddr,
    stop_flag: Arc<AtomicBool>,
    online_flag: Arc<AtomicBool>,
}

impl MtcMirrorCosignerDaemonHandle {
    pub fn stop(&self) {
        if self.stop_flag.swap(true, Ordering::SeqCst) {
            return;
        }
        poke_gateway_listener(self.rpc_addr);
    }

    /// Simulates network partition / outage on this independent mirror cosigner (`M02`, `M13`).
    pub fn set_online(&self, online: bool) {
        self.online_flag.store(online, Ordering::SeqCst);
    }

    pub fn is_online(&self) -> bool {
        self.online_flag.load(Ordering::SeqCst)
    }
}

/// Standalone pull-based HTTP Mirror Cosigner auditor & `ML-DSA-44` signer (`M02`, `M03`, `MT-05..08`).
///
/// Requires locally pinned CA Cosigner public keys (zero TOFU over HTTP), pulls
/// `/mtc/{track}/{log_no}/{checkpoint,landmarks,consistency,tile/*}` over bounded-deadline TCP/HTTP,
/// verifies the CA Cosigner signature, enforces same-size root equality (`tree_size == prev_size`),
/// verifies RFC 9162 consistency proof (`prev_size -> tree_size`) + covering subtree inclusion,
/// advances its persisted [`MtcSingleLogFrontier`] leaf-by-leaf over audited incremental entries
/// `prev_size..tree_size` to prove `frontier.root_hash() == cp.root_hash`, persists the frontier
/// before signing, and emits BOTH `witness_timestamp_unix > 0` checkpoint AND `timestamp == 0`
/// covering-subtree `ML-DSA-44` cosignatures.
pub struct MtcHttpMirrorCosignerClient {
    pub cosigner_id: TrustAnchorId,
    pub operator_org: String,
    pub ca_id: TrustAnchorId,
    pub track: MtcCaTrack,
    pub pen: u64,
    pub pk_bytes: [u8; ML_DSA_44_PK_BYTES],
    signing_key: Arc<ml_dsa_44::PrivateKey>,
    verified_frontiers: BTreeMap<(MtcCaTrack, u16), MtcSingleLogFrontier>,
    pinned_ca_pks: BTreeMap<MtcCaTrack, MirrorSource>,
    vault_path: Option<PathBuf>,
}

#[test]
fn mtc_isolated_mirror_vault_round_trip() {
    let dir = std::env::temp_dir().join(format!("qtn-mtc-vault-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let open = || {
        MtcHttpMirrorCosignerClient::load_or_generate_isolated(
            Some(dir.join("vault.cbor")),
            TrustAnchorId::from_arcs(&[32_473, 1]).unwrap(),
            "mirror-org",
            QTN_DEFAULT_PEN,
        )
        .unwrap()
    };
    let mut client = open();
    let pk = ml_dsa_44::PublicKey::try_from_bytes(client.pk_bytes).unwrap();
    client.verified_frontiers.insert(
        (MtcCaTrack::TrackAPublicWebPki, 1),
        MtcSingleLogFrontier::new(1),
    );
    client.persist_vault().unwrap();
    let restored = open();
    assert_eq!(
        restored.trusted_cosigner_key(),
        client.trusted_cosigner_key()
    );
    assert_eq!(restored.verified_frontiers, client.verified_frontiers);
    let signature = restored
        .signing_key
        .try_sign(b"vault round trip", b"")
        .unwrap();
    assert!(pk.verify(b"vault round trip", &signature, b""));
    fs::remove_dir_all(dir).unwrap();
}

impl MtcHttpMirrorCosignerClient {
    pub fn from_seed(
        seed: &[u8; 32],
        cosigner_id: TrustAnchorId,
        operator_org: impl Into<String>,
        track: MtcCaTrack,
        pen: u64,
    ) -> Self {
        let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(seed);
        Self {
            cosigner_id,
            operator_org: operator_org.into(),
            ca_id: track.ca_id(pen),
            track,
            pen,
            pk_bytes: pk.into_bytes(),
            signing_key: Arc::new(sk),
            verified_frontiers: BTreeMap::new(),
            pinned_ca_pks: BTreeMap::new(),
            vault_path: None,
        }
    }

    /// Loads an existing `0o600` isolated mirror vault from `vault_path`, or generates a fresh
    /// independent `ML-DSA-44` keypair directly from OS CSPRNG (NEVER from `genesis_seed`, `M02`, `MT-08`)!
    pub fn load_or_generate_isolated(
        vault_path: Option<PathBuf>,
        cosigner_id: TrustAnchorId,
        operator_org: impl Into<String>,
        pen: u64,
    ) -> Result<Self, String> {
        let org = operator_org.into();
        if let Some(ref vp) = vault_path {
            if let Some(loaded) = load_cbor_if_exists::<PersistedMirrorVaultCbor>(vp)? {
                if loaded.schema_version != STORAGE_SCHEMA_VERSION {
                    return Err(format!(
                        "unsupported mirror vault schema_version {} (expected {})",
                        loaded.schema_version, STORAGE_SCHEMA_VERSION
                    ));
                }
                if loaded.cosigner_id != cosigner_id {
                    return Err("MIRROR_VAULT_COSIGNER_ID_MISMATCH".into());
                }
                let mut sk_arr = [0u8; ML_DSA_44_SK_BYTES];
                if loaded.sk_bytes.len() != ML_DSA_44_SK_BYTES {
                    return Err("MIRROR_VAULT_INVALID_SK_LEN".into());
                }
                sk_arr.copy_from_slice(&loaded.sk_bytes);
                let _ = ml_dsa_44::PublicKey::try_from_bytes(*loaded.pk_bytes)
                    .map_err(|_| "MIRROR_VAULT_INVALID_PK".to_string())?;
                let sk = ml_dsa_44::PrivateKey::try_from_bytes(sk_arr).map_err(|_| {
                    sk_arr.zeroize();
                    "MIRROR_VAULT_INVALID_SK".to_string()
                })?;
                sk_arr.zeroize();
                let mut frontiers = BTreeMap::new();
                for pf in &loaded.frontiers {
                    if pf.peaks.len() != 48 {
                        return Err("MIRROR_VAULT_INVALID_FRONTIER_PEAKS_LEN".into());
                    }
                    let mut peaks = [ByteArray::new([0u8; 32]); 48];
                    peaks.copy_from_slice(&pf.peaks);
                    frontiers.insert(
                        (pf.track, pf.log_number),
                        MtcSingleLogFrontier {
                            log_number: pf.log_number,
                            tree_size: pf.tree_size,
                            peaks,
                        },
                    );
                }
                return Ok(Self {
                    cosigner_id,
                    operator_org: loaded.operator_org.clone(),
                    ca_id: MtcCaTrack::TrackAPublicWebPki.ca_id(pen),
                    track: MtcCaTrack::TrackAPublicWebPki,
                    pen,
                    pk_bytes: *loaded.pk_bytes,
                    signing_key: Arc::new(sk),
                    verified_frontiers: frontiers,
                    pinned_ca_pks: BTreeMap::new(),
                    vault_path,
                });
            }
        }
        let mut rng = os_seeded_rng();
        let mut xi = [0u8; 32];
        rng.fill(&mut xi);
        let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&xi);
        xi.zeroize();
        let client = Self {
            cosigner_id,
            operator_org: org,
            ca_id: MtcCaTrack::TrackAPublicWebPki.ca_id(pen),
            track: MtcCaTrack::TrackAPublicWebPki,
            pen,
            pk_bytes: pk.into_bytes(),
            signing_key: Arc::new(sk),
            verified_frontiers: BTreeMap::new(),
            pinned_ca_pks: BTreeMap::new(),
            vault_path,
        };
        client.persist_vault()?;
        Ok(client)
    }

    pub fn pin_ca_public_key(&mut self, track: MtcCaTrack, ca_pk: [u8; ML_DSA_44_PK_BYTES]) {
        self.pinned_ca_pks.remove(&track);
        if let Ok(pk) = ml_dsa_44::PublicKey::try_from_bytes(ca_pk) {
            self.pinned_ca_pks.insert(
                track,
                MirrorSource {
                    ca_pk: Arc::new(pk),
                    idle: Default::default(),
                },
            );
        }
    }

    fn persist_vault(&self) -> Result<(), String> {
        let Some(ref vp) = self.vault_path else {
            return Ok(());
        };
        let frontiers = self
            .verified_frontiers
            .iter()
            .map(|(&(t, no), f)| PersistedMirrorFrontierCbor {
                track: t,
                log_number: no,
                tree_size: f.tree_size,
                peaks: f.peaks.to_vec(),
            })
            .collect();
        let raw_sk = zeroize::Zeroizing::new(self.signing_key.as_ref().clone().into_bytes());
        let mut vault = PersistedMirrorVaultCbor {
            schema_version: STORAGE_SCHEMA_VERSION,
            cosigner_id: self.cosigner_id.clone(),
            operator_org: self.operator_org.clone(),
            pk_bytes: ByteArray::new(self.pk_bytes),
            sk_bytes: ByteBuf::from(raw_sk.to_vec()),
            frontiers,
        };
        let result = save_cbor_atomic(vp, &vault, true);
        vault.sk_bytes.as_mut().zeroize();
        result
    }

    pub fn trusted_cosigner_key(&self) -> TrustedCosignerKey {
        TrustedCosignerKey {
            cosigner_id: self.cosigner_id.clone(),
            operator_org_id: self.operator_org.clone(),
            is_ca_cosigner: false,
            sig_alg: MtcCosignerSigAlg::MlDsa44,
            public_key_bytes: self.pk_bytes.to_vec(),
        }
    }

    fn resolve_pinned_ca_pk(&self, track: MtcCaTrack) -> Result<MirrorSource, String> {
        self.pinned_ca_pks
            .get(&track)
            .cloned()
            .ok_or_else(|| format!("MIRROR_CA_PK_NOT_PINNED: track={}", track.slug()))
    }

    fn snapshot_audit_state(
        &self,
        track: MtcCaTrack,
        log_no: u16,
    ) -> Result<(MirrorSource, MtcSingleLogFrontier, u64), String> {
        if !track.allows_log_number(log_no) {
            return Err(format!("MIRROR_LOG_NUMBER_OUTSIDE_TRACK_PARTITION: {log_no}"));
        }
        // Bound accepted `log_no` to a rolling window around the highest audited generation on
        // `track` (`draft-09` §7.5 & §12.2.2, `S3`), preventing unbounded future generation creation.
        let highest_seen = self
            .verified_frontiers
            .keys()
            .filter_map(|&(t, no)| (t == track).then_some(no))
            .max()
            .unwrap_or_else(|| track.initial_log_number());
        let min_allowed = highest_seen
            .saturating_sub(MTC_MAX_LOOKAHEAD_GENERATIONS)
            .max(track.initial_log_number());
        let max_allowed = highest_seen.saturating_add(MTC_MAX_LOOKAHEAD_GENERATIONS);
        if log_no < min_allowed || log_no > max_allowed {
            return Err(format!(
                "MIRROR_LOG_NUMBER_OUTSIDE_ACTIVE_WINDOW: log_no={log_no} outside [{min_allowed}, {max_allowed}]"
            ));
        }
        let ca_pk_arr = self.resolve_pinned_ca_pk(track)?;
        let prev_frontier = self
            .verified_frontiers
            .get(&(track, log_no))
            .copied()
            .unwrap_or_else(|| MtcSingleLogFrontier::new(log_no));
        Ok((ca_pk_arr, prev_frontier, self.pen))
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_audited_and_sign(
        &mut self,
        track: MtcCaTrack,
        log_no: u16,
        base_prev_size: u64,
        staged_frontier: Option<MtcSingleLogFrontier>,
        cp: &MtcCheckpoint,
        right_needed: bool,
        witness_timestamp_unix: u64,
    ) -> Result<MirrorCosignBundle, String> {
        let cur_frontier = self
            .verified_frontiers
            .get(&(track, log_no))
            .copied()
            .unwrap_or_else(|| MtcSingleLogFrontier::new(log_no));
        if cp.tree_size < cur_frontier.tree_size {
            return Err("MIRROR_SPLIT_VIEW_TREE_SIZE_REGRESSION".into());
        }
        if cp.tree_size == cur_frontier.tree_size {
            if *cp.root_hash != cur_frontier.root_hash() {
                return Err("MIRROR_SPLIT_VIEW_SAME_SIZE_ROOT_MISMATCH".into());
            }
        } else if let Some(next_frontier) = staged_frontier {
            if cur_frontier.tree_size != base_prev_size {
                return Err("MIRROR_CONCURRENT_FRONTIER_ADVANCE_RETRY".into());
            }
            // Persist BEFORE publishing/signing: if `persist_vault()` fails, restore the exact
            // previous in-memory frontier so a retry never hits the same-size signing shortcut
            // on an unpersisted tree head (`M02`).
            let prev_entry = self.verified_frontiers.insert((track, log_no), next_frontier);
            if let Err(e) = self.persist_vault() {
                match prev_entry {
                    Some(old) => {
                        self.verified_frontiers.insert((track, log_no), old);
                    }
                    None => {
                        self.verified_frontiers.remove(&(track, log_no));
                    }
                }
                return Err(e);
            }
        }

        let ca_id = track.ca_id(self.pen);
        let log_id = ca_id.issuance_log_id(log_no)?;
        let sk = &self.signing_key;
        let cp_sig = sign_cosigned_subtree_mldsa44(
            sk,
            &CosignedSubtree {
                cosigner_id: self.cosigner_id.clone(),
                timestamp: witness_timestamp_unix,
                log_id: log_id.clone(),
                start: 0,
                end: cp.tree_size,
                subtree_hash: *cp.root_hash,
            },
        )?;
        let checkpoint_sig = MtcCosignature {
            cosigner_id: self.cosigner_id.clone(),
            signature: ByteBuf::from(cp_sig),
        };
        let left_covering_sig = if cp.left_covering.start < cp.left_covering.end {
            let s = sign_cosigned_subtree_mldsa44(
                sk,
                &CosignedSubtree {
                    cosigner_id: self.cosigner_id.clone(),
                    timestamp: 0,
                    log_id: log_id.clone(),
                    start: cp.left_covering.start,
                    end: cp.left_covering.end,
                    subtree_hash: *cp.left_covering.subtree_hash,
                },
            )?;
            Some(MtcCosignature {
                cosigner_id: self.cosigner_id.clone(),
                signature: ByteBuf::from(s),
            })
        } else {
            None
        };
        let right_covering_sig = if right_needed {
            let s = sign_cosigned_subtree_mldsa44(
                sk,
                &CosignedSubtree {
                    cosigner_id: self.cosigner_id.clone(),
                    timestamp: 0,
                    log_id,
                    start: cp.right_covering.start,
                    end: cp.right_covering.end,
                    subtree_hash: *cp.right_covering.subtree_hash,
                },
            )?;
            Some(MtcCosignature {
                cosigner_id: self.cosigner_id.clone(),
                signature: ByteBuf::from(s),
            })
        } else {
            None
        };

        Ok(MirrorCosignBundle {
            checkpoint_sig,
            left_covering_sig,
            right_covering_sig,
            witness_timestamp_unix,
        })
    }

    /// Pulls `/mtc/{track}/{log_no}/{checkpoint,landmarks,consistency,tile/entries/*}` from `addr`,
    /// verifies the pinned CA Cosigner signature, same-size root equality, append-only consistency,
    /// leaf-by-leaf incremental root matching via [`MtcSingleLogFrontier`], and covering-subtree
    /// proofs, persists the frontier, and returns BOTH checkpoint (`witness_timestamp_unix > 0`) AND
    /// covering-subtree (`timestamp == 0`) `ML-DSA-44` cosignatures (`M03`, `MT-05..08`).
    pub fn pull_audit_and_cosign_bundle_for_track(
        &mut self,
        addr: SocketAddr,
        track: MtcCaTrack,
        log_no: u16,
        witness_now_unix: u64,
    ) -> Result<(MtcCheckpoint, MirrorCosignBundle), String> {
        let witness_ts = witness_now_unix.max(1);
        let (ca_pk_arr, prev_frontier, pen) = self.snapshot_audit_state(track, log_no)?;
        let (cp, staged_frontier, right_needed) = audit_upstream_mtc_log_without_lock(
            addr,
            track,
            log_no,
            pen,
            ca_pk_arr,
            prev_frontier,
            witness_ts,
        )?;
        let bundle = self.commit_audited_and_sign(
            track,
            log_no,
            prev_frontier.tree_size,
            staged_frontier,
            &cp,
            right_needed,
            witness_ts,
        )?;
        Ok((cp, bundle))
    }

    /// Convenience wrapper auditing `self.track` at `log_no` and returning `(checkpoint, checkpoint_sig)`.
    pub fn pull_audit_and_cosign_over_http(
        &mut self,
        addr: SocketAddr,
        log_no: u16,
        now_unix: u64,
    ) -> Result<(MtcCheckpoint, MtcCosignature), String> {
        let track = self.track;
        let (cp, bundle) =
            self.pull_audit_and_cosign_bundle_for_track(addr, track, log_no, now_unix)?;
        Ok((cp, bundle.checkpoint_sig))
    }
}

/// Lock-free upstream HTTP pull and cryptographic audit (`MT-06`: executes completely outside the
/// mirror daemon's frontier `Mutex` so slow upstream network I/O never stalls other threads).
fn audit_upstream_mtc_log_without_lock(
    addr: SocketAddr,
    track: MtcCaTrack,
    log_no: u16,
    pen: u64,
    source: MirrorSource,
    prev_frontier: MtcSingleLogFrontier,
    witness_now_unix: u64,
) -> Result<(MtcCheckpoint, Option<MtcSingleLogFrontier>, bool), String> {
    let ca_id = track.ca_id(pen);
    let ca_pk = &source.ca_pk;
    let slug = track.slug();
    let (status_cp, cp_bytes) = source.get(
        addr,
        &format!("/mtc/{slug}/{log_no}/checkpoint"),
        Some("application/cbor"),
    )?;
    if status_cp != 200 {
        return Err(format!("MIRROR_HTTP_CHECKPOINT_STATUS_{status_cp}"));
    }
    let cp: MtcCheckpoint =
        cbor2::from_slice(&cp_bytes).map_err(|e| format!("MIRROR_DECODE_CHECKPOINT: {e}"))?;
    if cp.ca_id != ca_id || cp.log_number != log_no || cp.timestamp_unix == 0 {
        return Err("MIRROR_CHECKPOINT_ORIGIN_OR_TIMESTAMP_MISMATCH".into());
    }
    cp.validate_covering_ranges()?;
    if witness_now_unix.abs_diff(cp.timestamp_unix) > MIRROR_MAX_CLOCK_SKEW_SECS {
        return Err(format!(
            "MIRROR_CHECKPOINT_CLOCK_SKEW_EXCEEDED: witness={witness_now_unix}, ca={}",
            cp.timestamp_unix
        ));
    }

    let log_id = ca_id.issuance_log_id(log_no)?;
    verify_ca_cosig_in_list(
        &ca_id,
        ca_pk,
        &CosignedSubtree {
            cosigner_id: ca_id.clone(),
            timestamp: cp.timestamp_unix,
            log_id: log_id.clone(),
            start: 0,
            end: cp.tree_size,
            subtree_hash: *cp.root_hash,
        },
        &cp.checkpoint_signatures,
    )?;
    if cp.left_covering.start < cp.left_covering.end {
        verify_ca_cosig_in_list(
            &ca_id,
            ca_pk,
            &CosignedSubtree {
                cosigner_id: ca_id.clone(),
                timestamp: 0,
                log_id: log_id.clone(),
                start: cp.left_covering.start,
                end: cp.left_covering.end,
                subtree_hash: *cp.left_covering.subtree_hash,
            },
            &cp.left_subtree_signatures,
        )?;
    }
    let right_needed = cp.right_covering.start < cp.right_covering.end
        && !(cp.left_covering.start == 0
            && cp.left_covering.end == cp.tree_size
            && cp.right_covering.start == cp.right_covering.end);
    if right_needed {
        verify_ca_cosig_in_list(
            &ca_id,
            ca_pk,
            &CosignedSubtree {
                cosigner_id: ca_id.clone(),
                timestamp: 0,
                log_id,
                start: cp.right_covering.start,
                end: cp.right_covering.end,
                subtree_hash: *cp.right_covering.subtree_hash,
            },
            &cp.right_subtree_signatures,
        )?;
    }

    let prev_size = prev_frontier.tree_size;
    let prev_root = prev_frontier.root_hash();
    if cp.tree_size < prev_size {
        return Err("MIRROR_SPLIT_VIEW_TREE_SIZE_REGRESSION".into());
    }
    // `P3`: Prune redundant `/landmarks` & `/consistency` HTTP round-trips in steady state:
    // Folding audited unseen entries `[prev_size, cp.tree_size)` directly onto locally persisted
    // `prev_frontier` and verifying `staged_frontier.root_hash() == *cp.root_hash` already proves
    // prefix extension from `prev_frontier` (`prev_root`)! Retain `audited_new_leaves` so any
    // covering subtree `[s, e)` inside `[prev_size, cp.tree_size)` folds locally in memory.
    let mut audited_new_leaves: Vec<[u8; 32]> = Vec::new();
    let next_frontier_opt = if cp.tree_size == prev_size {
        if *cp.root_hash != prev_root {
            return Err("MIRROR_SPLIT_VIEW_SAME_SIZE_ROOT_MISMATCH".into());
        }
        None
    } else {
        let delta_len = usize::try_from(cp.tree_size - prev_size).unwrap_or(0);
        if delta_len <= 65_536 {
            audited_new_leaves.reserve(delta_len);
        }
        let mut staged_frontier = prev_frontier;
        let first_tile = prev_size / (MTC_TILE_WIDTH as u64);
        let skip_in_first_tile = (prev_size % (MTC_TILE_WIDTH as u64)) as usize;
        let total_full_tiles = cp.tree_size / (MTC_TILE_WIDTH as u64);
        let rem_entries = (cp.tree_size % (MTC_TILE_WIDTH as u64)) as u16;
        for t_idx in first_tile..total_full_tiles {
            let rel = format_c2sp_entry_bundle_path(t_idx, None);
            let (st_t, bundle) = source.get(addr, &format!("/mtc/{slug}/{log_no}/{rel}"), None)?;
            if st_t != 200 {
                return Err(format!("MIRROR_HTTP_FULL_ENTRY_TILE_STATUS_{st_t}"));
            }
            let skip = if t_idx == first_tile {
                skip_in_first_tile
            } else {
                0
            };
            crate::mtc_plants::tiled_log::audit_and_fold_entry_bundle_with_leaves(
                &bundle,
                MTC_TILE_WIDTH,
                skip,
                track,
                &ca_id,
                &mut staged_frontier,
                (delta_len <= 65_536).then_some(&mut audited_new_leaves),
            )?;
        }
        if rem_entries > 0 {
            let rel = format_c2sp_entry_bundle_path(total_full_tiles, Some(rem_entries));
            let (st_t, bundle) = source.get(addr, &format!("/mtc/{slug}/{log_no}/{rel}"), None)?;
            if st_t != 200 {
                return Err(format!("MIRROR_HTTP_PARTIAL_ENTRY_TILE_STATUS_{st_t}"));
            }
            let skip = if total_full_tiles == first_tile {
                skip_in_first_tile
            } else {
                0
            };
            crate::mtc_plants::tiled_log::audit_and_fold_entry_bundle_with_leaves(
                &bundle,
                rem_entries as usize,
                skip,
                track,
                &ca_id,
                &mut staged_frontier,
                (delta_len <= 65_536).then_some(&mut audited_new_leaves),
            )?;
        }
        if staged_frontier.tree_size != cp.tree_size || staged_frontier.root_hash() != *cp.root_hash {
            return Err("MIRROR_INCREMENTAL_LEAF_ROOT_HASH_MISMATCH".into());
        }
        Some(staged_frontier)
    };

    let ((exp_ls, exp_le), (exp_rs, exp_re)) =
        find_covering_subtrees(cp.prev_tree_size, cp.tree_size)?;
    if (cp.left_covering.start, cp.left_covering.end) != (exp_ls, exp_le)
        || (cp.right_covering.start, cp.right_covering.end) != (exp_rs, exp_re)
    {
        return Err("MIRROR_COVERING_SUBTREE_BOUNDS_MISMATCH".into());
    }
    for (s, e, sub_hash) in [
        (
            cp.left_covering.start,
            cp.left_covering.end,
            *cp.left_covering.subtree_hash,
        ),
        (
            cp.right_covering.start,
            cp.right_covering.end,
            *cp.right_covering.subtree_hash,
        ),
    ] {
        if s < e {
            if !is_valid_subtree_in_tree(s, e, cp.tree_size) {
                return Err("MIRROR_INVALID_COVERING_SUBTREE_RANGE".into());
            }
            if s == 0 && e == cp.tree_size {
                if sub_hash != *cp.root_hash {
                    return Err("MIRROR_FULL_COVERING_SUBTREE_HASH_MISMATCH".into());
                }
            } else if s == 0 && e == prev_size {
                if sub_hash != prev_root {
                    return Err("MIRROR_PREV_ROOT_COVERING_SUBTREE_HASH_MISMATCH".into());
                }
            } else if s >= prev_size
                && e <= cp.tree_size
                && (e - s).is_power_of_two()
                && !audited_new_leaves.is_empty()
            {
                let rel_s = (s - prev_size) as usize;
                let rel_e = (e - prev_size) as usize;
                let local_h = crate::mtc_plants::tiled_log::fold_power_of_two_hashes(
                    &audited_new_leaves[rel_s..rel_e],
                );
                if sub_hash != local_h {
                    return Err("MIRROR_COVERING_SUBTREE_LOCAL_HASH_MISMATCH".into());
                }
            } else {
                let (st_sub, sub_proof) = source.get(
                    addr,
                    &format!(
                        "/mtc/{slug}/{log_no}/consistency?start={s}&end={e}&new={}",
                        cp.tree_size
                    ),
                    None,
                )?;
                if st_sub != 200 {
                    return Err(format!("MIRROR_COVERING_CONSISTENCY_STATUS_{st_sub}"));
                }
                verify_subtree_consistency_proof(
                    cp.tree_size,
                    s,
                    e,
                    &sub_hash,
                    &*cp.root_hash,
                    &sub_proof,
                )
                .map_err(|e| format!("MIRROR_COVERING_SUBTREE_PROOF_FAILED: {e:?}"))?;
            }
        }
    }

    Ok((cp, next_frontier_opt, right_needed))
}

/// Independent TCP/HTTP Mirror Cosigner daemon (`M02`, `M03`, `MT-05..08`).
///
/// Owns its isolated `ML-DSA-44` private key (`0o600` vault), pinned upstream `source_http_addr`,
/// pinned CA Cosigner `ML-DSA-44` public keys, and audited [`MtcSingleLogFrontier`] state in a
/// separate service listener; rejects unauthenticated, SSRF, or oversized HTTP requests.
pub struct MtcMirrorCosignerDaemon;

impl MtcMirrorCosignerDaemon {
    pub fn spawn(
        bind_addr: &str,
        vault_path: Option<PathBuf>,
        cosigner_id: TrustAnchorId,
        operator_org: impl Into<String>,
        pen: u64,
        pinned_source_http_addr: SocketAddr,
        pinned_ca_pks: BTreeMap<MtcCaTrack, [u8; ML_DSA_44_PK_BYTES]>,
    ) -> Result<(ExternalMirrorCosignerEndpoint, MtcMirrorCosignerDaemonHandle), String> {
        if pinned_ca_pks.is_empty() {
            return Err("MIRROR_DAEMON_REQUIRES_PINNED_CA_PKS".into());
        }
        let org = operator_org.into();
        let mut client = MtcHttpMirrorCosignerClient::load_or_generate_isolated(
            vault_path,
            cosigner_id.clone(),
            org.clone(),
            pen,
        )?;
        for (&track, &pk) in &pinned_ca_pks {
            client.pin_ca_public_key(track, pk);
        }
        let pk_bytes = client.pk_bytes;
        let listener = TcpListener::bind(bind_addr)
            .map_err(|e| format!("bind MtcMirrorCosignerDaemon {bind_addr}: {e}"))?;
        let rpc_addr = listener.local_addr().map_err(|e| e.to_string())?;
        let stop_flag = Arc::new(AtomicBool::new(false));
        let online_flag = Arc::new(AtomicBool::new(true));
        let stop_srv = Arc::clone(&stop_flag);
        let online_srv = Arc::clone(&online_flag);
        if client.pinned_ca_pks.len() != pinned_ca_pks.len() {
            return Err("MIRROR_INVALID_CA_ML_DSA_44_PK".into());
        }
        let pinned_map = Arc::new(client.pinned_ca_pks.clone());
        let shared_client = Arc::new(Mutex::new(client));
        let replay_nonces: Arc<Mutex<VecDeque<([u8; 16], u64)>>> =
            Arc::new(Mutex::new(VecDeque::new()));
        let active_workers = Arc::new(AtomicUsize::new(0));
        let (conn_tx, conn_rx) =
            std::sync::mpsc::sync_channel::<TcpStream>(MAX_MIRROR_CONCURRENT_CONNS);
        let shared_rx = Arc::new(Mutex::new(conn_rx));
        let serve_mirror_conn = {
            let client_arc = Arc::clone(&shared_client);
            let pinned_arc = Arc::clone(&pinned_map);
            let nonces_arc = Arc::clone(&replay_nonces);
            let stop_w = Arc::clone(&stop_srv);
            let online_w = Arc::clone(&online_srv);
            Arc::new(move |stream: TcpStream| {
                let mut reader = BufReader::new(stream);
                let mut reqs_served = 0usize;
                loop {
                    if stop_w.load(Ordering::Relaxed) || !online_w.load(Ordering::Relaxed) {
                        break;
                    }
                    let timeout = if reqs_served == 0 {
                        MIRROR_HTTP_DEADLINE
                    } else {
                        HTTP_KEEP_ALIVE_IDLE_TIMEOUT
                    };
                    let deadline = Instant::now() + timeout;
                    set_http_keep_alive_for_current_request(false);
                    let req = match read_http_request_from_persistent_reader(
                        &mut reader,
                        deadline,
                        MAX_MIRROR_RPC_BODY_BYTES,
                    ) {
                        Ok(r) => r,
                        Err(HttpReadError::PayloadTooLarge) => {
                            write_http_response(
                                reader.get_mut(),
                                413,
                                "Payload Too Large",
                                "text/plain",
                                &[],
                                b"MIRROR_RPC_PAYLOAD_TOO_LARGE",
                            );
                            break;
                        }
                        Err(HttpReadError::Malformed) => break,
                    };
                    if !online_w.load(Ordering::SeqCst) {
                        write_http_response(
                            reader.get_mut(),
                            503,
                            "Service Unavailable",
                            "text/plain",
                            &[],
                            b"MIRROR_COSIGNER_OFFLINE",
                        );
                        break;
                    }
                    let allow_ka = req.client_allows_keep_alive()
                        && reqs_served + 1 < MAX_HTTP_KEEP_ALIVE_REQS
                        && !stop_w.load(Ordering::Relaxed);
                    set_http_keep_alive_for_current_request(allow_ka);
                    reqs_served += 1;

                    if req.method != "POST" || req.path != "/cosign" {
                        write_http_response(
                            reader.get_mut(),
                            404,
                            "Not Found",
                            "text/plain",
                            &[],
                            b"not found",
                        );
                        if !take_http_keep_alive_after_response() {
                            break;
                        }
                        continue;
                    }
                    let rpc_req: MirrorCosignRpcRequest = match cbor2::from_slice(&req.body) {
                        Ok(r) => r,
                        Err(e) => {
                            write_http_response(
                                reader.get_mut(),
                                400,
                                "Bad Request",
                                "text/plain",
                                &[],
                                e.to_string().as_bytes(),
                            );
                            if !take_http_keep_alive_after_response() {
                                break;
                            }
                            continue;
                        }
                    };
                    let Some(MirrorSource { ca_pk, .. }) = pinned_arc.get(&rpc_req.track) else {
                        write_http_response(
                            reader.get_mut(),
                            403,
                            "Forbidden",
                            "text/plain",
                            &[],
                            b"MIRROR_TRACK_CA_NOT_PINNED",
                        );
                        if !take_http_keep_alive_after_response() {
                            break;
                        }
                        continue;
                    };
                    let mirror_now = unix_now_secs().max(1);
                    if mirror_now.abs_diff(rpc_req.request_unix_secs) > MIRROR_MAX_CLOCK_SKEW_SECS {
                        write_http_response(
                            reader.get_mut(),
                            401,
                            "Unauthorized",
                            "text/plain",
                            &[],
                            b"MIRROR_AUTH_TIMESTAMP_SKEW",
                        );
                        if !take_http_keep_alive_after_response() {
                            break;
                        }
                        continue;
                    }
                    let Ok(sig_arr) =
                        <[u8; ML_DSA_44_SIG_BYTES]>::try_from(rpc_req.ca_auth_sig.as_slice())
                    else {
                        write_http_response(
                            reader.get_mut(),
                            401,
                            "Unauthorized",
                            "text/plain",
                            &[],
                            b"MIRROR_AUTH_SIG_LEN_INVALID",
                        );
                        if !take_http_keep_alive_after_response() {
                            break;
                        }
                        continue;
                    };
                    let auth_msg = encode_mirror_cosign_auth_msg(
                        rpc_req.track,
                        rpc_req.log_no,
                        rpc_req.request_unix_secs,
                        &rpc_req.request_nonce,
                    );
                    if !ca_pk.verify(&auth_msg, &sig_arr, b"") {
                        write_http_response(
                            reader.get_mut(),
                            401,
                            "Unauthorized",
                            "text/plain",
                            &[],
                            b"MIRROR_AUTH_SIGNATURE_INVALID",
                        );
                        if !take_http_keep_alive_after_response() {
                            break;
                        }
                        continue;
                    }
                    {
                        let mut nonces = nonces_arc.lock().unwrap();
                        while let Some(&(_, ts)) = nonces.front() {
                            if mirror_now.saturating_sub(ts) > MIRROR_MAX_CLOCK_SKEW_SECS {
                                nonces.pop_front();
                            } else {
                                break;
                            }
                        }
                        if nonces.iter().any(|(n, _)| n == &*rpc_req.request_nonce) {
                            write_http_response(
                                reader.get_mut(),
                                401,
                                "Unauthorized",
                                "text/plain",
                                &[],
                                b"MIRROR_AUTH_REPLAYED_NONCE",
                            );
                            if !take_http_keep_alive_after_response() {
                                break;
                            }
                            continue;
                        }
                        if nonces.len() >= MIRROR_NONCE_REPLAY_CACHE_CAP {
                            write_http_response(
                                reader.get_mut(),
                                429,
                                "Too Many Requests",
                                "text/plain",
                                &[],
                                b"MIRROR_NONCE_CACHE_FULL",
                            );
                            if !take_http_keep_alive_after_response() {
                                break;
                            }
                            continue;
                        }
                        nonces.push_back((*rpc_req.request_nonce, mirror_now));
                    }

                    let snap_res = client_arc
                        .lock()
                        .unwrap()
                        .snapshot_audit_state(rpc_req.track, rpc_req.log_no);
                    let (ca_pk_snap, prev_frontier, pen_snap) = match snap_res {
                        Ok(v) => v,
                        Err(e) => {
                            write_http_response(
                                reader.get_mut(),
                                422,
                                "Unprocessable Entity",
                                "text/plain",
                                &[],
                                e.as_bytes(),
                            );
                            if !take_http_keep_alive_after_response() {
                                break;
                            }
                            continue;
                        }
                    };

                    let audit_res = audit_upstream_mtc_log_without_lock(
                        pinned_source_http_addr,
                        rpc_req.track,
                        rpc_req.log_no,
                        pen_snap,
                        ca_pk_snap,
                        prev_frontier,
                        mirror_now,
                    );
                    let (cp, staged_frontier, right_needed) = match audit_res {
                        Ok(v) => v,
                        Err(e) => {
                            write_http_response(
                                reader.get_mut(),
                                422,
                                "Unprocessable Entity",
                                "text/plain",
                                &[],
                                e.as_bytes(),
                            );
                            if !take_http_keep_alive_after_response() {
                                break;
                            }
                            continue;
                        }
                    };

                    let commit_res = client_arc.lock().unwrap().commit_audited_and_sign(
                        rpc_req.track,
                        rpc_req.log_no,
                        prev_frontier.tree_size,
                        staged_frontier,
                        &cp,
                        right_needed,
                        mirror_now,
                    );
                    match commit_res {
                        Ok(bundle) => {
                            let body = cbor2::to_canonical_vec(&bundle).unwrap();
                            write_http_response(
                                reader.get_mut(),
                                200,
                                "OK",
                                "application/cbor",
                                &[],
                                &body,
                            );
                        }
                        Err(e) => {
                            write_http_response(
                                reader.get_mut(),
                                422,
                                "Unprocessable Entity",
                                "text/plain",
                                &[],
                                e.as_bytes(),
                            );
                        }
                    }
                    if !take_http_keep_alive_after_response() {
                        break;
                    }
                }
            })
        };

        for _ in 0..4usize {
            let rx_w = Arc::clone(&shared_rx);
            let handler = Arc::clone(&serve_mirror_conn);
            let worker_ctr = Arc::clone(&active_workers);
            thread::spawn(move || loop {
                let next = {
                    let guard = rx_w.lock().unwrap();
                    guard.recv()
                };
                let Ok(stream) = next else { break };
                struct WorkerGuard(Arc<AtomicUsize>);
                impl Drop for WorkerGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::Relaxed);
                    }
                }
                let _guard = WorkerGuard(Arc::clone(&worker_ctr));
                // A panicking request must not shrink the fixed pool.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(stream)));
            });
        }

        thread::spawn(move || {
            for conn in listener.incoming() {
                if stop_srv.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = conn else {
                    continue;
                };
                if !online_srv.load(Ordering::SeqCst) {
                    set_http_keep_alive_for_current_request(false);
                    write_http_response(
                        &mut stream,
                        503,
                        "Service Unavailable",
                        "text/plain",
                        &[],
                        b"MIRROR_COSIGNER_OFFLINE",
                    );
                    continue;
                }
                if active_workers.load(Ordering::Relaxed) >= MAX_MIRROR_CONCURRENT_CONNS {
                    set_http_keep_alive_for_current_request(false);
                    write_http_response(
                        &mut stream,
                        503,
                        "Service Unavailable",
                        "text/plain",
                        &[],
                        b"MIRROR_COSIGNER_BUSY",
                    );
                    continue;
                }
                active_workers.fetch_add(1, Ordering::Relaxed);
                if active_workers.load(Ordering::Relaxed) <= 4 {
                    if let Err(err) = conn_tx.try_send(stream) {
                        active_workers.fetch_sub(1, Ordering::Relaxed);
                        if let std::sync::mpsc::TrySendError::Full(mut s) = err {
                            set_http_keep_alive_for_current_request(false);
                            write_http_response(
                                &mut s,
                                503,
                                "Service Unavailable",
                                "text/plain",
                                &[],
                                b"MIRROR_COSIGNER_BUSY",
                            );
                        }
                    }
                } else {
                    let handler = Arc::clone(&serve_mirror_conn);
                    let worker_ctr = Arc::clone(&active_workers);
                    thread::spawn(move || {
                        struct WorkerGuard(Arc<AtomicUsize>);
                        impl Drop for WorkerGuard {
                            fn drop(&mut self) {
                                self.0.fetch_sub(1, Ordering::Relaxed);
                            }
                        }
                        let _guard = WorkerGuard(worker_ctr);
                        handler(stream);
                    });
                }
            }
            drop(conn_tx);
        });

        let norm_org = org.trim().to_ascii_lowercase();
        Ok((
            ExternalMirrorCosignerEndpoint {
                cosigner_id: cosigner_id.clone(),
                operator_org: norm_org.clone(),
                pk_bytes,
                rpc_addr,
            },
            MtcMirrorCosignerDaemonHandle {
                cosigner_id,
                operator_org: norm_org,
                rpc_addr,
                stop_flag,
                online_flag,
            },
        ))
    }
}

fn verify_ca_cosig_in_list(
    ca_id: &TrustAnchorId,
    ca_pk: &ml_dsa_44::PublicKey,
    target: &CosignedSubtree,
    sigs: &[MtcCosignature],
) -> Result<(), String> {
    let Some(ca_sig) = sigs.iter().find(|s| &s.cosigner_id == ca_id) else {
        return Err("MIRROR_CHECKPOINT_MISSING_CA_COSIGNATURE".into());
    };
    let sig_arr: [u8; ML_DSA_44_SIG_BYTES] = ca_sig
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| "MIRROR_CA_COSIG_INVALID_LEN".to_string())?;
    let payload = target.to_signing_bytes()?;
    if !ca_pk.verify(&payload, &sig_arr, b"") {
        return Err("MIRROR_CA_COSIGNATURE_VERIFICATION_FAILED".into());
    }
    Ok(())
}

pub(super) fn verify_mirror_cosig_for_subtree(
    mirror_id: &TrustAnchorId,
    trust: &MtcVerifierContext,
    sub: &CosignedSubtree,
    cosig: &MtcCosignature,
) -> Result<(), String> {
    if &cosig.cosigner_id != mirror_id {
        return Err("MIRROR_RESPONSE_COSIGNER_ID_MISMATCH".into());
    }
    if !trust.verify_mirror_signature(mirror_id, sub, &cosig.signature)? {
        return Err("MIRROR_RESPONSE_SIGNATURE_INVALID".into());
    }
    Ok(())
}

/// Bounded HTTP/1.1 response reader with strict wall-clock deadline, bounded header line lengths,
/// bounded header count, and pre-allocation `Content-Length` cap (`MT-06`).
fn read_bounded_http_response(
    stream: TcpStream,
    deadline: Instant,
    max_body_bytes: usize,
    err_prefix: &str,
) -> Result<(u16, Vec<u8>, Option<TcpStream>), String> {
    let refresh_deadline = |s: &TcpStream, stage: &str| -> Result<(), String> {
        let rem = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| format!("{err_prefix}_DEADLINE_EXCEEDED"))?;
        s.set_read_timeout(Some(rem))
            .map_err(|e| format!("{err_prefix}_{stage}_FAILED: {e}"))
    };
    let read_hdr_line = |reader: &mut BufReader<TcpStream>| -> Result<String, String> {
        refresh_deadline(reader.get_ref(), "READ_HEADER")?;
        let mut buf = Vec::new();
        let n = reader
            .take((MAX_HEADER_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf)
            .map_err(|e| format!("{err_prefix}_READ_HEADER_FAILED: {e}"))?;
        if n == 0 {
            return Err(format!("{err_prefix}_UNEXPECTED_EOF"));
        }
        if buf.len() > MAX_HEADER_LINE_BYTES {
            return Err(format!("{err_prefix}_HEADER_LINE_TOO_LONG"));
        }
        String::from_utf8(buf).map_err(|_| format!("{err_prefix}_HEADER_NOT_UTF8"))
    };

    let mut reader = BufReader::new(stream);
    let status_line = read_hdr_line(&mut reader)?;
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| format!("{err_prefix}_BAD_STATUS_LINE"))?;

    let mut content_len: Option<usize> = None;
    let mut reusable = status_line.starts_with("HTTP/1.1 ");
    let mut header_count = 0usize;
    loop {
        let line = read_hdr_line(&mut reader)?;
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADERS {
            return Err(format!("{err_prefix}_TOO_MANY_HEADERS"));
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("connection")
                && v.split(',').any(|s| s.trim().eq_ignore_ascii_case("close"))
            {
                reusable = false;
            }
            if k.trim().eq_ignore_ascii_case("transfer-encoding") {
                return Err(format!("{err_prefix}_UNSUPPORTED_TRANSFER_ENCODING"));
            }
            if k.trim().eq_ignore_ascii_case("content-length") {
                if content_len.is_some() {
                    return Err(format!("{err_prefix}_DUPLICATE_CONTENT_LENGTH"));
                }
                let parsed: usize = v
                    .trim()
                    .parse()
                    .map_err(|_| format!("{err_prefix}_INVALID_CONTENT_LENGTH"))?;
                if parsed > max_body_bytes {
                    return Err(format!(
                        "{err_prefix}_BODY_TOO_LARGE: {parsed} > {max_body_bytes}"
                    ));
                }
                content_len = Some(parsed);
            }
        }
    }

    let target_cap = content_len.unwrap_or(0).min(64 * 1024);
    let mut body = Vec::with_capacity(target_cap);
    let mut chunk = [0u8; 8192];
    if let Some(expected_len) = content_len {
        while body.len() < expected_len {
            refresh_deadline(reader.get_ref(), "READ_BODY")?;
            let want = (expected_len - body.len()).min(chunk.len());
            let n = reader
                .read(&mut chunk[..want])
                .map_err(|e| format!("{err_prefix}_READ_BODY_FAILED: {e}"))?;
            if n == 0 {
                return Err(format!("{err_prefix}_TRUNCATED_BODY"));
            }
            body.extend_from_slice(&chunk[..n]);
        }
    } else {
        loop {
            refresh_deadline(reader.get_ref(), "READ_BODY")?;
            let n = reader
                .read(&mut chunk)
                .map_err(|e| format!("{err_prefix}_READ_BODY_FAILED: {e}"))?;
            if n == 0 {
                break;
            }
            if body.len() + n > max_body_bytes {
                return Err(format!("{err_prefix}_BODY_TOO_LARGE_NO_CL"));
            }
            body.extend_from_slice(&chunk[..n]);
        }
    }
    let reuse = reusable && content_len.is_some() && reader.buffer().is_empty();
    Ok((status_code, body, reuse.then(|| reader.into_inner())))
}

fn mirror_rpc_idle_pool() -> &'static Mutex<BTreeMap<SocketAddr, Vec<TcpStream>>> {
    static POOL: std::sync::OnceLock<Mutex<BTreeMap<SocketAddr, Vec<TcpStream>>>> =
        std::sync::OnceLock::new();
    POOL.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub(super) fn call_external_mirror_cosigner(
    endpoint: &ExternalMirrorCosignerEndpoint,
    req_cbor: &[u8],
) -> Result<MirrorCosignBundle, String> {
    let deadline = Instant::now() + MIRROR_HTTP_DEADLINE;
    let hdr = format!(
        "POST /cosign HTTP/1.1\r\nHost: {}\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        endpoint.rpc_addr,
        req_cbor.len()
    );
    let send_once = |mut s: TcpStream| -> Result<MirrorCosignBundle, String> {
        let rem = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| format!("MIRROR_RPC_DEADLINE_EXCEEDED({})", endpoint.operator_org))?;
        s.set_write_timeout(Some(rem.min(Duration::from_secs(5))))
            .map_err(|e| format!("MIRROR_RPC_WRITE_FAILED({}): {e}", endpoint.operator_org))?;
        s.write_all(hdr.as_bytes())
            .and_then(|()| s.write_all(req_cbor))
            .map_err(|e| format!("MIRROR_RPC_WRITE_FAILED({}): {e}", endpoint.operator_org))?;
        let (status_code, body, idle_opt) =
            read_bounded_http_response(s, deadline, MAX_MIRROR_RPC_BODY_BYTES, "MIRROR_RPC")?;
        if let Some(reusable_sock) = idle_opt {
            let mut pool = mirror_rpc_idle_pool().lock().unwrap();
            let list = pool.entry(endpoint.rpc_addr).or_default();
            if list.len() < 4 {
                list.push(reusable_sock);
            }
        }
        if status_code != 200 {
            return Err(format!(
                "MIRROR_RPC_REJECTED({}, HTTP {}): {}",
                endpoint.operator_org,
                status_code,
                String::from_utf8_lossy(&body)
            ));
        }
        cbor2::from_slice(&body).map_err(|e| format!("MIRROR_RPC_DECODE_FAILED: {e}"))
    };

    let pooled = mirror_rpc_idle_pool()
        .lock()
        .unwrap()
        .get_mut(&endpoint.rpc_addr)
        .and_then(Vec::pop);
    if let Some(stream) = pooled {
        match send_once(stream) {
            Err(e)
                if e == "MIRROR_RPC_UNEXPECTED_EOF"
                    || e.starts_with("MIRROR_RPC_WRITE_FAILED")
                    || e.starts_with("MIRROR_RPC_READ_HEADER_FAILED") => {}
            other => return other,
        }
    }

    let rem = deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| format!("MIRROR_RPC_DEADLINE_EXCEEDED({})", endpoint.operator_org))?;
    let s = TcpStream::connect_timeout(&endpoint.rpc_addr, rem.min(Duration::from_secs(5)))
        .map_err(|e| format!("MIRROR_RPC_CONNECT_FAILED({}): {e}", endpoint.operator_org))?;
    send_once(s)
}

/// At most one idle connection per pinned source. A stale socket can
/// replay an idempotent GET once, on the original absolute deadline.
#[derive(Clone)]
struct MirrorSource {
    ca_pk: Arc<ml_dsa_44::PublicKey>,
    idle: Arc<Mutex<Option<(SocketAddr, TcpStream)>>>,
}

impl MirrorSource {
    fn get(
        &self,
        addr: SocketAddr,
        path: &str,
        accept: Option<&str>,
    ) -> Result<(u16, Vec<u8>), String> {
        let deadline = Instant::now() + MIRROR_HTTP_DEADLINE;
        let acc = accept
            .map(|a| format!("Accept: {a}\r\n"))
            .unwrap_or_default();
        let req =
            format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n{acc}Connection: keep-alive\r\n\r\n");
        let request = |mut s: TcpStream| -> Result<(u16, Vec<u8>), String> {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or("MIRROR_HTTP_DEADLINE_EXCEEDED")?;
            s.set_write_timeout(Some(remaining.min(Duration::from_secs(5))))
                .map_err(|e| format!("MIRROR_HTTP_WRITE_FAILED: {e}"))?;
            s.write_all(req.as_bytes())
                .map_err(|e| format!("MIRROR_HTTP_WRITE_FAILED: {e}"))?;
            let (status, body, idle) = read_bounded_http_response(
                s,
                deadline,
                MAX_MIRROR_UPSTREAM_BODY_BYTES,
                "MIRROR_HTTP",
            )?;
            if let Some(stream) = idle {
                *self.idle.lock().unwrap() = Some((addr, stream));
            }
            Ok((status, body))
        };
        let cached = self.idle.lock().unwrap().take();
        if let Some((_, stream)) = cached.filter(|(peer, _)| *peer == addr) {
            match request(stream) {
                Err(e)
                    if e == "MIRROR_HTTP_UNEXPECTED_EOF"
                        || e.starts_with("MIRROR_HTTP_WRITE_FAILED")
                        || e.starts_with("MIRROR_HTTP_READ_HEADER_FAILED") => {}
                result => return result,
            }
        }
        let timeout = deadline
            .checked_duration_since(Instant::now())
            .ok_or("MIRROR_HTTP_DEADLINE_EXCEEDED")?;
        let stream = TcpStream::connect_timeout(&addr, timeout.min(Duration::from_secs(5)))
            .map_err(|e| format!("MIRROR_HTTP_CONNECT_FAILED: {e}"))?;
        request(stream)
    }
}
