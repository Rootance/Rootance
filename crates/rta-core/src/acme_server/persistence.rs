use super::*;
use crate::mtc_plants::tiled_log::{MtcPublicationDelta, MtcPublicationMark};

impl AcmeGatewayState {
    pub(crate) fn mark_wal_account(&self, id: AccountId) {
        self.wal_tracker.lock().unwrap().dirty.accounts.insert(id);
    }

    pub(crate) fn mark_wal_order(&self, id: &str) {
        self.wal_tracker
            .lock()
            .unwrap()
            .dirty
            .orders
            .insert(id.to_string());
    }

    pub(crate) fn mark_wal_authz(&self, id: &str) {
        self.wal_tracker
            .lock()
            .unwrap()
            .dirty
            .authzs
            .insert(id.to_string());
    }

    pub(crate) fn mark_wal_chall(&self, id: &str) {
        self.wal_tracker
            .lock()
            .unwrap()
            .dirty
            .challs
            .insert(id.to_string());
    }

    pub(crate) fn mark_wal_pem_chain(&self, cert_id: &str) {
        self.wal_tracker
            .lock()
            .unwrap()
            .dirty
            .pem_chains
            .insert(cert_id.to_string());
    }

    pub(crate) fn mark_wal_cert_owner(&self, cert_id: &str) {
        self.wal_tracker
            .lock()
            .unwrap()
            .dirty
            .cert_owners
            .insert(cert_id.to_string());
    }

    pub(crate) fn mark_wal_ari(&self, ari_id: &str) {
        self.wal_tracker
            .lock()
            .unwrap()
            .dirty
            .ari_meta
            .insert(ari_id.to_string());
    }

    pub(crate) fn mark_wal_mtc_cert(&self, cert_id: &str) {
        self.wal_tracker
            .lock()
            .unwrap()
            .dirty
            .mtc_certs
            .insert(cert_id.to_string());
    }

    pub(crate) fn mark_wal_pending_mtc_upsert(&self, order_id: &str) {
        let mut t = self.wal_tracker.lock().unwrap();
        t.dirty.removed_pending_mtc.remove(order_id);
        t.dirty.pending_mtc.insert(order_id.to_string());
    }

    pub(crate) fn mark_wal_pending_mtc_remove(&self, order_id: &str) {
        let mut t = self.wal_tracker.lock().unwrap();
        t.dirty.pending_mtc.remove(order_id);
        t.dirty.removed_pending_mtc.insert(order_id.to_string());
    }

    pub(crate) fn mark_wal_force_compact(&self) {
        self.wal_tracker.lock().unwrap().dirty.force_full_compact = true;
    }

    fn build_delta_meta_cbor(
        &self,
        tracker: &GatewayWalTracker,
    ) -> Result<(GatewayWalDeltaMetaCbor, Option<Vec<u8>>), String> {
        let mtc_anchor = self.mtc_disk_anchor()?;
        let mtc_disk_anchor = mtc_anchor
            .clone()
            .filter(|_| tracker.last_persisted_mtc_anchor != mtc_anchor)
            .map(ByteBuf::from);
        let crl_changed = self.last_crl_number != tracker.last_persisted_crl_number
            || self.crl_this_update_unix != tracker.last_persisted_crl_unix;
        let latest_crl_der = crl_changed.then(|| ByteBuf::from(self.latest_crl_der.clone()));
        let new_pki_headers: Vec<PkiBlockHeader> = self
            .blocks
            .iter()
            .filter(|h| h.height > tracker.last_persisted_pki_block_height)
            .cloned()
            .collect();
        let d = &tracker.dirty;
        Ok((
            GatewayWalDeltaMetaCbor {
                latest_crl_der,
            mtc_window_id: self.mtc_window_id,
            next_tkd_session: self.next_tkd_session,
            sponsor_accounts: self
                .sponsor_accounts
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect(),
            new_pki_headers,
            upserted_accounts: d
                .accounts
                .iter()
                .filter_map(|id| self.accounts.get(id).cloned())
                .collect(),
            upserted_orders: d
                .orders
                .iter()
                .filter_map(|id| self.orders.get(id).cloned())
                .collect(),
            upserted_authzs: d
                .authzs
                .iter()
                .filter_map(|id| self.authzs.get(id).cloned())
                .collect(),
            upserted_challs: d
                .challs
                .iter()
                .filter_map(|id| self.chall_to_authz.get(id).map(|v| (id.clone(), v.clone())))
                .collect(),
            upserted_pem_chains: d
                .pem_chains
                .iter()
                .filter_map(|id| {
                    self.issued_certs_pem_chain
                        .get(id)
                        .map(|v| (id.clone(), v.clone()))
                })
                .collect(),
            upserted_cert_owners: d
                .cert_owners
                .iter()
                .filter_map(|id| self.cert_id_to_account.get(id).map(|&v| (id.clone(), v)))
                .collect(),
            upserted_ari_meta: d
                .ari_meta
                .iter()
                .filter_map(|id| self.cert_ari_by_id.get(id).cloned())
                .collect(),
            last_crl_number: self.last_crl_number,
            crl_this_update_unix: self.crl_this_update_unix,
            upserted_mtc_certs: d
                .mtc_certs
                .iter()
                .filter_map(|id| self.issued_mtc_certs.get(id).cloned())
                .collect(),
            mtc_last_landmark_unix: self
                .mtc_last_landmark_unix
                .iter()
                .map(|(&t, &ts)| (t, ts))
                .collect(),
            upserted_pending_mtc: d
                .pending_mtc
                .iter()
                .filter_map(|id| self.pending_settled_mtc_orders.get(id).cloned())
                .collect(),
            removed_pending_mtc: d.removed_pending_mtc.iter().cloned().collect(),
            mtc_disk_anchor,
            mtc_published: self
                .chain
                .cert_registry
                .mtc_logs
                .published_since(&tracker.last_persisted_mtc_publication),
        },
        mtc_anchor,
        ))
    }

    /// Reference to the on-disk MTC store, `None` when the logs live in memory only.
    fn mtc_disk_anchor(&self) -> Result<Option<Vec<u8>>, String> {
        let logs = &self.chain.cert_registry.mtc_logs;
        logs.is_disk_backed()
            .then(|| logs.to_disk_anchor_bytes())
            .transpose()
    }

    /// Writes a full compacted `<data_dir>/state.cbor` checkpoint and truncates `<data_dir>/gateway.wal` (`MT-02`).
    pub fn persist_full_compacted_snapshot(&self) {
        let Some(ref dir) = self.config.data_dir else {
            return;
        };
        let mut tracker = self.wal_tracker.lock().unwrap();
        let _ = self.persist_full_compacted_snapshot_locked(dir, &mut tracker);
    }

    fn persist_full_compacted_snapshot_locked(
        &self,
        dir: &Path,
        tracker: &mut GatewayWalTracker,
    ) -> Result<(), String> {
        let snap = GatewayPersistentSnapshot {
            schema_version: STORAGE_SCHEMA_VERSION,
            root_cert_der: ByteBuf::from(self.chain.root_cert_der.clone()),
            ica_cert_der: ByteBuf::from(self.chain.ica_cert_der.clone()),
            latest_crl_der: ByteBuf::from(self.latest_crl_der.clone()),
            mtc_window_id: self.mtc_window_id,
            next_tkd_session: self.next_tkd_session,
            sponsor_accounts: self
                .sponsor_accounts
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect(),
            blocks: self.blocks.clone(),
            accounts: self.accounts.values().cloned().collect(),
            orders: self.orders.values().cloned().collect(),
            authzs: self.authzs.values().cloned().collect(),
            chall_to_authz: self
                .chall_to_authz
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            issued_certs_pem_chain: self
                .issued_certs_pem_chain
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            cert_id_to_account: self
                .cert_id_to_account
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect(),
            cert_ari_meta: self.cert_ari_by_id.values().cloned().collect(),
            chain_snapshot: self.chain.export_ledger_snapshot(),
            last_crl_number: self.last_crl_number,
            crl_this_update_unix: self.crl_this_update_unix,
            issued_mtc_certs: self.issued_mtc_certs.values().cloned().collect(),
            mtc_last_landmark_unix: self
                .mtc_last_landmark_unix
                .iter()
                .map(|(&t, &ts)| (t, ts))
                .collect(),
            pending_settled_mtc_orders: self
                .pending_settled_mtc_orders
                .values()
                .cloned()
                .collect(),
        };
        let path = state_snapshot_path(dir);
        save_compact_cbor_atomic(&path, &snap, false).map_err(|e| {
            let msg = format!("failed to persist {}: {}", path.display(), e);
            eprintln!("[rta-core] WARNING: {msg}");
            msg
        })?;
        let wal_path = gateway_wal_path(dir);
        let f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&wal_path)
            .map_err(|e| {
                let msg = format!("failed to reset {}: {}", wal_path.display(), e);
                eprintln!("[rta-core] WARNING: {msg}");
                msg
            })?;
        f.sync_data().map_err(|e| {
            let msg = format!("failed to fsync reset {}: {}", wal_path.display(), e);
            eprintln!("[rta-core] WARNING: {msg}");
            msg
        })?;
        tracker.wal_file = Some(Arc::new(f));
        tracker.sync.reset();
        tracker.last_persisted_chain_height = self.chain.height;
        tracker.last_persisted_header_hash = self.chain.last_block_header_hash;
        tracker.last_persisted_pki_block_height = self.blocks.last().map_or(0, |h| h.height);
        tracker.last_persisted_crl_number = self.last_crl_number;
        tracker.last_persisted_crl_unix = self.crl_this_update_unix;
        tracker.last_persisted_mtc_anchor = self.mtc_disk_anchor()?;
        tracker.last_persisted_mtc_publication = self.chain.cert_registry.mtc_logs.publication_mark();
        tracker.frames_since_compact = 0;
        tracker.dirty.clear();
        tracker.initialized = true;
        self.chain
            .arm_wal_baseline_state_root(self.chain.v8_state_root());
        Ok(())
    }

    /// Persists gateway + chain ledger mutations incrementally (`O(Δ)` `GWL2` delta frame) to
    /// `<data_dir>/gateway.wal` (or falls back to atomic full snapshot compaction) (`M13`, `P2`).
    pub fn try_persist_snapshot(&self) -> Result<(), String> {
        match self.append_wal_frame()? {
            // The failed sync marked the WAL broken, so this call writes a full snapshot.
            Some(pending) if pending.wait().is_err() => self.append_wal_frame().map(drop),
            _ => Ok(()),
        }
    }

    fn has_unsealed_mtc_mutation(&self) -> bool {
        let root = self.chain.cert_registry.root();
        if let Some(block) = self.chain.finalized_chain.last() {
            return block.ct_mmb_root != root;
        }
        // Restoring a snapshot clears full blocks but retains their summaries.
        match self.chain.block_summaries.last() {
            Some(head) => {
                head.height != self.chain.height || head.ct_mmb_root_hex != hex::encode(root)
            }
            None => root != [0; 32],
        }
    }

    /// Writes the pending mutations without waiting for the disk. They are durable once the
    /// returned [`PendingWalSync::wait`] succeeds, which needs no gateway lock, or already if
    /// `None` is returned.
    pub(super) fn append_wal_frame(&self) -> Result<Option<PendingWalSync>, String> {
        let Some(ref dir) = self.config.data_dir else {
            self.wal_tracker.lock().unwrap().dirty.clear();
            return Ok(None);
        };
        let mut tracker = self.wal_tracker.lock().unwrap();
        let cur_state_root = self.chain.v8_state_root();
        let expected_baseline = *self.chain.wal_baseline_state_root.lock().unwrap();
        if !tracker.initialized
            || tracker.dirty.force_full_compact
            || tracker.sync.broken.load(Ordering::SeqCst)
            || tracker.frames_since_compact + 1 >= GATEWAY_WAL_COMPACT_INTERVAL
            || !self.chain.pending_system_ops.is_empty()
            || self.chain.height < tracker.last_persisted_chain_height
            || self.chain.wal_unjournaled_mutation.load(Ordering::SeqCst)
            || self.has_unsealed_mtc_mutation()
            || expected_baseline != Some(cur_state_root)
        {
            return self.compact_locked(dir, &mut tracker);
        }

        let delta_blocks_res: Result<Vec<PersistedWalBlockCbor>, String> =
            if self.chain.height == tracker.last_persisted_chain_height {
                if self.chain.last_block_header_hash != tracker.last_persisted_header_hash {
                    Err("same-height header hash mismatch".into())
                } else {
                    Ok(Vec::new())
                }
            } else {
                let slice: Vec<&FinalizedPublicBlock> = self
                    .chain
                    .finalized_chain
                    .iter()
                    .filter(|b| b.height > tracker.last_persisted_chain_height)
                    .collect();
                if slice.is_empty() || slice.last().unwrap().height != self.chain.height {
                    Err("missing finalized blocks in memory".into())
                } else {
                    let mut prev_hash = tracker.last_persisted_header_hash;
                    let mut out = Vec::with_capacity(slice.len());
                    let mut link_err: Option<String> = None;
                    for b in slice {
                        if b.prev_block_hash != prev_hash {
                            link_err = Some("WAL delta block hash linkage gap".into());
                            break;
                        }
                        prev_hash = b.header_hash();
                        let b_next_bid = self
                            .chain
                            .block_next_bundle_ids
                            .get(&b.height)
                            .copied()
                            .unwrap_or(self.chain.next_bundle_id);
                        match PersistedWalBlockCbor::from_block(b, b_next_bid) {
                            Ok(wb) => out.push(wb),
                            Err(e) => {
                                link_err = Some(e);
                                break;
                            }
                        }
                    }
                    match link_err {
                        Some(e) => Err(e),
                        None if prev_hash != self.chain.last_block_header_hash => {
                            Err("WAL head hash mismatch".into())
                        }
                        None => Ok(out),
                    }
                }
            };
        let (Ok(new_blocks), Ok((delta_meta, mtc_anchor))) =
            (delta_blocks_res, self.build_delta_meta_cbor(&tracker))
        else {
            return self.compact_locked(dir, &mut tracker);
        };

        let frame = GatewayWalDeltaFrameCbor {
            base_height: tracker.last_persisted_chain_height,
            target_height: self.chain.height,
            new_blocks,
            meta: delta_meta,
        };
        let Ok(payload) = cbor2::to_canonical_vec(&frame) else {
            return self.compact_locked(dir, &mut tracker);
        };
        let Ok(len_u32) = u32::try_from(payload.len()) else {
            return self.compact_locked(dir, &mut tracker);
        };
        let digest: [u8; 32] = Sha256::digest(&payload).into();
        let mut record = Vec::with_capacity(40 + payload.len());
        record.extend_from_slice(&GATEWAY_WAL_DELTA_FRAME_MAGIC);
        record.extend_from_slice(&len_u32.to_be_bytes());
        record.extend_from_slice(&digest);
        record.extend_from_slice(&payload);

        if tracker.wal_file.is_none() {
            let wal_path = gateway_wal_path(dir);
            if let Ok(f) = OpenOptions::new().create(true).append(true).open(&wal_path) {
                tracker.wal_file = Some(Arc::new(f));
            }
        }
        let written = tracker
            .wal_file
            .clone()
            .filter(|f| (&**f).write_all(&record).is_ok());
        if let Some(file) = written {
            let seq = tracker.sync.written.fetch_add(1, Ordering::SeqCst) + 1;
            tracker.last_persisted_chain_height = self.chain.height;
            tracker.last_persisted_header_hash = self.chain.last_block_header_hash;
            tracker.last_persisted_pki_block_height = self.blocks.last().map_or(0, |h| h.height);
            tracker.last_persisted_crl_number = self.last_crl_number;
            tracker.last_persisted_crl_unix = self.crl_this_update_unix;
            tracker.last_persisted_mtc_anchor = mtc_anchor;
            tracker.last_persisted_mtc_publication =
                self.chain.cert_registry.mtc_logs.publication_mark();
            tracker.frames_since_compact += 1;
            tracker.dirty.clear();
            Ok(Some(PendingWalSync {
                sync: Arc::clone(&tracker.sync),
                file,
                seq,
            }))
        } else {
            // A short write can leave a torn frame. Do not append past it if
            // compaction fails as well.
            tracker.sync.broken.store(true, Ordering::SeqCst);
            tracker.wal_file = None;
            self.compact_locked(dir, &mut tracker)
        }
    }

    fn compact_locked(
        &self,
        dir: &Path,
        tracker: &mut GatewayWalTracker,
    ) -> Result<Option<PendingWalSync>, String> {
        self.persist_full_compacted_snapshot_locked(dir, tracker)
            .map(|()| None)
    }

    /// Fails unless every MTC leaf and generation transition already survives a restart.
    pub(super) fn ensure_ledger_durable(&self) -> Result<(), String> {
        if self.config.data_dir.is_none() {
            return Ok(());
        }
        let has_pending_mtc_ops = self.chain.pending_system_ops.iter().any(|op| {
            matches!(
                op,
                SystemOp::AppendMtcLogEntry { .. }
                    | SystemOp::RotateMtcLog { .. }
                    | SystemOp::PruneExpiredMtcLogs { .. }
            )
        });
        if has_pending_mtc_ops {
            return Err(
                "MTC_LEDGER_NOT_DURABLE: pending MTC SystemOp is not finalized in a block".into(),
            );
        }
        let current_anchor = self
            .mtc_disk_anchor()
            .map_err(|e| format!("MTC_LEDGER_NOT_DURABLE: {e}"))?;
        let written = {
            let t = self.wal_tracker.lock().unwrap();
            let complete = t.initialized
                && t.last_persisted_chain_height == self.chain.height
                && t.last_persisted_header_hash == self.chain.last_block_header_hash
                && !self.chain.wal_unjournaled_mutation.load(Ordering::SeqCst)
                && !self.has_unsealed_mtc_mutation()
                && t.last_persisted_mtc_anchor == current_anchor;
            if complete && t.sync.is_durable() {
                return Ok(());
            }
            t.wal_file.clone().filter(|_| complete).map(|file| PendingWalSync {
                sync: Arc::clone(&t.sync),
                file,
                seq: t.sync.written.load(Ordering::SeqCst),
            })
        };
        if written.is_some_and(|pending| pending.wait().is_ok()) {
            return Ok(());
        }
        self.try_persist_snapshot()
            .map_err(|e| format!("MTC_LEDGER_NOT_DURABLE: {e}"))
    }

    /// Best-effort wrapper around [`Self::try_persist_snapshot`] for background / non-critical updates.
    pub fn persist_snapshot(&self) {
        let _ = self.try_persist_snapshot();
    }
}

#[derive(Default)]
struct DirtyGatewayWalKeys {
    accounts: BTreeSet<AccountId>,
    orders: BTreeSet<String>,
    authzs: BTreeSet<String>,
    challs: BTreeSet<String>,
    pem_chains: BTreeSet<String>,
    cert_owners: BTreeSet<String>,
    ari_meta: BTreeSet<String>,
    mtc_certs: BTreeSet<String>,
    pending_mtc: BTreeSet<String>,
    removed_pending_mtc: BTreeSet<String>,
    force_full_compact: bool,
}

impl DirtyGatewayWalKeys {
    fn clear(&mut self) {
        self.accounts.clear();
        self.orders.clear();
        self.authzs.clear();
        self.challs.clear();
        self.pem_chains.clear();
        self.cert_owners.clear();
        self.ari_meta.clear();
        self.mtc_certs.clear();
        self.pending_mtc.clear();
        self.removed_pending_mtc.clear();
        self.force_full_compact = false;
    }
}

#[derive(Default)]
pub(super) struct GatewayWalTracker {
    initialized: bool,
    last_persisted_chain_height: u64,
    last_persisted_header_hash: Hash256,
    last_persisted_pki_block_height: u64,
    last_persisted_crl_number: u64,
    last_persisted_crl_unix: u64,
    last_persisted_mtc_anchor: Option<Vec<u8>>,
    last_persisted_mtc_publication: MtcPublicationMark,
    frames_since_compact: u32,
    dirty: DirtyGatewayWalKeys,
    wal_file: Option<Arc<File>>,
    sync: Arc<WalSync>,
}

/// How much of `gateway.wal` has reached the disk. Reading it never waits for a running sync, so
/// it is safe to do with the gateway lock held.
#[derive(Default)]
struct WalSync {
    /// Frames written so far.
    written: AtomicU64,
    /// Frames known to be durable.
    synced: AtomicU64,
    /// A sync failed. The kernel may have dropped the dirty pages, so only a new full snapshot
    /// makes the ledger durable again.
    broken: AtomicBool,
    /// Held while the disk works, so that waiting callers share the next sync.
    syncing: Mutex<()>,
}

impl WalSync {
    fn is_durable(&self) -> bool {
        !self.broken.load(Ordering::SeqCst)
            && self.synced.load(Ordering::SeqCst) >= self.written.load(Ordering::SeqCst)
    }

    /// A full snapshot now holds everything written so far.
    fn reset(&self) {
        self.synced
            .fetch_max(self.written.load(Ordering::SeqCst), Ordering::SeqCst);
        self.broken.store(false, Ordering::SeqCst);
    }
}

/// A frame of `gateway.wal` that may not have reached the disk yet.
#[must_use = "the frame is not durable until `wait` succeeds"]
pub(super) struct PendingWalSync {
    sync: Arc<WalSync>,
    file: Arc<File>,
    seq: u64,
}

impl PendingWalSync {
    /// Blocks until the frame is durable. One sync covers every frame written before it started,
    /// so concurrent callers share it.
    pub(super) fn wait(&self) -> Result<(), String> {
        let _syncing = self.sync.syncing.lock().unwrap();
        if self.sync.synced.load(Ordering::SeqCst) >= self.seq {
            return Ok(());
        }
        if self.sync.broken.load(Ordering::SeqCst) {
            return Err("gateway.wal sync failed earlier".into());
        }
        let written = self.sync.written.load(Ordering::SeqCst);
        if let Err(e) = self.file.sync_data() {
            self.sync.broken.store(true, Ordering::SeqCst);
            return Err(format!("failed to fsync gateway.wal: {e}"));
        }
        self.sync.synced.fetch_max(written, Ordering::SeqCst);
        Ok(())
    }
}

/// Wait for the shared sync outside the gateway lock. A failed sync requires the
/// same snapshot fallback as the synchronous path, including after order completion.
pub(super) fn persist_unlocked<'a>(
    shared: &'a Mutex<AcmeGatewayState>,
    st: std::sync::MutexGuard<'a, AcmeGatewayState>,
) -> (std::sync::MutexGuard<'a, AcmeGatewayState>, Result<(), String>) {
    const SAVE_FAILED: &str = "PERSISTENCE_FAILED: could not save MTC order";
    let pending = match st.append_wal_frame() {
        Ok(Some(pending)) => pending,
        Ok(None) => return (st, Ok(())),
        Err(_) => return (st, Err(SAVE_FAILED.into())),
    };
    drop(st);
    let synced = pending.wait();
    let st = shared.lock().unwrap();
    let result = synced
        .or_else(|_| st.try_persist_snapshot())
        .map_err(|_| SAVE_FAILED.to_owned());
    (st, result)
}

fn gateway_wal_path(dir: &Path) -> PathBuf {
    dir.join("gateway.wal")
}

/// Legacy `GWL1` full-table ephemeral snapshot frame (retained for backwards-compatible WAL replay).
#[derive(Clone, Debug, Cbor)]
struct GatewayWalEphemeralMetaCbor {
    #[cbor(key = 1)]
    latest_crl_der: ByteBuf,
    #[cbor(key = 2)]
    mtc_window_id: u64,
    #[cbor(key = 3)]
    next_tkd_session: u64,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sponsor_accounts: Vec<(String, AccountId)>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    blocks: Vec<PkiBlockHeader>,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    accounts: Vec<AcmeAccountMeta>,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    orders: Vec<AcmeOrder>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    authzs: Vec<AcmeAuthz>,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    chall_to_authz: Vec<(String, (String, String))>,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    issued_certs_pem_chain: Vec<(String, String)>,
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    cert_id_to_account: Vec<(String, AccountId)>,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    cert_ari_meta: Vec<CertAriMeta>,
    #[cbor(key = 13)]
    last_crl_number: u64,
    #[cbor(key = 14)]
    crl_this_update_unix: u64,
    #[cbor(key = 15)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    issued_mtc_certs: Vec<IssuedMtcCertMeta>,
    #[cbor(key = 16)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    mtc_last_landmark_unix: Vec<(MtcCaTrack, u64)>,
    #[cbor(key = 17)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending_settled_mtc_orders: Vec<SettledMtcOrderProgress>,
    #[cbor(key = 18)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mtc_disk_anchor: Option<ByteBuf>,
}

/// Incremental `O(Δ)` `GWL2` WAL delta frame (`P2`: records ONLY upserted/removed entries since the
/// previous WAL frame, keeping frame size `< 4 KiB` regardless of historical order count).
#[derive(Clone, Debug, Cbor)]
struct GatewayWalDeltaMetaCbor {
    #[cbor(key = 1)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    latest_crl_der: Option<ByteBuf>,
    #[cbor(key = 2)]
    mtc_window_id: u64,
    #[cbor(key = 3)]
    next_tkd_session: u64,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sponsor_accounts: Vec<(String, AccountId)>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    new_pki_headers: Vec<PkiBlockHeader>,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    upserted_accounts: Vec<AcmeAccountMeta>,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    upserted_orders: Vec<AcmeOrder>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    upserted_authzs: Vec<AcmeAuthz>,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    upserted_challs: Vec<(String, (String, String))>,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    upserted_pem_chains: Vec<(String, String)>,
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    upserted_cert_owners: Vec<(String, AccountId)>,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    upserted_ari_meta: Vec<CertAriMeta>,
    #[cbor(key = 13)]
    last_crl_number: u64,
    #[cbor(key = 14)]
    crl_this_update_unix: u64,
    #[cbor(key = 15)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    upserted_mtc_certs: Vec<IssuedMtcCertMeta>,
    #[cbor(key = 16)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    mtc_last_landmark_unix: Vec<(MtcCaTrack, u64)>,
    #[cbor(key = 17)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    upserted_pending_mtc: Vec<SettledMtcOrderProgress>,
    #[cbor(key = 18)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mtc_disk_anchor: Option<ByteBuf>,
    #[cbor(key = 19)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    removed_pending_mtc: Vec<String>,
    /// Published since the previous frame.
    #[cbor(key = 20)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    mtc_published: Vec<MtcPublicationDelta>,
}

#[derive(Clone, Debug, Cbor)]
struct PersistedWalBlockCbor {
    #[cbor(key = 1)]
    chain_id: String,
    #[cbor(key = 2)]
    height: u64,
    #[cbor(key = 3)]
    prev_block_hash: ByteArray<32>,
    #[cbor(key = 4)]
    state_root: ByteArray<32>,
    #[cbor(key = 5)]
    block_mmb_root: ByteArray<32>,
    #[cbor(key = 6)]
    ct_mmb_root: ByteArray<32>,
    #[cbor(key = 7)]
    tx_merkle_root: ByteArray<32>,
    #[cbor(key = 8)]
    pending_syscalls_root: ByteArray<32>,
    #[cbor(key = 9)]
    receipts_root: ByteArray<32>,
    #[cbor(key = 10)]
    block_state_root: ByteArray<32>,
    #[cbor(key = 11)]
    tx_count: u64,
    #[cbor(key = 12)]
    gas_minted: u64,
    #[cbor(key = 13)]
    gas_consumed: u64,
    #[cbor(key = 14)]
    gas_mint_rate_urta: u64,
    #[cbor(key = 15)]
    reserve_rate_urta: u64,
    #[cbor(key = 16)]
    total_gas_supply: u64,
    #[cbor(key = 17)]
    gas_mint_burned_urta: u64,
    #[cbor(key = 18)]
    insurance_overflow_burned_urta: u64,
    #[cbor(key = 19)]
    burned_urta: u64,
    #[cbor(key = 20)]
    burn_recycled_urta: u64,
    #[cbor(key = 21)]
    validator_pool_urta: u64,
    #[cbor(key = 22)]
    signer_pool_urta: u64,
    #[cbor(key = 23)]
    archive_pool_urta: u64,
    #[cbor(key = 24)]
    treasury_pool_urta: u64,
    #[cbor(key = 25)]
    insurance_pool_urta: u64,
    #[cbor(key = 26)]
    total_supply_urta: u64,
    #[cbor(key = 27)]
    cumulative_burned_urta: u64,
    #[cbor(key = 28)]
    pos_seal: crate::block::ServiceStakedPosSeal,
    #[cbor(key = 29)]
    fast_plane_finality_sig: ConsensusBlockSignature,
    #[cbor(key = 30)]
    delivered_receipts: Vec<crate::stable_codec::ThresholdSyscallReceiptRepr>,
    #[cbor(key = 31)]
    timestamp_unix_ms: u64,
    #[cbor(key = 32)]
    gas_refunded: u64,
    #[cbor(key = 33)]
    emission_slots: u64,
    #[cbor(key = 34)]
    txs: Vec<SignedPasskeyTx>,
    #[cbor(key = 35)]
    system_ops: Vec<SystemOp>,
    #[cbor(key = 36)]
    system_ops_root: ByteArray<32>,
    #[cbor(key = 37)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    gateway_fees: Vec<crate::system_ops::GatewayFeeRecord>,
    #[cbor(key = 38)]
    block_entropy: ByteArray<32>,
    #[cbor(key = 39)]
    #[serde(default)]
    next_bundle_id: u64,
    #[cbor(key = 40)]
    #[serde(default)]
    archive_overflow_burned_urta: u64,
}

impl PersistedWalBlockCbor {
    fn from_block(b: &FinalizedPublicBlock, next_bundle_id: u64) -> Result<Self, String> {
        use crate::stable_codec::StableCodec;
        let mut delivered_receipts = Vec::with_capacity(b.delivered_receipts.len());
        for r in &b.delivered_receipts {
            delivered_receipts.push(r.to_repr()?);
        }
        Ok(Self {
            chain_id: b.chain_id.clone(),
            height: b.height,
            prev_block_hash: ByteArray::new(b.prev_block_hash),
            state_root: ByteArray::new(b.state_root),
            block_mmb_root: ByteArray::new(b.block_mmb_root),
            ct_mmb_root: ByteArray::new(b.ct_mmb_root),
            tx_merkle_root: ByteArray::new(b.tx_merkle_root),
            pending_syscalls_root: ByteArray::new(b.pending_syscalls_root),
            receipts_root: ByteArray::new(b.receipts_root),
            block_state_root: ByteArray::new(b.block_state_root),
            tx_count: b.tx_count as u64,
            gas_minted: b.gas_minted,
            gas_consumed: b.gas_consumed,
            gas_mint_rate_urta: b.gas_mint_rate_urta,
            reserve_rate_urta: b.reserve_rate_urta,
            total_gas_supply: b.total_gas_supply,
            gas_mint_burned_urta: b.gas_mint_burned_urta,
            archive_overflow_burned_urta: b.archive_overflow_burned_urta,
            insurance_overflow_burned_urta: b.insurance_overflow_burned_urta,
            burned_urta: b.burned_urta,
            burn_recycled_urta: b.burn_recycled_urta,
            validator_pool_urta: b.validator_pool_urta,
            signer_pool_urta: b.signer_pool_urta,
            archive_pool_urta: b.archive_pool_urta,
            treasury_pool_urta: b.treasury_pool_urta,
            insurance_pool_urta: b.insurance_pool_urta,
            total_supply_urta: b.total_supply_urta,
            cumulative_burned_urta: b.cumulative_burned_urta,
            pos_seal: b.pos_seal.clone(),
            fast_plane_finality_sig: b.fast_plane_finality_sig.clone(),
            delivered_receipts,
            timestamp_unix_ms: b.timestamp_unix_ms,
            gas_refunded: b.gas_refunded,
            emission_slots: b.emission_slots,
            txs: b.txs.clone(),
            system_ops: b.system_ops.clone(),
            system_ops_root: ByteArray::new(b.system_ops_root),
            gateway_fees: b.gateway_fees.clone(),
            block_entropy: ByteArray::new(b.block_entropy),
            next_bundle_id,
        })
    }

    fn into_block(self) -> Result<FinalizedPublicBlock, String> {
        use crate::stable_codec::StableCodec;
        let mut delivered_receipts = Vec::with_capacity(self.delivered_receipts.len());
        for r in self.delivered_receipts {
            delivered_receipts.push(crate::chain_kernel::ThresholdSyscallReceipt::from_repr(r)?);
        }
        Ok(FinalizedPublicBlock {
            chain_id: self.chain_id,
            height: self.height,
            prev_block_hash: *self.prev_block_hash,
            state_root: *self.state_root,
            block_mmb_root: *self.block_mmb_root,
            ct_mmb_root: *self.ct_mmb_root,
            tx_merkle_root: *self.tx_merkle_root,
            pending_syscalls_root: *self.pending_syscalls_root,
            receipts_root: *self.receipts_root,
            block_state_root: *self.block_state_root,
            tx_count: self.tx_count as usize,
            gas_minted: self.gas_minted,
            gas_consumed: self.gas_consumed,
            gas_mint_rate_urta: self.gas_mint_rate_urta,
            reserve_rate_urta: self.reserve_rate_urta,
            total_gas_supply: self.total_gas_supply,
            gas_mint_burned_urta: self.gas_mint_burned_urta,
            archive_overflow_burned_urta: self.archive_overflow_burned_urta,
            insurance_overflow_burned_urta: self.insurance_overflow_burned_urta,
            burned_urta: self.burned_urta,
            burn_recycled_urta: self.burn_recycled_urta,
            validator_pool_urta: self.validator_pool_urta,
            signer_pool_urta: self.signer_pool_urta,
            archive_pool_urta: self.archive_pool_urta,
            treasury_pool_urta: self.treasury_pool_urta,
            insurance_pool_urta: self.insurance_pool_urta,
            total_supply_urta: self.total_supply_urta,
            cumulative_burned_urta: self.cumulative_burned_urta,
            pos_seal: self.pos_seal,
            fast_plane_finality_sig: self.fast_plane_finality_sig,
            delivered_receipts,
            timestamp_unix_ms: self.timestamp_unix_ms,
            gas_refunded: self.gas_refunded,
            emission_slots: self.emission_slots,
            txs: self.txs,
            system_ops: self.system_ops,
            system_ops_root: *self.system_ops_root,
            gateway_fees: self.gateway_fees,
            block_entropy: *self.block_entropy,
        })
    }
}

#[derive(Clone, Debug, Cbor)]
struct GatewayWalFrameCbor {
    #[cbor(key = 1)]
    base_height: u64,
    #[cbor(key = 2)]
    target_height: u64,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    new_blocks: Vec<PersistedWalBlockCbor>,
    #[cbor(key = 4)]
    meta: GatewayWalEphemeralMetaCbor,
}

#[derive(Clone, Debug, Cbor)]
struct GatewayWalDeltaFrameCbor {
    #[cbor(key = 1)]
    base_height: u64,
    #[cbor(key = 2)]
    target_height: u64,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    new_blocks: Vec<PersistedWalBlockCbor>,
    #[cbor(key = 4)]
    meta: GatewayWalDeltaMetaCbor,
}

pub(super) fn replay_gateway_wal_if_exists(
    dir: &Path,
    chain: &mut Chain,
    snap: &mut GatewayPersistentSnapshot,
) -> Result<(), String> {
    let wal_path = gateway_wal_path(dir);
    if !wal_path.exists() {
        return Ok(());
    }
    let raw = fs::read(&wal_path)
        .map_err(|e| format!("read {}: {e}", wal_path.display()))?;
    if raw.is_empty() {
        return Ok(());
    }
    let consensus_pk = chain.fast_consensus.pk.clone();
    let mut accounts_map: BTreeMap<AccountId, AcmeAccountMeta> = snap
        .accounts
        .drain(..)
        .map(|a| (a.account_id, a))
        .collect();
    let mut orders_map: BTreeMap<String, AcmeOrder> = snap
        .orders
        .drain(..)
        .map(|o| (o.order_id.clone(), o))
        .collect();
    let mut authzs_map: BTreeMap<String, AcmeAuthz> = snap
        .authzs
        .drain(..)
        .map(|a| (a.authz_id.clone(), a))
        .collect();
    let mut challs_map: BTreeMap<String, (String, String)> =
        snap.chall_to_authz.drain(..).collect();
    let mut pem_map: BTreeMap<String, String> = snap.issued_certs_pem_chain.drain(..).collect();
    let mut owner_map: BTreeMap<String, AccountId> = snap.cert_id_to_account.drain(..).collect();
    let mut ari_map: BTreeMap<String, CertAriMeta> = snap
        .cert_ari_meta
        .drain(..)
        .map(|m| (m.ari_cert_id.clone(), m))
        .collect();
    let mut mtc_map: BTreeMap<String, IssuedMtcCertMeta> = snap
        .issued_mtc_certs
        .drain(..)
        .map(|m| (m.cert_id.clone(), m))
        .collect();
    let mut pending_mtc_map: BTreeMap<String, SettledMtcOrderProgress> = snap
        .pending_settled_mtc_orders
        .drain(..)
        .map(|p| (p.order_id.clone(), p))
        .collect();
    let mut last_disk_anchor: Option<ByteBuf> = None;
    let mut published = Vec::new();

    let mut pos = 0usize;
    while pos < raw.len() {
        if pos + 40 > raw.len() {
            break;
        }
        let magic: [u8; 4] = raw[pos..pos + 4].try_into().unwrap();
        if magic != GATEWAY_WAL_FRAME_MAGIC && magic != GATEWAY_WAL_DELTA_FRAME_MAGIC {
            return Err("corrupt gateway.wal: invalid frame magic".into());
        }
        let frame_len = u32::from_be_bytes(raw[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let expected_digest = &raw[pos + 8..pos + 40];
        if pos + 40 + frame_len > raw.len() {
            break;
        }
        let payload = &raw[pos + 40..pos + 40 + frame_len];
        let actual_digest: [u8; 32] = Sha256::digest(payload).into();
        if !ct_eq_bytes(&actual_digest, expected_digest) {
            return Err("corrupt gateway.wal: frame SHA-256 checksum mismatch".into());
        }
        pos += 40 + frame_len;

        if magic == GATEWAY_WAL_FRAME_MAGIC {
            let frame: GatewayWalFrameCbor = cbor2::from_slice(payload)
                .map_err(|e| format!("decode gateway.wal GWL1 frame: {e}"))?;
            if frame.target_height < chain.height {
                continue;
            }
            if frame.base_height > chain.height {
                return Err(format!(
                    "corrupt gateway.wal: height gap (chain={}, frame_base={})",
                    chain.height, frame.base_height
                ));
            }
            for wb in frame.new_blocks {
                let wb_next_bid = wb.next_bundle_id;
                let blk = wb.into_block()?;
                if blk.height <= chain.height {
                    continue;
                }
                if wb_next_bid > chain.next_bundle_id {
                    chain.next_bundle_id = wb_next_bid;
                }
                chain.replay_block(&blk, &consensus_pk)?;
            }
            if chain.height != frame.target_height {
                return Err(format!(
                    "corrupt gateway.wal: post-replay height {} != target {}",
                    chain.height, frame.target_height
                ));
            }
            let meta = frame.meta;
            if let Some(a) = meta.mtc_disk_anchor {
                last_disk_anchor = Some(a);
            }
            snap.latest_crl_der = meta.latest_crl_der;
            snap.mtc_window_id = meta.mtc_window_id;
            snap.next_tkd_session = meta.next_tkd_session;
            snap.sponsor_accounts = meta.sponsor_accounts;
            snap.blocks = meta.blocks;
            snap.last_crl_number = meta.last_crl_number;
            snap.crl_this_update_unix = meta.crl_this_update_unix;
            snap.mtc_last_landmark_unix = meta.mtc_last_landmark_unix;
            accounts_map = meta.accounts.into_iter().map(|a| (a.account_id, a)).collect();
            orders_map = meta.orders.into_iter().map(|o| (o.order_id.clone(), o)).collect();
            authzs_map = meta.authzs.into_iter().map(|a| (a.authz_id.clone(), a)).collect();
            challs_map = meta.chall_to_authz.into_iter().collect();
            pem_map = meta.issued_certs_pem_chain.into_iter().collect();
            owner_map = meta.cert_id_to_account.into_iter().collect();
            ari_map = meta
                .cert_ari_meta
                .into_iter()
                .map(|m| (m.ari_cert_id.clone(), m))
                .collect();
            mtc_map = meta
                .issued_mtc_certs
                .into_iter()
                .map(|m| (m.cert_id.clone(), m))
                .collect();
            pending_mtc_map = meta
                .pending_settled_mtc_orders
                .into_iter()
                .map(|p| (p.order_id.clone(), p))
                .collect();
        } else {
            let frame: GatewayWalDeltaFrameCbor = cbor2::from_slice(payload)
                .map_err(|e| format!("decode gateway.wal GWL2 delta frame: {e}"))?;
            if frame.target_height < chain.height {
                continue;
            }
            if frame.base_height > chain.height {
                return Err(format!(
                    "corrupt gateway.wal: height gap (chain={}, frame_base={})",
                    chain.height, frame.base_height
                ));
            }
            for wb in frame.new_blocks {
                let wb_next_bid = wb.next_bundle_id;
                let blk = wb.into_block()?;
                if blk.height <= chain.height {
                    continue;
                }
                if wb_next_bid > chain.next_bundle_id {
                    chain.next_bundle_id = wb_next_bid;
                }
                chain.replay_block(&blk, &consensus_pk)?;
            }
            if chain.height != frame.target_height {
                return Err(format!(
                    "corrupt gateway.wal: post-replay height {} != target {}",
                    chain.height, frame.target_height
                ));
            }
            let meta = frame.meta;
            if let Some(a) = meta.mtc_disk_anchor {
                last_disk_anchor = Some(a);
            }
            published.extend(meta.mtc_published);
            if let Some(crl) = meta.latest_crl_der {
                snap.latest_crl_der = crl;
            }
            snap.mtc_window_id = meta.mtc_window_id;
            snap.next_tkd_session = meta.next_tkd_session;
            snap.sponsor_accounts = meta.sponsor_accounts;
            for hdr in meta.new_pki_headers {
                if snap.blocks.last().map_or(true, |last| hdr.height > last.height) {
                    snap.blocks.push(hdr);
                }
            }
            if snap.blocks.len() > MAX_BLOCK_SUMMARIES + RETENTION_PRUNE_BATCH {
                let excess = snap.blocks.len() - MAX_BLOCK_SUMMARIES;
                snap.blocks.drain(..excess);
            }
            snap.last_crl_number = meta.last_crl_number;
            snap.crl_this_update_unix = meta.crl_this_update_unix;
            snap.mtc_last_landmark_unix = meta.mtc_last_landmark_unix;
            for a in meta.upserted_accounts {
                accounts_map.insert(a.account_id, a);
            }
            for o in meta.upserted_orders {
                orders_map.insert(o.order_id.clone(), o);
            }
            for az in meta.upserted_authzs {
                authzs_map.insert(az.authz_id.clone(), az);
            }
            for (k, v) in meta.upserted_challs {
                challs_map.insert(k, v);
            }
            for (k, v) in meta.upserted_pem_chains {
                pem_map.insert(k, v);
            }
            for (k, v) in meta.upserted_cert_owners {
                owner_map.insert(k, v);
            }
            for m in meta.upserted_ari_meta {
                ari_map.insert(m.ari_cert_id.clone(), m);
            }
            for m in meta.upserted_mtc_certs {
                mtc_map.insert(m.cert_id.clone(), m);
            }
            for oid in meta.removed_pending_mtc {
                pending_mtc_map.remove(&oid);
            }
            for p in meta.upserted_pending_mtc {
                pending_mtc_map.insert(p.order_id.clone(), p);
            }
        }
    }

    chain
        .cert_registry
        .mtc_logs
        .restore_publications(published)?;
    if let Some(ref anchor) = last_disk_anchor {
        chain
            .cert_registry
            .mtc_logs
            .apply_disk_anchor_meta(anchor)?;
    }
    snap.accounts = accounts_map.into_values().collect();
    snap.orders = orders_map.into_values().collect();
    snap.authzs = authzs_map.into_values().collect();
    snap.chall_to_authz = challs_map.into_iter().collect();
    snap.issued_certs_pem_chain = pem_map.into_iter().collect();
    snap.cert_id_to_account = owner_map.into_iter().collect();
    snap.cert_ari_meta = ari_map.into_values().collect();
    snap.issued_mtc_certs = mtc_map.into_values().collect();
    snap.pending_settled_mtc_orders = pending_mtc_map.into_values().collect();
    Ok(())
}

#[test]
fn one_wal_sync_covers_earlier_frames_and_a_failed_one_forces_a_snapshot() {
    let dir = std::env::temp_dir().join(format!("rta-wal-sync-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    super::bootstrap::seed_cached_test_data_dir(&dir).unwrap();
    let (_, shared, handle) = start_gateway_with_config(GatewayConfig {
        bind_addr: "127.0.0.1:0".into(),
        data_dir: Some(dir.clone()),
        initial_presig_bundles: 0,
        tkd_pool_slots: 16,
        eager_initial_crls: false,
        mtc_landmark_interval_secs: 0,
        ..GatewayConfig::devnet_local()
    })
    .unwrap();
    let mut st = shared.lock().unwrap();
    st.persist_full_compacted_snapshot();
    let mut frame = || {
        st.chain
            .produce_and_finalize_block(GATEWAY_PROPOSER_ACCOUNT, vec![])
            .unwrap();
        st.append_wal_frame().unwrap().expect("delta frame")
    };
    let (first, second) = (frame(), frame());
    let sync = Arc::clone(&first.sync);
    assert!(!sync.is_durable());
    first.wait().unwrap();
    assert!(sync.is_durable());
    second.wait().unwrap();
    {
        // Another thread is syncing: writing a frame must not wait for it.
        let _syncing = sync.syncing.lock().unwrap();
        let _ = frame();
        assert!(!sync.is_durable());
    }

    let third = frame();
    sync.broken.store(true, Ordering::SeqCst);
    third.wait().unwrap_err();
    st.ensure_ledger_durable().unwrap();
    assert!(sync.is_durable());
    let wal = fs::metadata(gateway_wal_path(&dir)).unwrap();
    assert_eq!(wal.len(), 0, "the snapshot replaced the WAL");
    // The snapshot covers the frame whose own sync failed.
    third.wait().unwrap();

    // A finalize worker releases the gateway while waiting on a shared sync.
    // If that sync fails, the worker must repair the WAL before reporting success.
    drop(st);
    let started = std::sync::Barrier::new(2);
    thread::scope(|scope| {
        let syncing = sync.syncing.lock().unwrap();
        scope.spawn(|| {
            let st = shared.lock().unwrap();
            started.wait();
            persist_unlocked(&shared, st).1.unwrap();
        });
        started.wait();
        let guard = shared.lock().unwrap();
        assert!(!sync.is_durable());
        sync.broken.store(true, Ordering::SeqCst);
        drop(guard);
        drop(syncing);
    });
    assert!(sync.is_durable(), "unlocked sync failure was ignored");
    let mut st = shared.lock().unwrap();

    // Frames written after the snapshot replay on top of it.
    st.chain
        .produce_and_finalize_block(GATEWAY_PROPOSER_ACCOUNT, vec![])
        .unwrap();
    st.try_persist_snapshot().unwrap();
    let expected = (st.chain.height, st.chain.v8_state_root());
    let config = st.config.clone();
    drop(st);
    handle.stop();
    drop(shared);
    let (_, shared, handle) = start_gateway_with_config(config).unwrap();
    let st = shared.lock().unwrap();
    assert_eq!((st.chain.height, st.chain.v8_state_root()), expected);
    drop(st);
    handle.stop();
    fs::remove_dir_all(&dir).unwrap();
}
