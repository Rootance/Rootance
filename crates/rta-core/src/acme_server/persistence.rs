use super::*;

impl AcmeGatewayState {
    fn build_ephemeral_meta_cbor(&self) -> Result<GatewayWalEphemeralMetaCbor, String> {
        let mtc_disk_anchor = if self.chain.cert_registry.mtc_logs.is_disk_backed() {
            Some(ByteBuf::from(
                self.chain.cert_registry.mtc_logs.to_disk_anchor_bytes()?,
            ))
        } else {
            None
        };
        Ok(GatewayWalEphemeralMetaCbor {
            latest_crl_der: ByteBuf::from(self.latest_crl_der.clone()),
            mtc_window_id: self.mtc_window_id,
            next_vetkd_session: self.next_vetkd_session,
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
            mtc_disk_anchor,
        })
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
            next_vetkd_session: self.next_vetkd_session,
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
        tracker.wal_file = Some(f);
        tracker.last_persisted_chain_height = self.chain.height;
        tracker.last_persisted_header_hash = self.chain.last_block_header_hash;
        tracker.frames_since_compact = 0;
        tracker.initialized = true;
        self.chain
            .arm_wal_baseline_state_root(self.chain.v8_state_root());
        Ok(())
    }

    /// Persists gateway + chain ledger mutations incrementally to `<data_dir>/gateway.wal` (or falls
    /// back to atomic full snapshot compaction) and surfaces any persistence failure as `Err` (`M13`).
    pub fn try_persist_snapshot(&self) -> Result<(), String> {
        let Some(ref dir) = self.config.data_dir else {
            return Ok(());
        };
        let mut tracker = self.wal_tracker.lock().unwrap();
        let cur_state_root = self.chain.v8_state_root();
        let expected_baseline = *self.chain.wal_baseline_state_root.lock().unwrap();
        if !tracker.initialized
            || tracker.frames_since_compact + 1 >= GATEWAY_WAL_COMPACT_INTERVAL
            || !self.chain.pending_system_ops.is_empty()
            || self.chain.height < tracker.last_persisted_chain_height
            || self.chain.wal_unjournaled_mutation.load(Ordering::SeqCst)
            || expected_baseline != Some(cur_state_root)
        {
            return self.persist_full_compacted_snapshot_locked(dir, &mut tracker);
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
        let (Ok(new_blocks), Ok(meta)) = (delta_blocks_res, self.build_ephemeral_meta_cbor()) else {
            return self.persist_full_compacted_snapshot_locked(dir, &mut tracker);
        };

        let frame = GatewayWalFrameCbor {
            base_height: tracker.last_persisted_chain_height,
            target_height: self.chain.height,
            new_blocks,
            meta,
        };
        let Ok(payload) = cbor2::to_canonical_vec(&frame) else {
            return self.persist_full_compacted_snapshot_locked(dir, &mut tracker);
        };
        let Ok(len_u32) = u32::try_from(payload.len()) else {
            return self.persist_full_compacted_snapshot_locked(dir, &mut tracker);
        };
        let digest: [u8; 32] = Sha256::digest(&payload).into();
        let mut record = Vec::with_capacity(40 + payload.len());
        record.extend_from_slice(&GATEWAY_WAL_FRAME_MAGIC);
        record.extend_from_slice(&len_u32.to_be_bytes());
        record.extend_from_slice(&digest);
        record.extend_from_slice(&payload);

        if tracker.wal_file.is_none() {
            let wal_path = gateway_wal_path(dir);
            if let Ok(f) = OpenOptions::new().create(true).append(true).open(&wal_path) {
                tracker.wal_file = Some(f);
            }
        }
        let wrote_ok = if let Some(ref mut f) = tracker.wal_file {
            f.write_all(&record).and_then(|()| f.sync_data()).is_ok()
        } else {
            false
        };
        if wrote_ok {
            tracker.last_persisted_chain_height = self.chain.height;
            tracker.last_persisted_header_hash = self.chain.last_block_header_hash;
            tracker.frames_since_compact += 1;
            Ok(())
        } else {
            tracker.wal_file = None;
            self.persist_full_compacted_snapshot_locked(dir, &mut tracker)
        }
    }

    /// Best-effort wrapper around [`Self::try_persist_snapshot`] for background / non-critical updates.
    pub fn persist_snapshot(&self) {
        let _ = self.try_persist_snapshot();
    }
}

#[derive(Default)]
pub(super) struct GatewayWalTracker {
    initialized: bool,
    last_persisted_chain_height: u64,
    last_persisted_header_hash: Hash256,
    frames_since_compact: u32,
    wal_file: Option<File>,
}

fn gateway_wal_path(dir: &Path) -> PathBuf {
    dir.join("gateway.wal")
}

#[derive(Clone, Debug, Cbor)]
struct GatewayWalEphemeralMetaCbor {
    #[cbor(key = 1)]
    latest_crl_der: ByteBuf,
    #[cbor(key = 2)]
    mtc_window_id: u64,
    #[cbor(key = 3)]
    next_vetkd_session: u64,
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
    gas_mint_rate_uqtn: u64,
    #[cbor(key = 15)]
    reserve_rate_uqtn: u64,
    #[cbor(key = 16)]
    total_gas_supply: u64,
    #[cbor(key = 17)]
    gas_mint_burned_uqtn: u64,
    #[cbor(key = 18)]
    insurance_overflow_burned_uqtn: u64,
    #[cbor(key = 19)]
    burned_uqtn: u64,
    #[cbor(key = 20)]
    burn_recycled_uqtn: u64,
    #[cbor(key = 21)]
    validator_pool_uqtn: u64,
    #[cbor(key = 22)]
    signer_pool_uqtn: u64,
    #[cbor(key = 23)]
    archive_pool_uqtn: u64,
    #[cbor(key = 24)]
    treasury_pool_uqtn: u64,
    #[cbor(key = 25)]
    insurance_pool_uqtn: u64,
    #[cbor(key = 26)]
    total_supply_uqtn: u64,
    #[cbor(key = 27)]
    cumulative_burned_uqtn: u64,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gateway_fee: Option<crate::system_ops::GatewayFeeRecord>,
    #[cbor(key = 38)]
    block_entropy: ByteArray<32>,
    #[cbor(key = 39)]
    #[serde(default)]
    next_bundle_id: u64,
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
            gas_mint_rate_uqtn: b.gas_mint_rate_uqtn,
            reserve_rate_uqtn: b.reserve_rate_uqtn,
            total_gas_supply: b.total_gas_supply,
            gas_mint_burned_uqtn: b.gas_mint_burned_uqtn,
            insurance_overflow_burned_uqtn: b.insurance_overflow_burned_uqtn,
            burned_uqtn: b.burned_uqtn,
            burn_recycled_uqtn: b.burn_recycled_uqtn,
            validator_pool_uqtn: b.validator_pool_uqtn,
            signer_pool_uqtn: b.signer_pool_uqtn,
            archive_pool_uqtn: b.archive_pool_uqtn,
            treasury_pool_uqtn: b.treasury_pool_uqtn,
            insurance_pool_uqtn: b.insurance_pool_uqtn,
            total_supply_uqtn: b.total_supply_uqtn,
            cumulative_burned_uqtn: b.cumulative_burned_uqtn,
            pos_seal: b.pos_seal.clone(),
            fast_plane_finality_sig: b.fast_plane_finality_sig.clone(),
            delivered_receipts,
            timestamp_unix_ms: b.timestamp_unix_ms,
            gas_refunded: b.gas_refunded,
            emission_slots: b.emission_slots,
            txs: b.txs.clone(),
            system_ops: b.system_ops.clone(),
            system_ops_root: ByteArray::new(b.system_ops_root),
            gateway_fee: b.gateway_fee.clone(),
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
            gas_mint_rate_uqtn: self.gas_mint_rate_uqtn,
            reserve_rate_uqtn: self.reserve_rate_uqtn,
            total_gas_supply: self.total_gas_supply,
            gas_mint_burned_uqtn: self.gas_mint_burned_uqtn,
            insurance_overflow_burned_uqtn: self.insurance_overflow_burned_uqtn,
            burned_uqtn: self.burned_uqtn,
            burn_recycled_uqtn: self.burn_recycled_uqtn,
            validator_pool_uqtn: self.validator_pool_uqtn,
            signer_pool_uqtn: self.signer_pool_uqtn,
            archive_pool_uqtn: self.archive_pool_uqtn,
            treasury_pool_uqtn: self.treasury_pool_uqtn,
            insurance_pool_uqtn: self.insurance_pool_uqtn,
            total_supply_uqtn: self.total_supply_uqtn,
            cumulative_burned_uqtn: self.cumulative_burned_uqtn,
            pos_seal: self.pos_seal,
            fast_plane_finality_sig: self.fast_plane_finality_sig,
            delivered_receipts,
            timestamp_unix_ms: self.timestamp_unix_ms,
            gas_refunded: self.gas_refunded,
            emission_slots: self.emission_slots,
            txs: self.txs,
            system_ops: self.system_ops,
            system_ops_root: *self.system_ops_root,
            gateway_fee: self.gateway_fee,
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

pub(super) fn replay_gateway_wal_if_exists(
    dir: &Path,
    chain: &mut QuantumTrustChain,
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
    let mut pos = 0usize;
    let mut last_meta: Option<GatewayWalEphemeralMetaCbor> = None;
    while pos < raw.len() {
        if pos + 40 > raw.len() {
            // Torn trailing header from abrupt power loss before `fsync`.
            break;
        }
        if raw[pos..pos + 4] != GATEWAY_WAL_FRAME_MAGIC {
            return Err("corrupt gateway.wal: invalid frame magic".into());
        }
        let frame_len = u32::from_be_bytes(raw[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let expected_digest = &raw[pos + 8..pos + 40];
        if pos + 40 + frame_len > raw.len() {
            // Torn trailing payload before `fsync`.
            break;
        }
        let payload = &raw[pos + 40..pos + 40 + frame_len];
        let actual_digest: [u8; 32] = Sha256::digest(payload).into();
        if !ct_eq_bytes(&actual_digest, expected_digest) {
            return Err("corrupt gateway.wal: frame SHA-256 checksum mismatch".into());
        }
        pos += 40 + frame_len;

        let frame: GatewayWalFrameCbor = cbor2::from_slice(payload)
            .map_err(|e| format!("decode gateway.wal frame: {e}"))?;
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
        last_meta = Some(frame.meta);
    }

    if let Some(meta) = last_meta {
        if let Some(ref anchor) = meta.mtc_disk_anchor {
            chain
                .cert_registry
                .mtc_logs
                .apply_disk_anchor_meta(anchor)?;
        }
        snap.latest_crl_der = meta.latest_crl_der;
        snap.mtc_window_id = meta.mtc_window_id;
        snap.next_vetkd_session = meta.next_vetkd_session;
        snap.sponsor_accounts = meta.sponsor_accounts;
        snap.blocks = meta.blocks;
        snap.accounts = meta.accounts;
        snap.orders = meta.orders;
        snap.authzs = meta.authzs;
        snap.chall_to_authz = meta.chall_to_authz;
        snap.issued_certs_pem_chain = meta.issued_certs_pem_chain;
        snap.cert_id_to_account = meta.cert_id_to_account;
        snap.cert_ari_meta = meta.cert_ari_meta;
        snap.last_crl_number = meta.last_crl_number;
        snap.crl_this_update_unix = meta.crl_this_update_unix;
        snap.issued_mtc_certs = meta.issued_mtc_certs;
        snap.mtc_last_landmark_unix = meta.mtc_last_landmark_unix;
        snap.pending_settled_mtc_orders = meta.pending_settled_mtc_orders;
    }
    Ok(())
}
