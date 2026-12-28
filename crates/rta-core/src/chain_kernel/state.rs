//! Projection between live state, persisted entries, deltas and proofs.

use super::*;

/// The standalone state tree together with what it was last built from.
#[derive(Default)]
pub(super) struct StateTreeCache {
    tree: StateTree,
    /// Encoded rows outside the [`TrackedMap`]s, compared with the current ones on every update.
    untracked: BTreeMap<Hash256, Vec<u8>>,
    /// `(serial, record key)`: a certificate row also embeds the owner, which is keyed by serial.
    /// Pairs of removed records are left behind and do no harm.
    cert_keys: BTreeSet<(Vec<u8>, Hash256)>,
    cursors: TrackedCursors,
}

#[derive(Default)]
struct TrackedCursors {
    stake_rows: u64,
    app_rows: u64,
    accounts: u64,
    records: u64,
    revocation_dates: u64,
    owners: u64,
    identities: u64,
    beacon_entries: u64,
    receipts: u64,
}

struct TrackedKeys {
    stake_rows: BTreeSet<StakeKey>,
    app_rows: BTreeSet<Hash256>,
    accounts: BTreeSet<AccountId>,
    certs: BTreeSet<Hash256>,
    identities: BTreeSet<String>,
    beacon_entries: BTreeSet<Hash256>,
    receipts: BTreeSet<u64>,
}

fn active_rows(delta: &StateDelta) -> Result<BTreeMap<Hash256, Vec<u8>>, String> {
    Ok(delta
        .to_kv_writes()?
        .into_iter()
        .filter_map(|(key, value)| Some((key, value?)))
        .collect())
}

impl Chain {
    pub(super) fn require_full_state(&self) -> Result<(), String> {
        if self.is_paged_mode() {
            return Err(
                "full ledger state required: read the committed StateDb in unpaged mode".into(),
            );
        }
        Ok(())
    }

    /// Exports the immutable genesis static anchor persisted once in `HeadMeta` (`RFC-002 §3.1`).
    pub fn export_genesis_static_anchor(&self) -> GenesisStaticAnchor {
        let ica_pk_digest: Hash256 =
            <Sha256 as sha2::Digest>::digest(&self.ica_transcript.pk_bytes).into();
        GenesisStaticAnchor {
            g0_cutover: self.g0_cutover.clone(),
            chain_id: self.chain_id.clone(),
            validator_pool_account: self.validator_pool_account,
            signer_pool_account: self.signer_pool_account,
            archive_pool_account: self.archive_pool_account,
            treasury_pool_account: self.treasury_pool_account,
            insurance_pool_account: self.insurance_pool_account,
            ica_country: self.ica_dn.country.clone(),
            ica_organization: self.ica_dn.organization.clone(),
            ica_common_name: self.ica_dn.common_name.clone(),
            ica_ski: ByteArray::new(self.ica_ski),
            root_cert_der: ByteBuf::from(self.root_cert_der.clone()),
            ica_cert_der: ByteBuf::from(self.ica_cert_der.clone()),
            tkd_mpk: self.tkd_mpk.clone(),
            ica_transcript_pk_sha256: Some(ByteArray::new(ica_pk_digest)),
        }
    }

    /// Spendable Gas, excluding storage escrow, used by the window rate controller.
    pub fn liquid_gas_supply(&self) -> u64 {
        crate::records::liquid_gas_supply(self.total_gas_supply, self.records)
    }

    pub fn records_economics(&self) -> Option<crate::records::RecordsEconomics> {
        self.records
    }

    pub fn app_row(&self, key: &Hash256) -> Option<&crate::records::AppValue> {
        self.app_rows.get(key)
    }

    /// Export the economics header committed under GLOBAL.
    pub fn export_global_economics_state(&self) -> GlobalEconomicsState {
        GlobalEconomicsState {
            g0: self.staking_rewards.g0.clone(),
            records: self.records,
            height: self.height,
            last_block_timestamp_ms: self.last_block_timestamp_ms,
            total_liquid_and_locked_supply_uqtn: self.total_liquid_and_locked_supply_uqtn,
            cumulative_burned_uqtn: self.cumulative_burned_uqtn,
            cumulative_slashed_uqtn: self.cumulative_slashed_uqtn,
            total_gas_supply: self.total_gas_supply,
            cumulative_gas_minted: self.cumulative_gas_minted,
            cumulative_gas_consumed: self.cumulative_gas_consumed,
            cumulative_gas_refunded: self.cumulative_gas_refunded,
            gas_rate: self.gas_rate,
            emission_ema: self.emission_ema.clone(),
            validator_reward_carry_uqtn: self.staking_rewards.validator_carry_uqtn,
            signer_reward_carry_uqtn: self.staking_rewards.signer_carry_uqtn,
            next_call_id: self.next_call_id,
            threshold_accounting: self.threshold_accounting.clone(),
            // Local single-host `PresigCoordinator` prefetch water-marks (`self.next_bundle_id`,
            // persisted in `state.cbor`, `gateway.wal`, and `wal/replica-*.wal`) must never
            // perturb consensus `NS_GLOBAL` / `v8_state_root`, so `replay_block` reproduces every
            // block from `FinalizedPublicBlock` + recorded receipts alone.
            next_bundle_id: 0,
            clock_genesis_unix_ms: self.clock.genesis_unix_ms(),
            genesis_unix_ms: self.genesis_unix_ms,
            fast_beacon: ByteArray::new(self.fast_beacon),
            latest_strong_beacon: ByteArray::new(self.latest_strong_beacon),
            latest_strong_beacon_round: self.latest_strong_beacon_round,
            beacon_window_blocks: self.beacon_window_blocks,
            beacon_l1_validators: self.beacon_l1_validators.iter().copied().collect(),
            beacon_window_slots: self.beacon_window_slots,
            active_beacon_round_start_height: self.active_beacon_round_start_height,
            active_beacon_round_start_slot: self.active_beacon_round_start_slot,
            active_beacon_batch_id: self.active_beacon_batch_id,
            frozen_beacon: self.frozen_ephemeral_beacon(),
            seeded_beacon_round: self.seeded_ephemeral_beacon_round(),
        }
    }

    /// Exports active `(StateDb key -> encoded value)` state without sorting historical CT events
    /// or decoding historical `MtcLogEntry` leaves (`S01`).
    fn export_active_state_delta_without_history(&self) -> StateDelta {
        let mut delta = self.export_untracked_state_delta();
        self.export_tracked_rows(
            &TrackedKeys {
                stake_rows: self.stake_rows.keys().copied().collect(),
                app_rows: self.app_rows.keys().copied().collect(),
                accounts: self.accounts.keys().copied().collect(),
                certs: self.cert_registry.records.keys().copied().collect(),
                identities: self.identity_registry.keys().cloned().collect(),
                beacon_entries: self.beacon_entries.keys().copied().collect(),
                receipts: self.completed_receipts.keys().copied().collect(),
            },
            &mut delta,
        );
        delta
    }

    /// Adds the current rows of `keys`, `None` for rows that no longer exist. `cert_states` cannot
    /// express a missing row, so the caller handles removed certificates.
    fn export_tracked_rows(&self, keys: &TrackedKeys, delta: &mut StateDelta) {
        let certs = &self.cert_registry;
        for k in &keys.stake_rows {
            delta.stake_rows.insert(*k, self.stake_rows.get(k).cloned());
        }
        for k in &keys.app_rows {
            delta.app_rows.insert(*k, self.app_rows.get(k).cloned());
        }
        for id in &keys.accounts {
            delta.accounts.insert(*id, self.accounts.get(id).cloned());
        }
        for smt_key in &keys.certs {
            if let Some(rec) = certs.records.get(smt_key) {
                delta.cert_states.insert(
                    *smt_key,
                    PersistedCertState {
                        owner: self.cert_owners.get(rec.serial_bytes.as_slice()).copied(),
                        record: rec.clone(),
                        revocation_date: certs.revocation_dates.get(smt_key).cloned(),
                    },
                );
            }
        }
        for uri in &keys.identities {
            delta
                .identities
                .insert(uri.clone(), self.identity_registry.get(uri).cloned());
        }
        for key in &keys.beacon_entries {
            delta
                .beacon_entries
                .insert(*key, self.beacon_entries.get(key).cloned());
        }
        for id in &keys.receipts {
            delta
                .completed_receipts
                .insert(*id, self.completed_receipts.get(id).cloned());
        }
    }

    /// Every active row outside the [`TrackedMap`]s. These tables stay small.
    fn export_untracked_state_delta(&self) -> StateDelta {
        StateDelta {
            global_economics: self.export_global_economics_state(),
            governed_dacme: self
                .records
                .and_then(|q| q.protocol?.dacme_digest)
                .map(|_| Some(crate::records::dacme_wire(&self.dacme_attestor_pks))),
            stake_rows: BTreeMap::new(),
            app_rows: BTreeMap::new(),
            accounts: BTreeMap::new(),
            newly_created_accounts: BTreeSet::new(),
            delegations: self
                .delegations
                .iter()
                .filter(|(_, &amt)| amt > 0)
                .map(|(k, &v)| (*k, Some(v)))
                .collect(),
            reserve_rate_votes: self
                .reserve_rate_votes
                .iter()
                .map(|(k, &v)| (*k, Some(v)))
                .collect(),
            cert_states: BTreeMap::new(),
            identities: BTreeMap::new(),
            dacme_attestations: self
                .used_dacme_attestations
                .iter()
                .map(|(k, &v)| (*k, Some(v)))
                .collect(),
            l2_signers: self
                .l2_signers
                .iter()
                .map(|(k, v)| (*k, Some(v.clone())))
                .collect(),
            committee_epochs: self.committee_epochs.clone(),
            threshold_history: self
                .threshold_history
                .iter()
                .map(|(k, v)| (*k, Some(v.clone())))
                .collect(),
            new_fraud_slashes: self.processed_fraud_proofs.clone(),
            staking_rewards: self
                .staking_rewards
                .pending
                .iter()
                .filter(|(_, b)| b.validator_uqtn > 0 || b.signer_uqtn > 0)
                .map(|(k, &b)| (*k, Some(b)))
                .collect(),
            pending_syscalls: self
                .pending_syscalls
                .iter()
                .map(|c| (c.call_id(), Some(c.clone())))
                .collect(),
            completed_receipts: BTreeMap::new(),
            pending_system_ops: self
                .pending_system_ops
                .iter()
                .enumerate()
                .map(|(idx, op)| (idx as u64, Some(op.clone())))
                .collect(),
            beacon_buffer: self
                .beacon_buffer
                .iter()
                .map(|(k, rec)| (*k, Some(rec.clone())))
                .collect(),
            beacon_entries: BTreeMap::new(),
            tkd_masters: self
                .tkd_masters
                .iter()
                .map(|(k, rec)| (*k, Some(rec.clone())))
                .collect(),
            tkd_directory: self.tkd_directory.clone(),
            appended_ct_records: Vec::new(),
            appended_mtc_entries: Vec::new(),
            mtc_lifecycle_ops: Vec::new(),
        }
    }

    /// Exports the complete current chain state as a full `StateDelta` (used only to seed `StateDb`
    /// and `MtcTiledLogStore` at genesis height `0`).
    pub fn export_full_state_delta(&self) -> StateDelta {
        self.try_export_full_state_delta().expect("full ledger state required")
    }

    pub fn try_export_full_state_delta(&self) -> Result<StateDelta, String> {
        self.require_full_state()?;
        let mut delta = self.export_active_state_delta_without_history();
        let mut ordered_ct: Vec<(u64, Hash256, CtCertRecord)> = self
            .cert_registry
            .records
            .iter()
            .map(|(smt_key, rec)| (rec.updated_at_height, *smt_key, rec.clone()))
            .collect();
        ordered_ct.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
        delta.appended_ct_records = ordered_ct.into_iter().map(|(_, _, r)| r).collect();
        for track in [
            MtcCaTrack::TrackAPublicWebPki,
            MtcCaTrack::TrackBSovereignAgent,
        ] {
            let log = self.cert_registry.mtc_logs.current_log(track);
            for idx in 0..log.tree_size() {
                if let Ok(entry) = log.get_entry(idx) {
                    delta.appended_mtc_entries.push((track, entry));
                }
            }
        }
        Ok(delta)
    }

    /// Encodes the whole active state as a sorted `(StateDb key -> encoded value)` map without
    /// reconstructing historical CT or MTC append streams (`S01`). `O(N)`: roots and proofs come
    /// from [`Self::v8_state_tree`] instead.
    pub fn build_standalone_v8_kv_map(&self) -> Result<BTreeMap<Hash256, Vec<u8>>, String> {
        self.require_full_state()?;
        active_rows(&self.export_active_state_delta_without_history())
    }

    /// The authenticated tree over the current state. Only rows changed since the last call are
    /// encoded and rehashed. The returned copy is a cheap snapshot.
    pub fn v8_state_tree(&self) -> Result<StateTree, String> {
        self.require_full_state()?;
        let mut slot = self.state_tree.lock().unwrap();
        // An error leaves the default behind, and the next call starts from scratch.
        let cache = self.updated_state_tree(std::mem::take(&mut *slot))?;
        let tree = cache.tree.clone();
        *slot = cache;
        #[cfg(debug_assertions)]
        assert_eq!(
            tree.root(),
            self.build_standalone_v8_kv_map()?
                .into_iter()
                .collect::<StateTree>()
                .root(),
            "incremental state tree differs from the ledger"
        );
        Ok(tree)
    }

    fn updated_state_tree(&self, mut cache: StateTreeCache) -> Result<StateTreeCache, String> {
        let certs = &self.cert_registry;
        let c = &mut cache.cursors;
        // Take the changes of every map, so that all cursors are current whatever happens next.
        let stake_rows = self.stake_rows.take_changes(&mut c.stake_rows);
        let app_rows = self.app_rows.take_changes(&mut c.app_rows);
        let accounts = self.accounts.take_changes(&mut c.accounts);
        let records = certs.records.take_changes(&mut c.records);
        let dates = certs.revocation_dates.take_changes(&mut c.revocation_dates);
        let owners = self.cert_owners.take_changes(&mut c.owners);
        let identities = self.identity_registry.take_changes(&mut c.identities);
        let beacon_entries = self.beacon_entries.take_changes(&mut c.beacon_entries);
        let receipts = self.completed_receipts.take_changes(&mut c.receipts);

        let delta = self.export_untracked_state_delta();
        let untracked = active_rows(&delta)?;
        let (
            Some(stake_rows),
            Some(app_rows),
            Some(accounts),
            Some(mut certs_changed),
            Some(dates),
            Some(owners),
            Some(identities),
            Some(beacon_entries),
            Some(receipts),
        ) = (
            stake_rows,
            app_rows,
            accounts,
            records,
            dates,
            owners,
            identities,
            beacon_entries,
            receipts,
        )
        else {
            cache.tree = self.build_standalone_v8_kv_map()?.into_iter().collect();
            cache.untracked = untracked;
            cache.cert_keys = certs
                .records
                .iter()
                .map(|(key, rec)| (rec.serial_bytes.to_vec(), *key))
                .collect();
            return Ok(cache);
        };

        for key in &certs_changed {
            if let Some(rec) = certs.records.get(key) {
                cache.cert_keys.insert((rec.serial_bytes.to_vec(), *key));
            }
        }
        certs_changed.extend(dates);
        for serial in owners {
            certs_changed.extend(
                cache
                    .cert_keys
                    .range((serial.clone(), [0; 32])..=(serial, [0xff; 32]))
                    .map(|(_, key)| *key),
            );
        }
        for key in &certs_changed {
            if !certs.records.contains_key(key) {
                cache.tree.remove(&cert_state_key(key));
            }
        }
        for key in cache.untracked.keys() {
            if !untracked.contains_key(key) {
                cache.tree.remove(key);
            }
        }
        for (key, value) in &untracked {
            if cache.untracked.get(key) != Some(value) {
                cache.tree.insert(*key, value.clone());
            }
        }
        cache.untracked = untracked;
        let keys = TrackedKeys {
            stake_rows,
            app_rows,
            accounts,
            certs: certs_changed,
            identities,
            beacon_entries,
            receipts,
        };
        let mut changed = StateDelta::empty(delta.global_economics);
        self.export_tracked_rows(&keys, &mut changed);
        for (key, value) in changed.to_kv_writes()? {
            match value {
                Some(bytes) => {
                    cache.tree.insert(key, bytes);
                }
                None => {
                    // During G0 cutover rollback, removing `StakeKey::Edge` shares `deleg_state_key`
                    // with the restored legacy `delegations` entry in `cache.untracked`.
                    if let Some(untracked_val) = cache.untracked.get(&key) {
                        cache.tree.insert(key, untracked_val.clone());
                    } else {
                        cache.tree.remove(&key);
                    }
                }
            }
        }
        Ok(cache)
    }

    pub fn standalone_v8_commitments(
        &self,
        _prev_block_hash: Hash256,
        _new_height: u64,
    ) -> Result<ExternalBlockCommitments, String> {
        let state_root = self.v8_state_tree()?.root();
        let block_mmb_root = self.header_log_frontier.root_hash();
        let ct_mmb_root = self.cert_registry.root();
        Ok(ExternalBlockCommitments {
            state_root,
            block_mmb_root,
            ct_mmb_root,
        })
    }

    /// Advances `header_log_frontier` with an external multi-host `SimplexHeader::simplex_digest()`.
    pub fn advance_header_log_with_simplex_digest(
        &mut self,
        simplex_digest: &Hash256,
    ) -> Result<(), String> {
        let _ = self
            .header_log_frontier
            .append_leaf_hash(l1_header_leaf_hash(simplex_digest))?;
        Ok(())
    }

    /// Unified Clean-Slate `V8` active state root committing all 10 `QTN-STATE-V8|<NS>|` namespaces.
    pub fn v8_state_root(&self) -> Hash256 {
        self.v8_state_tree()
            .expect("valid in-memory ledger state encodes to V8 KV map")
            .root()
    }

    /// Compatibility helper returning `v8_state_root()` for cross-replica state equality assertions.
    pub fn aux_root(&self) -> Hash256 {
        self.v8_state_root()
    }

    /// Light-client inclusion proof of `account_id` in the unified `V8` `state_root`:
    /// `(canonical account hash, V8StateProof::Inclusion)`.
    pub fn account_proof(&self, account_id: &AccountId) -> Option<(Hash256, V8StateProof)> {
        let acct = self.accounts.get(account_id)?;
        let proof = self.v8_state_tree().ok()?.prove(&acct_state_key(account_id));
        Some((acct.canonical_hash(), proof))
    }

    /// Generates a unified `V8StateProof` (`Inclusion` or `Exclusion`) for any
    /// `QTN-STATE-V8|<NS>|` hashed key in single-host mode.
    pub fn v8_state_proof(&self, state_key: &Hash256) -> Result<V8StateProof, String> {
        Ok(self.v8_state_tree()?.prove(state_key))
    }

    #[cfg(any(test, feature = "standalone-gateway"))]
    pub(crate) fn arm_wal_baseline_state_root(&self, root: Hash256) {
        *self.wal_baseline_state_root.lock().unwrap() = Some(root);
        self.wal_unjournaled_mutation
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn check_unjournaled_mutation_before_step(&self) {
        if self.pending_system_ops.is_empty()
            && !self
                .wal_unjournaled_mutation
                .load(std::sync::atomic::Ordering::SeqCst)
        {
            let expected = *self.wal_baseline_state_root.lock().unwrap();
            if let Some(exp) = expected {
                if self.v8_state_root() != exp {
                    self.wal_unjournaled_mutation
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                }
            }
        }
    }

    /// Executes a deterministic Commonware `simplex` block proposal at an explicit
    /// `(height, timestamp_unix_ms, block_entropy, view_round)` without invoking the legacy
    /// single-host `fast_plane` lattice signer (finality is certified externally by Commonware
    /// `simplex`'s `43-of-64` attributable `ML-DSA-65` quorum certificate).
    ///
    /// Every honest validator executing this method on the same parent snapshot with identical
    /// inputs produces a byte-identical `block_state_root` and `header_hash`.
    /// Reconstructs and validates full `Chain` state from `GenesisStaticAnchor` plus
    /// streamed `StateDb` entries (`RFC-002 §5.3`, zero `ChainLedgerSnapshot` full-blob dependency).
    #[inline(never)]
    pub fn restore_from_state_entries(
        &mut self,
        anchor: &GenesisStaticAnchor,
        head_header_hash: Hash256,
        entries: impl IntoIterator<Item = (Hash256, Vec<u8>)>,
    ) -> Result<(), String> {
        self.restore_from_state_entries_inner(anchor, head_header_hash, entries, None)
    }

    /// Reconstructs `Chain` in QMDB-backed paged mode (`Task 5.2`): keeps `self.app_rows` and
    /// `self.stake_rows` at `0` resident rows in RAM while storing hot entries and compact
    /// indices inside `paged_cache`.
    #[inline(never)]
    pub fn restore_from_state_entries_paged(
        &mut self,
        anchor: &GenesisStaticAnchor,
        head_header_hash: Hash256,
        entries: impl IntoIterator<Item = (Hash256, Vec<u8>)>,
        paged_cache: paged_cache::PagedChainCache,
    ) -> Result<(), String> {
        self.restore_from_state_entries_inner(
            anchor,
            head_header_hash,
            entries,
            Some(paged_cache),
        )
    }

    #[inline(never)]
    fn restore_from_state_entries_inner(
        &mut self,
        anchor: &GenesisStaticAnchor,
        head_header_hash: Hash256,
        entries: impl IntoIterator<Item = (Hash256, Vec<u8>)>,
        mut paged_cache_opt: Option<paged_cache::PagedChainCache>,
    ) -> Result<(), String> {
        if let Some(expected_pk_sha) = anchor.ica_transcript_pk_sha256 {
            let actual_pk_sha: Hash256 =
                <Sha256 as sha2::Digest>::digest(&self.ica_transcript.pk_bytes).into();
            if actual_pk_sha != *expected_pk_sha {
                return Err(
                    "corrupt StateDb: GenesisStaticAnchor ICA transcript public key mismatch"
                        .into(),
                );
            }
        }
        if anchor.tkd_mpk != self.tkd_mpk {
            return Err(
                "corrupt StateDb: threshold accounting master key differs from genesis".into(),
            );
        }
        let mut global_opt: Option<GlobalEconomicsState> = None;
        let mut accounts: Vec<PasskeyAccountState> = Vec::new();
        let mut delegations: Vec<(AccountId, AccountId, u64)> = Vec::new();
        let mut reserve_rate_votes: Vec<(AccountId, u64)> = Vec::new();
        let mut cert_owners: Vec<(ByteBuf, AccountId)> = Vec::new();
        let mut smt_records: Vec<(ByteArray<32>, CtCertRecord)> = Vec::new();
        let mut revocation_dates: Vec<(ByteArray<32>, String)> = Vec::new();
        let mut identity_registry: Vec<(String, IdentityRegistration)> = Vec::new();
        let mut used_dacme: Vec<(ByteArray<32>, u64)> = Vec::new();
        let mut l2_signers: Vec<(AccountId, L2SignerRegistration)> = Vec::new();
        let mut threshold_history = crate::threshold_history::History::default();
        let mut committee_epochs: Vec<(ThresholdKeySlot, CommitteeEpochState)> = Vec::new();
        let mut processed_fraud_proofs: Vec<(ThresholdKeySlot, u64, u32, AccountId)> = Vec::new();
        let mut reward_pending: BTreeMap<AccountId, StakingRewardBalance> = BTreeMap::new();
        let mut pending_syscalls: Vec<QueuedThresholdSyscall> = Vec::new();
        let mut completed_receipts: Vec<(u64, ThresholdSyscallReceipt)> = Vec::new();
        let mut pending_sysops: Vec<(u64, SystemOp)> = Vec::new();
        let mut beacon_buffer: Vec<BeaconSeedCommitmentRecord> = Vec::new();
        let mut beacon_entries: Vec<BeaconNamespaceEntry> = Vec::new();
        let mut tkd_masters: Vec<TkdMasterRecord> = Vec::new();
        let mut tkd_directory: Option<TkdDirectorySummary> = None;
        let mut governed_dacme: Option<crate::records::DacmeRoster> = None;
        let mut predecoded_stake: Vec<StakeRow> = Vec::new();
        let mut predecoded_apps: Vec<crate::records::AppValue> = Vec::new();

        let mut extra_budgets: BTreeMap<Hash256, crate::pq_tkd::lifecycle::MasterBudget> =
            BTreeMap::new();
        for (key, raw) in entries {
            match decode_state_db_entry(&key, &raw)? {
                DecodedStateEntry::TkdBudget(b) => {
                    if extra_budgets.insert(*b.key_id, b).is_some() {
                        return Err("corrupt StateDb: duplicate TKD budget".into());
                    }
                }
                DecodedStateEntry::TkdMaster(rec) => {
                    tkd_masters.push(rec);
                }
                DecodedStateEntry::TkdDirectory(dir) => {
                    if tkd_directory.replace(dir).is_some() {
                        return Err("corrupt StateDb: duplicate TKD directory".into());
                    }
                }
                DecodedStateEntry::Global(g) => {
                    if global_opt.replace(g).is_some() {
                        return Err("corrupt StateDb: duplicate GLOBAL record".into());
                    }
                }
                DecodedStateEntry::GovernedDacme(d) => {
                    if governed_dacme.replace(d).is_some() {
                        return Err("corrupt StateDb: duplicate DACME roster".into());
                    }
                }
                DecodedStateEntry::Stake(row) => {
                    if let Some(ref mut pc) = paged_cache_opt {
                        pc.seed_stake_row(row.key(), row);
                    } else {
                        predecoded_stake.push(row);
                    }
                }
                DecodedStateEntry::App(val) => {
                    let k = val.key()?;
                    if let Some(ref mut pc) = paged_cache_opt {
                        pc.seed_app_row(k, val);
                    } else {
                        predecoded_apps.push(val);
                    }
                }
                DecodedStateEntry::Account(acct) => accounts.push(acct),
                DecodedStateEntry::Delegation {
                    delegator,
                    validator,
                    amount_uqtn,
                } => delegations.push((delegator, validator, amount_uqtn)),
                DecodedStateEntry::ReserveVote {
                    validator,
                    rate_uqtn,
                } => reserve_rate_votes.push((validator, rate_uqtn)),
                DecodedStateEntry::Certificate { smt_key, state } => {
                    if let Some(owner) = state.owner {
                        cert_owners.push((state.record.serial_bytes.clone(), owner));
                    }
                    if let Some(dt) = state.revocation_date {
                        revocation_dates.push((ByteArray::new(smt_key), dt));
                    }
                    smt_records.push((ByteArray::new(smt_key), state.record));
                }
                DecodedStateEntry::Identity { uri, registration } => {
                    identity_registry.push((uri, registration));
                }
                DecodedStateEntry::DacmeAttestation {
                    digest,
                    expires_at_height,
                } => used_dacme.push((ByteArray::new(digest), expires_at_height)),
                DecodedStateEntry::L2Signer(reg) => l2_signers.push((reg.account, reg)),
                DecodedStateEntry::ThresholdHistory(r) => {
                    threshold_history.restore(r.id, r)?;
                }
                DecodedStateEntry::CommitteeEpoch(st) => committee_epochs.push((st.key_slot, st)),
                DecodedStateEntry::FraudSlash {
                    slot,
                    bundle_id,
                    slot_idx,
                    culprit,
                } => processed_fraud_proofs.push((slot, bundle_id, slot_idx, culprit)),
                DecodedStateEntry::StakingReward { account, balance } => {
                    reward_pending.insert(account, balance);
                }
                DecodedStateEntry::PendingSyscall(call) => pending_syscalls.push(call),
                DecodedStateEntry::CompletedReceipt(receipt) => {
                    completed_receipts.push((receipt.call_id(), receipt));
                }
                DecodedStateEntry::PendingSystemOp { seq_idx, op } => {
                    pending_sysops.push((seq_idx, op));
                }
                DecodedStateEntry::BeaconSeedCommitment(rec) => {
                    beacon_buffer.push(rec);
                }
                DecodedStateEntry::BeaconEntry(entry) => {
                    beacon_entries.push(entry);
                }
            }
        }

        let g = global_opt.ok_or("corrupt StateDb: missing GLOBAL record")?;
        if let Some(expected) = g.threshold_accounting.tkd_budget()? {
            if extra_budgets.remove(&*expected.key_id).as_ref() != Some(&expected) {
                return Err("corrupt StateDb: TKD budget mismatch".into());
            }
        } else if extra_budgets.contains_key(&*g.threshold_accounting.master.master_key_id)
            && !tkd_masters
                .iter()
                .any(|m| m.master_key_id == g.threshold_accounting.master.master_key_id)
        {
            return Err("corrupt StateDb: unexpected TKD budget for legacy K0".into());
        }
        for m in &tkd_masters {
            if extra_budgets.remove(&*m.master_key_id).as_ref() != Some(&m.budget) {
                return Err("corrupt StateDb: multi-master TKD budget mismatch".into());
            }
        }
        if !extra_budgets.is_empty() {
            return Err("corrupt StateDb: orphan TKD budget record".into());
        }
        pending_syscalls.sort_by_key(QueuedThresholdSyscall::call_id);
        completed_receipts.sort_by_key(|(id, _)| *id);
        pending_sysops.sort_by_key(|(idx, _)| *idx);
        let pending_system_ops: Vec<SystemOp> = pending_sysops.into_iter().map(|(_, op)| op).collect();

        // Build `CertRegistryLedger` ONCE (moved directly into `restore_ledger_snapshot_inner`).
        let mut rebuilt_smt = CertRegistryLedger::new();
        for (k, rec) in smt_records {
            rebuilt_smt.upsert_record(k.into_array(), rec, g.height);
        }
        rebuilt_smt.block_height = g.height;
        for (k, dt) in revocation_dates {
            rebuilt_smt.revocation_dates.insert(k.into_array(), dt);
        }
        let expected_smt_root = rebuilt_smt.root();

        let prev_pools = (
            self.validator_pool_account,
            self.signer_pool_account,
            self.archive_pool_account,
            self.treasury_pool_account,
            self.insurance_pool_account,
        );
        self.validator_pool_account = anchor.validator_pool_account;
        self.signer_pool_account = anchor.signer_pool_account;
        self.archive_pool_account = anchor.archive_pool_account;
        self.treasury_pool_account = anchor.treasury_pool_account;
        self.insurance_pool_account = anchor.insurance_pool_account;

        let staking_rewards = StakingRewardLedger {
            g0: g.g0,
            pending: reward_pending,
            validator_carry_uqtn: g.validator_reward_carry_uqtn,
            signer_carry_uqtn: g.signer_reward_carry_uqtn,
        };
        let synthetic = ChainLedgerSnapshot {
            g0_cutover: anchor.g0_cutover.clone(),
            stake_rows: Vec::new(),
            governed_dacme,
            records: g.records,
            app_rows: Vec::new(),
            chain_id: anchor.chain_id.clone(),
            height: g.height,
            total_liquid_and_locked_supply_uqtn: g.total_liquid_and_locked_supply_uqtn,
            cumulative_burned_uqtn: g.cumulative_burned_uqtn,
            cumulative_slashed_uqtn: g.cumulative_slashed_uqtn,
            accounts,
            delegations,
            cert_owners,
            smt_snapshot: CertRegistrySnapshot {
                block_height: g.height,
                expected_root: ByteArray::new(expected_smt_root),
                records: Vec::new(),
                revocation_dates: Vec::new(),
                mtc_entries: Vec::new(),
                mtc_store_state: None,
            },
            next_call_id: g.next_call_id,
            threshold_accounting: g.threshold_accounting,
            threshold_history,
            next_bundle_id: g.next_bundle_id,
            last_block_header_hash: ByteArray::new(head_header_hash),
            block_summaries: Vec::new(),
            completed_receipts,
            pending_syscalls,
            total_gas_supply: g.total_gas_supply,
            cumulative_gas_minted: g.cumulative_gas_minted,
            cumulative_gas_consumed: g.cumulative_gas_consumed,
            gas_rate: g.gas_rate,
            emission_ema: g.emission_ema,
            reserve_rate_votes,
            cumulative_gas_refunded: g.cumulative_gas_refunded,
            identity_registry,
            clock_genesis_unix_ms: g.clock_genesis_unix_ms,
            last_block_timestamp_ms: g.last_block_timestamp_ms,
            staking_rewards,
            pending_system_ops,
            used_dacme_attestations: used_dacme,
            l2_signers,
            committee_epochs,
            processed_fraud_proofs,
            genesis_unix_ms: g.genesis_unix_ms,
            fast_beacon: g.fast_beacon,
            latest_strong_beacon: g.latest_strong_beacon,
            latest_strong_beacon_round: g.latest_strong_beacon_round,
            beacon_window_blocks: g.beacon_window_blocks,
            beacon_buffer,
            beacon_entries,
            beacon_l1_validators: g.beacon_l1_validators,
            beacon_window_slots: g.beacon_window_slots,
            active_beacon_round_start_height: g.active_beacon_round_start_height,
            active_beacon_round_start_slot: g.active_beacon_round_start_slot,
            header_log_peaks: Vec::new(),
            header_log_tree_size: 0,
            active_beacon_batch_id: g.active_beacon_batch_id,
            tkd_masters,
            tkd_directory,
        };
        let is_paged = paged_cache_opt.is_some();
        if let Err(e) = self.restore_ledger_snapshot_inner_full_or_paged(
            synthetic,
            Some(rebuilt_smt),
            (!is_paged).then_some(predecoded_stake),
            (!is_paged).then_some(predecoded_apps),
            is_paged,
        ) {
            (
                self.validator_pool_account,
                self.signer_pool_account,
                self.archive_pool_account,
                self.treasury_pool_account,
                self.insurance_pool_account,
            ) = prev_pools;
            return Err(e);
        }
        if is_paged {
            *self.state_tree.get_mut().unwrap() = Default::default();
            if let Some(ref mut pc) = paged_cache_opt {
                let to_evict: Vec<AccountId> = self
                    .accounts
                    .iter()
                    .filter(|(_, a)| !is_resident_core_account(a))
                    .map(|(&id, _)| id)
                    .collect();
                for id in to_evict {
                    if let Some(acct) = self.accounts.remove(&id) {
                        let wlen = paged_cache::account_cache_row_bytes(&acct);
                        pc.account_cache.put(id, wlen, Some(acct));
                    }
                }
            }
        }
        self.paged_cache = paged_cache_opt.map(Box::new);
        self.ica_dn = anchor.ica_dn();
        self.ica_ski = anchor.ica_ski.into_array();
        self.root_cert_der = anchor.root_cert_der.to_vec();
        self.ica_cert_der = anchor.ica_cert_der.to_vec();
        Ok(())
    }

    /// Replays persisted dual-track `MtcLogEntry` records into `cert_registry.mtc_logs` on cold
    /// restart of `StorageEngine` so `cert_registry.root()` matches `StorageEngine::ct_mmb_root()`.
    pub fn restore_mtc_log_entries(
        &mut self,
        entries: &[(MtcCaTrack, MtcLogEntry)],
    ) -> Result<(), String> {
        let h = self.height;
        self.cert_registry.mtc_logs =
            crate::mtc_plants::tiled_log::MtcDualTrackTiledStore::new_in_memory(QTN_DEFAULT_PEN);
        for (track, entry) in entries {
            self.cert_registry.append_mtc_entry(*track, entry, h)?;
        }
        self.cert_registry.block_height = h;
        Ok(())
    }

    /// Materializes a minimal [`StateDelta`] strictly from write-through [`DirtyStateTracker`]
    /// keys in `O(|BlockMutations|)` without scanning or cloning untouched state (`RFC-002 §4`).
    #[inline(never)]
    pub(super) fn build_state_delta_from_dirty(&self, dirty: DirtyStateTracker) -> StateDelta {
        let accounts = dirty
            .accounts
            .into_iter()
            .map(|id| (id, self.accounts.get(&id).cloned()))
            .collect();
        let delegations = dirty
            .delegations
            .into_iter()
            .map(|pair| {
                let opt = self
                    .delegations
                    .get(&pair)
                    .copied()
                    .filter(|&amt| amt > 0);
                (pair, opt)
            })
            .collect();
        let reserve_rate_votes = dirty
            .reserve_rate_votes
            .into_iter()
            .map(|v| (v, self.reserve_rate_votes.get(&v).copied()))
            .collect();
        let mut cert_states = BTreeMap::new();
        for smt_key in dirty.certs {
            if let Some(rec) = self.cert_registry.records.get(&smt_key) {
                cert_states.insert(
                    smt_key,
                    PersistedCertState {
                        owner: self.cert_owners.get(rec.serial_bytes.as_slice()).copied(),
                        record: rec.clone(),
                        revocation_date: self.cert_registry.revocation_dates.get(&smt_key).cloned(),
                    },
                );
            }
        }
        let identities = dirty
            .identities
            .into_iter()
            .map(|uri| {
                let opt = self.identity_registry.get(&uri).cloned();
                (uri, opt)
            })
            .collect();
        let dacme_attestations = dirty
            .dacme_attestations
            .into_iter()
            .map(|d| (d, self.used_dacme_attestations.get(&d).copied()))
            .collect();
        let l2_signers = dirty
            .l2_signers
            .into_iter()
            .map(|id| (id, self.l2_signers.get(&id).cloned()))
            .collect();
        let mut committee_epochs = BTreeMap::new();
        for slot in dirty.committee_epochs {
            if let Some(st) = self.committee_epochs.get(&slot) {
                committee_epochs.insert(slot, st.clone());
            }
        }
        let staking_rewards = dirty
            .staking_rewards
            .into_iter()
            .map(|acct| {
                let opt = self
                    .staking_rewards
                    .pending
                    .get(&acct)
                    .copied()
                    .filter(|b| b.validator_uqtn > 0 || b.signer_uqtn > 0);
                (acct, opt)
            })
            .collect();
        let pending_by_id: BTreeMap<u64, &QueuedThresholdSyscall> = self
            .pending_syscalls
            .iter()
            .map(|c| (c.call_id(), c))
            .collect();
        let pending_syscalls = dirty
            .syscalls
            .into_iter()
            .map(|cid| (cid, pending_by_id.get(&cid).map(|c| (*c).clone())))
            .collect();
        let completed_receipts = dirty
            .receipts
            .into_iter()
            .map(|cid| (cid, self.completed_receipts.get(&cid).cloned()))
            .collect();
        let pending_system_ops = dirty
            .pending_sysop_indices
            .into_iter()
            .map(|idx| (idx, self.pending_system_ops.get(idx as usize).cloned()))
            .collect();
        let beacon_buffer = dirty
            .beacon_buffer
            .into_iter()
            .map(|k| (k, self.beacon_buffer.get(&k).cloned()))
            .collect();
        let beacon_entries = dirty
            .beacon_entries
            .into_iter()
            .map(|k| (k, self.beacon_entries.get(&k).cloned()))
            .collect();
        let tkd_masters = dirty
            .tkd_masters
            .into_iter()
            .map(|k| (k, self.tkd_masters.get(&k).cloned()))
            .collect();
        let tkd_directory = dirty
            .tkd_directory_dirty
            .then(|| self.tkd_directory.clone())
            .flatten();

        let governed_dacme = dirty.governed_dacme_dirty.then(|| {
            self.records
                .and_then(|q| q.protocol?.dacme_digest)
                .map(|_| crate::records::dacme_wire(&self.dacme_attestor_pks))
        });

        StateDelta {
            global_economics: self.export_global_economics_state(),
            governed_dacme,
            stake_rows: dirty
                .stake_rows
                .into_iter()
                .map(|k| (k, self.stake_rows.get(&k).cloned()))
                .collect(),
            app_rows: dirty
                .app_rows
                .into_iter()
                .map(|k| (k, self.app_rows.get(&k).cloned()))
                .collect(),
            accounts,
            newly_created_accounts: dirty.newly_created_accounts,
            delegations,
            reserve_rate_votes,
            cert_states,
            identities,
            dacme_attestations,
            l2_signers,
            committee_epochs,
            threshold_history: dirty
                .threshold_history
                .into_iter()
                .map(|k| (k, self.threshold_history.get(&k).cloned()))
                .collect(),
            new_fraud_slashes: dirty.new_fraud_slashes,
            staking_rewards,
            pending_syscalls,
            completed_receipts,
            pending_system_ops,
            beacon_buffer,
            beacon_entries,
            tkd_masters,
            tkd_directory,
            appended_ct_records: dirty.ct_events,
            appended_mtc_entries: dirty.mtc_entries,
            mtc_lifecycle_ops: dirty.mtc_lifecycle_ops,
        }
    }
}
