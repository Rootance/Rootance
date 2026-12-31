//! Ledger snapshots and invariant checks on restore.

use super::*;

/// Canonical CBOR-serializable snapshot of `Chain` ledger state (`schema_version = 14`).
#[derive(Clone, Debug, Cbor)]
pub struct ChainLedgerSnapshot {
    #[cbor(key = 1)]
    pub chain_id: String,
    #[cbor(key = 2)]
    pub height: u64,
    #[cbor(key = 3)]
    pub total_liquid_and_locked_supply_urta: u64,
    #[cbor(key = 4)]
    pub cumulative_burned_urta: u64,
    #[cbor(key = 5)]
    pub cumulative_slashed_urta: u64,
    #[cbor(key = 6)]
    pub accounts: Vec<PasskeyAccountState>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cert_owners: Vec<(ByteBuf, AccountId)>,
    #[cbor(key = 9)]
    pub smt_snapshot: CertRegistrySnapshot,
    #[cbor(key = 32)]
    pub threshold_accounting: crate::threshold::Accounting,
    #[cbor(key = 33)]
    pub threshold_history: crate::threshold_history::History,
    #[cbor(key = 10)]
    pub next_call_id: u64,
    #[cbor(key = 11)]
    pub next_bundle_id: u64,
    #[cbor(key = 12)]
    pub last_block_header_hash: ByteArray<32>,
    #[cbor(key = 13)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub block_summaries: Vec<FinalizedBlockSummary>,
    #[cbor(key = 14)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub completed_receipts: Vec<(u64, ThresholdSyscallReceipt)>,
    #[cbor(key = 15)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_syscalls: Vec<QueuedThresholdSyscall>,
    #[cbor(key = 16)]
    pub total_gas_supply: u64,
    #[cbor(key = 17)]
    pub cumulative_gas_minted: u64,
    #[cbor(key = 18)]
    pub cumulative_gas_consumed: u64,
    #[cbor(key = 19)]
    pub gas_rate: GasRateState,
    #[cbor(key = 21)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reserve_rate_votes: Vec<(AccountId, u64)>,
    #[cbor(key = 22)]
    #[serde(default)]
    pub cumulative_gas_refunded: u64,
    #[cbor(key = 23)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identity_registry: Vec<(String, IdentityRegistration)>,
    /// Wall-clock genesis (UNIX ms; `0` = manual clock).
    #[cbor(key = 24)]
    #[serde(default)]
    pub clock_genesis_unix_ms: u64,
    #[cbor(key = 25)]
    #[serde(default)]
    pub last_block_timestamp_ms: u64,
    #[cbor(key = 26)]
    #[serde(default)]
    pub staking_rewards: StakingRewardLedger,
    /// Gateway system operations applied after the last block (sealed into the next one).
    #[cbor(key = 27)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_system_ops: Vec<SystemOp>,
    /// Consumed on-chain `dACME` attestation digests (`digest -> expires_at_height`).
    #[cbor(key = 28)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub used_dacme_attestations: Vec<(ByteArray<32>, u64)>,
    /// On-chain L2 threshold signer registrations (`AccountId -> L2SignerRegistration`).
    #[cbor(key = 29)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub l2_signers: Vec<(AccountId, L2SignerRegistration)>,
    /// On-chain threshold committee epoch & resharing states per key slot.
    #[cbor(key = 30)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub committee_epochs: Vec<(ThresholdKeySlot, CommitteeEpochState)>,
    /// Replay-protection set of already-processed signing fraud proofs.
    #[cbor(key = 31)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub processed_fraud_proofs: Vec<(ThresholdKeySlot, u64, u32, AccountId)>,
    #[cbor(key = 34)]
    #[serde(default)]
    pub genesis_unix_ms: u64,
    #[cbor(key = 35)]
    #[serde(default)]
    pub fast_beacon: ByteArray<32>,
    #[cbor(key = 36)]
    #[serde(default)]
    pub latest_strong_beacon: ByteArray<32>,
    #[cbor(key = 37)]
    #[serde(default)]
    pub latest_strong_beacon_round: u64,
    #[cbor(key = 38)]
    #[serde(default)]
    pub beacon_window_blocks: u64,
    #[cbor(key = 39)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub beacon_buffer: Vec<BeaconSeedCommitmentRecord>,
    #[cbor(key = 40)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub beacon_entries: Vec<BeaconNamespaceEntry>,
    #[cbor(key = 41)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub beacon_l1_validators: Vec<AccountId>,
    #[cbor(key = 42)]
    #[serde(default)]
    pub beacon_window_slots: u64,
    #[cbor(key = 43)]
    #[serde(default)]
    pub active_beacon_round_start_height: u64,
    #[cbor(key = 44)]
    #[serde(default)]
    pub active_beacon_round_start_slot: u64,
    #[cbor(key = 45)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub header_log_peaks: Vec<ByteArray<32>>,
    #[cbor(key = 46)]
    #[serde(default)]
    pub header_log_tree_size: u64,
    #[cbor(key = 47)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_beacon_batch_id: Option<u64>,
    #[cbor(key = 48)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tkd_masters: Vec<TkdMasterRecord>,
    #[cbor(key = 49)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tkd_directory: Option<TkdDirectorySummary>,
    #[cbor(key = 50)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub records: Option<crate::records::RecordsEconomics>,
    #[cbor(key = 51)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_rows: Vec<ByteBuf>,
    #[cbor(key = 53)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stake_rows: Vec<ByteBuf>,
    #[cbor(key = 54)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governed_dacme: Option<crate::records::DacmeRoster>,
}

impl ChainLedgerSnapshot {
    /// Constructs a canonical empty unsealed genesis snapshot (`height == 0`) with the five
    /// reserved Proof-of-Service system pool accounts initialized.
    pub fn empty_unsealed_genesis(chain_id: impl Into<String>, master_key_id: [u8; 32]) -> Self {
        let accounts = [
            AccountId::VALIDATOR_POOL,
            AccountId::SIGNER_POOL,
            AccountId::ARCHIVE_POOL,
            AccountId::INSURANCE_POOL,
            AccountId::TREASURY_POOL,
        ]
        .into_iter()
        .map(PasskeyAccountState::empty_system_pool)
        .collect();
        let reg = CertRegistryLedger::new();
        Self {
            chain_id: chain_id.into(),
            height: 0,
            total_liquid_and_locked_supply_urta: 0,
            cumulative_burned_urta: 0,
            cumulative_slashed_urta: 0,
            accounts,
            cert_owners: Vec::new(),
            smt_snapshot: reg.to_snapshot(),
            threshold_accounting: crate::threshold::Accounting::genesis(master_key_id),
            threshold_history: crate::threshold_history::History::default(),
            next_call_id: 1,
            next_bundle_id: 1,
            last_block_header_hash: ByteArray::new([0u8; 32]),
            block_summaries: Vec::new(),
            completed_receipts: Vec::new(),
            pending_syscalls: Vec::new(),
            total_gas_supply: 0,
            cumulative_gas_minted: 0,
            cumulative_gas_consumed: 0,
            gas_rate: GasRateState::genesis(0),
            reserve_rate_votes: Vec::new(),
            cumulative_gas_refunded: 0,
            identity_registry: Vec::new(),
            clock_genesis_unix_ms: 0,
            last_block_timestamp_ms: 0,
            staking_rewards: StakingRewardLedger::default(),
            pending_system_ops: Vec::new(),
            used_dacme_attestations: Vec::new(),
            l2_signers: Vec::new(),
            committee_epochs: Vec::new(),
            processed_fraud_proofs: Vec::new(),
            genesis_unix_ms: 0,
            fast_beacon: ByteArray::new([0u8; 32]),
            latest_strong_beacon: ByteArray::new([0u8; 32]),
            latest_strong_beacon_round: 0,
            beacon_window_blocks: 0,
            beacon_buffer: Vec::new(),
            beacon_entries: Vec::new(),
            beacon_l1_validators: Vec::new(),
            beacon_window_slots: 0,
            active_beacon_round_start_height: 0,
            active_beacon_round_start_slot: 0,
            header_log_peaks: Vec::new(),
            header_log_tree_size: 0,
            active_beacon_batch_id: None,
            tkd_masters: Vec::new(),
            tkd_directory: None,
            records: None,
            app_rows: Vec::new(),
            stake_rows: Vec::new(),
            governed_dacme: None,
        }
    }

    /// Configures the initial 1-hour X.509 issuance surge baseline (`x509_target_gas_per_window`)
    /// on an unsealed genesis snapshot (`R-02`).
    pub fn set_target_gas_per_window(&mut self, target: u64) -> Result<(), String> {
        if self.height != 0 || *self.last_block_header_hash != [0; 32] || !self.block_summaries.is_empty() {
            return Err("target_gas_per_window can only be configured on unsealed genesis".into());
        }
        if target == 0 || target.checked_mul(24).is_none() {
            return Err("invalid target_gas_per_window".into());
        }
        self.gas_rate.x509_target_gas_per_window = target;
        Ok(())
    }

    /// Pins the minimum L1 validator and L2 signer self-bonds on an unsealed genesis snapshot, so
    /// they still hold after genesis (unbonding floors, roster and committee admission). `G2` can
    /// adjust both later through `UpdateProtocolParams`.
    pub fn set_genesis_min_bonds(&mut self, l1_urta: u64, l2_urta: u64) -> Result<(), String> {
        if self.height != 0 || *self.last_block_header_hash != [0; 32] || !self.block_summaries.is_empty() {
            return Err("minimum bonds can only be configured on unsealed genesis".into());
        }
        let mut records = self
            .records
            .ok_or("minimum bonds need the G2 schedule, install it first")?;
        let runtime = records
            .protocol
            .as_mut()
            .ok_or("minimum bonds need the G2 schedule, install it first")?;
        runtime.min_l1_validator_bond_urta = l1_urta;
        runtime.min_l2_signer_bond_urta = l2_urta;
        records.validate_g2(0)?;
        // Committees may already be installed when the operator pins the minimum.
        // Stage the affected seats and their F1 totals together so a failure is atomic.
        let cap = Chain::l2_reward_bond_cap_for_records(Some(records));
        let mut header = self.staking_rewards.header.clone();
        let mut changes = Vec::new();
        for (idx, a) in self.accounts.iter().enumerate() {
            let Some(s) = a.stake.as_ref().filter(|s| s.l2_reward_active) else {
                continue;
            };
            if s.effective_l2_bond_cap_urta() != cap {
                let old = s.weights()?;
                let mut next = s.clone();
                next.settle(&header, old)?;
                next.l2_reward_bond_cap_urta = cap;
                header.reweight(old, next.weights()?)?;
                changes.push((idx, next));
            }
        }
        for (idx, stake) in changes {
            self.accounts[idx].stake = Some(stake);
        }
        self.staking_rewards.header = header;
        self.records = Some(records);
        Ok(())
    }

    /// Validates mainnet production genesis economic invariants on an unsealed (`height == 0`)
    /// [`ChainLedgerSnapshot`] against the published `alloc` manifest
    /// (`rta-cli genesis validate-mainnet`):
    /// 1. Exact `100,000,000 RTA` total supply (`MAINNET_GENESIS_SUPPLY_URTA`) matching the sum of
    ///    all account own balances (`liquid + bonds + unbonding`), and zero burned/slashed.
    /// 2. Keyless `TREASURY_POOL` pre-seeded with `30%` (`30,000,000 RTA`) and `INSURANCE_POOL`
    ///    pre-seeded with `5%` (`5,000,000 RTA`), every other system account at `0`.
    /// 3. Every user account is listed in exactly one allocation, and each allocation sums to its
    ///    share (`22 / 18 / 15 / 10%` across `ecosystem / team / supporters / liquidity`).
    /// 4. Ecosystem & genesis operators (`6m` cliff + `3.5y` linear), team (`1y` cliff + `4y`
    ///    linear), and supporters (`1y` cliff + `3y` linear) positive-balance accounts are locked
    ///    in full from genesis; any other vesting schedule is well formed and funded.
    /// 5. Every user account has `pq_lock == true` and no spendable `Gas`; the only `Gas` in supply
    ///    is the storage bond of the genesis system tables.
    /// 6. Non-empty `beacon_l1_validators` roster bonded with at least
    ///    `MAINNET_MIN_L1_VALIDATOR_BOND_URTA` (`10,000 RTA`) each, and every active L2 signer with
    ///    at least `MAINNET_MIN_L2_SIGNER_BOND_URTA` (`100,000 RTA`).
    /// 7. The governed minimum bonds are pinned to at least the same two amounts, so they outlive
    ///    genesis.
    pub fn validate_mainnet_genesis_economics(
        &self,
        alloc: &MainnetGenesisAllocation,
    ) -> Result<(), String> {
        if self.height != 0 || *self.last_block_header_hash != [0; 32] || !self.block_summaries.is_empty() {
            return Err("MAINNET_GENESIS_NOT_UNSEALED: height must be 0 with empty history".into());
        }
        if self.cumulative_burned_urta != 0 || self.cumulative_slashed_urta != 0 {
            return Err("MAINNET_GENESIS_NONZERO_BURN_OR_SLASH".into());
        }
        if self.total_liquid_and_locked_supply_urta != MAINNET_GENESIS_SUPPLY_URTA {
            return Err(format!(
                "MAINNET_GENESIS_SUPPLY_MISMATCH: got {} uRTA, expected {} uRTA",
                self.total_liquid_and_locked_supply_urta, MAINNET_GENESIS_SUPPLY_URTA
            ));
        }
        if self.genesis_unix_ms == 0 || self.last_block_timestamp_ms != self.genesis_unix_ms {
            return Err(
                "MAINNET_GENESIS_CLOCK: vesting requires an initial genesis timestamp".into(),
            );
        }
        let by_id: BTreeMap<AccountId, &PasskeyAccountState> =
            self.accounts.iter().map(|a| (a.account_id, a)).collect();
        if by_id.len() != self.accounts.len() {
            return Err("MAINNET_GENESIS_DUPLICATE_ACCOUNT".into());
        }
        let share = |bps: u64| (MAINNET_GENESIS_SUPPLY_URTA as u128 * bps as u128 / 10_000) as u64;

        // 1, 2, 5: totals, system accounts, and the lock and Gas rules for every user account.
        let mut accounted_supply: u64 = 0;
        for acct in &self.accounts {
            let id = acct.account_id;
            let own = acct.own_total_urta()?;
            accounted_supply = accounted_supply
                .checked_add(own)
                .ok_or("MAINNET_GENESIS_SUPPLY_SUM_OVERFLOW")?;
            if acct.minted_gas != 0 || acct.received_gas != 0 || acct.locked_governance_gas != 0 {
                return Err(format!("MAINNET_GENESIS_PREMINTED_GAS: account {id} holds Gas"));
            }
            if id == AccountId::TREASURY_POOL {
                let seed = share(GENESIS_ALLOC_TREASURY_SEED_BPS);
                if own != seed {
                    return Err(format!(
                        "MAINNET_GENESIS_TREASURY_SEED_MISMATCH: TREASURY_POOL has {own} uRTA, expected {seed} uRTA (30%)"
                    ));
                }
            } else if id == AccountId::INSURANCE_POOL {
                let seed = share(GENESIS_ALLOC_INSURANCE_SEED_BPS);
                if own != seed {
                    return Err(format!(
                        "MAINNET_GENESIS_INSURANCE_SEED_MISMATCH: INSURANCE_POOL has {own} uRTA, expected {seed} uRTA (5%)"
                    ));
                }
            } else if id.is_system_reserved() {
                if own != 0 {
                    return Err(format!(
                        "MAINNET_GENESIS_NONZERO_SYSTEM_ACCOUNT: {id} has {own} uRTA at genesis"
                    ));
                }
            } else if !acct.pq_lock {
                return Err(format!("MAINNET_GENESIS_PQ_LOCK_MISSING: account {id}"));
            } else {
                check_credential_invariants(acct)?;
            }
            if let Some(ref v) = acct.vesting {
                v.validate()?;
                let floor = v.unvested_floor(self.genesis_unix_ms);
                if own < floor {
                    return Err(format!(
                        "MAINNET_GENESIS_VESTING_UNDERFUNDED: account {id} own_total {own} < unvested_floor {floor}"
                    ));
                }
            }
        }
        if accounted_supply != MAINNET_GENESIS_SUPPLY_URTA {
            return Err(format!(
                "MAINNET_GENESIS_ACCOUNT_SUM_MISMATCH: summed {} uRTA != {} uRTA",
                accounted_supply, MAINNET_GENESIS_SUPPLY_URTA
            ));
        }
        if !by_id.contains_key(&AccountId::TREASURY_POOL) {
            return Err("MAINNET_GENESIS_TREASURY_SEED_MISMATCH: no TREASURY_POOL account".into());
        }
        if !by_id.contains_key(&AccountId::INSURANCE_POOL) {
            return Err("MAINNET_GENESIS_INSURANCE_SEED_MISMATCH: no INSURANCE_POOL account".into());
        }
        let table_bonds = self.records.map_or(0, |r| r.locked_storage_gas_supply);
        if self.total_gas_supply != table_bonds {
            return Err(format!(
                "MAINNET_GENESIS_PREMINTED_GAS: supply is {} Gas, system table bonds are {table_bonds}",
                self.total_gas_supply
            ));
        }

        // 3, 4: allocation shares and the vesting terms that come with them.
        let mut unlisted: BTreeSet<AccountId> = by_id
            .keys()
            .copied()
            .filter(|id| !id.is_system_reserved())
            .collect();
        let one_year_ms = GENESIS_CLIFF_YEARS * GENESIS_VESTING_YEAR_MS;
        for (name, ids, bps, vesting_terms) in [
            (
                "ecosystem",
                &alloc.ecosystem,
                GENESIS_ALLOC_ECOSYSTEM_BPS,
                Some((GENESIS_ECOSYSTEM_CLIFF_MS, GENESIS_ECOSYSTEM_LINEAR_MS, "6m", "3.5y")),
            ),
            (
                "team",
                &alloc.team,
                GENESIS_ALLOC_TEAM_BPS,
                Some((
                    one_year_ms,
                    GENESIS_TEAM_LINEAR_YEARS * GENESIS_VESTING_YEAR_MS,
                    "1y",
                    "4y",
                )),
            ),
            (
                "supporters",
                &alloc.supporters,
                GENESIS_ALLOC_SUPPORTERS_BPS,
                Some((
                    one_year_ms,
                    GENESIS_SUPPORTERS_LINEAR_YEARS * GENESIS_VESTING_YEAR_MS,
                    "1y",
                    "3y",
                )),
            ),
            ("liquidity", &alloc.liquidity, GENESIS_ALLOC_LIQUIDITY_BPS, None),
        ] {
            let mut sum: u64 = 0;
            for id in ids {
                if !unlisted.remove(id) {
                    return Err(format!(
                        "MAINNET_GENESIS_ALLOCATION_ACCOUNT: {name} lists {id}, which is unknown, reserved or listed twice"
                    ));
                }
                let acct = by_id[id];
                let own = acct.own_total_urta()?;
                sum = sum
                    .checked_add(own)
                    .ok_or("MAINNET_GENESIS_SUPPLY_SUM_OVERFLOW")?;
                if let Some((cliff_ms, linear_ms, cliff_desc, linear_desc)) = vesting_terms {
                    if own > 0 {
                        let cliff = self
                            .genesis_unix_ms
                            .checked_add(cliff_ms)
                            .ok_or("MAINNET_GENESIS_VESTING_TERMS: cliff overflow")?;
                        let expected = crate::stake::VestingSchedule {
                            initial_locked_urta: own,
                            start_unix_ms: self.genesis_unix_ms,
                            cliff_unix_ms: cliff,
                            end_unix_ms: cliff
                                .checked_add(linear_ms)
                                .ok_or("MAINNET_GENESIS_VESTING_TERMS: end overflow")?,
                        };
                        if acct.vesting.as_deref() != Some(&expected) {
                            return Err(format!(
                                "MAINNET_GENESIS_VESTING_TERMS: {name} account {id} must lock all {own} uRTA from genesis with a {cliff_desc} cliff and {linear_desc} linear vesting"
                            ));
                        }
                    }
                }
            }
            if sum != share(bps) {
                return Err(format!(
                    "MAINNET_GENESIS_ALLOCATION_SHARE: {name} holds {sum} uRTA, expected {} uRTA ({bps} bps)",
                    share(bps)
                ));
            }
        }
        if let Some(id) = unlisted.first() {
            return Err(format!(
                "MAINNET_GENESIS_ALLOCATION_ACCOUNT: account {id} is not in any allocation"
            ));
        }

        // 6, 7: bonds held at genesis and the minimums enforced afterwards.
        if self.beacon_l1_validators.is_empty() {
            return Err("MAINNET_GENESIS_EMPTY_L1_ROSTER".into());
        }
        if self.beacon_l1_validators.len() > 64
            || self.beacon_l1_validators.windows(2).any(|w| w[0] >= w[1])
            || self
                .beacon_l1_validators
                .iter()
                .any(|id| id.is_system_reserved())
        {
            return Err(
                "MAINNET_GENESIS_INVALID_L1_ROSTER: beacon_l1_validators must list 1..=64 unique strictly ascending user accounts"
                    .into(),
            );
        }
        let runtime = self.records.and_then(|r| r.protocol).unwrap_or_default();
        let l1_min = runtime
            .min_l1_validator_bond_urta
            .max(MAINNET_MIN_L1_VALIDATOR_BOND_URTA);
        let l2_min = runtime
            .min_l2_signer_bond_urta
            .max(MAINNET_MIN_L2_SIGNER_BOND_URTA);
        for val_id in &self.beacon_l1_validators {
            let acct = by_id.get(val_id);
            let bond = acct.map_or(0, |a| a.validator_bond());
            if bond < l1_min {
                return Err(format!(
                    "MAINNET_GENESIS_L1_BOND_BELOW_MIN: validator {val_id} has {bond} uRTA < {l1_min} uRTA"
                ));
            }
            let inbound = acct.map_or(0, |a| a.inbound_delegated());
            if inbound.div_ceil(MAX_VALIDATOR_DELEGATION_MULTIPLIER) > bond {
                return Err(format!(
                    "MAINNET_GENESIS_L1_DELEGATION_EXCEEDS_20X: validator {val_id} inbound delegation {inbound} uRTA exceeds 20x self-bond {bond} uRTA"
                ));
            }
        }
        let mut seen_signers = BTreeSet::new();
        let mut active_signers = BTreeSet::new();
        for (signer_id, reg) in &self.l2_signers {
            if signer_id.is_system_reserved()
                || reg.account != *signer_id
                || !seen_signers.insert(*signer_id)
            {
                return Err(format!(
                    "MAINNET_GENESIS_INVALID_L2_SIGNER: duplicate, reserved, or mismatched L2 signer entry {signer_id}"
                ));
            }
            if reg.active {
                let bond = by_id.get(signer_id).map_or(0, |a| a.signer_bond());
                if bond < l2_min {
                    return Err(format!(
                        "MAINNET_GENESIS_L2_BOND_BELOW_MIN: signer {signer_id} has {bond} uRTA < {l2_min} uRTA"
                    ));
                }
                active_signers.insert(*signer_id);
            }
        }
        let mut seen_slots = BTreeSet::new();
        for (slot, state) in &self.committee_epochs {
            if state.key_slot != *slot || !seen_slots.insert(*slot) {
                return Err("MAINNET_GENESIS_INVALID_COMMITTEE_SLOT".into());
            }
            for member_id in state.members.values() {
                if !active_signers.contains(member_id) {
                    return Err(format!(
                        "MAINNET_GENESIS_INACTIVE_COMMITTEE_MEMBER: {slot:?} member {member_id} is not an active registered L2 signer"
                    ));
                }
            }
        }
        if runtime.min_l1_validator_bond_urta < MAINNET_MIN_L1_VALIDATOR_BOND_URTA
            || runtime.min_l2_signer_bond_urta < MAINNET_MIN_L2_SIGNER_BOND_URTA
        {
            return Err(format!(
                "MAINNET_GENESIS_MIN_BONDS_NOT_PINNED: governed minimums are {} / {} uRTA, expected at least {} / {} uRTA (set_genesis_min_bonds)",
                runtime.min_l1_validator_bond_urta,
                runtime.min_l2_signer_bond_urta,
                MAINNET_MIN_L1_VALIDATOR_BOND_URTA,
                MAINNET_MIN_L2_SIGNER_BOND_URTA
            ));
        }
        // The storage exception is only for real table bonds. Reconcile the
        // declared supply against the rows and each sponsor's locked balance.
        let rows = crate::records::restore_rows_with_predecoded(
            &self.app_rows,
            None,
            &self.accounts,
            self.records,
            self.height,
            self.last_block_timestamp_ms,
            self.total_gas_supply,
        )?;
        if rows.values().any(|row| matches!(row, crate::records::AppValue::Collection(c)
            if matches!(c.spec.ns_owner, crate::records::NamespaceOwner::Account { .. })))
        {
            return Err("MAINNET_GENESIS_PREMINTED_GAS: user collection bond".into());
        }
        self.validate_stake_ledger_with_predecoded(None, false)?;
        Ok(())
    }
}

/// Which accounts hold each user-held mainnet genesis allocation (`22 / 18 / 15 / 10%`). The
/// ledger does not label user accounts, so the genesis ceremony publishes this manifest next to
/// the snapshot. Keyless system pools `TREASURY_POOL` (`30%`) and `INSURANCE_POOL` (`5%`) are
/// verified directly by their canonical system `AccountId`s.
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct MainnetGenesisAllocation {
    #[cbor(key = 1)]
    pub ecosystem: Vec<AccountId>,
    #[cbor(key = 2)]
    pub team: Vec<AccountId>,
    #[cbor(key = 3)]
    pub supporters: Vec<AccountId>,
    #[cbor(key = 4)]
    pub liquidity: Vec<AccountId>,
}

impl Chain {
    /// Fallible canonical ledger snapshot export propagating `MtcDualTrackTiledStore` errors (`MT-01`).
    pub fn try_export_ledger_snapshot(&self) -> Result<ChainLedgerSnapshot, String> {
        self.require_full_state()?;
        let smt_snapshot = self.cert_registry.try_to_snapshot()?;
        Ok(ChainLedgerSnapshot {
            stake_rows: self
                .stake_rows
                .values()
                .map(|r| r.encode().map(ByteBuf::from))
                .collect::<Result<_, _>>()?,
            governed_dacme: self
                .records
                .and_then(|q| q.protocol?.dacme_digest)
                .map(|_| crate::records::dacme_wire(&self.dacme_attestor_pks)),
            records: self.records,
            app_rows: self
                .app_rows
                .values()
                .map(|v| v.encode().map(ByteBuf::from))
                .collect::<Result<_, _>>()?,
            chain_id: self.chain_id.clone(),
            height: self.height,
            total_liquid_and_locked_supply_urta: self.total_liquid_and_locked_supply_urta,
            cumulative_burned_urta: self.cumulative_burned_urta,
            cumulative_slashed_urta: self.cumulative_slashed_urta,
            accounts: self.accounts.values().cloned().collect(),
            cert_owners: self
                .cert_owners
                .iter()
                .map(|(s, o)| (ByteBuf::from(s.clone()), *o))
                .collect(),
            smt_snapshot,
            next_call_id: self.next_call_id,
            threshold_accounting: self.threshold_accounting.clone(),
            next_bundle_id: self.next_bundle_id,
            last_block_header_hash: ByteArray::new(self.last_block_header_hash),
            block_summaries: self.block_summaries.clone(),
            completed_receipts: self
                .completed_receipts
                .iter()
                .map(|(id, r)| (*id, r.clone()))
                .collect(),
            pending_syscalls: self.pending_syscalls.clone(),
            total_gas_supply: self.total_gas_supply,
            cumulative_gas_minted: self.cumulative_gas_minted,
            cumulative_gas_consumed: self.cumulative_gas_consumed,
            gas_rate: self.gas_rate,
            reserve_rate_votes: self
                .reserve_rate_votes
                .iter()
                .map(|(a, r)| (*a, *r))
                .collect(),
            cumulative_gas_refunded: self.cumulative_gas_refunded,
            identity_registry: self
                .identity_registry
                .iter()
                .map(|(u, r)| (u.clone(), r.clone()))
                .collect(),
            clock_genesis_unix_ms: self.clock.genesis_unix_ms(),
            last_block_timestamp_ms: self.last_block_timestamp_ms,
            staking_rewards: self.staking_rewards.clone(),
            pending_system_ops: self.pending_system_ops.clone(),
            used_dacme_attestations: self
                .used_dacme_attestations
                .iter()
                .map(|(d, exp)| (ByteArray::new(*d), *exp))
                .collect(),
            l2_signers: self
                .l2_signers
                .iter()
                .map(|(a, r)| (*a, r.clone()))
                .collect(),
            threshold_history: self.threshold_history.clone(),
            committee_epochs: self
                .committee_epochs
                .iter()
                .map(|(s, c)| (*s, c.clone()))
                .collect(),
            processed_fraud_proofs: self.processed_fraud_proofs.iter().copied().collect(),
            genesis_unix_ms: self.genesis_unix_ms,
            fast_beacon: ByteArray::new(self.fast_beacon),
            latest_strong_beacon: ByteArray::new(self.latest_strong_beacon),
            latest_strong_beacon_round: self.latest_strong_beacon_round,
            beacon_window_blocks: self.beacon_window_blocks,
            beacon_buffer: self.beacon_buffer.values().cloned().collect(),
            beacon_entries: self.beacon_entries.values().cloned().collect(),
            beacon_l1_validators: self.beacon_l1_validators.iter().copied().collect(),
            beacon_window_slots: self.beacon_window_slots,
            active_beacon_round_start_height: self.active_beacon_round_start_height,
            active_beacon_round_start_slot: self.active_beacon_round_start_slot,
            header_log_peaks: if self.header_log_frontier.tree_size == 0 {
                Vec::new()
            } else {
                self.header_log_frontier.peaks.to_vec()
            },
            header_log_tree_size: self.header_log_frontier.tree_size,
            active_beacon_batch_id: self.active_beacon_batch_id,
            tkd_masters: self.tkd_masters.values().cloned().collect(),
            tkd_directory: self.tkd_directory.clone(),
        })
    }

    /// Exports a canonical CBOR-serializable snapshot of all persistent ledger state.
    pub fn export_ledger_snapshot(&self) -> ChainLedgerSnapshot {
        self.try_export_ledger_snapshot()
            .expect("Chain::try_export_ledger_snapshot failed")
    }

    /// Restores ledger state from a persisted `ChainLedgerSnapshot` and verifies SMT-CT & Gas invariants.
    pub fn restore_ledger_snapshot(&mut self, snap: ChainLedgerSnapshot) -> Result<(), String> {
        self.restore_ledger_snapshot_inner(snap, None)
    }

    /// Restores ledger state from a persisted `ChainLedgerSnapshot`, attaching the on-disk
    /// `MtcDualTrackTiledStore` directory in `O(log N + Δ_wal)` when `mtc_dir` is provided (`MT-02`).
    pub fn restore_ledger_snapshot_with_mtc_dir(
        &mut self,
        mut snap: ChainLedgerSnapshot,
        mtc_dir: Option<std::path::PathBuf>,
    ) -> Result<(), String> {
        let smt_snap =
            core::mem::replace(&mut snap.smt_snapshot, CertRegistryLedger::new().to_snapshot());
        let smt = CertRegistryLedger::from_snapshot_with_mtc_dir(smt_snap, mtc_dir)?;
        self.restore_ledger_snapshot_inner(snap, Some(smt))
    }

    pub(super) fn restore_ledger_snapshot_inner(
        &mut self,
        snap: ChainLedgerSnapshot,
        prebuilt_smt: Option<CertRegistryLedger>,
    ) -> Result<(), String> {
        self.restore_ledger_snapshot_inner_with_predecoded(snap, prebuilt_smt, None, None)?;
        self.paged_cache = None;
        Ok(())
    }

    pub(super) fn restore_ledger_snapshot_inner_with_predecoded(
        &mut self,
        snap: ChainLedgerSnapshot,
        prebuilt_smt: Option<CertRegistryLedger>,
        predecoded_stake: Option<Vec<StakeRow>>,
        predecoded_apps: Option<Vec<crate::records::AppValue>>,
    ) -> Result<(), String> {
        self.restore_ledger_snapshot_inner_full_or_paged(
            snap,
            prebuilt_smt,
            predecoded_stake,
            predecoded_apps,
            false,
        )
    }

    pub(super) fn restore_ledger_snapshot_inner_full_or_paged(
        &mut self,
        snap: ChainLedgerSnapshot,
        prebuilt_smt: Option<CertRegistryLedger>,
        predecoded_stake: Option<Vec<StakeRow>>,
        predecoded_apps: Option<Vec<crate::records::AppValue>>,
        skip_paged_rows_validation: bool,
    ) -> Result<(), String> {
        snap.threshold_accounting
            .validate(self.tkd_mpk.master_key_id()?)?;
        snap.threshold_accounting
            .verify_tkd_queue(snap.height, &snap.pending_syscalls)?;
        for rec in &snap.tkd_masters {
            let is_retired = matches!(
                rec.status,
                crate::pq_tkd::lifecycle::MasterLifecycleStatus::Retired { .. }
            );
            let mpk_id_ok = if is_retired && rec.mpk.b_packed.is_empty() {
                rec.anchor_commitments.is_empty()
                    && rec.pair_commitments.is_empty()
                    && rec.budget.pending == 0
                    && rec.budget.pending_new == 0
            } else {
                rec.mpk.master_key_id()? == *rec.master_key_id
            };
            if rec.master_key_id == snap.threshold_accounting.master.master_key_id
                || !mpk_id_ok
                || rec.mpk.rho_a != self.tkd_mpk.rho_a
                || rec.generation == 0
                || rec.activated_epoch == 0
            {
                return Err("INVALID_TKD_REGISTRY_SNAPSHOT".into());
            }
            if !is_retired {
                TkdMasterRecord::validate_pair_roots(
                    &rec.pair_commitments,
                    &rec.anchor_commitments,
                )?;
            }
        }
        crate::threshold::verify_registered_queue(&snap.tkd_masters, &snap.pending_syscalls)?;
        let records: BTreeMap<_, _> = snap
            .tkd_masters
            .iter()
            .map(|m| (m.master_key_id, m))
            .collect();
        if records.len() != snap.tkd_masters.len() {
            return Err("duplicate TKD master".into());
        }
        let (
            rebuilt_tpk_expiries,
            rebuilt_account_tpks,
            rebuilt_slot_expiries,
            rebuilt_master_reservations,
        ) = {
            use crate::pq_tkd::lifecycle::{
                ATTEMPTS, MAX_ACCOUNT_REGISTERED_TPKS, MAX_ACTIVE_REGISTERED_TPKS,
                MAX_RESERVATION_SLOTS_PER_ACCOUNT, MasterLifecycleStatus, Purpose,
            };
            let mut tpk_exp = BTreeSet::new();
            let mut acct_tpks = BTreeSet::new();
            let mut acct_tpk_counts: BTreeMap<AccountId, usize> = BTreeMap::new();
            let mut slot_exp = BTreeSet::new();
            let mut master_res = BTreeSet::new();
            let mut seen_beacon_keys = BTreeSet::new();
            let mut expected_targeted: BTreeMap<ByteArray<32>, (u64, u64)> = BTreeMap::new();
            let mut in_use_slots: BTreeMap<(ByteArray<32>, AccountId, u8), bool> = BTreeMap::new();

            for entry in &snap.beacon_entries {
                if !seen_beacon_keys.insert(entry.state_key()) {
                    return Err("duplicate beacon_entries state key in snapshot".into());
                }
                match entry {
                    BeaconNamespaceEntry::RegisteredTransportKey {
                        tpk_id,
                        owner,
                        expires_at_unix_ms,
                        tpk,
                        ..
                    } => {
                        tpk.validate()
                            .map_err(|e| format!("corrupt snapshot TPK: {e}"))?;
                        if crate::pq_tkd::compute_transport_key_id(tpk) != **tpk_id {
                            return Err("corrupt snapshot: TPK handle mismatch".into());
                        }
                        tpk_exp.insert((*expires_at_unix_ms, **tpk_id));
                        acct_tpks.insert((*owner, **tpk_id));
                        let cnt = acct_tpk_counts.entry(*owner).or_insert(0);
                        *cnt += 1;
                        if *cnt > MAX_ACCOUNT_REGISTERED_TPKS {
                            return Err("corrupt snapshot: per-account TPK limit exceeded".into());
                        }
                    }
                    BeaconNamespaceEntry::TkdUseReservation {
                        master_key_id,
                        owner,
                        slots,
                    } => {
                        let rec = records
                            .get(master_key_id)
                            .ok_or("corrupt snapshot: reservation for unknown TKD master")?;
                        if matches!(rec.status, MasterLifecycleStatus::Retired { .. })
                            || matches!(rec.purpose, Purpose::Beacon { .. })
                            || slots.is_empty()
                            || slots.len() > MAX_RESERVATION_SLOTS_PER_ACCOUNT
                        {
                            return Err("corrupt snapshot: invalid TKD reservation entry".into());
                        }
                        let mut prev_slot: Option<u8> = None;
                        for s in slots {
                            if usize::from(s.slot_id) >= MAX_RESERVATION_SLOTS_PER_ACCOUNT
                                || prev_slot.is_some_and(|p| s.slot_id <= p)
                                || (s.from_recovery && !rec.purpose.is_identity())
                            {
                                return Err(
                                    "corrupt snapshot: non-canonical TKD reservation slots".into(),
                                );
                            }
                            prev_slot = Some(s.slot_id);
                            if s.in_use {
                                in_use_slots
                                    .insert((*master_key_id, *owner, s.slot_id), s.from_recovery);
                            } else {
                                slot_exp.insert((
                                    s.expires_at_unix_ms,
                                    **master_key_id,
                                    *owner,
                                    s.slot_id,
                                ));
                                let (tot, rec_tot) =
                                    expected_targeted.entry(*master_key_id).or_insert((0, 0));
                                *tot = tot
                                    .checked_add(ATTEMPTS)
                                    .ok_or("corrupt snapshot: targeted overflow")?;
                                if s.from_recovery {
                                    *rec_tot = rec_tot
                                        .checked_add(ATTEMPTS)
                                        .ok_or("corrupt snapshot: targeted_recovery overflow")?;
                                }
                            }
                        }
                        master_res.insert((**master_key_id, *owner));
                    }
                    _ => {}
                }
            }
            if tpk_exp.len() > MAX_ACTIVE_REGISTERED_TPKS {
                return Err("corrupt snapshot: global TPK limit exceeded".into());
            }
            for call in &snap.pending_syscalls {
                if let Some(e) = call.execution() {
                    if let Some(crate::threshold::RegisteredHold::Targeted {
                        slot,
                        from_recovery,
                    }) = e.registered_hold
                    {
                        let matched =
                            in_use_slots.remove(&(e.context.key_id, call.caller_account(), slot));
                        if matched != Some(from_recovery) {
                            return Err(
                                "corrupt snapshot: targeted pending order missing in_use reservation slot"
                                    .into(),
                            );
                        }
                    }
                }
            }
            if !in_use_slots.is_empty() {
                return Err("corrupt snapshot: orphaned in_use TKD reservation slot".into());
            }
            for rec in &snap.tkd_masters {
                let (exp_tot, exp_rec) = expected_targeted
                    .get(&rec.master_key_id)
                    .copied()
                    .unwrap_or((0, 0));
                if rec.budget.targeted != exp_tot || rec.budget.targeted_recovery != exp_rec {
                    return Err("TKD_REGISTERED_QUEUE_BUDGET_MISMATCH".into());
                }
            }
            (tpk_exp, acct_tpks, slot_exp, master_res)
        };
        let mut testing = BTreeSet::new();
        let committees: BTreeMap<_, _> =
            snap.committee_epochs.iter().map(|(k, v)| (*k, v)).collect();
        let regs: BTreeMap<_, _> = snap.l2_signers.iter().cloned().collect();
        if snap.threshold_accounting.signed_genesis {
            for (&slot, status) in &snap.threshold_accounting.ceremonies {
                let state = committees.get(&slot).ok_or("missing tested committee")?;
                if state.key_slot != slot || state.epoch != status.active_epoch.max(1) {
                    return Err("invalid active committee epoch".into());
                }
            }
        }
        if committees.len() != snap.committee_epochs.len()
            || regs.len() != snap.l2_signers.len()
            || snap.threshold_history.has_expired(snap.height)
        {
            return Err("duplicate committee, registration or expired history".into());
        }
        let balances: BTreeMap<_, _> = snap.accounts.iter().map(|a| (a.account_id, a)).collect();
        check_refund_headroom(
            &snap.pending_syscalls,
            snap.total_gas_supply,
            |id| balances.get(&id).map(|a| a.total_gas()),
            None,
        )?;
        for (&slot, state) in &committees {
            if !state.transport_keys.is_empty()
                && !state.transport_keys.keys().eq(state.members.keys())
            {
                return Err("incomplete epoch transport map".into());
            }
            for ek in state.transport_keys.values() {
                validate_ml_kem_768_ek(ek)?;
            }
            if slot == ThresholdKeySlot::Tkd
                && (snap.threshold_accounting.signed_genesis
                    || !state.pairwise_seed_commitments.is_empty()
                    || !state.pair_versions.is_empty())
            {
                crate::threshold::pair_version_root(state)?;
            }
            if let Some(session) = &state.pending_reshare {
                if session.rotation_id.is_none()
                    || session.target_epoch
                        != state
                            .epoch
                            .checked_add(1)
                            .ok_or("rotation epoch overflow")?
                    || u64::from(session.attempt)
                        != snap
                            .threshold_accounting
                            .rotation_seq
                            .get(&slot)
                            .copied()
                            .unwrap_or_default()
                    || (!session.transport_keys.is_empty()
                        && !session
                            .transport_keys
                            .keys()
                            .eq(session.target_members.keys()))
                {
                    return Err("bad rotation snapshot".into());
                }
                for ek in session.transport_keys.values() {
                    validate_ml_kem_768_ek(ek)?;
                }
                if snap.threshold_accounting.signed_genesis && slot == ThresholdKeySlot::Tkd {
                    let mut projected = (*state).clone();
                    projected.pairwise_seed_commitments = session.target_pairs.clone();
                    projected.pair_versions = session.target_pair_versions.clone();
                    crate::threshold::pair_version_root(&projected)?;
                }
            }
        }
        let mut pending_ids = BTreeSet::new();
        let mut deriving = BTreeSet::new();
        let mut beacon_pending = false;
        for call in &snap.pending_syscalls {
            if !pending_ids.insert(call.call_id())
                || snap
                    .completed_receipts
                    .iter()
                    .any(|(id, _)| *id == call.call_id())
            {
                return Err("duplicate or completed pending order".into());
            }
            let app = call.app_derivation(&snap.chain_id)?;
            if let Some(e) = call.execution() {
                if let Some(spec) = e.spec.as_ref().filter(|s| s.org_claim_ref.is_some()) {
                    if !snap
                        .records
                        .is_some_and(|q| q.q3_active(e.context.enqueued_height))
                    {
                        return Err("premature organization order".into());
                    }
                    if let Some(org) = &spec.org_claim_ref {
                        org.check_sans(
                            call.caller_account(),
                            spec.profile,
                            &spec.dns_sans,
                            &spec.uri_sans,
                        )?;
                    }
                }
                if let Some(app) = app {
                    let master = e
                        .registered_hold
                        .and_then(|_| records.get(&e.context.key_id));
                    app.check_route(
                        snap.records,
                        e.context.enqueued_height,
                        master.copied(),
                        snap.threshold_accounting.tkd_active(),
                    )?;
                    if e.context.enqueued_height > snap.height {
                        return Err("future application order".into());
                    }
                }
                let projection = e
                    .registered_hold
                    .map(|_| {
                        records
                            .get(&e.context.key_id)
                            .map(|rec| rec.order_accounting(&snap.threshold_accounting))
                            .ok_or("UNKNOWN_TKD_MASTER")
                    })
                    .transpose()?;
                call.validate_pending(
                    &snap.chain_id,
                    projection.as_ref().unwrap_or(&snap.threshold_accounting),
                    &self.ica_transcript.pk_bytes,
                )?;
                if e.beacon_round.is_some()
                    && core::mem::replace(&mut beacon_pending, true)
                {
                    return Err("duplicate pending StrongBeacon order".into());
                }
                if let Some(test) = &e.self_test {
                    if !testing.insert(test.slot) {
                        return Err("duplicate self-test".into());
                    }
                    let current = committees
                        .get(&test.slot)
                        .ok_or("missing self-test committee")?;
                    test.resolve(
                        &snap.chain_id,
                        &snap.threshold_accounting,
                        current,
                        &regs,
                        snap.height,
                    )?;
                } else {
                    snap.threshold_accounting.require_active(
                        committees.get(&e.context.key_slot).copied(),
                        e.context.key_slot,
                    )?;
                }
                if e.context.key_slot == ThresholdKeySlot::Tkd
                    && e.self_test.is_none()
                    && e.beacon_round.is_none()
                    && !deriving.insert(call.caller_account())
                {
                    return Err("duplicate pending derivation".into());
                }
                call.refundable_gas()?;
                if let Some(d) = &e.derivation {
                    let (_, state) = snap
                        .committee_epochs
                        .iter()
                        .find(|(s, _)| *s == ThresholdKeySlot::Tkd)
                        .ok_or("missing derivation committee")?;
                    let target = e
                        .self_test
                        .as_ref()
                        .map(|test| crate::threshold::candidate(state, test.rotation, snap.height))
                        .transpose()?;
                    let registered = e
                        .registered_hold
                        .map(|_| {
                            records
                                .get(&e.context.key_id)
                                .ok_or("UNKNOWN_TKD_MASTER")?
                                .order_committee_for_call(state, call)
                        })
                        .transpose()?;
                    let state = registered.as_ref().or(target.as_ref()).unwrap_or(state);
                    if state.epoch != d.attempt.exec_epoch
                        || d.pair_version_root != crate::threshold::pair_version_root(state)?
                    {
                        return Err("stale derivation pair versions".into());
                    }
                }
                if call.call_id() >= snap.next_call_id || e.context.expires_at_height <= snap.height
                {
                    return Err("invalid pending order height or id".into());
                }
            }
        }
        if snap.threshold_accounting.signed_genesis
            && snap
                .pending_syscalls
                .iter()
                .any(|c| c.execution().is_none())
        {
            return Err("missing authorization in signed-genesis snapshot".into());
        }
        if snap.gas_rate.x509_target_gas_per_window == 0 {
            return Err("corrupt snapshot: gas_rate.x509_target_gas_per_window must be > 0".into());
        }
        if snap.gas_rate.gas_price_urta < MIN_GAS_MINT_RATE_URTA
            || snap.gas_rate.gas_price_urta > MAX_GAS_MINT_RATE_URTA
        {
            return Err("corrupt snapshot: gas_rate.gas_price_urta out of bounds".into());
        }
        for (_, r) in &snap.reserve_rate_votes {
            if *r < MIN_GAS_MINT_RATE_URTA || *r > MAX_GAS_MINT_RATE_URTA {
                return Err("corrupt snapshot: reserve_rate_vote out of bounds".into());
            }
        }
        let mut seen_accounts = BTreeSet::new();
        for a in &snap.accounts {
            if !seen_accounts.insert(a.account_id) {
                return Err(format!(
                    "corrupt snapshot: duplicate AccountId {}",
                    a.account_id
                ));
            }
            if a.credentials.iter().any(|(cid, cred)| cid != &cred.cred_id) {
                return Err(format!(
                    "corrupt snapshot: account {} has mismatched credential map key / cred_id",
                    a.account_id
                ));
            }
        }
        for pool_id in [
            self.validator_pool_account,
            self.signer_pool_account,
            self.archive_pool_account,
            self.treasury_pool_account,
            self.insurance_pool_account,
        ] {
            if !seen_accounts.contains(&pool_id) {
                return Err(format!(
                    "corrupt snapshot: missing required system pool account {}",
                    pool_id
                ));
            }
        }
        let summed_gas = snap
            .accounts
            .iter()
            .try_fold(0u64, |acc, a| {
                a.minted_gas
                    .checked_add(a.received_gas)
                    .and_then(|t| acc.checked_add(t))
            })
            .ok_or("corrupt snapshot: gas balance sum overflow")?;
        crate::records::check_roster(snap.records, snap.governed_dacme.as_ref())?;
        let (stake_rows, app_rows) = if skip_paged_rows_validation {
            snap.validate_stake_ledger_with_predecoded(None, true)?;
            if let Some(q) = snap.records {
                q.validate(snap.height, snap.total_gas_supply)?;
            }
            (BTreeMap::new(), BTreeMap::new())
        } else {
            let sr = snap.validate_stake_ledger_with_predecoded(predecoded_stake, false)?;
            let ar = crate::records::restore_rows_with_predecoded(
                &snap.app_rows,
                predecoded_apps,
                &snap.accounts,
                snap.records,
                snap.height,
                snap.last_block_timestamp_ms,
                snap.total_gas_supply,
            )?;
            crate::records::governance_restore(&snap, &ar, &sr)?;
            (sr, ar)
        };
        let storage_bonds = snap
            .records
            .map(|q| q.locked_gas_supply())
            .transpose()?
            .unwrap_or(0);
        let accounted_gas = summed_gas
            .checked_add(storage_bonds)
            .ok_or("corrupt snapshot: resident gas + storage bonds overflow")?;
        if skip_paged_rows_validation {
            if accounted_gas > snap.total_gas_supply {
                return Err(format!(
                    "corrupt paged snapshot: resident gas {} plus storage bonds {} exceeds total_gas_supply={}",
                    summed_gas, storage_bonds, snap.total_gas_supply
                ));
            }
        } else if accounted_gas != snap.total_gas_supply {
            return Err(format!(
                "corrupt snapshot: liquid gas {} plus storage and governance bonds != total_gas_supply={}",
                summed_gas, snap.total_gas_supply
            ));
        }
        // System-reserved pool accounts hold no credentials by design.
        for a in snap.accounts.iter().filter(|a| !a.account_id.is_system_reserved()) {
            a.validate_restored_credentials(
                snap.last_block_timestamp_ms,
                snap.records.and_then(|q| q.q4_at(snap.height)),
            )
            .map_err(|e| format!("corrupt snapshot: account {}: {}", a.account_id, e))?;
        }
        // Reward pools must hold exactly the pending rewards plus the undistributed carry
        // (validated BEFORE any field is overwritten, so a corrupt snapshot leaves `self` intact).
        let (pending_v, pending_s) = snap
            .staking_rewards
            .checked_pending_totals()
            .ok_or("corrupt snapshot: pending staking reward sum overflow")?;
        let pool_balance = |id: AccountId| {
            snap.accounts
                .iter()
                .find(|a| a.account_id == id)
                .map(|a| a.liquid_urta)
                .unwrap_or(0)
        };
        let total_v = pending_v
            .checked_add(snap.staking_rewards.validator_carry_urta)
            .ok_or("corrupt snapshot: pending staking reward + carry overflow")?;
        let total_s = pending_s
            .checked_add(snap.staking_rewards.signer_carry_urta)
            .ok_or("corrupt snapshot: pending staking reward + carry overflow")?;
        if total_v != pool_balance(self.validator_pool_account)
            || total_s != pool_balance(self.signer_pool_account)
        {
            return Err("corrupt snapshot: reward pools do not equal pending rewards + carry".into());
        }
        let smt = match prebuilt_smt {
            Some(tree) => tree,
            None => CertRegistryLedger::from_snapshot(snap.smt_snapshot)?,
        };
        for (uri, reg) in &snap.identity_registry {
            if !smt.records.contains_key(&*reg.record_key) {
                return Err(format!(
                    "corrupt snapshot: identity '{}' points at a missing SMT-CT record",
                    uri
                ));
            }
        }
        for (acct, reg) in &snap.l2_signers {
            if *acct != reg.account || acct.is_system_reserved() {
                return Err("corrupt snapshot: invalid L2SignerRegistration account".into());
            }
            ml_dsa_65::PublicKey::try_from_bytes(*reg.auth_pk)
                .map_err(|_| "corrupt snapshot: invalid L2 signer ML-DSA-65 auth_pk")?;
            validate_ml_kem_768_ek(&reg.kem_ek)
                .map_err(|e| format!("corrupt snapshot: {}", e))?;
            validate_endpoint_hint(&reg.endpoint_hint)
                .map_err(|e| format!("corrupt snapshot: {}", e))?;
        }
        for (slot, state) in &snap.committee_epochs {
            if *slot != state.key_slot || state.epoch == 0 {
                return Err("corrupt snapshot: invalid CommitteeEpochState slot/epoch".into());
            }
            validate_committee_membership_for_slot(state.key_slot, &state.members, state.threshold)
                .map_err(|e| format!("corrupt snapshot: {}", e))?;
        }
        self.chain_id = snap.chain_id;
        self.height = snap.height;
        self.total_liquid_and_locked_supply_urta = snap.total_liquid_and_locked_supply_urta;
        self.cumulative_burned_urta = snap.cumulative_burned_urta;
        self.cumulative_slashed_urta = snap.cumulative_slashed_urta;
        self.total_gas_supply = snap.total_gas_supply;
        if let Some(d) = snap.governed_dacme {
            self.install_dacme_roster(crate::records::dacme_map(&d));
        } else if let Some(initial) = self.genesis_dacme.take() {
            self.dacme_attestor_pks = initial;
        }
        self.records = snap.records;
        self.stake_rows = stake_rows.into();
        self.app_rows = app_rows.into();
        self.cumulative_gas_minted = snap.cumulative_gas_minted;
        self.cumulative_gas_consumed = snap.cumulative_gas_consumed;
        self.cumulative_gas_refunded = snap.cumulative_gas_refunded;
        self.gas_rate = snap.gas_rate;
        self.reserve_rate_votes = snap.reserve_rate_votes.into_iter().collect();
        self.accounts = snap
            .accounts
            .into_iter()
            .map(|a| (a.account_id, a))
            .collect();
        self.cert_owners = snap
            .cert_owners
            .into_iter()
            .map(|(s, o)| (s.into_vec(), o))
            .collect();
        self.identity_registry = snap.identity_registry.into_iter().collect();
        self.used_dacme_attestations = snap
            .used_dacme_attestations
            .into_iter()
            .map(|(d, exp)| (d.into_array(), exp))
            .collect();
        self.l2_signers = snap.l2_signers.into_iter().collect();
        self.committee_epochs = snap.committee_epochs.into_iter().collect();
        self.processed_fraud_proofs = snap.processed_fraud_proofs.into_iter().collect();
        self.clock = ChainClock::from_genesis_ms(snap.clock_genesis_unix_ms);
        self.last_block_timestamp_ms = snap.last_block_timestamp_ms;
        self.staking_rewards = snap.staking_rewards;
        self.pending_system_ops = snap.pending_system_ops;
        self.cert_registry = smt;
        self.threshold_history = snap.threshold_history;
        self.threshold_accounting = snap.threshold_accounting;
        self.next_call_id = snap.next_call_id;
        self.next_bundle_id = self.next_bundle_id.max(snap.next_bundle_id);
        self.last_block_header_hash = snap.last_block_header_hash.into_array();
        // Drop any stale in-memory full blocks so subsequent `prev_block_hash` links cleanly to
        // `self.last_block_header_hash` rather than an unrelated pre-restore chain head.
        self.finalized_chain.clear();
        self.block_summaries = snap.block_summaries;
        self.completed_receipts = snap.completed_receipts.into_iter().collect();
        self.pending_syscalls = snap.pending_syscalls;
        if snap.genesis_unix_ms != 0 {
            self.genesis_unix_ms = snap.genesis_unix_ms;
        }
        self.fast_beacon = snap.fast_beacon.into_array();
        self.latest_strong_beacon = snap.latest_strong_beacon.into_array();
        self.latest_strong_beacon_round = snap.latest_strong_beacon_round;
        if snap.beacon_window_blocks != 0 {
            self.beacon_window_blocks = snap.beacon_window_blocks;
        }
        for seed in &snap.beacon_buffer {
            if seed.ephemeral_ciphertext.as_ref().is_some_and(|ct| {
                seed.ciphertext.is_some()
                    || ct.beacon_digest() != seed.ciphertext_digest
                    || ct.round != seed.round
                    || Some(ct.batch_id) != snap.active_beacon_batch_id
            }) || seed.ciphertext.as_ref().is_some_and(|ct| {
                ct.is_pruned_seed() || ct.beacon_digest() != seed.ciphertext_digest
            }) {
                return Err("BEACON_SEED_WITNESS_MISMATCH".into());
            }
        }
        self.beacon_buffer = snap
            .beacon_buffer
            .into_iter()
            .map(|r| ((r.round, r.contributor), r))
            .collect();
        self.beacon_entries = snap
            .beacon_entries
            .into_iter()
            .map(|e| (e.state_key(), e))
            .collect();
        self.tpk_expiries = rebuilt_tpk_expiries;
        self.account_tpks = rebuilt_account_tpks;
        self.tkd_slot_expiries = rebuilt_slot_expiries;
        self.tkd_master_reservations = rebuilt_master_reservations;
        self.beacon_l1_validators = snap.beacon_l1_validators.into_iter().collect();
        if snap.beacon_window_slots != 0 || snap.records.is_some_and(|q| q.g2.is_some()) {
            self.beacon_window_slots = snap.beacon_window_slots;
        }
        self.active_beacon_round_start_height = snap.active_beacon_round_start_height;
        self.active_beacon_round_start_slot = snap.active_beacon_round_start_slot;
        self.active_beacon_batch_id = snap.active_beacon_batch_id;
        self.tkd_masters = snap
            .tkd_masters
            .into_iter()
            .map(|r| (*r.master_key_id, r))
            .collect();
        self.tkd_directory = snap.tkd_directory;
        self.header_log_frontier = if snap.header_log_peaks.len() == 48 {
            let mut peaks = [ByteArray::new([0u8; 32]); 48];
            for (i, p) in snap.header_log_peaks.into_iter().enumerate() {
                peaks[i] = p;
            }
            let tree_size = if snap.header_log_tree_size > 0 {
                snap.header_log_tree_size
            } else {
                self.height
            };
            MtcSingleLogFrontier {
                log_number: 1,
                tree_size,
                peaks,
            }
        } else {
            MtcSingleLogFrontier::new(1)
        };
        Ok(())
    }
}
