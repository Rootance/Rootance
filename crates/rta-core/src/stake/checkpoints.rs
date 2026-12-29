//! First-write historical balances and full stake-ledger reconciliation.
//! The bounded index includes expired windows until their rows have been drained.
use super::*;

pub const MAX_STAKE_WINDOWS: usize = 16;
pub const PROTOCOL_RESERVED_STAKE_WINDOWS: usize = 4;
pub const MAX_TEAM_INSTANCE_STAKE_WINDOWS: usize = 2;
pub const MAX_WINDOW_MS: u64 = 7 * DAY_MS;
pub const CHECKPOINT_GC_PER_BLOCK: usize = 64;
pub const MAX_CHECKPOINT_ROWS: u64 = 65_536;
pub const PROTOCOL_RESERVED_CHECKPOINT_ROWS: u64 = 16_384;
pub const NS_STAKE_CHECKPOINT: &str = "STKCP";
pub const TAG_STAKE_EDGE: u8 = 0x17;
pub const TAG_STAKE_CHECKPOINT: u8 = 0x18;

#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct StakeWeight {
    #[cbor(key = 1)]
    pub principal: u64,
    #[cbor(key = 2)]
    pub warmup: WarmupRing16,
}
impl StakeWeight {
    pub fn mature(&self, day: u32) -> Result<u64, String> {
        self.warmup.mature(self.principal, day)
    }
    pub(super) fn adjust(
        &mut self,
        amount: u64,
        history: &WarmupRing16,
        day: u32,
        plus: bool,
    ) -> Result<(), String> {
        self.principal = if plus {
            add(self.principal, amount)?
        } else {
            sub(self.principal, amount)?
        };
        self.warmup.apply(history, day, plus)?;
        self.warmup.validate(self.principal, day)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Cbor)]
pub enum StakeObject {
    Global,
    SelfBond {
        #[cbor(key = 1)]
        account: AccountId,
    },
    Inbound {
        #[cbor(key = 1)]
        account: AccountId,
    },
    Edge {
        #[cbor(key = 2)]
        owner: AccountId,
        #[cbor(key = 3)]
        validator: AccountId,
    },
}
impl StakeObject {
    fn valid(self) -> bool {
        match self {
            Self::Global => true,
            Self::SelfBond { account } | Self::Inbound { account } => !account.is_system_reserved(),
            Self::Edge { owner, validator } => {
                !owner.is_system_reserved() && !validator.is_system_reserved()
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Cbor)]
pub struct WindowId {
    #[cbor(key = 1)]
    pub instance: u64,
    #[cbor(key = 2)]
    pub proposal: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct Observation {
    #[cbor(key = 1)]
    pub id: WindowId,
    #[cbor(key = 2)]
    pub created_height: u64,
    #[cbor(key = 3)]
    pub created_tx_idx: u32,
    #[cbor(key = 4)]
    pub period_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct StakeWindow {
    #[cbor(key = 1)]
    pub observation: Observation,
    #[cbor(key = 2)]
    pub started_ms: u64,
    #[cbor(key = 3)]
    pub end_ms: u64,
    #[cbor(key = 4)]
    pub snapshot_gov_day: u32,
    #[cbor(key = 5)]
    pub denominator: u64,
    #[cbor(key = 6)]
    pub rows: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum StakeKey {
    Delegation(AccountId, AccountId),
    Checkpoint(WindowId, StakeObject),
}
impl StakeKey {
    pub fn state_key(self) -> Hash256 {
        match self {
            Self::Delegation(d, v) => crate::state_delta::deleg_state_key(&d, &v),
            Self::Checkpoint(w, obj) => crate::state_delta::state_db_key(
                NS_STAKE_CHECKPOINT,
                &encode(&(w, obj)).expect("fixed stake key"),
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Cbor)]
pub struct FrozenStake {
    #[cbor(key = 1)]
    pub principal: u64,
    #[cbor(key = 2)]
    pub mature: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum StakeRow {
    Delegation {
        #[cbor(key = 1)]
        owner: AccountId,
        #[cbor(key = 2)]
        validator: AccountId,
        #[cbor(key = 3)]
        stake: DelegatedStake,
    },
    Checkpoint {
        #[cbor(key = 4)]
        window: WindowId,
        #[cbor(key = 5)]
        object: StakeObject,
        #[cbor(key = 6)]
        balance: FrozenStake,
    },
}
impl StakeRow {
    pub fn key(&self) -> StakeKey {
        match self {
            Self::Delegation {
                owner, validator, ..
            } => StakeKey::Delegation(*owner, *validator),
            Self::Checkpoint { window, object, .. } => StakeKey::Checkpoint(*window, *object),
        }
    }
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let tag = match self {
            Self::Delegation {
                owner,
                validator,
                stake,
            } => {
                if owner.is_system_reserved()
                    || validator.is_system_reserved()
                    || stake.amount_urta == 0
                    || stake.locked_commission_urta
                        > DelegatedStake::max_allowed_commission(stake.amount_urta)
                    || stake.warmup.validate(stake.amount_urta, u32::MAX).is_err()
                {
                    return Err("invalid stake delegation".into());
                }
                TAG_STAKE_EDGE
            }
            Self::Checkpoint {
                window,
                object,
                balance,
            } => {
                if window.instance == 0
                    || window.proposal == 0
                    || !object.valid()
                    || balance.mature > balance.principal
                {
                    return Err("invalid stake checkpoint".into());
                }
                TAG_STAKE_CHECKPOINT
            }
        };
        let mut out = vec![tag];
        out.extend(encode(self)?);
        if out.len() > MAX_STAKE_ROW {
            return Err("stake row too large".into());
        }
        Ok(out)
    }
    /// Exact canonical wire byte length (`1 + CBOR(self)`) without heap allocation.
    pub fn wire_len(&self) -> Result<usize, String> {
        let len = 1 + cbor2::serialized_size(self).map_err(|e| e.to_string())? as usize;
        if len > MAX_STAKE_ROW {
            return Err("stake row too large".into());
        }
        Ok(len)
    }
    pub fn decode(wire: &[u8]) -> Result<Self, String> {
        if !(2..=MAX_STAKE_ROW).contains(&wire.len()) {
            return Err("invalid stake row size".into());
        }
        let row: Self = cbor2::from_slice(&wire[1..]).map_err(|e| e.to_string())?;
        if wire != row.encode()? {
            return Err("noncanonical stake row".into());
        }
        Ok(row)
    }
}
pub(crate) type StakeRows<'a> = OverlayMap<'a, StakeKey, StakeRow>;

/// Authoritative global stake & F1 reward-index header committed in `NS_GLOBAL` from genesis.
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct StakeHeader {
    #[cbor(key = 1)]
    pub global: StakeWeight,
    #[cbor(key = 2)]
    pub validator: F1Pool,
    #[cbor(key = 3)]
    pub signer: F1Pool,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub windows: Vec<StakeWindow>,
    /// Exact `O(1)` sum of `AccountState::l2_workload_units()` across all active, unjailed,
    /// non-suspended L2 committee seats (caps per-slot `SIGNER_POOL` inflow at `units * U`).
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub active_l2_workload_units: u64,
}

impl StakeHeader {
    /// A full cleanup queue closes admission only. Existing observations
    /// must keep capturing writes, including forced slashes and withdrawals.
    #[cfg(test)]
    pub(crate) fn checkpoint_capacity(&self, instance: u64) -> bool {
        self.checkpoint_capacity_scoped(instance, true)
    }
    fn checkpoint_capacity_scoped(&self, instance: u64, is_protocol: bool) -> bool {
        let (windows, rows) = (self.windows.len(), self.checkpoint_rows(None));
        if is_protocol {
            windows < MAX_STAKE_WINDOWS
                && (rows < MAX_CHECKPOINT_ROWS
                    || self.checkpoint_rows(Some(instance)) < PROTOCOL_RESERVED_CHECKPOINT_ROWS)
        } else {
            windows < MAX_STAKE_WINDOWS - PROTOCOL_RESERVED_STAKE_WINDOWS
                && rows < MAX_CHECKPOINT_ROWS - PROTOCOL_RESERVED_CHECKPOINT_ROWS
        }
    }
    /// Rows of all windows, or only of those that belong to `instance`.
    fn checkpoint_rows(&self, instance: Option<u64>) -> u64 {
        self.windows
            .iter()
            .filter(|w| instance.is_none_or(|i| w.observation.id.instance == i))
            .fold(0, |n, w| n.saturating_add(w.rows))
    }
    #[cfg(test)]
    pub(crate) fn open(&mut self, o: Observation, now: StakeTime) -> Result<(), String> {
        self.open_scoped(o, now, true)
    }
    pub(crate) fn open_scoped(
        &mut self,
        o: Observation,
        now: StakeTime,
        is_protocol: bool,
    ) -> Result<(), String> {
        let team_limit_reached = !is_protocol
            && self
                .windows
                .iter()
                .filter(|w| w.observation.id.instance == o.id.instance)
                .count()
                >= MAX_TEAM_INSTANCE_STAKE_WINDOWS;
        if o.id.instance == 0
            || o.id.proposal == 0
            || o.created_height != now.height
            || !(1..=MAX_WINDOW_MS).contains(&o.period_ms)
            || !self.checkpoint_capacity_scoped(o.id.instance, is_protocol)
            || team_limit_reached
            || self.windows.iter().any(|w| w.observation.id == o.id)
        {
            return Err("stake checkpoint admission paused".into());
        }
        let day = now.day()?;
        self.windows.push(StakeWindow {
            observation: o,
            started_ms: now.timestamp_ms,
            end_ms: add(now.timestamp_ms, o.period_ms)?,
            snapshot_gov_day: day,
            denominator: self.global.mature(day)?,
            rows: 0,
        });
        Ok(())
    }
    pub(super) fn freeze(
        &mut self,
        rows: &mut StakeRows<'_>,
        object: StakeObject,
        old: &StakeWeight,
        now: StakeTime,
    ) -> Result<(), String> {
        for w in &mut self.windows {
            if w.end_ms <= now.timestamp_ms {
                continue;
            }
            let window = w.observation.id;
            let key = StakeKey::Checkpoint(window, object);
            if !rows.contains_key(&key) {
                let balance = FrozenStake {
                    principal: old.principal,
                    mature: old.mature(w.snapshot_gov_day)?,
                };
                rows.insert(
                    key,
                    StakeRow::Checkpoint {
                        window,
                        object,
                        balance,
                    },
                );
                w.rows = add(w.rows, 1)?;
            }
        }
        Ok(())
    }
    pub(super) fn adjust_global(
        &mut self,
        rows: &mut StakeRows<'_>,
        now: StakeTime,
        n: u64,
        ring: &WarmupRing16,
        plus: bool,
    ) -> Result<(), String> {
        self.freeze(rows, StakeObject::Global, &self.global.clone(), now)?;
        self.global.adjust(n, ring, now.day()?, plus)
    }
    pub(crate) fn select_expired_checkpoints(
        &self,
        index: &BTreeSet<StakeKey>,
        now: u64,
    ) -> Vec<StakeKey> {
        let mut out = Vec::new();
        let mut budget = CHECKPOINT_GC_PER_BLOCK;
        for w in &self.windows {
            if w.end_ms > now || w.rows == 0 || budget == 0 {
                continue;
            }
            let id = w.observation.id;
            let start = StakeKey::Checkpoint(id, StakeObject::Global);
            for &key in index.range(start..).take(budget) {
                if !matches!(key, StakeKey::Checkpoint(k, _) if k == id) {
                    break;
                }
                out.push(key);
                budget -= 1;
            }
        }
        out
    }

    pub(crate) fn cleanup_prefetched(
        &mut self,
        expired: &[StakeKey],
        rows: &mut StakeRows<'_>,
        now: u64,
    ) -> Result<(), String> {
        let mut idx = 0usize;
        let mut budget = CHECKPOINT_GC_PER_BLOCK;
        for w in &mut self.windows {
            if w.end_ms > now || w.rows == 0 || budget == 0 {
                continue;
            }
            let id = w.observation.id;
            while idx < expired.len() && budget > 0 {
                let key = expired[idx];
                if !matches!(key, StakeKey::Checkpoint(k, _) if k == id) {
                    break;
                }
                rows.remove(&key);
                w.rows = sub(w.rows, 1)?;
                budget -= 1;
                idx += 1;
            }
        }
        self.windows.retain(|w| w.end_ms > now || w.rows != 0);
        Ok(())
    }

    pub(crate) fn cleanup(
        &mut self,
        base: &BTreeMap<StakeKey, StakeRow>,
        rows: &mut StakeRows<'_>,
        now: u64,
    ) -> Result<(), String> {
        let mut budget = CHECKPOINT_GC_PER_BLOCK;
        for w in &mut self.windows {
            if w.end_ms > now || w.rows == 0 || budget == 0 {
                continue;
            }
            let id = w.observation.id;
            let start = StakeKey::Checkpoint(id, StakeObject::Global);
            for (&key, _) in base.range(start..).take(budget) {
                if !matches!(key, StakeKey::Checkpoint(k, _) if k == id) {
                    break;
                }
                rows.remove(&key);
                w.rows = sub(w.rows, 1)?;
                budget -= 1;
            }
        }
        self.windows.retain(|w| w.end_ms > now || w.rows != 0);
        Ok(())
    }

    pub(crate) fn validate(&self, height: u64, now: u64) -> Result<(), String> {
        if self.validator.weight > self.global.principal
            || self.windows.len() > MAX_STAKE_WINDOWS
            || encode(self)?.len() > MAX_STAKE_ROW
        {
            return Err("invalid stake header".into());
        }
        self.global
            .warmup
            .validate(self.global.principal, gov_day(now)?)?;
        let mut ids = BTreeSet::new();
        for w in &self.windows {
            let o = w.observation;
            if !ids.insert(o.id)
                || o.id.instance == 0
                || o.id.proposal == 0
                || o.created_height == 0
                || o.created_height > height
                || w.started_ms > now
                || w.snapshot_gov_day != gov_day(w.started_ms)?
                || !(1..=MAX_WINDOW_MS).contains(&o.period_ms)
                || w.end_ms != add(w.started_ms, o.period_ms)?
            {
                return Err("invalid stake observation".into());
            }
        }
        Ok(())
    }

    /// Share the exact first-write fallback between staged votes, finalized
    /// reads and reconciliation. Callers select an unexpired window.
    pub(crate) fn snapshot_balance<'a>(
        &self,
        w: &StakeWindow,
        obj: StakeObject,
        account: impl Fn(&AccountId) -> Option<&'a AccountState>,
        row: impl Fn(&StakeKey) -> Option<&'a StakeRow>,
    ) -> Result<FrozenStake, String> {
        if let Some(StakeRow::Checkpoint { balance, .. }) =
            row(&StakeKey::Checkpoint(w.observation.id, obj))
        {
            return Ok(*balance);
        }
        let sheet = |id: &AccountId| account(id).and_then(|a| a.stake.as_deref());
        let weight = match obj {
            StakeObject::Global => self.global.clone(),
            StakeObject::SelfBond { account } => sheet(&account)
                .map(AccountStakeState::own)
                .unwrap_or_default(),
            StakeObject::Inbound { account } => sheet(&account)
                .map(AccountStakeState::incoming)
                .unwrap_or_default(),
            StakeObject::Edge { owner, validator } => {
                match row(&StakeKey::Delegation(owner, validator)) {
                    Some(StakeRow::Delegation { stake, .. }) => stake.weight(w.snapshot_gov_day)?,
                    _ => StakeWeight::default(),
                }
            }
        };
        Ok(FrozenStake {
            principal: weight.principal,
            mature: weight.mature(w.snapshot_gov_day)?,
        })
    }
}

impl AccountStakeState {
    pub(super) fn own(&self) -> StakeWeight {
        StakeWeight {
            principal: self.l1_self_bond_urta,
            warmup: self.l1_self_warmup.clone(),
        }
    }
    pub(super) fn incoming(&self) -> StakeWeight {
        StakeWeight {
            principal: self.inbound_delegated_urta,
            warmup: self.inbound_warmup.clone(),
        }
    }
}

fn validate_tranches(
    sheet: &AccountStakeState,
    accounts: &BTreeMap<AccountId, &AccountState>,
    clocked: bool,
    skip_paged_accounts: bool,
) -> Result<(), String> {
    if sheet.unbonding.len() > MAX_UNBOND_TRANCHES {
        return Err("too many unbond tranches".into());
    }
    let mut seen_buckets = BTreeSet::new();
    for t in &sheet.unbonding {
        let bucket = if clocked {
            gov_day(t.unlock_unix_ms)? as u64
        } else {
            t.unlock_height
        };
        if t.amount_urta == 0
            || t.unlock_height == 0
            || (clocked && t.unlock_unix_ms == 0)
            || !seen_buckets.insert((t.source, bucket))
        {
            return Err("invalid or duplicate-day unbond tranche".into());
        }
        if let UnbondSource::Delegated { validator } = t.source {
            if validator.is_system_reserved()
                || (!skip_paged_accounts && !accounts.contains_key(&validator))
            {
                return Err("invalid unbond validator".into());
            }
        }
    }
    Ok(())
}

impl ChainLedgerSnapshot {
    /// Rebuilds stake indices independently from `ACCT` and `DELEG`/`STKCP` and verifies:
    /// - native token supply conservation (`==` in full mode, `<=` for resident subset in paged mode),
    /// - exact L2 committee reward eligibility (`l2_reward_active == is_active_committee_signer`),
    /// - canonical non-empty `AccountStakeState` (`!s.is_collapsible()`),
    /// - exact Q64.64 F1 reserves (`(outstanding << 64) == division_remainder + sum(holder_debts)`).
    pub(crate) fn validate_stake_ledger_with_predecoded(
        &self,
        predecoded: Option<Vec<StakeRow>>,
        skip_paged_rows_validation: bool,
    ) -> Result<BTreeMap<StakeKey, StakeRow>, String> {
        let h = &self.staking_rewards.header;
        h.validate(self.height, self.last_block_timestamp_ms)?;
        let day = gov_day(self.last_block_timestamp_ms)?;
        let accounts = self
            .accounts
            .iter()
            .map(|a| (a.account_id, a))
            .collect::<BTreeMap<_, _>>();
        let committees: BTreeMap<ThresholdKeySlot, CommitteeEpochState> =
            self.committee_epochs.iter().cloned().collect();
        let l2_regs: BTreeMap<AccountId, L2SignerRegistration> =
            self.l2_signers.iter().cloned().collect();
        let l1_roster: BTreeSet<AccountId> = self.beacon_l1_validators.iter().copied().collect();
        let l2_cap = Chain::l2_reward_bond_cap_for_records(self.records);

        let mut totals = StakeHeader::default();
        let mut debts = [
            h.validator.division_remainder as u128,
            h.signer.division_remainder as u128,
        ];
        let mut incoming = BTreeMap::<AccountId, StakeWeight>::new();
        let mut outbound = BTreeMap::<AccountId, u64>::new();
        let mut incoming_comm = BTreeMap::<AccountId, u64>::new();
        let mut outbound_comm = BTreeMap::<AccountId, u64>::new();
        let mut counts = BTreeMap::<WindowId, u64>::new();
        let mut rows = BTreeMap::new();
        let mut supply = 0u64;

        if !skip_paged_rows_validation {
            let decoded_iter: Box<dyn Iterator<Item = Result<StakeRow, String>> + '_> =
                match predecoded {
                    Some(list) => Box::new(list.into_iter().map(Ok)),
                    None => Box::new(self.stake_rows.iter().map(|raw| StakeRow::decode(raw))),
                };
            for item in decoded_iter {
                let row = item?;
                match &row {
                    StakeRow::Delegation {
                        owner,
                        validator,
                        stake,
                    } => {
                        if !accounts.contains_key(owner) || !accounts.contains_key(validator) {
                            return Err("orphan stake edge".into());
                        }
                        if stake.amount_urta == 0
                            || stake.locked_commission_urta
                                > DelegatedStake::max_allowed_commission(stake.amount_urta)
                        {
                            return Err("invalid stake edge commission bound".into());
                        }
                        let w = stake.weight(day)?;
                        let comm = stake.total_commission_weight()?;
                        let amount = outbound.entry(*owner).or_default();
                        *amount = add(*amount, w.principal)?;
                        let o_comm = outbound_comm.entry(*owner).or_default();
                        *o_comm = add(*o_comm, comm)?;
                        let i_comm = incoming_comm.entry(*validator).or_default();
                        *i_comm = add(*i_comm, comm)?;
                        incoming.entry(*validator).or_default().adjust(
                            w.principal,
                            &w.warmup,
                            day,
                            true,
                        )?;
                        totals.global.adjust(w.principal, &w.warmup, day, true)?;
                    }
                    StakeRow::Checkpoint { window, .. } => {
                        let n = counts.entry(*window).or_default();
                        *n = add(*n, 1)?;
                    }
                }
                if rows.insert(row.key(), row).is_some() {
                    return Err("duplicate stake row".into());
                }
            }
        }

        for (&id, &a) in &accounts {
            let own_stake = a.own_stake_principal()?;
            supply = add(supply, add(own_stake, a.liquid_urta)?)?;
            if id.is_system_reserved() {
                if a.stake.is_some() || a.vesting.is_some() || a.recovery.is_some() {
                    return Err("reserved account holds user stake/vesting/recovery extension".into());
                }
                if a.validator_consensus.as_ref().is_some_and(|v| v.is_empty()) {
                    return Err("non-canonical empty ValidatorConsensusState".into());
                }
                continue;
            }
            let expected_units =
                active_committee_workload_units(id, &committees, &l2_regs, a.l2_missed_duties());
            let expected_l2_active = expected_units > 0;
            if a.l2_reward_active() != expected_l2_active
                || a.stake.as_ref().is_some_and(|s| {
                    s.l2_workload_units != expected_units
                        || (expected_l2_active && s.effective_l2_bond_cap_urta() != l2_cap)
                        || (!expected_l2_active && s.l2_reward_bond_cap_urta != 0)
                })
            {
                return Err(format!(
                    "account {} has inconsistent L2 reward cap or l2_reward_active={}/units={} (expected {}/{})",
                    id,
                    a.l2_reward_active(),
                    a.l2_workload_units(),
                    expected_l2_active,
                    expected_units
                ));
            }
            let Some(s) = a.stake.as_ref() else {
                if !skip_paged_rows_validation
                    && (incoming.contains_key(&id) || outbound.contains_key(&id))
                {
                    return Err("stake edge points at account with stake=None".into());
                }
                continue;
            };
            if s.commission_bps > MAX_VALIDATOR_COMMISSION_BPS
                || s.outbound_commission_deduction_urta > s.outbound_delegated_urta
                || s.inbound_commission_weight_urta > s.inbound_delegated_urta
                || s.l1_roster_inactive
                    != expected_l1_roster_inactive(
                        id,
                        &l1_roster,
                        s.l1_self_bond_urta,
                        s.inbound_delegated_urta,
                    )
            {
                return Err("invalid validator commission or L1 roster accounting".into());
            }
            if s.is_collapsible() {
                return Err("non-canonical collapsible AccountStakeState".into());
            }
            validate_tranches(
                s,
                &accounts,
                self.genesis_unix_ms != 0,
                skip_paged_rows_validation,
            )?;
            let mut i = s.incoming();
            i.warmup.validate(i.principal, day)?;
            i.warmup.roll(day);
            if !skip_paged_rows_validation
                && (i != incoming.remove(&id).unwrap_or_default()
                    || s.outbound_delegated_urta != outbound.remove(&id).unwrap_or_default()
                    || s.inbound_commission_weight_urta
                        != incoming_comm.remove(&id).unwrap_or_default()
                    || s.outbound_commission_deduction_urta
                        != outbound_comm.remove(&id).unwrap_or_default())
            {
                return Err("stake edge sums mismatch".into());
            }
            if skip_paged_rows_validation && i.principal > 0 {
                // In paged mode `stake_rows` live in QMDB; accumulate global delegation weight from
                // resident validators' `inbound_delegated` (exact bijection with edges!).
                totals.global.adjust(i.principal, &i.warmup, day, true)?;
            }
            s.l1_self_warmup.validate(s.l1_self_bond_urta, day)?;
            if let Some(pending) = s.pending_system {
                let today = s
                    .l1_self_warmup
                    .slots
                    .last()
                    .filter(|(d, _)| *d == day)
                    .map_or(0, |(_, n)| *n);
                // `parent_l1` is the commission-adjusted weight; only the self bond can have moved.
                let active_self_l1 = if s.l1_roster_inactive {
                    0
                } else {
                    s.l1_self_bond_urta
                };
                if pending.new_bond > today
                    || pending.parent_l1 < sub(s.weights()?[0], active_self_l1)?
                    || self.pending_system_ops.is_empty()
                {
                    return Err("invalid pending system stake weight change".into());
                }
            }
            totals
                .global
                .adjust(s.l1_self_bond_urta, &s.l1_self_warmup, day, true)?;
            let weights = s.weights()?;
            totals.reweight([0, 0], weights)?;
            totals.active_l2_workload_units =
                add(totals.active_l2_workload_units, u64::from(a.l2_workload_units()))?;
            for (j, (mut cursor, pool)) in [(s.validator, &h.validator), (s.signer, &h.signer)]
                .into_iter()
                .enumerate()
            {
                cursor.settle(pool, weights[j])?;
                debts[j] = debts[j]
                    .checked_add(((cursor.earned_urta as u128) << 64) | cursor.fraction as u128)
                    .ok_or("F1 outstanding overflow")?;
            }
        }
        if !skip_paged_rows_validation && (!incoming.is_empty() || !outbound.is_empty()) {
            return Err("unmatched delegation edge totals".into());
        }
        let mut global = h.global.clone();
        global.warmup.roll(day);
        if totals.global != global {
            return Err("global stake weight reconciliation failed".into());
        }
        if skip_paged_rows_validation {
            if supply > self.total_liquid_and_locked_supply_urta {
                return Err("resident supply exceeds total_liquid_and_locked_supply".into());
            }
        } else if supply != self.total_liquid_and_locked_supply_urta {
            return Err("native token supply conservation failed".into());
        }
        if totals.active_l2_workload_units != h.active_l2_workload_units {
            return Err(format!(
                "active_l2_workload_units mismatch: summed {} != header {}",
                totals.active_l2_workload_units, h.active_l2_workload_units
            ));
        }
        for (j, (expected, pool)) in [(totals.validator, h.validator), (totals.signer, h.signer)]
            .into_iter()
            .enumerate()
        {
            if expected.weight != pool.weight
                || expected.holders != pool.holders
                || debts[j] != (pool.outstanding_urta as u128) << 64
            {
                return Err("F1 reward pool reconciliation failed".into());
            }
        }
        if !skip_paged_rows_validation {
            for w in &h.windows {
                if self
                    .records
                    .is_some_and(|q| !q.g1_active(w.observation.created_height))
                    || counts.remove(&w.observation.id).unwrap_or(0) != w.rows
                {
                    return Err("invalid checkpoint index".into());
                }
                let frozen = rows.get(&StakeKey::Checkpoint(
                    w.observation.id,
                    StakeObject::Global,
                ));
                if self.last_block_timestamp_ms < w.end_ms {
                    let n = match frozen {
                        Some(StakeRow::Checkpoint { balance, .. }) => balance.mature,
                        _ => h.global.mature(w.snapshot_gov_day)?,
                    };
                    if w.denominator != n {
                        return Err("checkpoint denominator mismatch".into());
                    }
                }
            }
            if !counts.is_empty() {
                return Err("orphan stake checkpoint".into());
            }
        }
        Ok(rows)
    }
}

impl Chain {
    pub fn delegated_position(
        &self,
        owner: AccountId,
        validator: AccountId,
    ) -> Option<&DelegatedStake> {
        let key = StakeKey::Delegation(owner, validator);
        match self.stake_rows.get(&key).or_else(|| {
            self.paged_cache
                .as_ref()?
                .stake_cache
                .peek(&key)
                .and_then(Option::as_ref)
        }) {
            Some(StakeRow::Delegation { stake, .. }) => Some(stake),
            _ => None,
        }
    }

    /// Snapshot values are valid only inside this proposal's half-open window.
    pub fn stake_at(&self, id: WindowId, obj: StakeObject) -> Result<FrozenStake, String> {
        let h = &self.staking_rewards.header;
        let w = h
            .windows
            .iter()
            .find(|w| w.observation.id == id && self.last_block_timestamp_ms < w.end_ms)
            .ok_or("inactive stake observation")?;
        h.snapshot_balance(
            w,
            obj,
            |id| self.accounts.get(id),
            |key| {
                self.stake_rows.get(key).or_else(|| {
                    self.paged_cache
                        .as_ref()?
                        .stake_cache
                        .peek(key)
                        .and_then(Option::as_ref)
                })
            },
        )
    }
}
