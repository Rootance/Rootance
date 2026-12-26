//! First-write historical balances. The bounded index includes expired
//! windows until their rows have been drained. No ballot authority here.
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
/// Immutable, non-voting test observations selected in the cutover
/// manifest. A later governance module can call the same open operation.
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
                    || !(1..=MAX_UNBOND_TRANCHES).contains(&stake.lots.len())
                    || stake.lots.iter().any(|l| {
                        l.amount_uqtn == 0 || l.warmup.validate(l.amount_uqtn, u32::MAX).is_err()
                    })
                {
                    return Err("invalid G0 delegation".into());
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
                    return Err("invalid G0 checkpoint".into());
                }
                TAG_STAKE_CHECKPOINT
            }
        };
        let mut out = vec![tag];
        out.extend(encode(self)?);
        if out.len() > MAX_STAKE_ROW {
            return Err("G0 row too large".into());
        }
        Ok(out)
    }
    /// Exact canonical wire byte length (`1 + CBOR(self)`) without heap allocation.
    pub fn wire_len(&self) -> Result<usize, String> {
        let len = 1 + cbor2::serialized_size(self).map_err(|e| e.to_string())? as usize;
        if len > MAX_STAKE_ROW {
            return Err("G0 row too large".into());
        }
        Ok(len)
    }
    pub fn decode(wire: &[u8]) -> Result<Self, String> {
        if !(2..=MAX_STAKE_ROW).contains(&wire.len()) {
            return Err("invalid G0 row size".into());
        }
        let row: Self = cbor2::from_slice(&wire[1..]).map_err(|e| e.to_string())?;
        if wire != row.encode()? {
            return Err("noncanonical G0 row".into());
        }
        Ok(row)
    }
}
pub(crate) type StakeRows<'a> = OverlayMap<'a, StakeKey, StakeRow>;

#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct G0Header {
    #[cbor(key = 1)]
    pub activation_height: u64,
    #[cbor(key = 2)]
    pub migration_digest: ByteArray<32>,
    #[cbor(key = 3)]
    pub global: StakeWeight,
    #[cbor(key = 4)]
    pub validator: F1Pool,
    #[cbor(key = 5)]
    pub signer: F1Pool,
    #[cbor(key = 6)]
    pub windows: Vec<StakeWindow>,
}
impl G0Header {
    /// A full cleanup queue closes admission only. Existing observations
    /// must keep capturing writes, including forced slashes and withdrawals.
    pub(crate) fn checkpoint_capacity(&self, instance: u64) -> bool {
        self.checkpoint_capacity_scoped(instance, true)
    }
    fn checkpoint_capacity_scoped(&self, instance: u64, is_protocol: bool) -> bool {
        let (windows, rows) = (self.windows.len(), self.checkpoint_rows(None));
        if is_protocol {
            // Team windows keep growing after admission and may use up the total. That must not
            // take away the rows reserved for the protocol's own windows.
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
                if !matches!(key,StakeKey::Checkpoint(k,_) if k==id) {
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
        if self.activation_height == 0
            || height < self.activation_height
            || self.global.principal != self.validator.weight
            || self.windows.len() > MAX_STAKE_WINDOWS
            || encode(self)?.len() > MAX_STAKE_ROW
        {
            return Err("invalid G0 header".into());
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
                || !(self.activation_height..=height).contains(&o.created_height)
                || w.started_ms > now
                || w.snapshot_gov_day != gov_day(w.started_ms)?
                || !(1..=MAX_WINDOW_MS).contains(&o.period_ms)
                || w.end_ms != add(w.started_ms, o.period_ms)?
            {
                return Err("invalid G0 observation".into());
            }
        }
        Ok(())
    }
}
impl Chain {
    pub fn delegated_position(
        &self,
        owner: AccountId,
        validator: AccountId,
    ) -> Option<&DelegatedStake> {
        let key = StakeKey::Delegation(owner, validator);
        match self
            .stake_rows
            .get(&key)
            .or_else(|| self.paged_cache.as_ref()?.stake_cache.peek(&key).and_then(Option::as_ref))
        {
            Some(StakeRow::Delegation { stake, .. }) => Some(stake),
            _ => None,
        }
    }
    /// Snapshot values are valid only inside this proposal's half-open window.
    pub fn stake_at(&self, id: WindowId, obj: StakeObject) -> Result<FrozenStake, String> {
        let h = self.staking_rewards.g0.as_ref().ok_or("G0 inactive")?;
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
                self.stake_rows
                    .get(key)
                    .or_else(|| self.paged_cache.as_ref()?.stake_cache.peek(key).and_then(Option::as_ref))
            },
        )
    }
}
impl G0Header {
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
        let sheet = |id: &AccountId| account(id).and_then(|a| a.stake_sheet.as_deref());
        let weight = match obj {
            StakeObject::Global => self.global.clone(),
            StakeObject::SelfBond { account } => {
                sheet(&account).map(StakeSheet::own).unwrap_or_default()
            }
            StakeObject::Inbound { account } => sheet(&account)
                .map(StakeSheet::incoming)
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
impl StakeSheet {
    pub(super) fn own(&self) -> StakeWeight {
        StakeWeight {
            principal: self.l1_self_bond_uqtn,
            warmup: self.l1_self_warmup.clone(),
        }
    }
    pub(super) fn incoming(&self) -> StakeWeight {
        StakeWeight {
            principal: self.inbound_delegated_uqtn,
            warmup: self.inbound_warmup.clone(),
        }
    }
}
