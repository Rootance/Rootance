use super::*;
use crate::chain_kernel::DirtyStateTracker;

type Accounts<'a> = OverlayMap<'a, AccountId, AccountState>;

impl SystemPrimitivePayload {
    pub(crate) fn stake_action(&self) -> bool {
        matches!(
            self,
            Self::BondStake { .. }
                | Self::BondL2SignerStake { .. }
                | Self::SetValidatorCommission { .. }
                | Self::DelegateStake { .. }
                | Self::UndelegateStake { .. }
                | Self::RedelegateStake { .. }
                | Self::InitiateUnbond { .. }
                | Self::InitiateL2Unbond { .. }
                | Self::ClaimUnbonded
        )
    }
}

impl StakeHeader {
    pub(crate) fn bond(
        &mut self,
        rows: &mut StakeRows<'_>,
        a: &mut AccountState,
        n: u64,
        l2: bool,
        now: StakeTime,
    ) -> Result<(), String> {
        if n == 0 {
            return Err("zero stake".into());
        }
        let account_id = a.account_id;
        let s = a.ensure_stake(self);
        let cur_w = s.weights()?;
        s.settle(self, cur_w)?;
        if l2 {
            s.l2_signer_bond_urta = add(s.l2_signer_bond_urta, n)?;
        } else {
            let d = now.day()?;
            self.freeze(
                rows,
                StakeObject::SelfBond {
                    account: account_id,
                },
                &s.own(),
                now,
            )?;
            s.l1_self_bond_urta = add(s.l1_self_bond_urta, n)?;
            s.l1_self_warmup.roll(d);
            s.l1_self_warmup.deposit(d, n)?;
            self.adjust_global(
                rows,
                now,
                n,
                &WarmupRing16 {
                    slots: vec![(d, n)],
                },
                true,
            )?;
        }
        Ok(())
    }

    pub(crate) fn remove_self(
        &mut self,
        rows: &mut StakeRows<'_>,
        a: &mut AccountState,
        l2: bool,
        active: u64,
        cooling: u64,
        unbond: bool,
        now: StakeTime,
    ) -> Result<(), String> {
        let account_id = a.account_id;
        let s = a.stake.as_mut().ok_or("insufficient stake")?;
        let cur_w = s.weights()?;
        s.settle(self, cur_w)?;
        let source = if l2 {
            s.l2_signer_bond_urta = sub(s.l2_signer_bond_urta, active)?;
            if !unbond {
                // Jailed / slashed L2 signers immediately lose active 40% SIGNER_POOL reward weight.
                s.l2_reward_active = false;
                s.l2_workload_units = 0;
                s.l2_reward_bond_cap_urta = 0;
            }
            UnbondSource::L2SignerSelf
        } else {
            if active != 0 {
                self.freeze(
                    rows,
                    StakeObject::SelfBond {
                        account: account_id,
                    },
                    &s.own(),
                    now,
                )?;
                let dates = s.l1_self_warmup.withdraw(active, now.day()?)?;
                s.l1_self_bond_urta = sub(s.l1_self_bond_urta, active)?;
                self.adjust_global(rows, now, active, &dates, false)?;
            }
            UnbondSource::L1ValidatorSelf
        };
        if unbond {
            if active == 0 {
                return Err("zero unbond".into());
            }
            s.queue(source, active, now, None)?;
        } else if cooling > 0 {
            s.slash_cooling(source, cooling)?;
        }
        if !unbond {
            a.clamp_vesting_after_slash()?;
        }
        Ok(())
    }

    fn edit_edge(
        &mut self,
        rows: &mut StakeRows<'_>,
        owner: AccountId,
        target: &mut AccountState,
        n: u64,
        now: StakeTime,
        insert: Option<StakeLot>,
        moving: bool,
    ) -> Result<(Vec<StakeLot>, u64, u64), String> {
        let validator = target.account_id;
        let to = target.ensure_stake(self);
        let cur_tw = to.weights()?;
        to.settle(self, cur_tw)?;
        let key = StakeKey::Delegation(owner, validator);
        let mut stake = match rows.get(&key) {
            Some(StakeRow::Delegation { stake, .. }) => stake.clone(),
            None => DelegatedStake::default(),
            _ => return Err("bad delegation key".into()),
        };
        let comm_before = stake.total_commission_weight()?;
        let day = now.day()?;
        self.freeze(
            rows,
            StakeObject::Edge { owner, validator },
            &stake.weight(day)?,
            now,
        )?;
        self.freeze(
            rows,
            StakeObject::Inbound { account: validator },
            &to.incoming(),
            now,
        )?;
        let removed = if let Some(mut lot) = insert {
            lot.commission_bps = to.commission_bps;
            to.inbound_delegated_urta = add(to.inbound_delegated_urta, n)?;
            to.inbound_warmup.apply(&lot.warmup, day, true)?;
            stake.lots.push(lot);
            stake.normalize(now)?;
            rows.insert(
                key,
                StakeRow::Delegation {
                    owner,
                    validator,
                    stake: stake.clone(),
                },
            );
            vec![]
        } else {
            let removed = stake.take(n, now, moving)?;
            for lot in &removed {
                to.inbound_warmup.apply(&lot.warmup, day, false)?;
            }
            to.inbound_delegated_urta = sub(to.inbound_delegated_urta, n)?;
            if stake.lots.is_empty() {
                rows.remove(&key);
            } else {
                rows.insert(
                    key,
                    StakeRow::Delegation {
                        owner,
                        validator,
                        stake: stake.clone(),
                    },
                );
            }
            removed
        };
        let comm_after = stake.total_commission_weight()?;
        to.inbound_commission_weight_urta = add(
            sub(to.inbound_commission_weight_urta, comm_before)?,
            comm_after,
        )?;
        Ok((removed, comm_before, comm_after))
    }

    pub(crate) fn apply(
        &mut self,
        rows: &mut StakeRows<'_>,
        accounts: &mut Accounts<'_>,
        dirty: &mut DirtyStateTracker,
        now: StakeTime,
        owner: AccountId,
        action: &SystemPrimitivePayload,
        reserve: u64,
    ) -> Result<(), String> {
        use SystemPrimitivePayload::*;
        match *action {
            BondStake { amount_urta: n } | BondL2SignerStake { amount_urta: n } => {
                let a = accounts.get_mut(&owner).ok_or("unknown staker")?;
                a.liquid_urta = sub(a.liquid_urta, n)?;
                self.bond(
                    rows,
                    a,
                    n,
                    matches!(action, BondL2SignerStake { .. }),
                    now,
                )?;
            }
            InitiateUnbond { amount_urta: n } | InitiateL2Unbond { amount_urta: n } => {
                let a = accounts.get_mut(&owner).ok_or("unknown staker")?;
                self.remove_self(
                    rows,
                    a,
                    matches!(action, InitiateL2Unbond { .. }),
                    n,
                    0,
                    true,
                    now,
                )?;
            }
            SetValidatorCommission { commission_bps } => {
                if commission_bps > MAX_VALIDATOR_COMMISSION_BPS {
                    return Err("COMMISSION_CAP_EXCEEDED: max 2000 bps (20%)".into());
                }
                let a = accounts.get_mut(&owner).ok_or("unknown validator")?;
                let inbound = a.inbound_delegated();
                let cur = a.validator_commission_bps();
                if commission_bps == cur {
                    return Ok(());
                }
                let day_marker = now.day()?.saturating_add(1);
                let s = a.ensure_stake(self);
                if inbound > 0 && commission_bps > cur {
                    if commission_bps - cur > MAX_DAILY_COMMISSION_HIKE_BPS {
                        return Err(
                            "COMMISSION_HIKE_STEP_EXCEEDED: max +100 bps (+1%) per day while holding delegations"
                                .into(),
                        );
                    }
                    if s.last_commission_hike_day > 0 && day_marker <= s.last_commission_hike_day {
                        return Err(
                            "COMMISSION_HIKE_COOLDOWN: at most one upward commission hike per UTC day"
                                .into(),
                        );
                    }
                    s.last_commission_hike_day = day_marker;
                } else if commission_bps == 0 && inbound == 0 {
                    s.last_commission_hike_day = 0;
                }
                s.commission_bps = commission_bps;
            }
            ClaimUnbonded => {
                let a = accounts.get_mut(&owner).ok_or("unknown staker")?;
                let s = a.stake.as_mut().ok_or("no unbonding balance to claim")?;
                let cur_w = s.weights()?;
                s.settle(self, cur_w)?;
                let amount = s.claim(now, reserve)?;
                if now.clocked && s.l2_key_lock_until_unix_ms > 0 && now.timestamp_ms >= s.l2_key_lock_until_unix_ms {
                    s.l2_key_lock_until_unix_ms = 0;
                }
                a.liquid_urta = add(a.liquid_urta, amount)?;
            }
            DelegateStake {
                validator_account: v,
                amount_urta: n,
            } => {
                {
                    let a = accounts.get_mut(&owner).ok_or("unknown staker")?;
                    a.liquid_urta = sub(a.liquid_urta, n)?;
                    let s = a.ensure_stake(self);
                    let cur_w = s.weights()?;
                    s.settle(self, cur_w)?;
                    s.outbound_delegated_urta = add(s.outbound_delegated_urta, n)?;
                }
                let warmup = WarmupRing16 {
                    slots: vec![(now.day()?, n)],
                };
                self.adjust_global(rows, now, n, &warmup, true)?;
                let target = accounts.get_mut(&v).ok_or("missing validator")?;
                let (_, comm_before, comm_after) = self.edit_edge(
                    rows,
                    owner,
                    target,
                    n,
                    now,
                    Some(StakeLot {
                        amount_urta: n,
                        warmup,
                        previous: None,
                        commission_bps: 0,
                    }),
                    false,
                )?;
                if comm_before != comm_after {
                    let s = accounts
                        .get_mut(&owner)
                        .ok_or("unknown staker")?
                        .stake
                        .as_mut()
                        .ok_or("missing staker sheet")?;
                    s.outbound_commission_deduction_urta = add(
                        sub(s.outbound_commission_deduction_urta, comm_before)?,
                        comm_after,
                    )?;
                }
                dirty.accounts.insert(v);
            }
            UndelegateStake {
                validator_account: v,
                amount_urta: n,
            }
            | RedelegateStake {
                validator_account: v,
                amount_urta: n,
                ..
            } => {
                {
                    let a = accounts.get_mut(&owner).ok_or("missing delegator")?;
                    let s = a.stake.as_mut().ok_or("missing stake sheet")?;
                    let cur_w = s.weights()?;
                    s.settle(self, cur_w)?;
                }
                let moving = matches!(action, RedelegateStake { .. });
                let target = accounts.get_mut(&v).ok_or("missing validator")?;
                let (removed, comm_before_src, comm_after_src) =
                    self.edit_edge(rows, owner, target, n, now, None, moving)?;
                dirty.accounts.insert(v);
                if let RedelegateStake {
                    new_validator_account: next,
                    ..
                } = *action
                {
                    if next == v || next.is_system_reserved() {
                        return Err("invalid redelegation target".into());
                    }
                    let to = accounts.get_mut(&next).ok_or("missing new validator")?;
                    let (until_height, until_unix_ms) = now.deadline(false)?;
                    // `take` returns one lot per commission rate; `edit_edge` applies the new
                    // validator's rate to the whole amount, so they move as a single lot.
                    let day = now.day()?;
                    let mut removed = removed.into_iter();
                    let mut lot = removed.next().ok_or("empty redelegation")?;
                    for other in removed {
                        lot.amount_urta = add(lot.amount_urta, other.amount_urta)?;
                        lot.warmup.apply(&other.warmup, day, true)?;
                    }
                    if lot.amount_urta != n {
                        return Err("inconsistent unlocked lot".into());
                    }
                    lot.previous = Some(Liability {
                        validator: v,
                        moved_height: now.height,
                        until_height,
                        until_unix_ms,
                    });
                    let (_, comm_before_dst, comm_after_dst) =
                        self.edit_edge(rows, owner, to, n, now, Some(lot), true)?;
                    dirty.accounts.insert(next);
                    let a = accounts.get_mut(&owner).ok_or("missing delegator")?;
                    let s = a.stake.as_mut().ok_or("missing stake sheet")?;
                    s.outbound_commission_deduction_urta = add(
                        sub(s.outbound_commission_deduction_urta, comm_before_src)?,
                        comm_after_src,
                    )?;
                    s.outbound_commission_deduction_urta = add(
                        sub(s.outbound_commission_deduction_urta, comm_before_dst)?,
                        comm_after_dst,
                    )?;
                } else {
                    let a = accounts.get_mut(&owner).ok_or("missing delegator")?;
                    let s = a.stake.as_mut().ok_or("missing stake sheet")?;
                    s.outbound_delegated_urta = sub(s.outbound_delegated_urta, n)?;
                    s.outbound_commission_deduction_urta = add(
                        sub(s.outbound_commission_deduction_urta, comm_before_src)?,
                        comm_after_src,
                    )?;
                    for lot in removed {
                        self.adjust_global(rows, now, lot.amount_urta, &lot.warmup, false)?;
                        s.queue(
                            UnbondSource::Delegated { validator: v },
                            lot.amount_urta,
                            now,
                            lot.previous,
                        )?;
                    }
                }
            }
            _ => return Err("invalid stake action".into()),
        }
        Ok(())
    }
}

impl AccountState {
    pub(crate) fn apply_slash(
        &mut self,
        header: &mut StakeHeader,
        rows: &mut StakeRows<'_>,
        now: StakeTime,
        l2: bool,
        active: u64,
        cooling: u64,
    ) -> Result<(), String> {
        header.remove_self(rows, self, l2, active, cooling, false, now)
    }
}

// System operations run before user transactions. Apply their stake effects
// against the last committed BFT coordinate and retain the same undo keys.
impl Chain {
    pub(crate) fn system_stake_change(
        &mut self,
        id: AccountId,
        bond: u64,
        slash: u64,
        journaled: bool,
        mut dirty: Option<&mut DirtyStateTracker>,
    ) -> Result<(), String> {
        if bond == 0 && slash == 0 {
            return Ok(());
        }
        let mut h = self.staking_rewards.header.clone();
        let mut v_carry = self.staking_rewards.validator_carry_urta;
        let mut s_carry = self.staking_rewards.signer_carry_urta;
        let mut account = self.accounts.get(&id).ok_or("unknown stake owner")?.clone();
        let now = StakeTime {
            height: self.height,
            timestamp_ms: self.last_block_timestamp_ms,
            clocked: self.genesis_unix_ms != 0,
        };
        let mut rows = OverlayMap::new(&self.stake_rows);
        let old = account
            .stake
            .as_ref()
            .map(|s| s.weights())
            .transpose()?
            .unwrap_or([0, 0]);
        if bond != 0 {
            h.bond(&mut rows, &mut account, bond, false, now)?;
        }
        if slash != 0 {
            let (active, total) = account.slashable(false)?;
            if slash > total {
                return Err("insufficient validator self stake".into());
            }
            let amount = slash.min(active);
            h.remove_self(
                &mut rows,
                &mut account,
                false,
                amount,
                slash - amount,
                false,
                now,
            )?;
        }
        let new = account
            .stake
            .as_ref()
            .map(|s| s.weights())
            .transpose()?
            .unwrap_or([0, 0]);
        if old != new {
            if journaled {
                let sheet = account.ensure_stake(&h);
                let pending = sheet.pending_system.get_or_insert(PendingSystemStake {
                    parent_l1: old[0],
                    new_bond: 0,
                });
                // Slashing takes the newest active principal first.
                pending.new_bond = add(pending.new_bond, bond)?.saturating_sub(slash);
            }
            h.reweight(old, new)?;
        }
        // Collapses only when `pending_system.is_none()` and all stake/reward fields are zero
        // (e.g., a cooling-only slash that empties `unbonding` without changing active weight).
        h.collapse_account_if_empty(&mut account, &mut v_carry, &mut s_carry)?;
        let delta = rows.detach();
        if let Some(d) = dirty.as_mut() {
            d.accounts.insert(id);
            d.stake_rows.extend(delta.changes().map(|(k, _)| *k));
        }
        delta.apply(&mut self.stake_rows);
        *self.accounts.get_mut(&id).unwrap() = account;
        self.staking_rewards.header = h;
        self.staking_rewards.validator_carry_urta = v_carry;
        self.staking_rewards.signer_carry_urta = s_carry;
        Ok(())
    }

    /// Credits initial L2 signer bond directly during genesis/bootstrap (`finalized_chain.is_empty()`,
    /// unjournaled), maintaining total supply conservation and synchronizing active committee reward weight.
    pub fn seed_genesis_l2_signer_bond(
        &mut self,
        id: AccountId,
        add_l2_bond_urta: u64,
    ) -> Result<(), String> {
        if !self.finalized_chain.is_empty() {
            return Err(
                "seed_genesis_l2_signer_bond is only valid before blocks finalize".into(),
            );
        }
        id.ensure_registrable().map_err(|e| e.to_string())?;
        if add_l2_bond_urta == 0 {
            return Ok(());
        }
        let new_supply = self
            .total_liquid_and_locked_supply_urta
            .checked_add(add_l2_bond_urta)
            .ok_or("total supply overflow")?;
        let mut account = self.accounts.get(&id).ok_or("unknown account")?.clone();
        let active_units = active_committee_workload_units(
            id,
            &self.committee_epochs,
            &self.l2_signers,
            account.l2_missed_duties(),
        );
        let mut h = self.staking_rewards.header.clone();
        let old = account
            .stake
            .as_ref()
            .map(|s| s.weights())
            .transpose()?
            .unwrap_or([0, 0]);
        let s = account.ensure_stake(&h);
        s.l2_signer_bond_urta = add(s.l2_signer_bond_urta, add_l2_bond_urta)?;
        s.l2_reward_active = active_units > 0;
        s.l2_workload_units = active_units;
        let new = s.weights()?;
        if old != new {
            h.reweight(old, new)?;
        }
        *self.accounts.get_mut(&id).unwrap() = account;
        self.staking_rewards.header = h;
        self.total_liquid_and_locked_supply_urta = new_supply;
        Ok(())
    }

    /// Reclassifies up to `amount_urta` of an account's genesis L1 self-bond into L2 signer bond
    /// before blocks finalize (leaving total supply invariant).
    pub fn move_genesis_l1_bond_to_l2_signer(
        &mut self,
        id: AccountId,
        amount_urta: u64,
    ) -> Result<(), String> {
        if !self.finalized_chain.is_empty() {
            return Err(
                "move_genesis_l1_bond_to_l2_signer is only valid before blocks finalize".into(),
            );
        }
        if amount_urta == 0 {
            return Ok(());
        }
        let now = StakeTime {
            height: self.height,
            timestamp_ms: self.last_block_timestamp_ms,
            clocked: self.genesis_unix_ms != 0,
        };
        let mut account = self.accounts.get(&id).ok_or("unknown account")?.clone();
        let active_units = active_committee_workload_units(
            id,
            &self.committee_epochs,
            &self.l2_signers,
            account.l2_missed_duties(),
        );
        let mut h = self.staking_rewards.header.clone();
        let old = account
            .stake
            .as_ref()
            .map(|s| s.weights())
            .transpose()?
            .unwrap_or([0, 0]);
        let s = account.stake.as_mut().ok_or("missing genesis L1 bond")?;
        let dates = s.l1_self_warmup.withdraw(amount_urta, now.day()?)?;
        s.l1_self_bond_urta = sub(s.l1_self_bond_urta, amount_urta)?;
        let mut rows = OverlayMap::new(&self.stake_rows);
        h.adjust_global(&mut rows, now, amount_urta, &dates, false)?;
        s.l2_signer_bond_urta = add(s.l2_signer_bond_urta, amount_urta)?;
        s.l2_reward_active = active_units > 0;
        s.l2_workload_units = active_units;
        if let Some(p) = &mut s.pending_system {
            p.new_bond = p.new_bond.saturating_sub(amount_urta);
        }
        let new = s.weights()?;
        if s.pending_system
            .is_some_and(|p| p.new_bond == 0 && p.parent_l1 == new[0])
        {
            s.pending_system = None;
        }
        if old != new {
            h.reweight(old, new)?;
        }
        rows.detach().apply(&mut self.stake_rows);
        *self.accounts.get_mut(&id).unwrap() = account;
        self.staking_rewards.header = h;
        Ok(())
    }

    /// Clears `pending_system_ops` and any provisional `pending_system` stake markers when sealing
    /// an initial `height == 0` genesis state in-memory, and synchronizes `l2_reward_active` with
    /// `(self.committee_epochs, self.l2_signers)`.
    pub fn clear_genesis_system_ops(&mut self) {
        self.pending_system_ops.clear();
        let ids: Vec<AccountId> = self
            .accounts
            .keys()
            .copied()
            .filter(|id| !id.is_system_reserved())
            .collect();
        for id in ids {
            let missed = self.accounts.get(&id).map_or(0, AccountState::l2_missed_duties);
            let expected_units = active_committee_workload_units(
                id,
                &self.committee_epochs,
                &self.l2_signers,
                missed,
            );
            let expected_active = expected_units > 0;
            let needs_edit = self.accounts.get(&id).is_some_and(|a| {
                a.l2_reward_active() != expected_active
                    || a.l2_workload_units() != expected_units
                    || a.stake.as_ref().is_some_and(|s| s.pending_system.is_some())
            });
            if !needs_edit {
                continue;
            }
            if let Some(mut a) = self.accounts.get_mut(&id) {
                let mut old = a
                    .stake
                    .as_ref()
                    .and_then(|s| s.weights().ok())
                    .unwrap_or([0, 0]);
                if let Some(s) = a.stake.as_mut() {
                    if let Some(_p) = s.pending_system.take() {
                        // In `system_stake_change(..., journaled: true)`, `header` was ALREADY
                        // reweighted to `s.weights()`, so clearing `pending_system` does not
                        // change `header.validator.weight`.
                    }
                }
                if a.l2_reward_active() != expected_active || a.l2_workload_units() != expected_units {
                    let s = a.ensure_stake(&self.staking_rewards.header);
                    let _ = s.settle(&self.staking_rewards.header, old);
                    s.l2_reward_active = expected_active;
                    s.l2_workload_units = expected_units;
                    let new = s.weights().unwrap_or([0, 0]);
                    if old != new {
                        let _ = self.staking_rewards.header.reweight(old, new);
                        old = new;
                    }
                }
                let _ = old;
                let _ = self.staking_rewards.header.collapse_account_if_empty(
                    &mut a,
                    &mut self.staking_rewards.validator_carry_urta,
                    &mut self.staking_rewards.signer_carry_urta,
                );
            }
        }
    }

    pub(crate) fn stage_system_stake(
        &self,
        h: &mut StakeHeader,
        accounts: &mut Accounts<'_>,
        dirty: &mut BTreeSet<AccountId>,
        timestamp_ms: u64,
    ) -> Result<(), String> {
        use crate::state_delta::{beacon_round_state_key, BeaconNamespaceEntry};
        use crate::system_ops::SystemOp;
        let mut ids = BTreeSet::new();
        for op in &self.pending_system_ops {
            match op {
                SystemOp::FaucetCredit { account, .. }
                | SystemOp::RegisterAccount { account, .. }
                | SystemOp::SeedSponsorAccount { account, .. }
                | SystemOp::SlashValidator { account, .. } => {
                    ids.insert(*account);
                }
                SystemOp::SettleEphemeralBeaconRound { round, .. } => {
                    if let Some(BeaconNamespaceEntry::StrongBeacon { strong_beacon }) =
                        self.beacon_entries.get(&beacon_round_state_key(*round))
                    {
                        ids.extend(&strong_beacon.slashed_contributors);
                    }
                }
                _ => {}
            }
        }
        let day = gov_day(timestamp_ms)?;
        let parent_day = gov_day(self.last_block_timestamp_ms)?;
        let mut rebucket = 0;
        for id in ids {
            let Some(pending) = accounts
                .get(&id)
                .and_then(|a| a.stake.as_ref()?.pending_system)
            else {
                continue;
            };
            let sheet = accounts.get_mut(&id).unwrap().stake.as_mut().unwrap();
            sheet.pending_system = None;
            h.validator
                .change(sheet.weights()?[0], pending.parent_l1)?;
            if pending.new_bond != 0 && day != parent_day {
                let provisional = WarmupRing16 {
                    slots: vec![(parent_day, pending.new_bond)],
                };
                sheet
                    .l1_self_warmup
                    .apply(&provisional, parent_day, false)?;
                sheet.l1_self_warmup.roll(day);
                sheet.l1_self_warmup.deposit(day, pending.new_bond)?;
                rebucket = add(rebucket, pending.new_bond)?;
            }
            dirty.insert(id);
        }
        if rebucket != 0 {
            let ring = &mut h.global.warmup;
            ring.apply(
                &WarmupRing16 {
                    slots: vec![(parent_day, rebucket)],
                },
                parent_day,
                false,
            )?;
            ring.roll(day);
            ring.deposit(day, rebucket)?;
        }
        Ok(())
    }

    pub fn delegations_for(&self, id: AccountId) -> Result<Vec<(AccountId, u64)>, String> {
        let day = gov_day(self.last_block_timestamp_ms)?;
        self.stake_rows
            .range(
                StakeKey::Delegation(id, AccountId::MIN)..=StakeKey::Delegation(id, AccountId::MAX),
            )
            .map(|(_, r)| {
                let StakeRow::Delegation {
                    validator, stake, ..
                } = r
                else {
                    return Err("invalid delegation row".into());
                };
                Ok((*validator, stake.weight(day)?.principal))
            })
            .collect()
    }
}
