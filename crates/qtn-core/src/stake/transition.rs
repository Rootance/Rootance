use super::*;
use crate::chain_kernel::DirtyStateTracker;

type Accounts<'a> = OverlayMap<'a, AccountId, AccountState>;
impl SystemPrimitivePayload {
    pub fn requires_g0(&self) -> bool {
        matches!(
            self,
            Self::BondL2SignerStake { .. }
                | Self::RedelegateStake { .. }
                | Self::InitiateL2Unbond { .. }
        )
    }
    pub(crate) fn stake_action(&self) -> bool {
        self.requires_g0()
            || matches!(
                self,
                Self::BondStake { .. }
                    | Self::DelegateStake { .. }
                    | Self::UndelegateStake { .. }
                    | Self::InitiateUnbond { .. }
                    | Self::ClaimUnbonded
            )
    }
}
impl G0Header {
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
        let s = a.stake_sheet.as_mut().ok_or("missing G0 sheet")?;
        s.settle(self, s.weights(a.is_l2_signer)?)?;
        if l2 {
            s.l2_signer_bond_uqtn = add(s.l2_signer_bond_uqtn, n)?;
        } else {
            let d = now.day()?;
            self.freeze(
                rows,
                StakeObject::SelfBond {
                    account: a.account_id,
                },
                &s.own(),
                now,
            )?;
            s.l1_self_bond_uqtn = add(s.l1_self_bond_uqtn, n)?;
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
        a.project_stake()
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
        let s = a.stake_sheet.as_mut().ok_or("missing G0 sheet")?;
        s.settle(self, s.weights(a.is_l2_signer)?)?;
        let source = if l2 {
            s.l2_signer_bond_uqtn = sub(s.l2_signer_bond_uqtn, active)?;
            UnbondSource::L2SignerSelf
        } else {
            if active != 0 {
                self.freeze(
                    rows,
                    StakeObject::SelfBond {
                        account: a.account_id,
                    },
                    &s.own(),
                    now,
                )?;
                let dates = s.l1_self_warmup.withdraw(active, now.day()?)?;
                s.l1_self_bond_uqtn = sub(s.l1_self_bond_uqtn, active)?;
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
            let t = s
                .unbonding
                .iter_mut()
                .find(|t| t.source == source)
                .ok_or("missing slashable tranche")?;
            t.amount_uqtn = sub(t.amount_uqtn, cooling)?;
            s.unbonding.retain(|t| t.amount_uqtn != 0);
        }
        a.project_stake()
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
    ) -> Result<Vec<StakeLot>, String> {
        let validator = target.account_id;
        let to = target
            .stake_sheet
            .as_mut()
            .ok_or("missing target stake sheet")?;
        let key = StakeKey::Delegation(owner, validator);
        let mut stake = match rows.get(&key) {
            Some(StakeRow::Delegation { stake, .. }) => stake.clone(),
            None => DelegatedStake::default(),
            _ => return Err("bad delegation key".into()),
        };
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
        if let Some(lot) = insert {
            to.inbound_delegated_uqtn = add(to.inbound_delegated_uqtn, n)?;
            to.inbound_warmup.apply(&lot.warmup, day, true)?;
            stake.lots.push(lot);
            stake.normalize(now)?;
            rows.insert(
                key,
                StakeRow::Delegation {
                    owner,
                    validator,
                    stake,
                },
            );
            Ok(vec![])
        } else {
            let removed = stake.take(n, now, moving)?;
            for lot in &removed {
                to.inbound_warmup.apply(&lot.warmup, day, false)?;
            }
            to.inbound_delegated_uqtn = sub(to.inbound_delegated_uqtn, n)?;
            if stake.lots.is_empty() {
                rows.remove(&key);
            } else {
                rows.insert(
                    key,
                    StakeRow::Delegation {
                        owner,
                        validator,
                        stake,
                    },
                );
            }
            Ok(removed)
        }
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
        let a = accounts.get_mut(&owner).ok_or("unknown staker")?;
        let s = a.stake_sheet.as_mut().ok_or("missing stake sheet")?;
        s.settle(self, s.weights(a.is_l2_signer)?)?;
        match *action {
            BondStake { amount_uqtn: n } | BondL2SignerStake { amount_uqtn: n } => {
                a.liquid_uqtn = sub(a.liquid_uqtn, n)?;
                self.bond(rows, a, n, matches!(action, BondL2SignerStake { .. }), now)?;
            }
            InitiateUnbond { amount_uqtn: n } | InitiateL2Unbond { amount_uqtn: n } => {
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
            ClaimUnbonded => {
                let amount = s.claim(now, reserve)?;
                a.liquid_uqtn = add(a.liquid_uqtn, amount)?;
                a.project_stake()?;
            }
            DelegateStake {
                validator_account: v,
                amount_uqtn: n,
            } => {
                a.liquid_uqtn = sub(a.liquid_uqtn, n)?;
                s.outbound_delegated_uqtn = add(s.outbound_delegated_uqtn, n)?;
                a.project_stake()?;
                let warmup = WarmupRing16 {
                    slots: vec![(now.day()?, n)],
                };
                self.adjust_global(rows, now, n, &warmup, true)?;
                let target = accounts.get_mut(&v).ok_or("missing validator")?;
                self.edit_edge(
                    rows,
                    owner,
                    target,
                    n,
                    now,
                    Some(StakeLot {
                        amount_uqtn: n,
                        warmup,
                        previous: None,
                    }),
                    false,
                )?;
                dirty.accounts.insert(v);
            }
            UndelegateStake {
                validator_account: v,
                amount_uqtn: n,
            }
            | RedelegateStake {
                validator_account: v,
                amount_uqtn: n,
                ..
            } => {
                let moving = matches!(action, RedelegateStake { .. });
                let target = accounts.get_mut(&v).ok_or("missing validator")?;
                let removed = self.edit_edge(rows, owner, target, n, now, None, moving)?;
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
                    let mut lot = removed.into_iter().next().ok_or("empty redelegation")?;
                    if lot.amount_uqtn != n {
                        return Err("inconsistent unlocked lot".into());
                    }
                    lot.previous = Some(Liability {
                        validator: v,
                        moved_height: now.height,
                        until_height,
                        until_unix_ms,
                    });
                    self.edit_edge(rows, owner, to, n, now, Some(lot), true)?;
                    dirty.accounts.insert(next);
                } else {
                    let a = accounts.get_mut(&owner).ok_or("missing delegator")?;
                    let s = a.stake_sheet.as_mut().ok_or("missing stake sheet")?;
                    s.outbound_delegated_uqtn = sub(s.outbound_delegated_uqtn, n)?;
                    for lot in removed {
                        self.adjust_global(rows, now, lot.amount_uqtn, &lot.warmup, false)?;
                        s.queue(
                            UnbondSource::Delegated { validator: v },
                            lot.amount_uqtn,
                            now,
                            lot.previous,
                        )?;
                    }
                    a.project_stake()?;
                }
            }
            _ => return Err("invalid G0 action".into()),
        }
        Ok(())
    }
}
impl AccountState {
    pub(crate) fn apply_slash(
        &mut self,
        header: Option<&mut G0Header>,
        rows: &mut StakeRows<'_>,
        now: StakeTime,
        l2: bool,
        active: u64,
        cooling: u64,
    ) -> Result<(), String> {
        if let Some(h) = header {
            h.remove_self(rows, self, l2, active, cooling, false, now)
        } else {
            self.locked_bond_uqtn = sub(self.locked_bond_uqtn, active)?;
            self.unbonding_uqtn = sub(self.unbonding_uqtn, cooling)?;
            Ok(())
        }
    }
}

// System operations run before user transactions. Apply their stake effects
// against the last committed BFT coordinate and retain the same undo keys.
impl QuantumTrustChain {
    pub(crate) fn system_stake_change(
        &mut self,
        id: AccountId,
        bond: u64,
        slash: u64,
        mut dirty: Option<&mut DirtyStateTracker>,
    ) -> Result<(), String> {
        let Some(mut h) = self.staking_rewards.g0.clone() else {
            return Ok(());
        };
        let mut account = self.accounts.get(&id).ok_or("unknown stake owner")?.clone();
        let now = StakeTime {
            height: self.height,
            timestamp_ms: self.last_block_timestamp_ms,
            clocked: self.genesis_unix_ms != 0,
        };
        let mut rows = OverlayMap::new(&self.stake_rows);
        let role = account.is_l2_signer;
        let old = account
            .stake_sheet
            .get_or_insert_with(Default::default)
            .weights(role)?;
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
        account.project_stake()?;
        let sheet = account.stake_sheet.as_mut().unwrap();
        let new = sheet.weights(role)?;
        if old != new {
            let pending = sheet.pending_system.get_or_insert(PendingSystemStake {
                parent_l1: old[0],
                new_bond: 0,
            });
            // Slashing takes the newest active principal first.
            pending.new_bond = add(pending.new_bond, bond)?.saturating_sub(slash);
            // Keep the unsealed gateway snapshot internally consistent. The
            // execution overlay restores the parent denominator before indexing.
            h.reweight(old, new)?;
        }
        let delta = rows.detach();
        if let Some(d) = dirty.as_mut() {
            d.accounts.insert(id);
            d.stake_rows.extend(delta.changes().map(|(k, _)| *k));
        }
        delta.apply(&mut self.stake_rows);
        *self.accounts.get_mut(&id).unwrap() = account;
        self.staking_rewards.g0 = Some(h);
        Ok(())
    }
    pub(crate) fn stage_system_stake(
        &self,
        h: &mut G0Header,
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
                .and_then(|a| a.stake_sheet.as_ref()?.pending_system)
            else {
                continue;
            };
            let sheet = accounts.get_mut(&id).unwrap().stake_sheet.as_mut().unwrap();
            sheet.pending_system = None;
            h.validator
                .change(sheet.weights(false)?[0], pending.parent_l1)?;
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
        if self.staking_rewards.g0.is_none() {
            return Ok(self
                .delegations
                .range((id, AccountId::MIN)..=(id, AccountId::MAX))
                .map(|((_, v), &amount)| (*v, amount))
                .collect());
        }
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
