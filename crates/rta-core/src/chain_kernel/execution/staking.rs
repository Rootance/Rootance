use super::*;

pub(super) struct Plan {
    unbond_reserve: u64,
}

impl Chain {
    pub(super) fn plan_staking(
        &self,
        ctx: &TxContext<'_>,
        tx: &SignedPasskeyTx,
        staged: &ExecutionOverlay<'_>,
    ) -> Result<Plan, String> {
        let BlockContext {
            stake_time,
            new_height,
            timestamp_unix_ms,
            ..
        } = *ctx.block;
        let staged_latest_strong_beacon_round = ctx.beacon.round;

        let mut unbond_reserve: u64 = 0;
        match &tx.payload {
            SystemPrimitivePayload::BondStake { amount_urta } => {
                if *amount_urta == 0 {
                    return Err("bond amount must be > 0".into());
                }
            }
            SystemPrimitivePayload::BondL2SignerStake { amount_urta } => {
                if *amount_urta == 0 {
                    return Err("bond amount must be > 0".into());
                }
                if staged
                    .maps
                    .l2_signers
                    .get(&tx.sender)
                    .is_some_and(|r| !r.active)
                {
                    return Err(
                        "L2_SIGNER_JAILED_AFTER_SLASH: jailed L2 signer cannot bond additional L2 stake"
                            .into(),
                    );
                }
            }
            SystemPrimitivePayload::InitiateL2Unbond { amount_urta } => {
                let acct = &staged.maps.accounts[&tx.sender];
                if *amount_urta == 0 || acct.signer_bond() < *amount_urta {
                    return Err("invalid L2 unbond amount".into());
                }
            }
            SystemPrimitivePayload::SetValidatorCommission { commission_bps } => {
                if *commission_bps > crate::stake::MAX_VALIDATOR_COMMISSION_BPS {
                    return Err(format!(
                        "COMMISSION_CAP_EXCEEDED: {} bps > max {} bps",
                        commission_bps,
                        crate::stake::MAX_VALIDATOR_COMMISSION_BPS
                    ));
                }
                let acct = &staged.maps.accounts[&tx.sender];
                let inbound = acct.inbound_delegated();
                let cur = acct.validator_commission_bps();
                if inbound > 0 && *commission_bps > cur {
                    if *commission_bps - cur > crate::stake::MAX_DAILY_COMMISSION_HIKE_BPS {
                        return Err(
                            "COMMISSION_HIKE_STEP_EXCEEDED: max +100 bps (+1%) per day while holding delegations"
                                .into(),
                        );
                    }
                    let day_marker = stake_time.day()?.saturating_add(1);
                    let last_day = acct
                        .stake
                        .as_ref()
                        .map_or(0, |s| s.last_commission_hike_day);
                    if last_day > 0 && day_marker <= last_day {
                        return Err(
                            "COMMISSION_HIKE_COOLDOWN: at most one upward commission hike per UTC day"
                                .into(),
                        );
                    }
                }
            }
            SystemPrimitivePayload::RedelegateStake {
                validator_account,
                new_validator_account,
                amount_urta,
            } => {
                if *amount_urta == 0 {
                    return Err("bond amount must be > 0".into());
                }
                if *new_validator_account == *validator_account
                    || new_validator_account.is_system_reserved()
                {
                    return Err("invalid redelegation target".into());
                }
                let Some(target) = staged.maps.accounts.get(new_validator_account) else {
                    return Err("missing new validator".into());
                };
                if target.is_unactivated_counterfactual() {
                    return Err("cannot delegate to an unactivated counterfactual account".into());
                }
                if target.validator_bond() == 0 {
                    return Err(
                        "VALIDATOR_SELF_BOND_REQUIRED: redelegation target must hold active L1 self-bond > 0"
                            .into(),
                    );
                }
                let max_deleg = target
                    .validator_bond()
                    .saturating_mul(MAX_VALIDATOR_DELEGATION_MULTIPLIER);
                let next_inbound = target
                    .inbound_delegated()
                    .checked_add(*amount_urta)
                    .ok_or("inbound delegation overflow")?;
                if next_inbound > max_deleg {
                    return Err(format!(
                        "VALIDATOR_DELEGATION_CAP_EXCEEDED: inbound delegation {} > 20x validator self-bond cap {}",
                        next_inbound, max_deleg
                    ));
                }
            }
            SystemPrimitivePayload::DelegateStake {
                validator_account,
                amount_urta,
            } => {
                if *amount_urta == 0 {
                    return Err("delegation amount must be > 0".into());
                }
                if validator_account.is_system_reserved() {
                    return Err(
                        "ACCOUNT_ID_SYSTEM_RESERVED: cannot delegate stake to a system reserved account"
                            .into(),
                    );
                }
                let Some(target) = staged.maps.accounts.get(validator_account) else {
                    return Err("validator_account must be a registered account".into());
                };
                if target.is_unactivated_counterfactual() {
                    return Err("cannot delegate to an unactivated counterfactual account".into());
                }
                if target.validator_bond() == 0 {
                    return Err(
                        "VALIDATOR_SELF_BOND_REQUIRED: delegation target must hold active L1 self-bond > 0"
                            .into(),
                    );
                }
                let max_deleg = target
                    .validator_bond()
                    .saturating_mul(MAX_VALIDATOR_DELEGATION_MULTIPLIER);
                let next_inbound = target
                    .inbound_delegated()
                    .checked_add(*amount_urta)
                    .ok_or("inbound delegation overflow")?;
                if next_inbound > max_deleg {
                    return Err(format!(
                        "VALIDATOR_DELEGATION_CAP_EXCEEDED: inbound delegation {} > 20x validator self-bond cap {}",
                        next_inbound, max_deleg
                    ));
                }
            }
            SystemPrimitivePayload::UndelegateStake {
                validator_account,
                amount_urta,
            } => {
                let cur = match staged
                    .maps
                    .stake
                    .get(&StakeKey::Delegation(tx.sender, *validator_account))
                {
                    Some(StakeRow::Delegation { stake, .. }) => stake
                        .lots
                        .iter()
                        .fold(0u64, |acc, l| acc.saturating_add(l.amount_urta)),
                    _ => 0,
                };
                if *amount_urta == 0 || cur < *amount_urta {
                    return Err(format!(
                        "invalid undelegate amount: requested {}, delegated {}",
                        amount_urta, cur
                    ));
                }
            }
            SystemPrimitivePayload::InitiateUnbond { amount_urta } => {
                let acct = &staged.maps.accounts[&tx.sender];
                if *amount_urta == 0 || acct.validator_bond() < *amount_urta {
                    return Err("invalid unbond amount".into());
                }
            }
            SystemPrimitivePayload::ClaimStakingRewards => {
                let acct = &staged.maps.accounts[&tx.sender];
                let balance = match &acct.stake {
                    Some(s) => s.pending(&staged.maps.rewards.header)?,
                    None => StakingRewardBalance::default(),
                };
                let pending = balance.total().ok_or("reward total overflow")?;
                if pending == 0 {
                    return Err("NO_STAKING_REWARDS: nothing to claim".into());
                }
            }
            SystemPrimitivePayload::ClaimUnbonded => {
                let acct = &staged.maps.accounts[&tx.sender];
                let total_unbonding = acct.unbonding_total();
                if total_unbonding == 0 {
                    return Err("no unbonding balance to claim".into());
                }
                unbond_reserve = Self::handover_reserve(
                    acct,
                    staged
                        .maps
                        .l2_signers
                        .get(&tx.sender)
                        .is_some_and(|reg| reg.active)
                        && staged
                            .maps
                            .masters
                            .values()
                            .any(|m| Self::master_requires_authority(m, tx.sender)),
                    self.genesis_unix_ms > 0,
                    timestamp_unix_ms,
                    new_height,
                );
                if unbond_reserve > 0 && unbond_reserve >= total_unbonding {
                    return Err("TKD_HANDOVER_BOND_LOCKED".into());
                }
                // `B05`: Keep unbonding stake locked while the account has an unsettled
                // `StrongBeacon` seed commitment in `NS_BEACON_BUF` so garbage commitments
                // cannot evade 1% slashing by withdrawing stake before settlement.
                if [
                    staged_latest_strong_beacon_round,
                    staged_latest_strong_beacon_round.saturating_add(1),
                ]
                .into_iter()
                .any(|r| staged.maps.beacon_buffer.contains_key(&(r, tx.sender)))
                {
                    return Err(
                        "BEACON_SEED_UNSETTLED_BOND_LOCKED: cannot claim unbonded stake while a StrongBeacon seed commitment is pending settlement"
                            .into(),
                    );
                }
                let _ = acct
                    .stake
                    .as_ref()
                    .ok_or("no unbonding balance to claim")?
                    .preview_claim(stake_time, unbond_reserve)?;
            }
            _ => return Err("invalid staking action".into()),
        }
        Ok(Plan { unbond_reserve })
    }

    pub(super) fn settle_staking(
        &self,
        ctx: &TxContext<'_>,
        tx: SignedPasskeyTx,
        staged: &mut ExecutionOverlay<'_>,
        tx_dirty: &mut DirtyStateTracker,
        plan: Plan,
    ) -> Result<(), String> {
        let stake_time = ctx.block.stake_time;
        let Plan { unbond_reserve } = plan;
        match tx.payload {
            ref action if action.stake_action() => {
                staged.maps.rewards.header.apply(
                    &mut staged.maps.stake,
                    &mut staged.maps.accounts,
                    tx_dirty,
                    stake_time,
                    tx.sender,
                    action,
                    unbond_reserve,
                )?;
            }
            SystemPrimitivePayload::ClaimStakingRewards => {
                tx_dirty.accounts.insert(self.validator_pool_account);
                tx_dirty.accounts.insert(self.signer_pool_account);
                let bal = staged
                    .maps
                    .rewards
                    .header
                    .claim(staged.maps.accounts.get_mut(&tx.sender).unwrap())?;
                let total = bal.total().ok_or("reward total overflow")?;
                for (pool, amt) in [
                    (self.validator_pool_account, bal.validator_urta),
                    (self.signer_pool_account, bal.signer_urta),
                ] {
                    let p = staged
                        .maps
                        .accounts
                        .get_mut(&pool)
                        .ok_or("reward pool missing")?;
                    p.liquid_urta = p
                        .liquid_urta
                        .checked_sub(amt)
                        .ok_or("REWARD_POOL_INSOLVENT: pool balance below pending rewards")?;
                }
                let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                acct.liquid_urta = acct
                    .liquid_urta
                    .checked_add(total)
                    .ok_or("liquid overflow")?;
            }
            _ => return Err("invalid staking action".into()),
        }
        Ok(())
    }
}
