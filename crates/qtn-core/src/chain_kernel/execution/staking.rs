use super::*;

pub(super) struct Plan {
    unbond_reserve: u64,
}

impl QuantumTrustChain {
    pub(super) fn plan_staking(
        &self,
        ctx: &TxContext<'_>,
        tx: &SignedPasskeyTx,
        staged: &ExecutionOverlay<'_>,
    ) -> Result<Plan, String> {
        let BlockContext {
            new_height,
            timestamp_unix_ms,
            ..
        } = *ctx.block;
        let staged_latest_strong_beacon_round = ctx.beacon.round;

        let mut unbond_reserve: u64 = 0;
        match &tx.payload {
            SystemPrimitivePayload::RedelegateStake { amount_uqtn, .. }
            | SystemPrimitivePayload::InitiateL2Unbond { amount_uqtn }
            | SystemPrimitivePayload::BondL2SignerStake { amount_uqtn }
            | SystemPrimitivePayload::BondStake { amount_uqtn } => {
                if *amount_uqtn == 0 {
                    return Err("bond amount must be > 0".into());
                }
            }
            SystemPrimitivePayload::DelegateStake {
                validator_account,
                amount_uqtn,
            } => {
                if *amount_uqtn == 0 {
                    return Err("delegation amount must be > 0".into());
                }
                if validator_account.is_system_reserved() {
                    return Err(
                        "ACCOUNT_ID_SYSTEM_RESERVED: cannot delegate stake to a system reserved account"
                            .into(),
                    );
                }
                if !staged.maps.accounts.contains_key(validator_account) {
                    return Err("validator_account must be a registered account".into());
                }
            }
            SystemPrimitivePayload::UndelegateStake {
                validator_account,
                amount_uqtn,
            } => {
                let cur = staged
                    .maps
                    .delegations
                    .get(&(tx.sender, *validator_account))
                    .copied()
                    .unwrap_or(0);
                if *amount_uqtn == 0 || (staged.maps.rewards.g0.is_none() && cur < *amount_uqtn) {
                    return Err(format!(
                        "invalid undelegate amount: requested {}, delegated {}",
                        amount_uqtn, cur
                    ));
                }
            }
            SystemPrimitivePayload::InitiateUnbond { amount_uqtn } => {
                let acct = &staged.maps.accounts[&tx.sender];
                if *amount_uqtn == 0 || acct.validator_bond() < *amount_uqtn {
                    return Err("invalid unbond amount".into());
                }
            }
            SystemPrimitivePayload::ClaimStakingRewards => {
                let mut balance = staged
                    .maps
                    .rewards
                    .pending
                    .get(&tx.sender)
                    .copied()
                    .unwrap_or_default();
                if let Some(h) = &staged.maps.rewards.g0 {
                    let acct = &staged.maps.accounts[&tx.sender];
                    balance = acct
                        .stake_sheet
                        .as_ref()
                        .ok_or("missing G0 sheet")?
                        .pending(h, acct.is_l2_signer, balance)?;
                }
                let pending = balance.total().ok_or("reward total overflow")?;
                if pending == 0 {
                    return Err("NO_STAKING_REWARDS: nothing to claim".into());
                }
            }
            SystemPrimitivePayload::ClaimUnbonded => {
                let acct = &staged.maps.accounts[&tx.sender];
                if acct.unbonding_uqtn == 0 {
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
                if unbond_reserve == acct.unbonding_uqtn {
                    return Err("VETKD_HANDOVER_BOND_LOCKED".into());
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
                if staged.maps.rewards.g0.is_some() {
                    // Claim only matured source tranches in the transition.
                } else if self.genesis_unix_ms > 0 {
                    if timestamp_unix_ms < acct.unbond_unlock_unix_ms {
                        return Err(format!(
                            "UNBOND_COOLDOWN_ACTIVE: unlocks at BFT UTC {} ms (current {} ms)",
                            acct.unbond_unlock_unix_ms, timestamp_unix_ms
                        ));
                    }
                } else if new_height < acct.unbond_unlock_height {
                    return Err(format!(
                        "UNBOND_COOLDOWN_ACTIVE: unlocks at block #{} (current #{})",
                        acct.unbond_unlock_height, new_height
                    ));
                }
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
        let BlockContext {
            stake_time,
            new_height,
            timestamp_unix_ms,
            ..
        } = *ctx.block;

        let Plan { unbond_reserve } = plan;
        match tx.payload {
            ref action if action.stake_action() && staged.maps.rewards.g0.is_some() => {
                staged.maps.rewards.g0.as_mut().unwrap().apply(
                    &mut staged.maps.stake,
                    &mut staged.maps.accounts,
                    tx_dirty,
                    stake_time,
                    tx.sender,
                    action,
                    unbond_reserve,
                )?;
            }
            SystemPrimitivePayload::BondL2SignerStake { .. }
            | SystemPrimitivePayload::InitiateL2Unbond { .. }
            | SystemPrimitivePayload::RedelegateStake { .. } => return Err("G0 inactive".into()),
            SystemPrimitivePayload::BondStake { amount_uqtn } => {
                let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                acct.liquid_uqtn -= amount_uqtn;
                acct.locked_bond_uqtn = acct
                    .locked_bond_uqtn
                    .checked_add(amount_uqtn)
                    .ok_or("bond overflow")?;
            }
            SystemPrimitivePayload::DelegateStake {
                validator_account,
                amount_uqtn,
            } => {
                tx_dirty.delegations.insert((tx.sender, validator_account));
                let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                acct.liquid_uqtn -= amount_uqtn;
                acct.delegated_uqtn = acct
                    .delegated_uqtn
                    .checked_add(amount_uqtn)
                    .ok_or("delegated overflow")?;
                let entry = staged
                    .maps
                    .delegations
                    .entry_or_default((tx.sender, validator_account));
                *entry = entry
                    .checked_add(amount_uqtn)
                    .ok_or("validator delegation overflow")?;
            }
            SystemPrimitivePayload::UndelegateStake {
                validator_account,
                amount_uqtn,
            } => {
                tx_dirty.delegations.insert((tx.sender, validator_account));
                let entry = staged
                    .maps
                    .delegations
                    .get_mut(&(tx.sender, validator_account))
                    .unwrap();
                *entry -= amount_uqtn;
                if *entry == 0 {
                    staged
                        .maps
                        .delegations
                        .remove(&(tx.sender, validator_account));
                }
                let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                acct.delegated_uqtn -= amount_uqtn;
                acct.unbonding_uqtn = acct
                    .unbonding_uqtn
                    .checked_add(amount_uqtn)
                    .ok_or("unbonding overflow")?;
                let unlock = new_height
                    .checked_add(UNBOND_COOLDOWN_BLOCKS)
                    .ok_or("cooldown overflow")?;
                let unlock_ms = timestamp_unix_ms
                    .checked_add(UNBOND_COOLDOWN_MS)
                    .ok_or("cooldown ms overflow")?;
                acct.unbond_unlock_height = acct.unbond_unlock_height.max(unlock);
                acct.unbond_unlock_unix_ms = acct.unbond_unlock_unix_ms.max(unlock_ms);
            }
            SystemPrimitivePayload::InitiateUnbond { amount_uqtn } => {
                let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                acct.locked_bond_uqtn -= amount_uqtn;
                acct.unbonding_uqtn = acct
                    .unbonding_uqtn
                    .checked_add(amount_uqtn)
                    .ok_or("unbonding overflow")?;
                let (cooldown, cooldown_ms) = if acct.is_l2_signer {
                    (
                        L2_SIGNER_UNBOND_COOLDOWN_BLOCKS,
                        L2_SIGNER_UNBOND_COOLDOWN_MS,
                    )
                } else {
                    (UNBOND_COOLDOWN_BLOCKS, UNBOND_COOLDOWN_MS)
                };
                let unlock = new_height
                    .checked_add(cooldown)
                    .ok_or("cooldown overflow")?;
                let unlock_ms = timestamp_unix_ms
                    .checked_add(cooldown_ms)
                    .ok_or("cooldown ms overflow")?;
                acct.unbond_unlock_height = acct.unbond_unlock_height.max(unlock);
                acct.unbond_unlock_unix_ms = acct.unbond_unlock_unix_ms.max(unlock_ms);
            }
            SystemPrimitivePayload::ClaimStakingRewards => {
                tx_dirty.staking_rewards.insert(tx.sender);
                tx_dirty.accounts.insert(self.validator_pool_account);
                tx_dirty.accounts.insert(self.signer_pool_account);
                let mut bal = staged
                    .maps
                    .rewards
                    .pending
                    .remove(&tx.sender)
                    .unwrap_or_default();
                if let Some(h) = staged.maps.rewards.g0.as_mut() {
                    bal = h.claim(staged.maps.accounts.get_mut(&tx.sender).unwrap(), bal)?;
                }
                let total = bal.total().ok_or("reward total overflow")?;
                for (pool, amt) in [
                    (self.validator_pool_account, bal.validator_uqtn),
                    (self.signer_pool_account, bal.signer_uqtn),
                ] {
                    let p = staged
                        .maps
                        .accounts
                        .get_mut(&pool)
                        .ok_or("reward pool missing")?;
                    p.liquid_uqtn = p
                        .liquid_uqtn
                        .checked_sub(amt)
                        .ok_or("REWARD_POOL_INSOLVENT: pool balance below pending rewards")?;
                }
                let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                acct.liquid_uqtn = acct
                    .liquid_uqtn
                    .checked_add(total)
                    .ok_or("liquid overflow")?;
            }
            SystemPrimitivePayload::ClaimUnbonded => {
                let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                let amt = acct
                    .unbonding_uqtn
                    .checked_sub(unbond_reserve)
                    .ok_or("invalid handover reserve")?;
                acct.unbonding_uqtn = unbond_reserve;
                if unbond_reserve == 0 {
                    acct.unbond_unlock_height = 0;
                    acct.unbond_unlock_unix_ms = 0;
                }
                acct.liquid_uqtn = acct.liquid_uqtn.checked_add(amt).ok_or("liquid overflow")?;
            }
            _ => return Err("invalid staking action".into()),
        }
        Ok(())
    }
}
