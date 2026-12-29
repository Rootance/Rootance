//! Two independent, lazily realized Q64.64 reward indices. Persist limbs as
//! unsigned CBOR integers. The product of a u128 index and u64 principal
//! is split before multiplication, so intermediates never need a u192.
use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Cbor)]
pub struct RewardCursor {
    #[cbor(key = 1)]
    pub paid_x64: [u64; 2],
    #[cbor(key = 2)]
    pub fraction: u64,
    #[cbor(key = 3)]
    pub earned_urta: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Cbor)]
pub struct F1Pool {
    #[cbor(key = 1)]
    pub index_x64: [u64; 2],
    #[cbor(key = 2)]
    pub division_remainder: u64,
    #[cbor(key = 3)]
    pub outstanding_urta: u64,
    #[cbor(key = 4)]
    pub weight: u64,
    #[cbor(key = 5)]
    pub holders: u64,
}
fn join([hi, lo]: [u64; 2]) -> u128 {
    ((hi as u128) << 64) | lo as u128
}
fn split(n: u128) -> [u64; 2] {
    [(n >> 64) as u64, n as u64]
}

impl F1Pool {
    pub(crate) fn change(&mut self, before: u64, after: u64) -> Result<(), String> {
        self.weight = add(sub(self.weight, before)?, after)?;
        self.holders = add(
            sub(self.holders, u64::from(before != 0))?,
            u64::from(after != 0),
        )?;
        Ok(())
    }

    pub(crate) fn advance(&mut self, inflow: u64, carry: &mut u64) -> Result<(), String> {
        if self.weight == 0 {
            *carry = add(*carry, inflow)?;
            return Ok(());
        }
        let release = (*carry).min(inflow.max(self.holders));
        let amount = add(inflow, release)?;
        // division_remainder is denominated in 2^-64 units and is strictly < 2^64.
        let numerator = ((amount as u128) << 64) | self.division_remainder as u128;
        let w = self.weight as u128;
        let index = join(self.index_x64)
            .checked_add(numerator / w)
            .ok_or("F1 index overflow")?;
        self.outstanding_urta = add(self.outstanding_urta, amount)?;
        self.index_x64 = split(index);
        self.division_remainder = (numerator % w) as u64;
        *carry -= release;
        Ok(())
    }

    /// Recycles a zero-stake account's sub-micro fractional remainder (`< 1` unit) back into
    /// `division_remainder`, rolling any full `2^64` carry unit back into `carry` while keeping
    /// `(outstanding << 64) == division_remainder + sum(holder_debts)` exact to 1 ULP.
    pub(crate) fn recycle_fraction(&mut self, fraction: u64, carry: &mut u64) -> Result<(), String> {
        if fraction == 0 {
            return Ok(());
        }
        let sum = (self.division_remainder as u128) + (fraction as u128);
        let recycled_whole = (sum >> 64) as u64;
        self.division_remainder = sum as u64;
        if recycled_whole > 0 {
            self.outstanding_urta = sub(self.outstanding_urta, recycled_whole)?;
            *carry = add(*carry, recycled_whole)?;
        }
        Ok(())
    }
}

impl RewardCursor {
    pub(super) fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    pub(crate) fn settle(&mut self, pool: &F1Pool, weight: u64) -> Result<(), String> {
        let delta = join(pool.index_x64)
            .checked_sub(join(self.paid_x64))
            .ok_or("F1 cursor ahead")?;
        let [whole, part] = split(delta);
        let scaled = (part as u128) * (weight as u128) + self.fraction as u128;
        let credit = add(
            whole.checked_mul(weight).ok_or("F1 credit overflow")?,
            (scaled >> 64) as u64,
        )?;
        self.earned_urta = add(self.earned_urta, credit)?;
        self.fraction = scaled as u64;
        self.paid_x64 = pool.index_x64;
        Ok(())
    }
}

impl AccountStakeState {
    pub(crate) fn settle(&mut self, h: &StakeHeader, w: [u64; 2]) -> Result<(), String> {
        self.validator.settle(&h.validator, w[0])?;
        self.signer.settle(&h.signer, w[1])
    }

    pub(crate) fn pending(&self, h: &StakeHeader) -> Result<StakingRewardBalance, String> {
        let [v, s] = self.weights()?;
        let mut vc = self.validator;
        let mut sc = self.signer;
        vc.settle(&h.validator, v)?;
        sc.settle(&h.signer, s)?;
        let bal = StakingRewardBalance {
            validator_urta: vc.earned_urta,
            signer_urta: sc.earned_urta,
        };
        bal.total().ok_or("reward overflow")?;
        Ok(bal)
    }
}

impl StakeHeader {
    pub(crate) fn reweight(&mut self, old: [u64; 2], new: [u64; 2]) -> Result<(), String> {
        self.validator.change(old[0], new[0])?;
        self.signer.change(old[1], new[1])
    }

    pub(crate) fn reweight_units(&mut self, old_units: u8, new_units: u8) -> Result<(), String> {
        self.active_l2_workload_units = add(
            sub(self.active_l2_workload_units, u64::from(old_units))?,
            u64::from(new_units),
        )?;
        Ok(())
    }

    pub(crate) fn collapse_account_if_empty(
        &mut self,
        a: &mut AccountState,
        validator_carry: &mut u64,
        signer_carry: &mut u64,
    ) -> Result<(), String> {
        if a.stake.as_ref().is_some_and(|s| s.is_collapsible()) {
            let s = a.stake.take().unwrap();
            self.validator
                .recycle_fraction(s.validator.fraction, validator_carry)?;
            self.signer
                .recycle_fraction(s.signer.fraction, signer_carry)?;
        }
        Ok(())
    }

    pub(crate) fn claim(&mut self, a: &mut AccountState) -> Result<StakingRewardBalance, String> {
        let Some(sheet) = a.stake.as_mut() else {
            return Ok(StakingRewardBalance::default());
        };
        let w = sheet.weights()?;
        sheet.settle(self, w)?;
        let bal = StakingRewardBalance {
            validator_urta: std::mem::take(&mut sheet.validator.earned_urta),
            signer_urta: std::mem::take(&mut sheet.signer.earned_urta),
        };
        bal.total().ok_or("reward overflow")?;
        self.validator.outstanding_urta =
            sub(self.validator.outstanding_urta, bal.validator_urta)?;
        self.signer.outstanding_urta = sub(self.signer.outstanding_urta, bal.signer_urta)?;
        Ok(bal)
    }

    /// Counters describe the parent until all elapsed emissions are indexed.
    /// A changed position is then paid at its parent weight up to this fence,
    /// and any position that has completely exited collapses back to `stake = None`.
    pub(crate) fn finish_block(
        &mut self,
        chain: &Chain,
        accounts: &mut OverlayMap<'_, AccountId, AccountState>,
        dirty: &BTreeSet<AccountId>,
        validator_carry: &mut u64,
        signer_carry: &mut u64,
    ) -> Result<(), String> {
        for id in dirty {
            if id.is_system_reserved() {
                continue;
            }
            let Some(a) = accounts.get(id) else { continue };
            let new = match &a.stake {
                Some(s) => s.weights()?,
                None => [0, 0],
            };
            let old = match chain.accounts.get(id).and_then(|p| p.stake.as_ref()) {
                None => [0, 0],
                Some(sheet) => {
                    let mut weights = sheet.weights()?;
                    if let Some(change) = sheet.pending_system {
                        weights[0] = change.parent_l1;
                    }
                    weights
                }
            };
            let new_units = a.l2_workload_units();
            let old_units = chain
                .accounts
                .get(id)
                .map_or(0, AccountState::l2_workload_units);
            if old_units != new_units {
                self.reweight_units(old_units, new_units)?;
            }
            if old != new {
                let acct = accounts.get_mut(id).unwrap();
                acct.ensure_stake(self).settle(self, old)?;
                self.reweight(old, new)?;
            }
            if accounts
                .get(id)
                .and_then(|acct| acct.stake.as_ref())
                .is_some_and(|s| s.is_collapsible())
            {
                let acct = accounts.get_mut(id).unwrap();
                self.collapse_account_if_empty(acct, validator_carry, signer_carry)?;
            }
        }
        if self.validator.weight > self.global.principal {
            return Err("validator total stake weight exceeds global principal".into());
        }
        Ok(())
    }
}

impl Chain {
    pub fn staking_reward_balance(&self, id: &AccountId) -> Result<StakingRewardBalance, String> {
        let acct = self
            .accounts
            .get(id)
            .or_else(|| {
                self.paged_cache
                    .as_ref()?
                    .account_cache
                    .peek(id)
                    .and_then(Option::as_ref)
            })
            .ok_or("unknown reward owner")?;
        match &acct.stake {
            Some(s) => s.pending(&self.staking_rewards.header),
            None => Ok(StakingRewardBalance::default()),
        }
    }
}
