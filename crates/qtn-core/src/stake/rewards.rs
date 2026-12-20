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
    pub earned_uqtn: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Cbor)]
pub struct F1Pool {
    #[cbor(key = 1)]
    pub index_x64: [u64; 2],
    #[cbor(key = 2)]
    pub division_remainder: u64,
    #[cbor(key = 3)]
    pub outstanding_uqtn: u64,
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
    pub(super) fn change(&mut self, before: u64, after: u64) -> Result<(), String> {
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
        // division_remainder is denominated in 2^-64 uQTN and may be
        // larger than the new denominator after a weight change.
        let numerator = ((amount as u128) << 64) | self.division_remainder as u128;
        let w = self.weight as u128;
        let index = join(self.index_x64)
            .checked_add(numerator / w)
            .ok_or("F1 index overflow")?;
        self.outstanding_uqtn = add(self.outstanding_uqtn, amount)?;
        self.index_x64 = split(index);
        self.division_remainder = (numerator % w) as u64;
        *carry -= release;
        Ok(())
    }
}

impl RewardCursor {
    pub(super) fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    pub(super) fn settle(&mut self, pool: &F1Pool, weight: u64) -> Result<(), String> {
        let delta = join(pool.index_x64)
            .checked_sub(join(self.paid_x64))
            .ok_or("F1 cursor ahead")?;
        let [whole, part] = split(delta);
        let scaled = (part as u128) * (weight as u128) + self.fraction as u128;
        let credit = add(
            whole.checked_mul(weight).ok_or("F1 credit overflow")?,
            (scaled >> 64) as u64,
        )?;
        self.earned_uqtn = add(self.earned_uqtn, credit)?;
        self.fraction = scaled as u64;
        self.paid_x64 = pool.index_x64;
        Ok(())
    }
}
impl QtnStakeSheet {
    pub(super) fn settle(&mut self, h: &G0Header, w: [u64; 2]) -> Result<(), String> {
        self.validator.settle(&h.validator, w[0])?;
        self.signer.settle(&h.signer, w[1])
    }
    pub(crate) fn pending(
        &self,
        h: &G0Header,
        role: bool,
        mut old: StakingRewardBalance,
    ) -> Result<StakingRewardBalance, String> {
        let [v, s] = self.weights(role)?;
        let mut vc = self.validator;
        let mut sc = self.signer;
        vc.settle(&h.validator, v)?;
        sc.settle(&h.signer, s)?;
        old.validator_uqtn = add(old.validator_uqtn, vc.earned_uqtn)?;
        old.signer_uqtn = add(old.signer_uqtn, sc.earned_uqtn)?;
        old.total().ok_or("reward overflow")?;
        Ok(old)
    }
}
impl G0Header {
    pub(super) fn reweight(&mut self, old: [u64; 2], new: [u64; 2]) -> Result<(), String> {
        self.validator.change(old[0], new[0])?;
        self.signer.change(old[1], new[1])
    }
    pub(crate) fn claim(
        &mut self,
        a: &mut AccountState,
        old: StakingRewardBalance,
    ) -> Result<StakingRewardBalance, String> {
        let sheet = a.stake_sheet.as_mut().ok_or("missing stake sheet")?;
        let bal = sheet.pending(self, a.is_l2_signer, old)?;
        sheet.settle(self, sheet.weights(a.is_l2_signer)?)?;
        self.validator.outstanding_uqtn = sub(
            self.validator.outstanding_uqtn,
            std::mem::take(&mut sheet.validator.earned_uqtn),
        )?;
        self.signer.outstanding_uqtn = sub(
            self.signer.outstanding_uqtn,
            std::mem::take(&mut sheet.signer.earned_uqtn),
        )?;
        Ok(bal)
    }
    /// Counters describe the parent until all elapsed emissions are indexed.
    /// A changed position is then paid at its parent weight up to this fence.
    pub(crate) fn finish_block(
        &mut self,
        chain: &QuantumTrustChain,
        accounts: &mut OverlayMap<'_, AccountId, AccountState>,
        dirty: &BTreeSet<AccountId>,
    ) -> Result<(), String> {
        for id in dirty {
            if id.is_system_reserved() {
                continue;
            }
            let Some(a) = accounts.get(id) else { continue };
            let s = a.stake_sheet.as_ref().ok_or("missing G0 account")?;
            let new = s.weights(a.is_l2_signer)?;
            let old = match chain.accounts.get(id) {
                None => [0, 0],
                Some(parent) => match &parent.stake_sheet {
                    Some(sheet) => {
                        let mut weights = sheet.weights(parent.is_l2_signer)?;
                        if let Some(change) = sheet.pending_system {
                            weights[0] = change.parent_l1;
                        }
                        weights
                    }
                    None => chain
                        .g0_cutover
                        .as_ref()
                        .ok_or("missing G0 cutover")?
                        .opening_weights(parent)?,
                },
            };
            if old != new {
                accounts
                    .get_mut(id)
                    .unwrap()
                    .stake_sheet
                    .as_mut()
                    .unwrap()
                    .settle(self, old)?;
                self.reweight(old, new)?;
            }
        }
        if self.validator.weight != self.global.principal {
            return Err("G0 validator total mismatch".into());
        }
        Ok(())
    }
}
impl QuantumTrustChain {
    pub fn staking_reward_balance(&self, id: &AccountId) -> Result<StakingRewardBalance, String> {
        let old = self
            .staking_rewards
            .pending
            .get(id)
            .copied()
            .unwrap_or_default();
        let acct = self.accounts.get(id).ok_or("unknown reward owner")?;
        match (&self.staking_rewards.g0, &acct.stake_sheet) {
            (Some(h), Some(s)) => s.pending(h, acct.is_l2_signer, old),
            (Some(_), None) if !id.is_system_reserved() => Err("missing stake sheet".into()),
            _ => Ok(old),
        }
    }
}
