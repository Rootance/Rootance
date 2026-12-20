//! G0 source accounting. Only an explicitly reconciled cutover can enable
//! this ledger. Proposal authorization, voting and execution belong to G1+.
use crate::{
    account_id::AccountId,
    chain_kernel::{
        AccountState, ChainLedgerSnapshot, QuantumTrustChain, SystemPrimitivePayload,
        L2_SIGNER_UNBOND_COOLDOWN_BLOCKS, L2_SIGNER_UNBOND_COOLDOWN_MS, UNBOND_COOLDOWN_BLOCKS,
        UNBOND_COOLDOWN_MS,
    },
    mtc_plants::{Hash256, OverlayMap},
    rewards::StakingRewardBalance,
};
use cbor2::Cbor;
use serde_bytes::ByteArray;
use std::collections::{BTreeMap, BTreeSet};

mod checkpoints;
mod migration;
mod rewards;
#[cfg(test)]
mod tests;
mod transition;
pub use checkpoints::*;
pub use migration::*;
pub use rewards::*;

pub const DAY_MS: u64 = 86_400_000;
pub const MAX_UNBOND_TRANCHES: usize = 8;
pub const MAX_STAKE_ROW: usize = 4096;

fn add(a: u64, b: u64) -> Result<u64, String> {
    a.checked_add(b).ok_or_else(|| "stake overflow".into())
}
fn sub(a: u64, b: u64) -> Result<u64, String> {
    a.checked_sub(b).ok_or_else(|| "insufficient stake".into())
}
fn encode<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, String> {
    cbor2::to_canonical_vec(v).map_err(|e| e.to_string())
}
pub fn gov_day(ms: u64) -> Result<u32, String> {
    (ms / DAY_MS)
        .try_into()
        .map_err(|_| "governance day overflow".into())
}

#[derive(Clone, Copy, Debug)]
pub struct StakeTime {
    pub height: u64,
    pub timestamp_ms: u64,
    pub clocked: bool,
}
impl StakeTime {
    pub fn day(self) -> Result<u32, String> {
        gov_day(self.timestamp_ms)
    }
    fn deadline(self, l2: bool) -> Result<(u64, u64), String> {
        let (blocks, ms) = if l2 {
            (
                L2_SIGNER_UNBOND_COOLDOWN_BLOCKS,
                L2_SIGNER_UNBOND_COOLDOWN_MS,
            )
        } else {
            (UNBOND_COOLDOWN_BLOCKS, UNBOND_COOLDOWN_MS)
        };
        Ok((add(self.height, blocks)?, add(self.timestamp_ms, ms)?))
    }
    fn ready(self, h: u64, ms: u64) -> bool {
        if self.clocked {
            self.timestamp_ms >= ms
        } else {
            self.height >= h
        }
    }
}

/// Only the last sixteen calendar days are retained. Anything older has
/// already matured. An empty ring is an explicit assertion at migration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct WarmupRing16 {
    #[cbor(key = 1)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slots: Vec<(u32, u64)>,
}
impl WarmupRing16 {
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }
    pub fn validate(&self, total: u64, today: u32) -> Result<(), String> {
        if self.slots.len() > 16
            || self.slots.windows(2).any(|w| w[0].0 >= w[1].0)
            || self.slots.iter().any(|&(d, v)| d > today || v == 0)
            || self.slots.iter().try_fold(0, |sum, x| add(sum, x.1))? > total
        {
            return Err("invalid stake history".into());
        }
        Ok(())
    }
    pub fn mature(&self, total: u64, day: u32) -> Result<u64, String> {
        self.validate(total, day)?;
        self.slots
            .iter()
            .filter(|(d, _)| day - *d < 8)
            .try_fold(total, |w, x| sub(w, x.1))
    }
    fn roll(&mut self, day: u32) {
        self.slots
            .retain(|(d, _)| *d > day.saturating_sub(16) || day < 16)
    }
    fn deposit(&mut self, day: u32, amount: u64) -> Result<(), String> {
        if amount == 0 {
            return Err("zero stake".into());
        }
        match self.slots.binary_search_by_key(&day, |x| x.0) {
            Ok(i) => self.slots[i].1 = add(self.slots[i].1, amount)?,
            Err(i) if self.slots.len() < 16 => self.slots.insert(i, (day, amount)),
            _ => return Err("warmup ring full".into()),
        }
        Ok(())
    }
    /// Withdraw newest first on the actual source only. Aggregates apply
    /// the returned dates exactly, never their own ordering.
    fn withdraw(&mut self, amount: u64, day: u32) -> Result<Self, String> {
        self.roll(day);
        let mut left = amount;
        let mut removed = Self::default();
        while left != 0 {
            let Some((date, v)) = self.slots.last_mut() else {
                break;
            };
            let n = left.min(*v);
            removed.slots.push((*date, n));
            *v -= n;
            left -= n;
            if *v == 0 {
                self.slots.pop();
            }
        }
        removed.slots.reverse();
        Ok(removed)
    }
    fn apply(&mut self, other: &Self, day: u32, plus: bool) -> Result<(), String> {
        self.roll(day);
        for &(d, v) in &other.slots {
            if d > day {
                return Err("future warmup day".into());
            }
            if day - d >= 16 {
                continue;
            }
            if plus {
                self.deposit(d, v)?;
            } else {
                let i = self
                    .slots
                    .binary_search_by_key(&d, |x| x.0)
                    .map_err(|_| "missing warmup date")?;
                self.slots[i].1 = sub(self.slots[i].1, v)?;
                if self.slots[i].1 == 0 {
                    self.slots.remove(i);
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Cbor)]
pub enum UnbondSource {
    L1ValidatorSelf,
    L2SignerSelf,
    Delegated {
        #[cbor(key = 1)]
        validator: AccountId,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Cbor)]
pub struct Liability {
    #[cbor(key = 1)]
    pub validator: AccountId,
    #[cbor(key = 2)]
    pub moved_height: u64,
    #[cbor(key = 3)]
    pub until_height: u64,
    #[cbor(key = 4)]
    pub until_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct UnbondTranche {
    #[cbor(key = 1)]
    pub source: UnbondSource,
    #[cbor(key = 2)]
    pub amount_uqtn: u64,
    #[cbor(key = 3)]
    pub unlock_unix_ms: u64,
    #[cbor(key = 4)]
    pub unlock_height: u64,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<Liability>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct QtnStakeSheet {
    #[cbor(key = 1)]
    #[serde(default, skip_serializing_if = "crate::qvsp::zero")]
    pub l1_self_bond_uqtn: u64,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "WarmupRing16::is_empty")]
    pub l1_self_warmup: WarmupRing16,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "crate::qvsp::zero")]
    pub l2_signer_bond_uqtn: u64,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "crate::qvsp::zero")]
    pub outbound_delegated_uqtn: u64,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "crate::qvsp::zero")]
    pub inbound_delegated_uqtn: u64,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "WarmupRing16::is_empty")]
    pub inbound_warmup: WarmupRing16,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unbonding: Vec<UnbondTranche>,
    // 8 and 9 are reserved for voting locks and commissions.
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "RewardCursor::is_empty")]
    pub validator: RewardCursor,
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "RewardCursor::is_empty")]
    pub signer: RewardCursor,
    /// Present only between journaling a system change and sealing its block.
    /// Preserve the F1 opening weight and unspent new principal separately.
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_system: Option<PendingSystemStake>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct PendingSystemStake {
    #[cbor(key = 1)]
    pub parent_l1: u64,
    #[cbor(key = 2)]
    pub new_bond: u64,
}
impl QtnStakeSheet {
    fn weights(&self, signer: bool) -> Result<[u64; 2], String> {
        Ok([
            add(self.l1_self_bond_uqtn, self.outbound_delegated_uqtn)?,
            if signer { self.l2_signer_bond_uqtn } else { 0 },
        ])
    }
    fn frozen(&self, source: UnbondSource) -> Option<&UnbondTranche> {
        self.unbonding.iter().find(|t| t.source == source)
    }
    fn queue(
        &mut self,
        source: UnbondSource,
        amount: u64,
        now: StakeTime,
        previous: Option<Liability>,
    ) -> Result<(), String> {
        let (height, ms) = now.deadline(source == UnbondSource::L2SignerSelf)?;
        // Expired predecessor links may collapse onto the same source.
        // Keep the later of both deadlines even while compacting full slots.
        let mut i = 0;
        while i < self.unbonding.len() {
            if self.unbonding[i]
                .previous
                .is_some_and(|p| now.ready(p.until_height, p.until_unix_ms))
            {
                self.unbonding[i].previous = None;
            }
            let t = &self.unbonding[i];
            if let Some(j) = self.unbonding[..i]
                .iter()
                .position(|u| u.source == t.source && u.previous == t.previous)
            {
                let dropped = self.unbonding.remove(i);
                let keep = &mut self.unbonding[j];
                keep.amount_uqtn = add(keep.amount_uqtn, dropped.amount_uqtn)?;
                keep.unlock_height = keep.unlock_height.max(dropped.unlock_height);
                keep.unlock_unix_ms = keep.unlock_unix_ms.max(dropped.unlock_unix_ms);
            } else {
                i += 1;
            }
        }
        if let Some(t) = self
            .unbonding
            .iter_mut()
            .find(|t| t.source == source && t.previous == previous)
        {
            t.amount_uqtn = add(t.amount_uqtn, amount)?;
            t.unlock_height = t.unlock_height.max(height);
            t.unlock_unix_ms = t.unlock_unix_ms.max(ms);
        } else {
            if self.unbonding.len() >= MAX_UNBOND_TRANCHES {
                return Err("UNBOND_SLOTS_FULL".into());
            }
            self.unbonding.push(UnbondTranche {
                source,
                amount_uqtn: amount,
                unlock_height: height,
                unlock_unix_ms: ms,
                previous,
            });
        }
        Ok(())
    }
    pub(crate) fn claim(&mut self, now: StakeTime, reserve: u64) -> Result<u64, String> {
        let mut sum = 0;
        for t in &mut self.unbonding {
            if now.ready(t.unlock_height, t.unlock_unix_ms) {
                let keep = if t.source == UnbondSource::L2SignerSelf {
                    reserve
                } else {
                    0
                };
                sum = add(sum, sub(t.amount_uqtn, keep)?)?;
                t.amount_uqtn = keep;
            }
        }
        if sum == 0 {
            return Err("UNBOND_COOLDOWN_ACTIVE: no released tranche".into());
        }
        self.unbonding.retain(|t| t.amount_uqtn != 0);
        Ok(sum)
    }
    fn projection(&self) -> Result<[u64; 5], String> {
        let mut pending = 0;
        let mut height = 0;
        let mut ms = 0;
        for t in &self.unbonding {
            pending = add(pending, t.amount_uqtn)?;
            height = height.max(t.unlock_height);
            ms = ms.max(t.unlock_unix_ms);
        }
        Ok([
            add(self.l1_self_bond_uqtn, self.l2_signer_bond_uqtn)?,
            self.outbound_delegated_uqtn,
            pending,
            height,
            ms,
        ])
    }
}
impl AccountState {
    pub(crate) fn settle_stake_before_role_change(&mut self, h: &G0Header) -> Result<(), String> {
        let sheet = self.stake_sheet.as_mut().ok_or("missing G0 stake sheet")?;
        sheet.settle(h, sheet.weights(self.is_l2_signer)?)
    }
    pub fn validator_bond(&self) -> u64 {
        self.stake_sheet
            .as_ref()
            .map_or(self.locked_bond_uqtn, |s| s.l1_self_bond_uqtn)
    }
    pub fn signer_bond(&self) -> u64 {
        self.stake_sheet
            .as_ref()
            .map_or(self.locked_bond_uqtn, |s| s.l2_signer_bond_uqtn)
    }
    pub fn signer_cooldown(&self) -> (u64, u64, u64) {
        match &self.stake_sheet {
            None => (
                self.unbonding_uqtn,
                self.unbond_unlock_height,
                self.unbond_unlock_unix_ms,
            ),
            Some(s) => s.frozen(UnbondSource::L2SignerSelf).map_or((0, 0, 0), |t| {
                (t.amount_uqtn, t.unlock_height, t.unlock_unix_ms)
            }),
        }
    }
    pub(crate) fn slashable(&self, l2: bool) -> Result<(u64, u64), String> {
        let Some(s) = &self.stake_sheet else {
            return Ok((
                self.locked_bond_uqtn,
                add(self.locked_bond_uqtn, self.unbonding_uqtn)?,
            ));
        };
        let (principal, source) = if l2 {
            (s.l2_signer_bond_uqtn, UnbondSource::L2SignerSelf)
        } else {
            (s.l1_self_bond_uqtn, UnbondSource::L1ValidatorSelf)
        };
        Ok((
            principal,
            add(principal, s.frozen(source).map_or(0, |t| t.amount_uqtn))?,
        ))
    }
    pub(crate) fn project_stake(&mut self) -> Result<(), String> {
        let s = self.stake_sheet.as_ref().ok_or("missing stake sheet")?;
        [
            self.locked_bond_uqtn,
            self.delegated_uqtn,
            self.unbonding_uqtn,
            self.unbond_unlock_height,
            self.unbond_unlock_unix_ms,
        ] = s.projection()?;
        Ok(())
    }
    pub(crate) fn check_projection(&self) -> Result<(), String> {
        if let Some(s) = &self.stake_sheet {
            if self.account_id.is_system_reserved()
                || s.projection()?
                    != [
                        self.locked_bond_uqtn,
                        self.delegated_uqtn,
                        self.unbonding_uqtn,
                        self.unbond_unlock_height,
                        self.unbond_unlock_unix_ms,
                    ]
            {
                return Err("G0 stake projection mismatch".into());
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct StakeLot {
    #[cbor(key = 1)]
    pub amount_uqtn: u64,
    #[cbor(key = 2)]
    pub warmup: WarmupRing16,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<Liability>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct DelegatedStake {
    #[cbor(key = 1)]
    pub lots: Vec<StakeLot>,
}
impl DelegatedStake {
    pub fn weight(&self, day: u32) -> Result<StakeWeight, String> {
        let mut w = StakeWeight::default();
        for l in &self.lots {
            l.warmup.validate(l.amount_uqtn, day)?;
            w.adjust(l.amount_uqtn, &l.warmup, day, true)?;
        }
        Ok(w)
    }
    fn normalize(&mut self, now: StakeTime) -> Result<(), String> {
        let mut direct = StakeLot {
            amount_uqtn: 0,
            warmup: Default::default(),
            previous: None,
        };
        let day = now.day()?;
        for lot in &mut self.lots {
            if lot
                .previous
                .is_none_or(|p| now.ready(p.until_height, p.until_unix_ms))
            {
                direct.amount_uqtn = add(direct.amount_uqtn, lot.amount_uqtn)?;
                direct.warmup.apply(&lot.warmup, day, true)?;
                lot.amount_uqtn = 0;
            }
        }
        self.lots.retain(|l| l.amount_uqtn != 0);
        if direct.amount_uqtn != 0 {
            self.lots.insert(0, direct);
        }
        if self.lots.len() > MAX_UNBOND_TRANCHES {
            return Err("redelegation liability capacity".into());
        }
        Ok(())
    }
    fn take(&mut self, amount: u64, now: StakeTime, moving: bool) -> Result<Vec<StakeLot>, String> {
        self.normalize(now)?;
        let mut out = vec![];
        let mut left = amount;
        for lot in &mut self.lots {
            if left == 0 {
                break;
            }
            if moving && lot.previous.is_some() {
                continue;
            }
            let n = lot.amount_uqtn.min(left);
            lot.amount_uqtn -= n;
            left -= n;
            out.push(StakeLot {
                amount_uqtn: n,
                warmup: lot.warmup.withdraw(n, now.day()?)?,
                previous: lot.previous,
            });
        }
        if left != 0 || amount == 0 {
            return Err("insufficient stake or redelegation cooldown".into());
        }
        self.lots.retain(|l| l.amount_uqtn != 0);
        Ok(out)
    }
}
