//! Native per-source stake accounting, cliff + linear vesting lockups, and
//! Q64.64 F1 reward cursors active from genesis block 0.
use crate::{
    account_id::AccountId,
    chain_kernel::{
        AccountState, Chain, ChainLedgerSnapshot, SystemPrimitivePayload,
        L2_SIGNER_UNBOND_COOLDOWN_BLOCKS, L2_SIGNER_UNBOND_COOLDOWN_MS, UNBOND_COOLDOWN_BLOCKS,
        UNBOND_COOLDOWN_MS,
    },
    committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot},
    mtc_plants::{Hash256, MapRead, OverlayMap},
    rewards::StakingRewardBalance,
};
use cbor2::Cbor;
use std::collections::{BTreeMap, BTreeSet};

mod checkpoints;
mod rewards;
#[cfg(test)]
mod tests;
mod transition;
pub use checkpoints::*;
pub use rewards::*;

pub const DAY_MS: u64 = 86_400_000;
pub const MAX_UNBOND_TRANCHES: usize = 8;
pub const MAX_STAKE_ROW: usize = 4096;
/// Hard ceiling on validator delegation commission (`20.00%` = `2,000 bps`).
pub const MAX_VALIDATOR_COMMISSION_BPS: u16 = 2_000;
/// Maximum upward validator commission adjustment per UTC governance day (`+1.00%` = `100 bps`)
/// whenever `inbound_delegated_urta > 0` (downward adjustments are unrestricted).
pub const MAX_DAILY_COMMISSION_HIKE_BPS: u16 = 100;
/// Multi-committee `SIGNER_POOL` workload units reflecting actual 24/7 MPC & cryptographic load:
/// offline/air-gapped `Root` (`1x`), online `Ica` X.509 (`2x`), online `Tkd` extraction/beacon (`3x`).
pub const L2_WORKLOAD_UNITS_ROOT: u8 = 1;
pub const L2_WORKLOAD_UNITS_ICA: u8 = 2;
pub const L2_WORKLOAD_UNITS_TKD: u8 = 3;
/// Consecutive missed mandatory on-chain L2 duties (reshare accumulation / dispute / TKD challenge
/// timeouts) at which `SIGNER_POOL` reward accrual suspends (`0%` principal slash on silence,
/// zero free-riding for chronically unresponsive seats; cleared on `RegisterL2Signer` heartbeat).
pub const L2_MAX_CONSECUTIVE_MISSED_DUTIES: u16 = 2;

fn is_false(b: &bool) -> bool {
    !*b
}
fn zero_u8(v: &u8) -> bool {
    *v == 0
}
fn zero_u16(v: &u16) -> bool {
    *v == 0
}
fn zero_u32(v: &u32) -> bool {
    *v == 0
}

pub(crate) fn add(a: u64, b: u64) -> Result<u64, String> {
    a.checked_add(b).ok_or_else(|| "stake overflow".into())
}
pub(crate) fn sub(a: u64, b: u64) -> Result<u64, String> {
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
    pub(crate) fn deadline(self, l2: bool) -> Result<(u64, u64), String> {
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
    pub(crate) fn ready(self, h: u64, ms: u64) -> bool {
        if self.clocked {
            self.timestamp_ms >= ms
        } else {
            self.height >= h
        }
    }
    /// Inclusive `(height, unix_ms)` deadline `slots` 2-second slots from now (`unix_ms == 0` on
    /// clockless snapshots).
    pub(crate) fn duty_deadline(self, slots: u64) -> Result<(u64, u64), String> {
        let ms = if self.clocked {
            add(
                self.timestamp_ms,
                slots.saturating_mul(crate::clock::SLOT_MS),
            )?
        } else {
            0
        };
        Ok((add(self.height, slots)?, ms))
    }
    /// `true` once strictly past a [`Self::duty_deadline`]. Clocked chains follow the wall clock, so
    /// a burst of 250 ms blocks cannot shorten the time a signer has to answer.
    pub(crate) fn overdue(self, h: u64, ms: u64) -> bool {
        if self.clocked && ms > 0 {
            self.timestamp_ms > ms
        } else {
            self.height > h
        }
    }
}

/// Only the last sixteen calendar days are retained. Anything older has
/// already matured.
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
    pub(crate) fn roll(&mut self, day: u32) {
        self.slots
            .retain(|(d, _)| *d > day.saturating_sub(16) || day < 16)
    }
    pub(crate) fn deposit(&mut self, day: u32, amount: u64) -> Result<(), String> {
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
    pub(crate) fn withdraw(&mut self, amount: u64, day: u32) -> Result<Self, String> {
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
    pub(crate) fn apply(&mut self, other: &Self, day: u32, plus: bool) -> Result<(), String> {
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
    pub amount_urta: u64,
    #[cbor(key = 3)]
    pub unlock_unix_ms: u64,
    #[cbor(key = 4)]
    pub unlock_height: u64,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<Liability>,
}

impl UnbondTranche {
    /// Each L2 tranche has its own one-day grace period after normal maturity.
    pub(crate) fn can_back_handover(&self, now: StakeTime) -> bool {
        self.source == UnbondSource::L2SignerSelf
            && !now.ready(
                self.unlock_height
                    .saturating_add(crate::chain_kernel::EPOCH_BLOCKS),
                self.unlock_unix_ms.saturating_add(DAY_MS),
            )
    }
}

/// Deterministic cliff + linear vesting lockup floor (`own_total >= unvested_floor(now_ms)`).
/// Staking, delegation, redelegation, and unbonding remain freely permitted while vested principal
/// is locked; newly earned `ClaimStakingRewards` sit above `unvested_floor` and are spendable immediately.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct VestingSchedule {
    #[cbor(key = 1)]
    pub initial_locked_urta: u64,
    #[cbor(key = 2)]
    pub start_unix_ms: u64,
    #[cbor(key = 3)]
    pub cliff_unix_ms: u64,
    #[cbor(key = 4)]
    pub end_unix_ms: u64,
}

impl VestingSchedule {
    pub fn validate(&self) -> Result<(), String> {
        if self.initial_locked_urta == 0 {
            return Err("vesting initial_locked must be > 0".into());
        }
        if self.start_unix_ms > self.cliff_unix_ms || self.cliff_unix_ms > self.end_unix_ms {
            return Err("vesting timestamps must satisfy start <= cliff <= end".into());
        }
        Ok(())
    }

    pub fn unvested_floor(&self, now_ms: u64) -> u64 {
        if now_ms >= self.end_unix_ms {
            return 0;
        }
        if now_ms < self.cliff_unix_ms {
            return self.initial_locked_urta;
        }
        let span = self.end_unix_ms - self.start_unix_ms;
        let elapsed = now_ms - self.start_unix_ms;
        let vested =
            ((self.initial_locked_urta as u128) * (elapsed as u128) / (span as u128)) as u64;
        self.initial_locked_urta.saturating_sub(vested)
    }
}

/// Per-account on-demand stake, delegation, unbonding & lazy Q64.64 reward state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct AccountStakeState {
    #[cbor(key = 1)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub l1_self_bond_urta: u64,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "WarmupRing16::is_empty")]
    pub l1_self_warmup: WarmupRing16,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub l2_signer_bond_urta: u64,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub outbound_delegated_urta: u64,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub inbound_delegated_urta: u64,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "WarmupRing16::is_empty")]
    pub inbound_warmup: WarmupRing16,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unbonding: Vec<UnbondTranche>,
    // Key 8 is reserved for future voting locks.
    /// Validator delegation commission rate (`0..=MAX_VALIDATOR_COMMISSION_BPS`, snapshotted onto
    /// new `StakeLot`s at delegation time so existing delegators can never be retroactively hiked).
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "zero_u16")]
    pub commission_bps: u16,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "RewardCursor::is_empty")]
    pub validator: RewardCursor,
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "RewardCursor::is_empty")]
    pub signer: RewardCursor,
    /// Present only between journaling a system change and sealing its block.
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_system: Option<PendingSystemStake>,
    /// `true` iff this account is currently an active, unjailed, non-suspended member of at least
    /// one serving L2 threshold committee (`Root`, `Ica`, or `Tkd`) and earns `SIGNER_POOL` rewards.
    #[cbor(key = 13)]
    #[serde(default, skip_serializing_if = "is_false")]
    pub l2_reward_active: bool,
    /// UTC governance day (`gov_day`) of the most recent upward commission hike while holding
    /// `inbound_delegated_urta > 0`.
    #[cbor(key = 14)]
    #[serde(default, skip_serializing_if = "zero_u32")]
    pub last_commission_hike_day: u32,
    /// Exact `O(1)` sum of snapshotted `StakeLot::commission_weight()` across all inbound delegations.
    #[cbor(key = 15)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub inbound_commission_weight_urta: u64,
    /// Exact `O(1)` sum of snapshotted `StakeLot::commission_weight()` ceded across outbound delegations.
    #[cbor(key = 16)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub outbound_commission_deduction_urta: u64,
    /// Active multi-committee workload multiplier (`Root = 1`, `Ica = 2`, `Tkd = 3`, sum `0..=6`).
    #[cbor(key = 17)]
    #[serde(default, skip_serializing_if = "zero_u8")]
    pub l2_workload_units: u8,
    /// Optional governed per-seat L2 reward bond cap (`0` = default `5 × MIN_L2_SIGNER_BOND_URTA`).
    #[cbor(key = 18)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub l2_reward_bond_cap_urta: u64,
    /// Physical BFT wall-clock deadline (`unix_ms`) until which an exited L2 signer's `auth_pk` / `kem_ek`
    /// remain locked against rotation (`28 days`, immune to `250 ms` fast-block height compression).
    #[cbor(key = 19)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub l2_key_lock_until_unix_ms: u64,
    /// Consecutive missed threshold / beacon committee duties (suspends `l2_reward_active` at `>= 8`
    /// with `0%` principal slash; resets to `0` upon duty participation or `RegisterL2Signer` heartbeat).
    #[cbor(key = 20)]
    #[serde(default, skip_serializing_if = "zero_u16")]
    pub l2_missed_duties: u16,
}

/// Alias retained for internal & wire readability where `StakeSheet` is referenced.
pub type StakeSheet = AccountStakeState;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct PendingSystemStake {
    #[cbor(key = 1)]
    pub parent_l1: u64,
    #[cbor(key = 2)]
    pub new_bond: u64,
}

fn same_unbond_bucket(
    a_height: u64,
    a_ms: u64,
    b_height: u64,
    b_ms: u64,
    clocked: bool,
) -> Result<bool, String> {
    if clocked {
        Ok(gov_day(a_ms)? == gov_day(b_ms)?)
    } else {
        const DAY_BLOCKS: u64 = if UNBOND_COOLDOWN_BLOCKS >= 14 {
            UNBOND_COOLDOWN_BLOCKS / 14
        } else {
            1
        };
        Ok(a_height / DAY_BLOCKS == b_height / DAY_BLOCKS)
    }
}

impl AccountStakeState {
    pub fn effective_l2_bond_cap_urta(&self) -> u64 {
        if self.l2_reward_bond_cap_urta > 0 {
            self.l2_reward_bond_cap_urta
        } else {
            crate::chain_kernel::MIN_L2_SIGNER_BOND_URTA
                .saturating_mul(crate::chain_kernel::MAX_L2_REWARD_BOND_MULTIPLIER)
        }
    }

    pub fn effective_l2_units(&self) -> u8 {
        if !self.l2_reward_active {
            0
        } else {
            self.l2_workload_units.max(1)
        }
    }

    pub fn weights(&self) -> Result<[u64; 2], String> {
        let net_outbound = sub(
            self.outbound_delegated_urta,
            self.outbound_commission_deduction_urta,
        )?;
        let val_w = add(
            add(self.l1_self_bond_urta, net_outbound)?,
            self.inbound_commission_weight_urta,
        )?;
        let sig_w = if self.l2_reward_active {
            let capped_bond = self.l2_signer_bond_urta.min(self.effective_l2_bond_cap_urta());
            capped_bond
                .checked_mul(u64::from(self.effective_l2_units()))
                .ok_or_else(|| "L2 signer reward weight overflow".to_string())?
        } else {
            0
        };
        Ok([val_w, sig_w])
    }

    /// Returns `true` when all principals, inbound/outbound delegations, commissions, unbonding
    /// tranches, active L2 committee status, key locks, pending system adjustments, and whole-unit
    /// earned rewards are 0. Sub-micro fractional dust (`validator.fraction`, `signer.fraction`)
    /// is recycled into the global `F1Pool` before dropping the struct back to `None`.
    pub fn is_collapsible(&self) -> bool {
        self.l1_self_bond_urta == 0
            && self.l1_self_warmup.is_empty()
            && self.l2_signer_bond_urta == 0
            && self.outbound_delegated_urta == 0
            && self.inbound_delegated_urta == 0
            && self.inbound_warmup.is_empty()
            && self.unbonding.is_empty()
            && self.commission_bps == 0
            && self.last_commission_hike_day == 0
            && self.inbound_commission_weight_urta == 0
            && self.outbound_commission_deduction_urta == 0
            && !self.l2_reward_active
            && self.l2_workload_units == 0
            && self.l2_reward_bond_cap_urta == 0
            && self.l2_key_lock_until_unix_ms == 0
            && self.l2_missed_duties == 0
            && self.validator.earned_urta == 0
            && self.signer.earned_urta == 0
            && self.pending_system.is_none()
    }

    pub fn unbonding_total(&self) -> u64 {
        self.unbonding
            .iter()
            .fold(0u64, |acc, t| acc.saturating_add(t.amount_urta))
    }

    pub fn unbonding_total_checked(&self) -> Result<u64, String> {
        self.unbonding
            .iter()
            .try_fold(0u64, |acc, t| add(acc, t.amount_urta))
    }

    pub fn cooling_for(&self, source: UnbondSource) -> Result<u64, String> {
        self.unbonding
            .iter()
            .filter(|t| t.source == source)
            .try_fold(0u64, |acc, t| add(acc, t.amount_urta))
    }

    /// Deducts `cooling` across all tranches matching `source`, slashing the latest-unlocking
    /// tranches first so older tranches keep their original maturity schedule.
    pub(crate) fn slash_cooling(
        &mut self,
        source: UnbondSource,
        mut cooling: u64,
    ) -> Result<(), String> {
        if cooling == 0 {
            return Ok(());
        }
        let mut idxs: Vec<usize> = self
            .unbonding
            .iter()
            .enumerate()
            .filter_map(|(idx, t)| (t.source == source).then_some(idx))
            .collect();
        idxs.sort_by(|&a, &b| {
            let ta = &self.unbonding[a];
            let tb = &self.unbonding[b];
            tb.unlock_unix_ms
                .cmp(&ta.unlock_unix_ms)
                .then_with(|| tb.unlock_height.cmp(&ta.unlock_height))
        });
        for idx in idxs {
            if cooling == 0 {
                break;
            }
            let take = cooling.min(self.unbonding[idx].amount_urta);
            self.unbonding[idx].amount_urta -= take;
            cooling -= take;
        }
        if cooling != 0 {
            return Err("missing slashable tranche".into());
        }
        self.unbonding.retain(|t| t.amount_urta != 0);
        Ok(())
    }

    pub(crate) fn queue(
        &mut self,
        source: UnbondSource,
        amount: u64,
        now: StakeTime,
        previous: Option<Liability>,
    ) -> Result<(), String> {
        if amount == 0 {
            return Err("zero unbond".into());
        }
        let (height, ms) = now.deadline(source == UnbondSource::L2SignerSelf)?;
        // Expire stale redelegation predecessor links and collapse only same-day matching slots.
        let mut i = 0;
        while i < self.unbonding.len() {
            if self.unbonding[i]
                .previous
                .is_some_and(|p| now.ready(p.until_height, p.until_unix_ms))
            {
                self.unbonding[i].previous = None;
            }
            let t_src = self.unbonding[i].source;
            let t_prev = self.unbonding[i].previous;
            let t_h = self.unbonding[i].unlock_height;
            let t_ms = self.unbonding[i].unlock_unix_ms;
            let mut merge_into = None;
            for (j, u) in self.unbonding[..i].iter().enumerate() {
                if u.source == t_src
                    && u.previous == t_prev
                    && same_unbond_bucket(u.unlock_height, u.unlock_unix_ms, t_h, t_ms, now.clocked)?
                {
                    merge_into = Some(j);
                    break;
                }
            }
            if let Some(j) = merge_into {
                let dropped = self.unbonding.remove(i);
                let keep = &mut self.unbonding[j];
                keep.amount_urta = add(keep.amount_urta, dropped.amount_urta)?;
                keep.unlock_height = keep.unlock_height.max(dropped.unlock_height);
                keep.unlock_unix_ms = keep.unlock_unix_ms.max(dropped.unlock_unix_ms);
            } else {
                i += 1;
            }
        }
        let mut existing = None;
        for (idx, t) in self.unbonding.iter().enumerate() {
            if t.source == source
                && t.previous == previous
                && same_unbond_bucket(
                    t.unlock_height,
                    t.unlock_unix_ms,
                    height,
                    ms,
                    now.clocked,
                )?
            {
                existing = Some(idx);
                break;
            }
        }
        if let Some(idx) = existing {
            let t = &mut self.unbonding[idx];
            t.amount_urta = add(t.amount_urta, amount)?;
            t.unlock_height = t.unlock_height.max(height);
            t.unlock_unix_ms = t.unlock_unix_ms.max(ms);
        } else {
            if self.unbonding.len() >= MAX_UNBOND_TRANCHES {
                return Err("UNBOND_SLOTS_FULL".into());
            }
            self.unbonding.push(UnbondTranche {
                source,
                amount_urta: amount,
                unlock_height: height,
                unlock_unix_ms: ms,
                previous,
            });
        }
        Ok(())
    }

    /// Plans a claim without mutating tranches, returning `(claimable_urta, remaining_per_tranche)`.
    /// `total_l2_reserve` is the total L2 cooling stake that must remain locked across all
    /// `L2SignerSelf` tranches; unmatured L2 tranches satisfy that reserve first, followed by
    /// matured handover-eligible L2 tranches ordered latest-unlocking first so claiming earlier
    /// surplus can never shorten future handover backing.
    fn plan_claim(&self, now: StakeTime, total_l2_reserve: u64) -> Result<(u64, Vec<u64>), String> {
        let mut unmatured_l2 = 0u64;
        let mut any_matured = false;
        let mut next_amounts: Vec<u64> = self.unbonding.iter().map(|t| t.amount_urta).collect();
        let mut matured_handover_idxs = Vec::new();
        let mut sum = 0u64;
        for (idx, t) in self.unbonding.iter().enumerate() {
            if now.ready(t.unlock_height, t.unlock_unix_ms) {
                any_matured = true;
                if t.can_back_handover(now) {
                    matured_handover_idxs.push(idx);
                } else {
                    sum = add(sum, t.amount_urta)?;
                    next_amounts[idx] = 0;
                }
            } else if t.source == UnbondSource::L2SignerSelf {
                unmatured_l2 = add(unmatured_l2, t.amount_urta)?;
            }
        }
        if !any_matured {
            return Err("UNBOND_COOLDOWN_ACTIVE: no released tranche".into());
        }
        matured_handover_idxs.sort_by(|&a, &b| {
            let ta = &self.unbonding[a];
            let tb = &self.unbonding[b];
            if now.clocked {
                tb.unlock_unix_ms
                    .cmp(&ta.unlock_unix_ms)
                    .then_with(|| tb.unlock_height.cmp(&ta.unlock_height))
            } else {
                tb.unlock_height
                    .cmp(&ta.unlock_height)
                    .then_with(|| tb.unlock_unix_ms.cmp(&ta.unlock_unix_ms))
            }
        });
        let mut rem_reserve = total_l2_reserve.saturating_sub(unmatured_l2);
        for idx in matured_handover_idxs {
            let amt = self.unbonding[idx].amount_urta;
            let keep = rem_reserve.min(amt);
            rem_reserve -= keep;
            sum = add(sum, sub(amt, keep)?)?;
            next_amounts[idx] = keep;
        }
        if sum == 0 {
            return Err("TKD_HANDOVER_BOND_LOCKED".into());
        }
        Ok((sum, next_amounts))
    }

    /// Previews the claimable amount without mutating tranches.
    pub(crate) fn preview_claim(&self, now: StakeTime, total_l2_reserve: u64) -> Result<u64, String> {
        self.plan_claim(now, total_l2_reserve).map(|(sum, _)| sum)
    }

    pub(crate) fn claim(&mut self, now: StakeTime, total_l2_reserve: u64) -> Result<u64, String> {
        let (sum, next_amounts) = self.plan_claim(now, total_l2_reserve)?;
        for (t, keep) in self.unbonding.iter_mut().zip(next_amounts) {
            t.amount_urta = keep;
        }
        self.unbonding.retain(|t| t.amount_urta != 0);
        Ok(sum)
    }
}

/// Computes the multi-committee `SIGNER_POOL` workload multiplier (`0..=6`) for `account_id`:
/// - `0` if reserved, not active/unjailed in `l2_signers`, or suspended for `>= 8` missed duties;
/// - otherwise sums `Root = 1`, `Ica = 2`, `Tkd = 3` across active `CommitteeEpochState`s.
pub fn active_committee_workload_units<C, L>(
    account_id: AccountId,
    committees: &C,
    l2_signers: &L,
    missed_duties: u16,
) -> u8
where
    C: MapRead<ThresholdKeySlot, CommitteeEpochState>,
    L: MapRead<AccountId, L2SignerRegistration>,
{
    if account_id.is_system_reserved()
        || missed_duties >= L2_MAX_CONSECUTIVE_MISSED_DUTIES
        || !l2_signers.map_get(&account_id).is_some_and(|r| r.active)
    {
        return 0;
    }
    let mut units = 0u8;
    for (slot, w) in [
        (ThresholdKeySlot::Root, L2_WORKLOAD_UNITS_ROOT),
        (ThresholdKeySlot::Ica, L2_WORKLOAD_UNITS_ICA),
        (ThresholdKeySlot::Tkd, L2_WORKLOAD_UNITS_TKD),
    ] {
        if committees
            .map_get(&slot)
            .is_some_and(|st| st.members.values().any(|&m| m == account_id))
        {
            units = units.saturating_add(w);
        }
    }
    units
}

/// Returns `true` iff `account_id` is registered as an active (`!jailed`) L2 signer AND is
/// currently serving in at least one active `CommitteeEpochState` (`Root`, `Ica`, or `Tkd`).
pub fn is_active_committee_signer<C, L>(
    account_id: AccountId,
    committees: &C,
    l2_signers: &L,
) -> bool
where
    C: MapRead<ThresholdKeySlot, CommitteeEpochState>,
    L: MapRead<AccountId, L2SignerRegistration>,
{
    active_committee_workload_units(account_id, committees, l2_signers, 0) > 0
}

impl AccountState {
    pub fn validator_bond(&self) -> u64 {
        self.stake.as_ref().map_or(0, |s| s.l1_self_bond_urta)
    }

    pub fn validator_commission_bps(&self) -> u16 {
        self.stake.as_ref().map_or(0, |s| s.commission_bps)
    }

    pub fn signer_bond(&self) -> u64 {
        self.stake.as_ref().map_or(0, |s| s.l2_signer_bond_urta)
    }

    pub fn l2_reward_active(&self) -> bool {
        self.stake.as_ref().is_some_and(|s| s.l2_reward_active)
    }

    pub fn l2_workload_units(&self) -> u8 {
        self.stake.as_ref().map_or(0, |s| s.effective_l2_units())
    }

    pub fn l2_missed_duties(&self) -> u16 {
        self.stake.as_ref().map_or(0, |s| s.l2_missed_duties)
    }

    pub fn l2_key_lock_until_unix_ms(&self) -> u64 {
        self.stake
            .as_ref()
            .map_or(0, |s| s.l2_key_lock_until_unix_ms)
    }

    pub fn active_signer_weight(&self) -> u64 {
        self.stake
            .as_ref()
            .and_then(|s| s.weights().ok())
            .map_or(0, |w| w[1])
    }

    pub fn outbound_delegated(&self) -> u64 {
        self.stake.as_ref().map_or(0, |s| s.outbound_delegated_urta)
    }

    pub fn inbound_delegated(&self) -> u64 {
        self.stake.as_ref().map_or(0, |s| s.inbound_delegated_urta)
    }

    pub fn unbonding_total(&self) -> u64 {
        self.stake.as_ref().map_or(0, |s| s.unbonding_total())
    }

    /// `(total_l2_cooling_urta, max_unlock_height, max_unlock_unix_ms)` across `L2SignerSelf` tranches.
    pub fn signer_cooldown(&self) -> (u64, u64, u64) {
        let Some(s) = &self.stake else {
            return (0, 0, 0);
        };
        let mut amount = 0u64;
        let mut max_h = 0u64;
        let mut max_ms = 0u64;
        for t in &s.unbonding {
            if t.source == UnbondSource::L2SignerSelf {
                amount = amount.saturating_add(t.amount_urta);
                max_h = max_h.max(t.unlock_height);
                max_ms = max_ms.max(t.unlock_unix_ms);
            }
        }
        (amount, max_h, max_ms)
    }

    pub fn own_stake_principal(&self) -> Result<u64, String> {
        let Some(s) = &self.stake else {
            return Ok(0);
        };
        let self_bonds = add(s.l1_self_bond_urta, s.l2_signer_bond_urta)?;
        let with_out = add(self_bonds, s.outbound_delegated_urta)?;
        add(with_out, s.unbonding_total_checked()?)
    }

    pub fn own_total_urta(&self) -> Result<u64, String> {
        add(self.liquid_urta, self.own_stake_principal()?)
    }

    pub fn unvested_floor(&self, now_ms: u64) -> u64 {
        self.vesting
            .as_ref()
            .map_or(0, |v| v.unvested_floor(now_ms))
    }

    pub fn spendable_liquid_urta(&self, now_ms: u64) -> Result<u64, String> {
        let floor = self.unvested_floor(now_ms);
        if floor == 0 {
            return Ok(self.liquid_urta);
        }
        let locked_in_liquid = floor.saturating_sub(self.own_stake_principal()?);
        Ok(self.liquid_urta.saturating_sub(locked_in_liquid))
    }

    pub fn ensure_unlocked_liquid(&self, debit_urta: u64, now_ms: u64) -> Result<(), String> {
        if self.liquid_urta < debit_urta {
            return Err(format!(
                "insufficient liquid balance: need {}, have {}",
                debit_urta, self.liquid_urta
            ));
        }
        let spendable = self.spendable_liquid_urta(now_ms)?;
        if debit_urta > spendable {
            return Err(format!(
                "VESTING_LOCKED: need {} unlocked liquid balance, have {} unlocked (unvested floor {})",
                debit_urta,
                spendable,
                self.unvested_floor(now_ms)
            ));
        }
        Ok(())
    }

    pub fn debit_unlocked_liquid(&mut self, debit_urta: u64, now_ms: u64) -> Result<(), String> {
        self.ensure_unlocked_liquid(debit_urta, now_ms)?;
        self.liquid_urta -= debit_urta;
        if self
            .vesting
            .as_ref()
            .is_some_and(|v| now_ms >= v.end_unix_ms)
        {
            self.vesting = None;
        }
        Ok(())
    }

    pub(crate) fn clamp_vesting_after_slash(&mut self) -> Result<(), String> {
        let own = self.own_total_urta()?;
        if let Some(v) = self.vesting.as_mut() {
            if own < v.initial_locked_urta {
                v.initial_locked_urta = own;
            }
            if v.initial_locked_urta == 0 {
                self.vesting = None;
            }
        }
        Ok(())
    }

    pub(crate) fn set_l2_workload_on_staged(
        &mut self,
        h: &StakeHeader,
        units: u8,
        bond_cap_urta: u64,
    ) -> Result<(), String> {
        let active = units > 0;
        let normalized_cap = if active { bond_cap_urta } else { 0 };
        let cur_cap = self.stake.as_ref().map_or(0, |s| s.l2_reward_bond_cap_urta);
        if self.l2_reward_active() == active
            && self.l2_workload_units() == units
            && cur_cap == normalized_cap
        {
            return Ok(());
        }
        let s = self.ensure_stake(h);
        let cur_w = s.weights()?;
        s.settle(h, cur_w)?;
        s.l2_reward_active = active;
        s.l2_workload_units = units;
        s.l2_reward_bond_cap_urta = normalized_cap;
        Ok(())
    }

    pub(crate) fn set_l2_reward_active_on_staged(
        &mut self,
        h: &StakeHeader,
        active: bool,
    ) -> Result<(), String> {
        let units = if active {
            self.l2_workload_units().max(1)
        } else {
            0
        };
        self.set_l2_workload_on_staged(h, units, 0)
    }

    pub(crate) fn ensure_stake(&mut self, h: &StakeHeader) -> &mut AccountStakeState {
        self.stake.get_or_insert_with(|| {
            let mut s = AccountStakeState::default();
            s.validator.paid_x64 = h.validator.index_x64;
            s.signer.paid_x64 = h.signer.index_x64;
            Box::new(s)
        })
    }

    pub(crate) fn slashable(&self, l2: bool) -> Result<(u64, u64), String> {
        let Some(s) = &self.stake else {
            return Ok((0, 0));
        };
        let (principal, source) = if l2 {
            (s.l2_signer_bond_urta, UnbondSource::L2SignerSelf)
        } else {
            (s.l1_self_bond_urta, UnbondSource::L1ValidatorSelf)
        };
        Ok((principal, add(principal, s.cooling_for(source)?)?))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct StakeLot {
    #[cbor(key = 1)]
    pub amount_urta: u64,
    #[cbor(key = 2)]
    pub warmup: WarmupRing16,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<Liability>,
    /// Validator commission rate (`0..=MAX_VALIDATOR_COMMISSION_BPS`) snapshotted when this lot was delegated.
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "zero_u16")]
    pub commission_bps: u16,
}
impl StakeLot {
    pub fn commission_weight(&self) -> u64 {
        ((self.amount_urta as u128 * u128::from(self.commission_bps)) / 10_000u128) as u64
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct DelegatedStake {
    #[cbor(key = 1)]
    pub lots: Vec<StakeLot>,
}
impl DelegatedStake {
    pub fn total_commission_weight(&self) -> Result<u64, String> {
        self.lots
            .iter()
            .try_fold(0u64, |acc, l| add(acc, l.commission_weight()))
    }
    pub fn weight(&self, day: u32) -> Result<StakeWeight, String> {
        let mut w = StakeWeight::default();
        for l in &self.lots {
            l.warmup.validate(l.amount_urta, day)?;
            w.adjust(l.amount_urta, &l.warmup, day, true)?;
        }
        Ok(w)
    }
    fn normalize(&mut self, now: StakeTime) -> Result<(), String> {
        let mut direct_by_comm = BTreeMap::<u16, StakeLot>::new();
        let day = now.day()?;
        for lot in &mut self.lots {
            if lot
                .previous
                .is_none_or(|p| now.ready(p.until_height, p.until_unix_ms))
            {
                let entry = direct_by_comm.entry(lot.commission_bps).or_insert_with(|| StakeLot {
                    amount_urta: 0,
                    warmup: Default::default(),
                    previous: None,
                    commission_bps: lot.commission_bps,
                });
                entry.amount_urta = add(entry.amount_urta, lot.amount_urta)?;
                entry.warmup.apply(&lot.warmup, day, true)?;
                lot.amount_urta = 0;
            }
        }
        self.lots.retain(|l| l.amount_urta != 0);
        for (idx, (_, direct)) in direct_by_comm.into_iter().enumerate() {
            if direct.amount_urta != 0 {
                self.lots.insert(idx, direct);
            }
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
            let n = lot.amount_urta.min(left);
            lot.amount_urta -= n;
            left -= n;
            out.push(StakeLot {
                amount_urta: n,
                warmup: lot.warmup.withdraw(n, now.day()?)?,
                previous: lot.previous,
                commission_bps: lot.commission_bps,
            });
        }
        if left != 0 || amount == 0 {
            return Err("insufficient stake or redelegation cooldown".into());
        }
        self.lots.retain(|l| l.amount_urta != 0);
        Ok(out)
    }
}
