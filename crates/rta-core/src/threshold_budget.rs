//! Genesis-committed activation and K0 migration. Old snapshots omit the
//! optional policy completely. No local node flag can change its meaning.
use super::{Accounting, Call, Id, PendingSyscallEntry, Slot, MASTER_LIMIT};
use crate::committee::CommitteeEpochState;
use crate::pq_vetkd::lifecycle::{MasterBudget, Source, ATTEMPTS, BASE_ENQUEUE_GAS, MAINTENANCE};
use crate::pq_vetkd::{
    lifecycle::{MasterLifecycleStatus, Purpose},
    VetKdIdentityScope,
};
use crate::state_delta::VetKdMasterRecord;
use cbor2::Cbor;
use std::collections::BTreeMap;

/// Immutable source of the five attempts reserved at admission, including across a status change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub enum RegisteredHold {
    Free,
    NewIdentity,
    Recovery,
    Scheduled,
    Pooled,
    Targeted {
        #[cbor(key = 1)]
        slot: u8,
        #[cbor(key = 2)]
        from_recovery: bool,
    },
}

impl RegisteredHold {
    fn source(self) -> Source {
        match self {
            Self::Free => Source::Free,
            Self::NewIdentity => Source::NewIdentity,
            Self::Recovery => Source::Recovery,
            Self::Scheduled | Self::Pooled => Source::Scheduled,
            Self::Targeted {
                from_recovery: false,
                ..
            } => Source::Targeted,
            Self::Targeted {
                from_recovery: true,
                ..
            } => Source::TargetedRecovery,
        }
    }

    pub(crate) fn release(
        self,
        budget: &mut MasterBudget,
        purpose: Purpose,
        status: MasterLifecycleStatus,
        unused: u64,
        zero: bool,
        slot_expired: bool,
    ) -> Result<(), String> {
        if self == Self::Pooled {
            return budget.release_pooled_scheduled(unused, zero, zero);
        }
        let source = self.source();
        let destination = match self {
            Self::NewIdentity if status != MasterLifecycleStatus::Active => Source::Recovery,
            Self::NewIdentity => Source::Free,
            Self::Scheduled if !zero => Source::Free,
            Self::Targeted { from_recovery, .. } if !zero || slot_expired => {
                MasterBudget::unreserved_return_source(purpose, status, from_recovery)
            }
            _ => source,
        };
        budget.release(source, destination, unused)
    }

    /// Probe a possible settlement without mutating consensus accounting. A first
    /// scheduled success spends one attempt and returns the other four to Free.
    pub(crate) fn probe_release(
        self,
        budget: &mut MasterBudget,
        purpose: Purpose,
        status: MasterLifecycleStatus,
        remaining: u64,
        slot_expired: bool,
        waiting: Self,
    ) -> Result<(), String> {
        let zero = remaining == ATTEMPTS;
        if zero && self == Self::Scheduled && waiting == Self::Free {
            budget.authorize(Source::Scheduled)?;
            self.release(budget, purpose, status, remaining - 1, false, false)
        } else {
            self.release(budget, purpose, status, remaining, zero, slot_expired)
        }
    }

    pub(crate) fn hold(self, budget: &mut MasterBudget) -> Result<(), String> {
        if self == Self::Pooled {
            budget.hold_pooled_scheduled(ATTEMPTS)
        } else {
            budget.hold(self.source(), ATTEMPTS)
        }
    }
}

impl VetKdMasterRecord {
    pub fn validate_anchor_commitments(
        anchors: &BTreeMap<u32, Id>,
        expected_ids: impl ExactSizeIterator<Item = u32>,
    ) -> Result<(), String> {
        if anchors.len() != expected_ids.len()
            || !anchors.keys().copied().eq(expected_ids)
            || anchors
                .values()
                .any(|c| rta_zk::poseidon::bytes_to_digest(c).is_err())
        {
            return Err("INVALID_VETKD_MASTER_ANCHORS".into());
        }
        Ok(())
    }

    pub fn validate_pair_roots(
        roots: &crate::state_delta::VetKdPairRoots,
        anchors: &BTreeMap<u32, Id>,
    ) -> Result<(), String> {
        let n = anchors.len();
        if roots.len() != n.saturating_mul(n.saturating_sub(1)) / 2
            || roots.iter().any(|(&(a, b), root)| {
                a >= b
                    || !anchors.contains_key(&a)
                    || !anchors.contains_key(&b)
                    || rta_zk::poseidon::bytes_to_digest(root).is_err()
            })
        {
            return Err("INVALID_VETKD_MASTER_PAIR_ROOTS".into());
        }
        Ok(())
    }

    pub(crate) fn invalid_epoch_capacities(&self) -> bool {
        let is_retired = matches!(self.status, MasterLifecycleStatus::Retired { .. });
        (!is_retired && self.pool_capacity() == 0)
            || self.epoch_pool_capacity.iter().any(|(&epoch, cap)| {
                epoch == 0
                    || epoch > self.activated_epoch
                    || !(1..=super::MASTER_LIMIT).contains(cap)
                    || (epoch != self.activated_epoch && !self.epoch_slots_used.contains_key(&epoch))
            })
            || self.epoch_slots_used.iter().any(|(epoch, &n)| {
                n == 0
                    || self
                        .epoch_pool_capacity
                        .get(epoch)
                        .is_none_or(|&cap| n > cap)
            })
    }

    pub fn pool_capacity(&self) -> u64 {
        self.epoch_pool_capacity
            .get(&self.activated_epoch)
            .copied()
            .unwrap_or(0)
    }

    /// Protocol 21's transient execution view. The original record owns the funding buckets.
    pub fn order_accounting(&self, base: &Accounting) -> Accounting {
        // Protocol 21 needs the activation policy and active epoch for a vetKD order.
        // Signing bundle ranges and certificate history can be large and are unrelated.
        let mut usage = Accounting::genesis(*self.master_key_id);
        usage.signed_genesis = base.signed_genesis;
        usage.ceremonies.clone_from(&base.ceremonies);
        // Registered multi-masters (`K_1..K_16`) always carry an authoritative `MasterBudget`
        // regardless of whether legacy `K_0` opted into `base.vetkd_policy`.
        usage.vetkd_policy = Some(
            VetKdPolicy::at_height(self.activated_height.max(1)).expect("non-zero activation"),
        );
        usage.store_holds(&self.budget);
        usage.master.used = self.budget.used;
        usage.master.retired = matches!(self.status, MasterLifecycleStatus::Retired { .. });
        usage.vetkd_epoch_used.clone_from(&self.epoch_slots_used);
        usage
            .vetkd_epoch_capacity
            .clone_from(&self.epoch_pool_capacity);
        usage
    }

    pub fn order_committee(
        &self,
        current: &CommitteeEpochState,
    ) -> Result<CommitteeEpochState, String> {
        if current.key_slot != Slot::VetKd
            || self.activated_epoch != current.epoch
            || !self.anchor_commitments.keys().eq(current.members.keys())
        {
            return Err("VETKD_MASTER_COMMITTEE_NOT_READY".into());
        }
        Self::validate_anchor_commitments(
            &self.anchor_commitments,
            current.members.keys().copied(),
        )?;
        Self::validate_pair_roots(&self.pair_commitments, &self.anchor_commitments)?;
        let mut committee = current.clone();
        committee.pair_versions = self
            .pair_commitments
            .keys()
            .map(|&pair| (pair, 1))
            .collect();
        committee
            .pairwise_seed_commitments
            .clone_from(&self.pair_commitments);
        committee.public_key_bytes = cbor2::to_canonical_vec(self.mpk.for_epoch(current)?.as_ref())
            .map_err(|e| e.to_string())?
            .into();
        committee
            .share_commitments
            .clone_from(&self.anchor_commitments);
        Ok(committee)
    }

    /// Returns `Some(used_cutoff)` when `call` carries an intra-epoch pre-replenishment
    /// `VetKdDecision` whose `slot_id < used_cutoff` was locked under
    /// `self.prior_anchor_generations[&used_cutoff]`, or `None` when `call` uses the master's
    /// current `anchor_commitments`.
    pub fn anchor_generation_cutoff_for_call(&self, call: &Call) -> Option<u64> {
        let d = call.execution()?.derivation.as_ref()?;
        if d.attempt.exec_epoch != self.activated_epoch {
            return None;
        }
        self.prior_anchor_generations
            .range((d.slot_id + 1)..)
            .next()
            .map(|(&cutoff, _)| cutoff)
    }

    /// Projects the committee state for a specific intra-epoch `anchor_commitments` generation
    /// (`None` = active `self.anchor_commitments`, `Some(cutoff)` = `self.prior_anchor_generations[&cutoff]`).
    pub fn order_committee_for_generation(
        &self,
        current: &CommitteeEpochState,
        generation_cutoff: Option<u64>,
    ) -> Result<CommitteeEpochState, String> {
        let mut committee = self.order_committee(current)?;
        if let Some(cutoff) = generation_cutoff {
            let prior_anchors = self
                .prior_anchor_generations
                .get(&cutoff)
                .ok_or("UNKNOWN_VETKD_PRIOR_ANCHOR_GENERATION")?;
            Self::validate_anchor_commitments(prior_anchors, current.members.keys().copied())?;
            committee.share_commitments.clone_from(prior_anchors);
        }
        Ok(committee)
    }

    /// Projects the committee state for `call`, preserving the exact intra-epoch `anchor_commitments`
    /// generation under which an already-authorized `VetKdDecision` (`d.slot_id < used_cutoff`) was
    /// locked across subsequent `ReplenishVetKdMasterPool` operations (`P1-1` / `P1-5`).
    pub fn order_committee_for_call(
        &self,
        current: &CommitteeEpochState,
        call: &Call,
    ) -> Result<CommitteeEpochState, String> {
        let cutoff = self.anchor_generation_cutoff_for_call(call);
        self.order_committee_for_generation(current, cutoff)
    }

    /// A covered round waits for its own stock. It must never silently switch
    /// to K0 after a validator has encrypted a seed for this master.
    pub fn beacon_ready(&self, round: u64, state: &CommitteeEpochState) -> bool {
        self.status == MasterLifecycleStatus::Active
            && self
                .purpose
                .check_scope(&VetKdIdentityScope::BeaconRound { round })
                .is_ok()
            && state.key_slot == Slot::VetKd
            && self.activated_epoch == state.epoch
            && self.anchor_commitments.keys().eq(state.members.keys())
            && !self.pair_commitments.is_empty()
            && self.budget.scheduled >= ATTEMPTS
            && self
                .epoch_slots_used
                .get(&state.epoch)
                .copied()
                .unwrap_or_default()
                < self.pool_capacity()
    }

    pub fn check_beacon_order(&self, e: &PendingSyscallEntry) -> Result<(), String> {
        match (self.purpose, e.beacon_round) {
            (Purpose::Beacon { .. }, Some(round))
                if e.registered_hold == Some(RegisteredHold::Scheduled)
                    && e.beacon_seed_set_root.is_some()
                    && e.context.key_id == self.master_key_id =>
            {
                self.purpose
                    .check_scope(&VetKdIdentityScope::BeaconRound { round })
            }
            (Purpose::Beacon { .. }, _) | (_, Some(_)) => {
                Err("INVALID_REGISTERED_BEACON_ORDER".into())
            }
            _ => Ok(()),
        }
    }

    pub(crate) fn funding(
        &self,
        scope: &VetKdIdentityScope,
        public: bool,
    ) -> Result<RegisteredHold, String> {
        self.purpose.check_scope(scope)?;
        if matches!(self.status, MasterLifecycleStatus::Retired { .. }) {
            return Err("VETKD_MASTER_RETIRED".into());
        }
        if self.purpose == Purpose::Identity {
            return Ok(if self.status == MasterLifecycleStatus::Active {
                RegisteredHold::NewIdentity
            } else {
                RegisteredHold::Recovery
            });
        }
        if let VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs } = scope {
            if public && self.purpose.align_public_pulse(*unlock_unix_secs)? == *unlock_unix_secs {
                return Ok(if matches!(self.purpose, Purpose::UtcLong { .. }) {
                    RegisteredHold::Pooled
                } else {
                    RegisteredHold::Scheduled
                });
            }
        }
        Ok(RegisteredHold::Free)
    }

    pub(crate) fn settle_order(
        &mut self,
        e: &PendingSyscallEntry,
        slot_expired: bool,
    ) -> Result<(), String> {
        let hold = e.registered_hold.ok_or("missing registered hold")?;
        hold.release(
            &mut self.budget,
            self.purpose,
            self.status,
            e.remaining()?,
            e.next_attempt == 0,
            slot_expired,
        )
    }

    pub(crate) fn record_attempt(&mut self, e: &PendingSyscallEntry) -> Result<(), String> {
        let d = e.derivation.as_ref().ok_or("missing authorized decision")?;
        let epoch = d.attempt.exec_epoch;
        let expected = self.epoch_slots_used.get(&epoch).copied().unwrap_or(0);
        if epoch != self.activated_epoch
            || expected != d.slot_id
            || expected >= self.pool_capacity()
            || self.budget.used.checked_add(1) != Some(d.use_index)
        {
            return Err("VETKD_MASTER_ATTEMPT_MISMATCH".into());
        }
        self.budget
            .authorize(e.registered_hold.ok_or("missing registered hold")?.source())?;
        self.epoch_slots_used.insert(epoch, expected + 1);
        Ok(())
    }
}

pub(crate) fn verify_registered_queue<'a>(
    records: impl IntoIterator<Item = &'a VetKdMasterRecord>,
    calls: &[Call],
) -> Result<(), String> {
    let mut held = BTreeMap::new();
    for rec in records {
        let b = &rec.budget;
        b.free()?;
        let is_retired = matches!(rec.status, MasterLifecycleStatus::Retired { .. });
        let slots_sum_invalid = if is_retired && rec.epoch_slots_used.is_empty() {
            b.pending != 0 || b.pending_new != 0
        } else {
            rec.epoch_slots_used
                .values()
                .try_fold(0u64, |s, n| s.checked_add(*n))
                .and_then(|slots| slots.checked_add(MAINTENANCE.checked_sub(b.maintenance)?))
                != Some(b.used)
        };
        if b.key_id != rec.master_key_id
            || rec.invalid_epoch_capacities()
            || (is_retired
                && (!rec.prior_anchor_generations.is_empty()
                    || b.targeted != 0
                    || b.targeted_recovery != 0))
            || (!is_retired
                && rec.prior_anchor_generations.iter().any(|(&cap, anchors)| {
                    cap >= rec.pool_capacity()
                        || !anchors.keys().eq(rec.anchor_commitments.keys())
                        || anchors
                            .values()
                            .any(|c| rta_zk::poseidon::bytes_to_digest(c).is_err())
                }))
            || slots_sum_invalid
            || held.insert(rec.master_key_id, (rec, 0u64, 0u64)).is_some()
        {
            return Err("VETKD_REGISTERED_QUEUE_BUDGET_MISMATCH".into());
        }
    }
    for e in calls.iter().filter_map(Call::execution) {
        let Some(hold) = e.registered_hold else {
            continue;
        };
        let (rec, pending, pending_new) = held
            .get_mut(&e.context.key_id)
            .ok_or("UNKNOWN_VETKD_MASTER")?;
        rec.check_beacon_order(e)?;
        let valid_source = match hold {
            RegisteredHold::Free => matches!(
                rec.purpose,
                Purpose::Height { .. } | Purpose::Utc { .. } | Purpose::UtcLong { .. }
            ),
            RegisteredHold::NewIdentity => rec.purpose == Purpose::Identity,
            RegisteredHold::Recovery => {
                rec.purpose == Purpose::Identity
                    && matches!(rec.status, MasterLifecycleStatus::ExtractOnly { .. })
            }
            RegisteredHold::Pooled => matches!(rec.purpose, Purpose::UtcLong { .. }),
            RegisteredHold::Scheduled => {
                matches!(rec.purpose, Purpose::Utc { .. } | Purpose::Beacon { .. })
            }
            RegisteredHold::Targeted {
                slot,
                from_recovery,
            } => {
                !matches!(rec.purpose, Purpose::Beacon { .. })
                    && usize::from(slot)
                        < crate::pq_vetkd::lifecycle::MAX_RESERVATION_SLOTS_PER_ACCOUNT
                    && (!from_recovery || rec.purpose == Purpose::Identity)
            }
        };
        if !valid_source
            || matches!(rec.status, MasterLifecycleStatus::Retired { .. })
            || e.context.key_slot != Slot::VetKd
            || e.self_test.is_some()
        {
            return Err("INVALID_REGISTERED_VETKD_ORDER".into());
        }
        let remaining = e.remaining()?;
        *pending = pending
            .checked_add(remaining)
            .ok_or("VETKD_PENDING_OVERFLOW")?;
        if hold == RegisteredHold::NewIdentity {
            *pending_new += remaining;
        }
    }
    if held
        .values()
        .any(|(rec, p, n)| (rec.budget.pending, rec.budget.pending_new) != (*p, *n))
    {
        return Err("VETKD_REGISTERED_QUEUE_BUDGET_MISMATCH".into());
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdPolicy {
    #[cbor(key = 1)]
    activation_height: u64,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    live: Option<Holds>,
    /// Committed by new genesis policies. Historical policies omitted this
    /// field and their registered Beacon records never affected routing.
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    registered_beacon: Option<bool>,
}

// U and the epoch cursors remain authoritative in Accounting. Never maintain
// a second writable copy. VK is a checked, independently provable projection.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct Holds {
    #[cbor(key = 1)]
    pending: u64,
    #[cbor(key = 2)]
    maintenance: u64,
}

#[test]
fn legacy_policy_preserves_k0_beacon_routing_and_encoding() {
    let original = [0xa1, 1, 1];
    let legacy: VetKdPolicy = cbor2::from_slice(&original).unwrap();
    assert_eq!(legacy.registered_beacon, None);
    assert_eq!(
        cbor2::to_canonical_vec(&legacy).unwrap().as_slice(),
        original
    );
    assert_eq!(
        VetKdPolicy::at_height(1).unwrap().registered_beacon,
        Some(true)
    );
}

impl VetKdPolicy {
    pub fn at_height(height: u64) -> Result<Self, String> {
        if height == 0 {
            return Err("INVALID_VETKD_ACTIVATION_HEIGHT".into());
        }
        Ok(Self {
            activation_height: height,
            live: None,
            registered_beacon: Some(true),
        })
    }
}

fn pending_attempts<'a>(calls: impl IntoIterator<Item = &'a Call>, key: Id) -> Result<u64, String> {
    calls.into_iter().try_fold(0u64, |pending, call| {
        if !matches!(call, Call::VetKdDerive { .. }) {
            return Ok(pending);
        }
        let e = call.execution().ok_or("missing vetKD execution")?;
        if e.registered_hold.is_some() && e.context.key_id != key {
            return Ok(pending);
        }
        if e.registered_hold.is_some()
            || e.context.key_id != key
            || e.context.key_slot != Slot::VetKd
        {
            return Err("UNKNOWN_MASTER".into());
        }
        pending
            .checked_add(e.remaining()?)
            .ok_or_else(|| "VETKD_PENDING_OVERFLOW".into())
    })
}

impl PendingSyscallEntry {
    pub(crate) fn remaining(&self) -> Result<u64, String> {
        ATTEMPTS
            .checked_sub(u64::from(self.next_attempt))
            .ok_or_else(|| "INVALID_ATTEMPT_COUNT".into())
    }
}

impl Accounting {
    pub fn vetkd_budget(&self) -> Result<Option<MasterBudget>, String> {
        let Some(policy) = &self.vetkd_policy else {
            return Ok(None);
        };
        if policy.activation_height == 0 {
            return Err("INVALID_VETKD_ACTIVATION_HEIGHT".into());
        }
        let Some(held) = &policy.live else {
            return Ok(None);
        };
        let mut b =
            MasterBudget::legacy(self.master.master_key_id, self.master.used, held.pending)?;
        if held.maintenance > b.maintenance {
            return Err("INVALID_MASTER_BUDGET".into());
        }
        b.maintenance = held.maintenance;
        Ok(Some(b))
    }

    pub(crate) fn uses_registered_beacon(&self) -> bool {
        self.signed_genesis
            && self
                .vetkd_policy
                .as_ref()
                .is_some_and(|p| p.registered_beacon == Some(true))
    }

    pub fn vetkd_active(&self) -> bool {
        self.vetkd_policy.as_ref().is_some_and(|p| p.live.is_some())
    }

    pub(crate) fn active_vetkd_master(&self) -> Option<Id> {
        self.vetkd_active().then_some(self.master.master_key_id)
    }

    pub(crate) fn vetkd_due(&self, height: u64) -> bool {
        self.vetkd_policy
            .as_ref()
            .is_some_and(|p| height >= p.activation_height)
    }

    fn store_holds(&mut self, b: &MasterBudget) {
        self.vetkd_policy.as_mut().expect("configured policy").live = Some(Holds {
            pending: b.pending,
            maintenance: b.maintenance,
        });
    }

    pub(crate) fn begin_vetkd_block(&mut self, height: u64, calls: &[Call]) -> Result<(), String> {
        if !self.vetkd_due(height) || self.vetkd_active() {
            return Ok(());
        }
        // The parent queue is immutable. At block start calls strictly past
        // expiry have just settled. Calls at the inclusive deadline still own
        // their remaining attempts until the ordinary command pass.
        let live = calls.iter().filter(|q| {
            q.execution()
                .is_none_or(|e| height <= e.context.expires_at_height)
        });
        let pending = pending_attempts(live, self.master.master_key_id)?;
        // Unfunded legacy promises cannot be manufactured. Stop accepting new
        // work and let old calls settle/expire before migrating the remainder.
        if pending
            > MASTER_LIMIT
                .checked_sub(self.master.used)
                .ok_or("INVALID_MASTER_BUDGET")?
        {
            return Ok(());
        }
        let budget = MasterBudget::legacy(self.master.master_key_id, self.master.used, pending)?;
        self.store_holds(&budget);
        Ok(())
    }

    pub(crate) fn verify_vetkd_queue(&self, height: u64, calls: &[Call]) -> Result<(), String> {
        if let Some(b) = self.vetkd_budget()? {
            if !self.vetkd_due(height) || pending_attempts(calls, b.key_id)? != b.pending {
                return Err("VETKD_QUEUE_BUDGET_MISMATCH".into());
            }
        }
        Ok(())
    }

    pub(crate) fn hold_vetkd(&mut self, height: u64, maintenance: bool) -> Result<(), String> {
        if !self.vetkd_due(height) {
            return Ok(());
        }
        let mut b = self.vetkd_budget()?.ok_or("VETKD_MIGRATION_DRAINING")?;
        if self.master.retired || self.master.used == MASTER_LIMIT {
            return Err("MASTER_EXHAUSTED".into());
        }
        b.hold(
            if maintenance {
                Source::Maintenance
            } else {
                Source::Free
            },
            ATTEMPTS,
        )?;
        self.store_holds(&b);
        Ok(())
    }

    /// Only unexpired user holds can return capacity to K0's Free bucket.
    pub(crate) fn legacy_capacity_busy(
        &self,
        height: u64,
        calls: &[Call],
        new_holds: u64,
    ) -> Result<bool, String> {
        let Some(budget) = self.vetkd_budget()? else {
            return Ok(false);
        };
        let mut transient = new_holds
            .checked_mul(ATTEMPTS)
            .ok_or("VETKD_PENDING_OVERFLOW")?;
        for e in calls.iter().filter_map(Call::execution) {
            if e.context.key_slot == Slot::VetKd
                && e.registered_hold.is_none()
                && e.context.key_id == budget.key_id
                && height <= e.context.expires_at_height
                && (e.self_test.is_none() || !self.vetkd_due(e.context.enqueued_height))
            {
                transient = transient
                    .checked_add(e.remaining()?)
                    .ok_or("VETKD_PENDING_OVERFLOW")?;
            }
        }
        Ok(budget
            .free()?
            .checked_add(transient)
            .ok_or("VETKD_PENDING_OVERFLOW")?
            >= ATTEMPTS)
    }

    pub(super) fn authorize_hold(&mut self, e: &PendingSyscallEntry) -> Result<(), String> {
        if e.registered_hold.is_some() {
            return Ok(());
        }
        if let Some(mut b) = self.vetkd_budget()? {
            b.authorize(if e.self_test.is_some() {
                Source::Maintenance
            } else {
                Source::Free
            })?;
            self.store_holds(&b);
        }
        Ok(())
    }

    pub(crate) fn settle_vetkd(&mut self, e: &PendingSyscallEntry) -> Result<(), String> {
        if e.context.key_slot != Slot::VetKd {
            return Ok(());
        }
        if let Some(mut b) = self.vetkd_budget()? {
            let bucket = if e.self_test.is_some() && self.vetkd_due(e.context.enqueued_height) {
                Source::Maintenance
            } else {
                Source::Free
            };
            b.release(bucket, bucket, e.remaining()?)?;
            if b.maintenance > MAINTENANCE {
                return Err("INVALID_MASTER_BUDGET".into());
            }
            self.store_holds(&b);
        }
        Ok(())
    }

    pub(super) fn vetkd_base_fee(&self, height: u64) -> Option<u64> {
        self.vetkd_due(height).then_some(BASE_ENQUEUE_GAS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{account_id::AccountId, pq_vetkd::PqTransportPublicKey};
    use serde_bytes::ByteBuf;
    use std::sync::Arc;

    fn order(a: &Accounting, h: u64) -> Call {
        let caller = AccountId::from_bytes([7; 16]);
        let mut call = Call::VetKdDerive {
            app_guard_deps: vec![],
            call_id: h,
            enqueued_height: h,
            caller_account: caller,
            enforced_scope: "test".into(),
            identity: "x".into(),
            ciphertext: None,
            tpk: PqTransportPublicKey {
                rho_tpk: Id::new([1; 32]),
                b_tpk_packed: Arc::new(ByteBuf::new()),
            },
            paid_gas: 50,
            execution: None,
        };
        call.enqueue(
            "test",
            a,
            &[0; crate::ring::PK_BYTES],
            None,
            u64::MAX,
            (caller, Id::new([0; 32])),
        )
        .unwrap();
        call
    }

    #[test]
    fn legacy_migration_preserves_usage_and_actual_remaining_attempts() {
        let mut a = Accounting::genesis([2; 32]);
        a.master.used = 19;
        a.vetkd_epoch_used.insert(1, 19);
        let legacy = cbor2::to_canonical_vec(&a).unwrap();
        let mut old = order(&a, 9);
        assert_eq!(old.refundable_gas().unwrap(), 50);
        old.execution_mut().as_mut().unwrap().next_attempt = 2;
        a.vetkd_policy = Some(VetKdPolicy::at_height(10).unwrap());
        a.begin_vetkd_block(9, &[]).unwrap();
        assert!(!a.vetkd_active());
        a.begin_vetkd_block(10, std::slice::from_ref(&old)).unwrap();
        let b = a.vetkd_budget().unwrap().unwrap();
        assert_eq!((b.used, b.pending, b.maintenance), (19, 3, 4096));
        assert!(a.verify_vetkd_queue(10, &[]).is_err());
        a.settle_vetkd(old.execution().unwrap()).unwrap();
        a.verify_vetkd_queue(10, &[]).unwrap();
        assert_eq!(a.vetkd_epoch_used[&1], 19);
        a.vetkd_policy = None;
        assert_eq!(cbor2::to_canonical_vec(&a).unwrap(), legacy);
    }

    #[test]
    fn migration_skips_only_past_deadline_calls_and_marks_the_activation_block() {
        let mut a = Accounting::genesis([3; 32]);
        a.master.used = MASTER_LIMIT - ATTEMPTS;
        let first = order(&a, 1);
        let second = order(&a, 2);
        let deadline = first.execution().unwrap().context.expires_at_height;
        let calls = [first, second];
        a.vetkd_policy = Some(VetKdPolicy::at_height(deadline).unwrap());
        a.begin_vetkd_block(deadline, &calls).unwrap();
        assert!(a.vetkd_due(deadline));
        assert_eq!(a.active_vetkd_master(), None);
        assert!(a.hold_vetkd(deadline, false).is_err());
        a.settle_vetkd(calls[0].execution().unwrap()).unwrap();
        a.begin_vetkd_block(deadline + 1, &calls).unwrap();
        assert_eq!(a.active_vetkd_master(), Some(a.master.master_key_id));
        let b = a.vetkd_budget().unwrap().unwrap();
        assert_eq!(
            (b.pending, b.maintenance, b.free().unwrap()),
            (ATTEMPTS, 0, 0)
        );
        a.verify_vetkd_queue(deadline + 1, &calls[1..]).unwrap();
    }

    #[test]
    fn scheduled_probe_only_releases_unused_attempts_after_first_success() {
        let purpose = Purpose::Utc { first_year: 2029 };
        let mut b = MasterBudget::prepare([3; 32].into(), purpose).unwrap();
        let before = b.free().unwrap();
        RegisteredHold::Scheduled.hold(&mut b).unwrap();
        RegisteredHold::Scheduled
            .probe_release(
                &mut b,
                purpose,
                MasterLifecycleStatus::Active,
                ATTEMPTS,
                false,
                RegisteredHold::Free,
            )
            .unwrap();
        assert_eq!(b.free().unwrap(), before + ATTEMPTS - 1);
    }

    #[test]
    fn base_fee_retries_expiry_and_last_five_compete() {
        let mut a = Accounting::genesis([3; 32]);
        a.master.used = MASTER_LIMIT - MAINTENANCE - 5;
        a.vetkd_policy = Some(VetKdPolicy::at_height(1).unwrap());
        a.begin_vetkd_block(1, &[]).unwrap();
        let before = a.clone();
        a.hold_vetkd(1, false).unwrap();
        let held = a.clone();
        assert!(a.legacy_capacity_busy(1, &[], 1).unwrap());
        assert!(!a.legacy_capacity_busy(1, &[], 0).unwrap());
        assert!(a.legacy_capacity_busy(1, &[order(&a, 1)], 0).unwrap());
        assert!(a.hold_vetkd(1, false).is_err());
        assert_eq!(a, held);
        let mut call = order(&a, 1);
        assert_eq!(call.refundable_gas().unwrap(), 45);
        a.settle_vetkd(call.execution().unwrap()).unwrap();
        assert_eq!(a, before);
        a.hold_vetkd(2, false).unwrap();
        for (i, refund) in [40, 30, 20, 10, 0].into_iter().enumerate() {
            a.authorize_hold(call.execution().unwrap()).unwrap();
            a.master.used += 1;
            call.execution_mut().as_mut().unwrap().next_attempt = i as u8 + 1;
            assert_eq!(call.refundable_gas().unwrap(), refund);
            a.verify_vetkd_queue(2, std::slice::from_ref(&call))
                .unwrap();
        }
    }
}
