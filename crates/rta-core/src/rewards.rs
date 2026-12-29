//! Staking reward ledger for the E-RoT emission split.
//!
//! The 35% validator pool is credited to [`crate::account_id::AccountId::VALIDATOR_POOL`] and the
//! 40% L2 signer pool to [`crate::account_id::AccountId::SIGNER_POOL`]. Every block both amounts
//! advance two independent `Q64.64` lazy F1 indices inside [`crate::stake::StakeHeader`]:
//! - validator pool weight = `l1_self_bond + outbound_delegated` (own L1 bond + stake delegated out),
//! - signer pool weight = `l2_signer_bond` of unjailed accounts actively serving in at least one
//!   L2 threshold committee (`l2_reward_active = true`).
//!
//! Integer rounding remainders (and whole amounts while nobody stakes) are carried into the next
//! block, so `pool balance == header.pool.outstanding + carry` holds at all times. Stakers withdraw
//! accrued whole units with the `ClaimStakingRewards` transaction.

use crate::chain_kernel::AccountState;
use crate::stake::StakeHeader;
use cbor2::Cbor;

/// Claimable rewards of one account.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Cbor)]
pub struct StakingRewardBalance {
    #[cbor(key = 1)]
    #[serde(default)]
    pub validator_urta: u64,
    #[cbor(key = 2)]
    #[serde(default)]
    pub signer_urta: u64,
}

impl StakingRewardBalance {
    pub fn total(&self) -> Option<u64> {
        self.validator_urta.checked_add(self.signer_urta)
    }
}

/// Global lazy F1 stake & reward indices plus undistributed whole-unit carries.
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct StakingRewardLedger {
    #[cbor(key = 1)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub validator_carry_urta: u64,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub signer_carry_urta: u64,
    #[cbor(key = 3)]
    #[serde(default)]
    pub header: StakeHeader,
}

/// Validator-pool weight of an account (system accounts never earn).
pub fn validator_weight(a: &AccountState) -> u64 {
    if a.account_id.is_system_reserved() {
        return 0;
    }
    a.stake
        .as_ref()
        .and_then(|s| s.weights().ok())
        .map_or(0, |w| w[0])
}

/// Signer-pool weight of an account (`l2_signer_bond` iff actively serving in an L2 committee).
pub fn signer_weight(a: &AccountState) -> u64 {
    if a.account_id.is_system_reserved() {
        return 0;
    }
    a.active_signer_weight()
}

impl StakingRewardLedger {
    /// Advances both F1 reward pools by this block's validator & signer pool inflows.
    pub fn distribute_block(
        &mut self,
        validator_amount: u64,
        signer_amount: u64,
    ) -> Result<(), String> {
        self.header
            .validator
            .advance(validator_amount, &mut self.validator_carry_urta)?;
        self.header
            .signer
            .advance(signer_amount, &mut self.signer_carry_urta)
    }

    /// Exact `(outstanding validator rewards, outstanding signer rewards)` held in the pools.
    pub fn checked_pending_totals(&self) -> Option<(u64, u64)> {
        Some((
            self.header.validator.outstanding_urta,
            self.header.signer.outstanding_urta,
        ))
    }

    /// `(outstanding validator rewards, outstanding signer rewards)`.
    pub fn pending_totals(&self) -> (u64, u64) {
        (
            self.header.validator.outstanding_urta,
            self.header.signer.outstanding_urta,
        )
    }
}
