//! Integer emission, Gas pricing, staking and pool settlement.

use super::*;

/// Minimum `RTA` transfer (`1.0 RTA`) required to create an unactivated counterfactual account
/// mailbox on `TransferRta`, preventing micro-dust state spam while enabling zero-intermediary
/// self-funded `ActivateAccount` onboarding.
pub const MIN_COUNTERFACTUAL_DEPOSIT_URTA: u64 = MICRO_RTA;
/// Fixed-point token precision: `1 RTA = 1_000_000 micro-RTA (uRTA)`.
pub const MICRO_RTA: u64 = 1_000_000;
/// Recommended minimum L1 validator/account PoS stake bond reference (`Devnet`: `10.0 RTA`).
pub const ACCOUNT_STAKE_BOND_URTA: u64 = 10 * MICRO_RTA;
/// Protocol floor for the self-bond an active L1 roster validator must keep (`10.0 RTA`); `G2` can
/// govern a higher minimum through `min_l1_validator_bond_urta`.
pub const MIN_ACTIVE_L1_VALIDATOR_BOND_URTA: u64 = ACCOUNT_STAKE_BOND_URTA;
/// Recommended minimum L2 threshold-HSM signer bond floor (`Devnet`: `100.0 RTA`; governable via `G2`).
pub const MIN_L2_SIGNER_BOND_URTA: u64 = 100 * MICRO_RTA;
/// Mainnet production reference L1 active consensus validator self-bond (`10,000.0 RTA`).
pub const MAINNET_MIN_L1_VALIDATOR_BOND_URTA: u64 = 10_000 * MICRO_RTA;
/// Mainnet production reference L2 threshold committee signer self-bond (`100,000.0 RTA`).
pub const MAINNET_MIN_L2_SIGNER_BOND_URTA: u64 = 100_000 * MICRO_RTA;
/// Maximum governed `min_l2_signer_bond_urta` ceiling (`1,000,000.0 RTA`).
pub const MAX_GOVERNED_L2_SIGNER_BOND_URTA: u64 = 1_000_000 * MICRO_RTA;
/// Maximum governed `min_l1_validator_bond_urta` ceiling (`1,000,000.0 RTA`).
pub const MAX_GOVERNED_L1_VALIDATOR_BOND_URTA: u64 = 1_000_000 * MICRO_RTA;
/// Per-seat `SIGNER_POOL` effective bond cap multiplier (`5 × effective_min_l2_signer_bond_urta`),
/// preventing a single whale seat from crowding out independent threshold institutions.
pub const MAX_L2_REWARD_BOND_MULTIPLIER: u64 = 5;
/// Maximum inbound delegation multiple over a validator's own slashable `l1_self_bond_urta` (`20×`),
/// blocking low-self-bond proxy validators from commanding disproportionate consensus / vote weight.
pub const MAX_VALIDATOR_DELEGATION_MULTIPLIER: u64 = 20;
/// Mainnet genesis reference supply (`100,000,000 RTA`, fully vested/locked on-chain per spec).
pub const MAINNET_GENESIS_SUPPLY_URTA: u64 = 100_000_000 * MICRO_RTA;
/// Mainnet genesis allocation shares in basis points (sum == `10_000`: `30 / 22 / 18 / 15 / 10 / 5`).
pub const GENESIS_ALLOC_TREASURY_SEED_BPS: u64 = 3_000; // 30% keyless on-chain TREASURY_POOL (G2-governed grants, audits, mirror cold-start)
pub const GENESIS_ALLOC_ECOSYSTEM_BPS: u64 = 2_200; // 22% ecosystem & genesis operators (6m cliff + 3.5y linear)
pub const GENESIS_ALLOC_TEAM_BPS: u64 = 1_800; // 18% core contributors (1y cliff + 4y linear)
pub const GENESIS_ALLOC_SUPPORTERS_BPS: u64 = 1_500; // 15% early infra/strategic supporters (1y cliff + 3y linear)
pub const GENESIS_ALLOC_LIQUIDITY_BPS: u64 = 1_000; // 10% initial public launch & market liquidity
pub const GENESIS_ALLOC_INSURANCE_SEED_BPS: u64 = 500; // 5% keyless on-chain INSURANCE_POOL day-one full watermark
/// One genesis vesting year (`365` days = `31,536,000,000 ms`).
pub const GENESIS_VESTING_YEAR_MS: u64 = 365 * crate::stake::DAY_MS;
/// Half a genesis vesting year (`6 months` = `182.5` days = `15,768,000,000 ms`).
pub const GENESIS_VESTING_HALF_YEAR_MS: u64 = GENESIS_VESTING_YEAR_MS / 2;
/// Genesis cliff for the ecosystem & genesis-operators allocation (`6 months`).
pub const GENESIS_ECOSYSTEM_CLIFF_MS: u64 = GENESIS_VESTING_HALF_YEAR_MS;
/// Linear vesting duration after the cliff for ecosystem & genesis operators (`3.5 years`; `4 years` total).
pub const GENESIS_ECOSYSTEM_LINEAR_MS: u64 = 7 * GENESIS_VESTING_HALF_YEAR_MS;
/// Genesis cliff, in vesting years, for both the team and the supporters allocation (`1 year`).
pub const GENESIS_CLIFF_YEARS: u64 = 1;
/// Linear vesting years after the cliff for the team allocation (`4 years`; `5 years` total).
pub const GENESIS_TEAM_LINEAR_YEARS: u64 = 4;
/// Linear vesting years after the cliff for the supporters allocation (`3 years`; `4 years` total).
pub const GENESIS_SUPPORTERS_LINEAR_YEARS: u64 = 3;

/// Canonical PoS epoch length (`24 hours` = `43,200` 2s blocks).
pub const EPOCH_BLOCKS: u64 = 43_200;
/// L1 / delegated unbonding cooldown period (`14 days` = `604,800` 2s blocks).
pub const UNBOND_COOLDOWN_BLOCKS: u64 = 14 * EPOCH_BLOCKS;
/// L2 threshold `ML-DSA-65` / HSM signer unbonding cooldown (`28 days` = `1,209,600` 2s blocks).
pub const L2_SIGNER_UNBOND_COOLDOWN_BLOCKS: u64 = 28 * EPOCH_BLOCKS;
/// Physical BFT wall-clock L1 / delegated unbonding cooldown (`14 days` = `1,209,600,000 ms`).
pub const UNBOND_COOLDOWN_MS: u64 = UNBOND_COOLDOWN_BLOCKS * SLOT_MS;
/// Physical BFT wall-clock L2 threshold signer unbonding cooldown (`28 days` = `2,419,200,000 ms`).
pub const L2_SIGNER_UNBOND_COOLDOWN_MS: u64 = L2_SIGNER_UNBOND_COOLDOWN_BLOCKS * SLOT_MS;

/// Splits a `bps` slash of `acct`'s slashable stake (`locked_bond + unbonding`) into
/// `(from_bond, from_unbonding, slash, burned, to_insurance)` (50% burned, 50% insurance), shared
/// by every slashing path so the arithmetic cannot drift between them.
pub(super) fn stake_slash_split(
    acct: &PasskeyAccountState,
    bps: u64,
    l2: bool,
) -> Result<(u64, u64, u64, u64, u64), String> {
    let (active, slashable) = acct.slashable(l2)?;
    let slash = compute_slash_amount_urta(slashable, bps);
    let from_bond = active.min(slash);
    let burned = slash / 2;
    Ok((from_bond, slash - from_bond, slash, burned, slash - burned))
}

/// Single-validator governance proxy voting power cap (`15%`), preserving multi-operator diversity.
pub const OPERATOR_REWARD_CAP_BPS: u64 = 1_500;
/// Explicit alias clarifying that [`OPERATOR_REWARD_CAP_BPS`] caps per-validator governance proxy tallying.
pub const GOV_VALIDATOR_PROXY_CAP_BPS: u64 = OPERATOR_REWARD_CAP_BPS;

// =============================================================================
// E-RoT Smooth Exponential Emission (No Burn Recycling) + Five Pools
// =============================================================================

/// Initial base block emission at slot 0: `1.00 RTA/slot` (`~14.39M RTA` gross / `~10.64M RTA`
/// actual minted in Year 1 at 81 genesis L2 workload units after smooth 30-day decay).
pub const INITIAL_BLOCK_REWARD_URTA: u64 = 1_000_000;
/// Compatibility alias for [`INITIAL_BLOCK_REWARD_URTA`].
pub const BASE_BLOCK_REWARD_URTA: u64 = INITIAL_BLOCK_REWARD_URTA;
/// Perpetual tail base block emission floor: `0.25 RTA/block` (`3.942M RTA/year`).
pub const TAIL_BLOCK_REWARD_URTA: u64 = 250_000;
/// Smooth decay step interval: `30 days` (`1,296,000` 2s blocks) — eliminates cliff halving shocks.
pub const EMISSION_DECAY_STEP_BLOCKS: u64 = 30 * EPOCH_BLOCKS;
/// Fixed-point scale (`10^9`) for integer-only exponential decay.
pub const EMISSION_DECAY_SCALE: u128 = 1_000_000_000;
/// Exact 30-day decay multiplier `round(10^9 * 2^(-30 / 912.5))` for half-life `T_half = 2.5 years`.
pub const EMISSION_DECAY_STEP_MUL: u128 = 977_469_294;

/// Default full-capacity L2 workload reference (`160` units; genesis 3 committees use `81` units,
/// leaving non-dilutive capacity for horizontal `RFC-005` `PQ-TKD` sharding; unfilled units are never minted).
pub const DEFAULT_TARGET_L2_WORKLOAD_UNITS: u64 = 160;
/// Minimum governed `target_l2_workload_units` floor (`16` units).
pub const MIN_GOVERNED_TARGET_L2_WORKLOAD_UNITS: u64 = 16;
/// Maximum governed `target_l2_workload_units` ceiling (`1,600` units).
pub const MAX_GOVERNED_TARGET_L2_WORKLOAD_UNITS: u64 = 1_600;

/// Five-pool Proof-of-Service distribution shares in basis points (sum == `10_000`):
/// 2 Active Work Pools (`35%` L1 Validator + max `40%` L2 Signer) + 3 Watermark Reserve Pools (`25%`).
pub const POOL_SHARE_VALIDATOR_BPS: u64 = 3_500; // 35% L1 PoS validators & multi-vantage dACME
pub const POOL_SHARE_SIGNER_BPS: u64 = 4_000; // max 40% L2 threshold ML-DSA-65 / HSM & PQ-TKD (scaled by active_units / target_units)
pub const POOL_SHARE_ARCHIVE_BPS: u64 = 1_500; // max 15% MTC-CT archive & independent mirror cosigners (cap-at-mint <= 2% supply)
pub const POOL_SHARE_TREASURY_BPS: u64 = 500; // default max 5% protocol & compliance audit treasury (cap-at-mint <= 10% supply)
pub const POOL_SHARE_INSURANCE_BPS: u64 = 500; // default max 5% PKI misissuance insurance reserve (cap-at-mint <= 5% supply)
/// Hard protocol governance ceiling on the compliance audit treasury share (`10%` = combined
/// `TREASURY_POOL + INSURANCE_POOL` budget so `G2` `treasury_pool_bps` trades off 1-for-1 with insurance).
pub const TREASURY_POOL_MAX_BPS: u64 = 1_000;
/// Target replenishment watermark cap for `TREASURY_POOL` (`10%` of total `RTA` supply); excess above cap is not minted.
pub const TREASURY_POOL_CAP_BPS: u64 = 1_000;
/// Target reserve cap for `INSURANCE_POOL` (`5%` of total `RTA` supply); excess above cap is not minted.
pub const INSURANCE_POOL_CAP_BPS: u64 = 500;
/// Target reserve cap for `ARCHIVE_POOL` (`2%` of total `RTA` supply); excess above cap is not minted.
pub const ARCHIVE_POOL_CAP_BPS: u64 = 200;
/// Maximum share of `validator_pool_urta` (`10%` = `1,000 bps`) paid directly to a non-system block
/// proposer proportional to `min(block_gas_consumed, PROPOSER_INCLUSION_TARGET_GAS)` and capped at
/// `block_gas_consumed * gas_price_urta / 2`, eliminating empty-block free-riding and self-burn arbitrage.
pub const PROPOSER_INCLUSION_SHARE_BPS: u64 = 1_000;
/// Block `Gas` consumption (`100 Gas`) at which a non-system proposer earns the full `10%` inclusion share.
pub const PROPOSER_INCLUSION_TARGET_GAS: u64 = 100;

// =============================================================================
// E-RoT Single-Layer One-Hop `Gas` Constants (Zero External Fiat Oracle)
// =============================================================================

/// Security-aligned signing-capacity `Gas` matrix (`1 Gas` = 1 lightweight state capacity unit).
pub const GAS_COST_LIGHT_STATE: u64 = 1;
/// 7-day short-lived CQRP / AI Agent MTC entry (`104 Gas/year` — strongly favors dense MTC trees).
pub const GAS_COST_MTC_SHORTLIVED: u64 = 2;
/// 90-day standard MTC leaf entry / `PQ-ICCSA` registration & rotation.
pub const GAS_COST_MTC_ENTRY: u64 = 5;
/// Certificate / identity revocation is **prepaid at issuance (`0 Gas`)** for zero-friction WebPKI
/// emergency response upon key compromise.
pub const GAS_COST_REVOCATION: u64 = 0;
/// `9-of-13` ZK-bound `PQ-TKD` threshold derivation (high-margin confidential compute primitive).
pub const GAS_COST_PQ_TKD: u64 = 50;
/// Signed fallback submission carries a full FO-IBE ciphertext. Proposer system ops remain free.
pub const GAS_COST_BEACON_SEED: u64 = GAS_COST_PQ_TKD;
/// 7-day short-lived `9-of-13` threshold `ML-DSA-65` X.509 issuance (includes prepaid revocation).
pub const GAS_COST_THRESHOLD_X509_SHORTLIVED: u64 = 80;
/// 90-day standard `9-of-13` threshold `ML-DSA-65` X.509 issuance (includes 90d CRL + prepaid revocation).
pub const GAS_COST_THRESHOLD_X509: u64 = 120;

/// Maximum L1 state & bandwidth `Gas` consumed across transactions inside a single finalized block
/// (`RFC-005` §7.1 Bucket 1: `32,000` units, decoupled from Bucket 2 L2 threshold order concurrency).
pub const MAX_BLOCK_STATE_GAS: u64 = 32_000;
/// Canonical block `Gas` ceiling alias ([`MAX_BLOCK_STATE_GAS`]).
pub const MAX_BLOCK_GAS: u64 = MAX_BLOCK_STATE_GAS;
/// Maximum `PQ-TKD` extraction orders admitted per shard / master bucket inside a single block
/// (`RFC-005` §7.1 Bucket 2: `16` orders/block/shard = `8/s` steady-state per shard committee).
pub const MAX_BLOCK_TKD_ADMISSIONS_PER_SHARD: usize = 16;
/// Maximum threshold `ML-DSA-65` X.509 certificate issuance orders admitted inside a single block.
pub const MAX_BLOCK_X509_ADMISSIONS: usize = 64;
/// Hard ceiling on total L2 threshold orders (`PQ-TKD` + `X.509`) admitted inside a single block
/// (`RFC-005` §7.1 Bucket 2: prevents onboarding surges or `32,000` Gas blocks from flooding L2 MPC).
pub const MAX_BLOCK_TOTAL_THRESHOLD_ORDERS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ThresholdAdmissionBucket {
    X509,
    IdentityShard(u8, u16),
    Master(Hash256),
}

impl ThresholdAdmissionBucket {
    fn tkd(key: Hash256, purpose: Option<crate::pq_tkd::lifecycle::Purpose>) -> Self {
        use crate::pq_tkd::lifecycle::Purpose;
        match purpose {
            Some(Purpose::IdentitySharded {
                shard_prefix_bits,
                shard_id,
            }) => Self::IdentityShard(shard_prefix_bits, shard_id),
            Some(Purpose::Identity) => Self::IdentityShard(0, 0),
            _ => Self::Master(key),
        }
    }
}

/// Accepted orders in the current block, including extractions from previous key generations.
#[derive(Default)]
pub struct BlockThresholdAdmissions {
    total: usize,
    counts: BTreeMap<ThresholdAdmissionBucket, usize>,
}

impl BlockThresholdAdmissions {
    pub fn is_full(&self, bucket: ThresholdAdmissionBucket) -> bool {
        let limit = match bucket {
            ThresholdAdmissionBucket::X509 => MAX_BLOCK_X509_ADMISSIONS,
            _ => MAX_BLOCK_TKD_ADMISSIONS_PER_SHARD,
        };
        self.total >= MAX_BLOCK_TOTAL_THRESHOLD_ORDERS
            || self.counts.get(&bucket).copied().unwrap_or(0) >= limit
    }

    pub fn record(&mut self, bucket: ThresholdAdmissionBucket) {
        self.total += 1;
        *self.counts.entry(bucket).or_default() += 1;
    }
}

#[cfg(test)]
#[test]
fn rfc005_threshold_admissions_share_one_limit_across_shard_generations() {
    use crate::pq_tkd::lifecycle::Purpose;
    let shard = |id| {
        Some(Purpose::IdentitySharded {
            shard_prefix_bits: 2,
            shard_id: id,
        })
    };
    let old = ThresholdAdmissionBucket::tkd([1; 32], shard(2));
    let active = ThresholdAdmissionBucket::tkd([2; 32], shard(2));
    let mut admissions = BlockThresholdAdmissions::default();
    for i in 0..MAX_BLOCK_TKD_ADMISSIONS_PER_SHARD {
        let bucket = if i % 2 == 0 { old } else { active };
        assert!(!admissions.is_full(bucket));
        admissions.record(bucket);
    }
    assert!(admissions.is_full(old));
    assert!(admissions.is_full(active));
    assert!(!admissions.is_full(ThresholdAdmissionBucket::tkd([3; 32], shard(1))));
    assert!(!admissions.is_full(ThresholdAdmissionBucket::X509));
}

/// Hourly `Gas` window (`1,800` 2s slots = `1 hour`) for isolated `Ica` X.509 surge pricing and
/// macro anti-hoard mint capping.
pub const GAS_RATE_WINDOW_BLOCKS: u64 = 1_800;
/// BFT validator stake-weighted median `gas_price_urta` step interval (`7,200` 2s slots = `4 hours`,
/// 6 steps/day, `±12.5%` max step), re-anchoring across `5×` market moves within ~48 hours while damping wicks.
pub const GAS_PRICE_STEP_BLOCKS: u64 = 4 * GAS_RATE_WINDOW_BLOCKS;
/// Compatibility alias for [`GAS_PRICE_STEP_BLOCKS`].
pub const RESERVE_RATE_STEP_BLOCKS: u64 = GAS_PRICE_STEP_BLOCKS;
/// Minimum participating validator stake quorum (`66.67%` > `2/3` of total eligible validator stake)
/// required for `SetReserveGasRateVote` median updates to move `gas_price_urta`.
///
/// Steering a 50% median takes half of the participating stake, so a quorum of `q` lets `q / 2` of
/// all eligible stake decide the price. At `2/3` that is more than `1/3`, the same share BFT safety
/// already assumes is honest. Votes are standing: a validator votes once and only again to change it.
pub const GAS_PRICE_VOTE_QUORUM_BPS: u64 = 6_667;
/// Macro hourly `Gas` mint ceiling (`10,000,000 Gas/h`, `~17.4%` of theoretical L1 block capacity),
/// preventing a compromised whale from flash-minting multi-year `Gas` stockpiles at a temporarily
/// depressed `gas_price_urta` while leaving multi-shard `PQ-TKD` / enterprise onboarding unthrottled.
pub const MAX_HOURLY_GAS_MINT: u64 = 10_000_000;
/// Maximum congestion surge multiplier (`4×`) applied independently to unsharded `Ica` X.509 issuance
/// whenever hourly X.509 `Gas` demand exceeds `x509_target_gas_per_window`.
pub const X509_MAX_SURGE_MULTIPLIER: u64 = 4;
/// Default hourly `Gas` target for the unsharded `Ica` X.509 issuance bucket (`10,000 Gas/h` ≈
/// `83` 90-day X.509 certs/h before surge); governable via `G2`.
pub const DEFAULT_X509_TARGET_GAS_PER_WINDOW: u64 = 10_000;
/// Compatibility alias for [`DEFAULT_X509_TARGET_GAS_PER_WINDOW`].
pub const DEFAULT_TARGET_GAS_PER_WINDOW: u64 = DEFAULT_X509_TARGET_GAS_PER_WINDOW;
/// Maximum step per 4h epoch for `gas_price_urta` (`±12.5%` = `1/8`).
pub const GAS_RATE_MAX_CHANGE_DENOM: u64 = 8;

/// Genesis `RTA -> Gas` burn price (`0.01 RTA` per `1 Gas`).
pub const INITIAL_GAS_MINT_RATE_URTA: u64 = 10_000;
/// Absolute protocol minimum `RTA -> Gas` burn price floor (`0.0001 RTA` per `1 Gas`).
pub const MIN_GAS_MINT_RATE_URTA: u64 = 100;
/// Absolute protocol maximum `RTA -> Gas` burn price ceiling (`10.0 RTA` per `1 Gas`).
pub const MAX_GAS_MINT_RATE_URTA: u64 = 10 * MICRO_RTA;

/// Computes the stake-weighted 50% lower median of validator `gas_price_urta` votes (zero floating
/// point). It is only as manipulation-resistant as the turnout: callers must gate it on
/// [`GAS_PRICE_VOTE_QUORUM_BPS`] through [`compute_quorum_stake_weighted_median_rate`].
pub fn compute_stake_weighted_median_rate(votes: &[(u64, u64)]) -> Option<u64> {
    let mut entries: Vec<(u64, u128)> = votes
        .iter()
        .filter(|(_, w)| *w > 0)
        .map(|(r, w)| ((*r).clamp(MIN_GAS_MINT_RATE_URTA, MAX_GAS_MINT_RATE_URTA), *w as u128))
        .collect();
    if entries.is_empty() {
        return None;
    }
    entries.sort_by_key(|(r, _)| *r);
    let total_weight: u128 = entries.iter().map(|(_, w)| *w).sum();
    let mut acc: u128 = 0;
    for (rate, weight) in entries {
        acc += weight;
        if acc.saturating_mul(2) >= total_weight {
            return Some(rate);
        }
    }
    None
}

/// Quorum-gated stake-weighted 50% lower median: requires participating vote stake to reach at
/// least [`GAS_PRICE_VOTE_QUORUM_BPS`] (`66.67%` > `2/3`) of `total_eligible_stake`, so moving
/// `gas_price_urta` always takes more than `1/3` of eligible stake. Below the quorum the price holds.
pub fn compute_quorum_stake_weighted_median_rate(
    votes: &[(u64, u64)],
    total_eligible_stake: u128,
) -> Option<u64> {
    if total_eligible_stake == 0 {
        return None;
    }
    let participating_stake: u128 = votes.iter().map(|(_, w)| *w as u128).sum();
    if participating_stake.saturating_mul(10_000)
        < total_eligible_stake.saturating_mul(GAS_PRICE_VOTE_QUORUM_BPS as u128)
    {
        return None;
    }
    compute_stake_weighted_median_rate(votes)
}

/// Deterministic, single-layer zero-oracle on-chain `RTA -> Gas` BME price & X.509 surge controller:
/// 1. **Unified `gas_price_urta`**: BFT validator quorum-gated stake-weighted 50% median price
///    (`SetReserveGasRateVote`), stepped at most `±12.5%` every 4h (`GAS_PRICE_STEP_BLOCKS`) within
///    `[MIN_GAS_MINT_RATE_URTA, MAX_GAS_MINT_RATE_URTA]`.
/// 2. **Isolated X.509 Surge (`1×..=4×`)**: Threshold X.509 `Gas` cost scales linearly above
///    `x509_target_gas_per_window` each 1h window without raising `gas_price_urta` for MTC / `PQ-TKD`.
/// 3. **Macro Anti-Hoard Cap**: Hourly `BurnRtaForGas` minting is bounded by `MAX_HOURLY_GAS_MINT`
///    (`10,000,000 Gas/h`), preventing multi-year flash-mint stockpiling at stale prices.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct GasRateState {
    /// Active 1h X.509 surge & anti-hoard window index (`slot / GAS_RATE_WINDOW_BLOCKS`).
    #[cbor(key = 1)]
    pub window_index: u64,
    /// Current unified burn price of `1 Gas` in `micro-RTA (uRTA)` (`100%` permanently burned on mint).
    #[cbor(key = 2)]
    pub gas_price_urta: u64,
    /// Target hourly `Gas` budget for unsharded `Ica` X.509 issuance (`GAS_RATE_WINDOW_BLOCKS` window).
    #[cbor(key = 3)]
    pub x509_target_gas_per_window: u64,
    /// Cumulative `Gas` minted by burning `RTA` in `window_index` (capped by `MAX_HOURLY_GAS_MINT`).
    #[cbor(key = 4)]
    pub window_gas_minted: u64,
    /// Active 4h step index (`slot / GAS_PRICE_STEP_BLOCKS`) for `gas_price_urta`.
    #[cbor(key = 6)]
    pub price_epoch: u64,
    /// Block height at which `window_index` opened (`0` at genesis); guarantees exact X.509 refund
    /// subtraction even when burst block heights decouple from 2-second wall-clock slots.
    #[cbor(key = 8)]
    #[serde(default)]
    pub window_open_height: u64,
    /// Cumulative `Gas` consumed specifically by unsharded `Ica` X.509 issuance in `window_index`,
    /// driving independent per-bucket X.509 surge pricing (`1×..=4×`).
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub window_x509_gas_consumed: u64,
}

impl GasRateState {
    pub fn genesis(start_height: u64) -> Self {
        Self {
            window_index: start_height / GAS_RATE_WINDOW_BLOCKS,
            gas_price_urta: INITIAL_GAS_MINT_RATE_URTA,
            x509_target_gas_per_window: DEFAULT_X509_TARGET_GAS_PER_WINDOW,
            window_gas_minted: 0,
            price_epoch: start_height / GAS_PRICE_STEP_BLOCKS,
            window_open_height: start_height,
            window_x509_gas_consumed: 0,
        }
    }

    /// Quotes the isolated per-bucket `Gas` cost for a threshold X.509 certificate request given
    /// `base_x509_gas` (`80` or `120 Gas`) against `self.x509_target_gas_per_window`.
    /// Remains `1.0×` while `window_x509_gas_consumed <= target`, and surges linearly up to
    /// `4×` (`X509_MAX_SURGE_MULTIPLIER`) under X.509 bucket overload.
    pub fn quote_x509_gas(&self, base_x509_gas: u64) -> Result<u64, String> {
        let tgt = self.x509_target_gas_per_window.max(1);
        if self.window_x509_gas_consumed <= tgt {
            return Ok(base_x509_gas);
        }
        let excess = (self.window_x509_gas_consumed - tgt) as u128;
        let surcharge = u64::try_from(
            (base_x509_gas as u128)
                .saturating_mul(excess)
                .div_ceil(tgt as u128),
        )
        .unwrap_or(u64::MAX);
        let cap = base_x509_gas
            .checked_mul(X509_MAX_SURGE_MULTIPLIER)
            .ok_or("X.509 surge cap overflow")?;
        Ok(base_x509_gas.saturating_add(surcharge).min(cap))
    }

    /// Macro hourly `Gas` mint ceiling (`MAX_HOURLY_GAS_MINT = 10,000,000 Gas/h`).
    pub fn max_mint_per_window(&self) -> u64 {
        MAX_HOURLY_GAS_MINT
    }

    /// Remaining mintable `Gas` headroom in the active 1h window.
    pub fn remaining_mint_capacity(&self) -> u64 {
        MAX_HOURLY_GAS_MINT.saturating_sub(self.window_gas_minted)
    }

    /// Exact `uRTA` required to burn-and-mint `gas_amount` at the active `gas_price_urta`.
    pub fn quote_burn_urta(&self, gas_amount: u64) -> Result<u64, String> {
        gas_amount
            .checked_mul(self.gas_price_urta)
            .ok_or_else(|| "gas burn quote overflow".to_string())
    }

    /// Single 4h-epoch clamped step (`±12.5%`) moving `current` toward `target_median`.
    pub fn step_gas_price(current: u64, target_median: Option<u64>) -> u64 {
        let cur = current.clamp(MIN_GAS_MINT_RATE_URTA, MAX_GAS_MINT_RATE_URTA);
        let Some(raw_tgt) = target_median else {
            return cur;
        };
        let tgt = raw_tgt.clamp(MIN_GAS_MINT_RATE_URTA, MAX_GAS_MINT_RATE_URTA);
        let max_step = (cur / GAS_RATE_MAX_CHANGE_DENOM).max(1);
        if tgt > cur {
            cur.saturating_add((tgt - cur).min(max_step))
                .min(MAX_GAS_MINT_RATE_URTA)
        } else if tgt < cur {
            cur.saturating_sub((cur - tgt).min(max_step))
                .max(MIN_GAS_MINT_RATE_URTA)
        } else {
            cur
        }
    }

    /// Compatibility alias for [`Self::step_gas_price`].
    pub fn step_reserve_rate(current: u64, target_median: Option<u64>) -> u64 {
        Self::step_gas_price(current, target_median)
    }

    /// Projected `gas_price_urta` at the next 4h step rollover given validator vote median.
    pub fn next_epoch_gas_price(&self, median_vote: Option<u64>) -> u64 {
        Self::step_gas_price(self.gas_price_urta, median_vote)
    }

    /// Pure forecast of the active `gas_price_urta` that will apply at `slot_index`.
    pub fn price_at_slot(&self, slot_index: u64, median_vote: Option<u64>) -> u64 {
        let mut copy = *self;
        copy.advance_to_slot_at_height(slot_index, slot_index, median_vote);
        copy.gas_price_urta
    }

    /// Convenience wrapper advancing closed windows/epochs up to `height` with optional vote median.
    pub fn advance_to_height_with_vote(&mut self, height: u64, median_vote: Option<u64>) {
        self.advance_to_slot_at_height(height, height, median_vote);
    }

    /// Deterministically advances 4h `gas_price_urta` epochs and 1h X.509/mint windows driven by
    /// 2-second wall-clock `slot_index`, recording `block_height` when a new 1h window opens.
    pub fn advance_to_slot_at_height(
        &mut self,
        slot_index: u64,
        block_height: u64,
        median_vote: Option<u64>,
    ) {
        self.gas_price_urta = self
            .gas_price_urta
            .clamp(MIN_GAS_MINT_RATE_URTA, MAX_GAS_MINT_RATE_URTA);
        let new_epoch = slot_index / GAS_PRICE_STEP_BLOCKS;
        if new_epoch > self.price_epoch {
            let elapsed_epochs = new_epoch - self.price_epoch;
            self.price_epoch = new_epoch;
            if let Some(tgt) = median_vote {
                let clamped_tgt = tgt.clamp(MIN_GAS_MINT_RATE_URTA, MAX_GAS_MINT_RATE_URTA);
                for _ in 0..elapsed_epochs {
                    let next = Self::step_gas_price(self.gas_price_urta, Some(clamped_tgt));
                    self.gas_price_urta = next;
                    if next == clamped_tgt {
                        break;
                    }
                }
            }
        }
        let new_window = slot_index / GAS_RATE_WINDOW_BLOCKS;
        if new_window > self.window_index {
            self.window_gas_minted = 0;
            self.window_x509_gas_consumed = 0;
            self.window_open_height = block_height;
            self.window_index = new_window;
        }
    }
}

// `AccountId` is re-exported from `crate::account_id` (16-byte strongly-typed newtype).

fn fixed_pow_1e9(mut base: u128, mut exp: u64) -> u128 {
    let mut res: u128 = EMISSION_DECAY_SCALE;
    while exp > 0 {
        if exp & 1 == 1 {
            res = res.saturating_mul(base) / EMISSION_DECAY_SCALE;
        }
        base = base.saturating_mul(base) / EMISSION_DECAY_SCALE;
        exp >>= 1;
    }
    res
}

/// Computes deterministic smooth 30-day exponential base block emission:
/// `R_tail + (R_init - R_tail) * 2^(-t / 2.5yr)` using pure integer fixed-point math (`zero f64`).
/// Decays smoothly from `1.00 RTA/slot` (`~14.39M RTA` gross in Year 1) down to perpetual
/// `0.25 RTA/slot` (`3.942M RTA/year`) tail security floor without cliff halving shocks.
pub fn block_base_emission_urta(height: u64) -> u64 {
    let steps = height / EMISSION_DECAY_STEP_BLOCKS;
    if steps >= 1_000 {
        return TAIL_BLOCK_REWARD_URTA;
    }
    let factor = fixed_pow_1e9(EMISSION_DECAY_STEP_MUL, steps);
    let span = (INITIAL_BLOCK_REWARD_URTA - TAIL_BLOCK_REWARD_URTA) as u128;
    TAIL_BLOCK_REWARD_URTA + ((span * factor) / EMISSION_DECAY_SCALE) as u64
}

/// Result of the five-pool E-RoT cap-at-mint emission settlement for one block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolSettlement {
    pub base_emission: u64,
    pub validator_pool_urta: u64,
    pub proposer_inclusion_bonus_urta: u64,
    pub signer_pool_urta: u64,
    pub archive_pool_urta: u64,
    pub treasury_pool_urta: u64,
    pub insurance_pool_urta: u64,
    pub burned_urta: u64,
    pub new_total_supply: u64,
    pub new_cum_burned: u64,
}

impl Chain {
    pub fn threshold_admission_bucket(
        &self,
        payload: &SystemPrimitivePayload,
    ) -> Option<ThresholdAdmissionBucket> {
        use SystemPrimitivePayload::*;
        let key = match payload {
            RequestThresholdX509Cert { .. } => return Some(ThresholdAdmissionBucket::X509),
            DeriveTkdByKey { master_key_id, .. } => **master_key_id,
            CallAppVaultDerive { .. } | CallTimelockDerive { .. } | DeriveTkdIdentityKey { .. } => {
                *self.threshold_accounting.master.master_key_id
            }
            _ => payload.governance_pulse_master()?,
        };
        Some(ThresholdAdmissionBucket::tkd(
            key,
            self.tkd_masters.get(&key).map(|m| m.purpose),
        ))
    }

    /// Computes live voting stake (`self_bonded + delegated_in`) for `validator`.
    pub fn effective_validator_stake_urta(&self, validator: &AccountId) -> u64 {
        Self::effective_validator_stake_on(&self.accounts, validator)
    }

    /// Computes live voting stake (`self_bonded + min(delegated_in, 20 * self_bonded)`) for `validator`
    /// on an account map, enforcing the 20× self-bond leverage ceiling so zero/tiny-bond proxy
    /// accounts cannot command disproportionate reserve-vote weight.
    pub(super) fn effective_validator_stake_on<A: MapRead<AccountId, PasskeyAccountState>>(
        accounts: &A,
        validator: &AccountId,
    ) -> u64 {
        accounts.map_get(validator).map_or(0, |a| {
            let self_bond = a.validator_bond();
            let capped_deleg = a
                .inbound_delegated()
                .min(self_bond.saturating_mul(MAX_VALIDATOR_DELEGATION_MULTIPLIER));
            self_bond.saturating_add(capped_deleg)
        })
    }

    /// Total eligible validator stake and live quorum-gated stake-weighted 50% median
    /// `gas_price_urta` vote (`>= 66.67%` of eligible validator stake required to move price).
    ///
    /// When `beacon_l1_validators` is populated, only active L1 roster members are eligible;
    /// otherwise (standalone devnet), all accounts with `validator_bond() > 0` are eligible.
    /// All eligible accounts are resident in RAM (`keep_account_resident`), requiring zero cold reads.
    pub fn current_gas_price_vote_quorum_summary(&self) -> (u128, u128, Option<u64>) {
        let (total_eligible, weighted): (u128, Vec<(u64, u64)>) =
            if !self.beacon_l1_validators.is_empty() {
                let total: u128 = self
                    .beacon_l1_validators
                    .iter()
                    .map(|id| Self::effective_validator_stake_on(&self.accounts, id) as u128)
                    .sum();
                let votes = self
                    .reserve_rate_votes
                    .iter()
                    .filter(|(acct, _)| self.beacon_l1_validators.contains(acct))
                    .map(|(acct, &rate)| {
                        (rate, Self::effective_validator_stake_on(&self.accounts, acct))
                    })
                    .filter(|(_, w)| *w > 0)
                    .collect();
                (total, votes)
            } else {
                let total: u128 = self
                    .accounts
                    .iter()
                    .filter(|(id, a)| !id.is_system_reserved() && a.validator_bond() > 0)
                    .map(|(id, _)| Self::effective_validator_stake_on(&self.accounts, id) as u128)
                    .sum();
                let votes = self
                    .reserve_rate_votes
                    .iter()
                    .filter(|(acct, _)| {
                        !acct.is_system_reserved()
                            && self
                                .accounts
                                .get(acct)
                                .is_some_and(|a| a.validator_bond() > 0)
                    })
                    .map(|(acct, &rate)| {
                        (rate, Self::effective_validator_stake_on(&self.accounts, acct))
                    })
                    .filter(|(_, w)| *w > 0)
                    .collect();
                (total, votes)
            };
        let participating: u128 = weighted.iter().map(|(_, w)| *w as u128).sum();
        let median = compute_quorum_stake_weighted_median_rate(&weighted, total_eligible);
        (total_eligible, participating, median)
    }

    /// Current live quorum-gated stake-weighted 50% median `gas_price_urta` vote.
    pub fn current_reserve_vote_median_urta(&self) -> Option<u64> {
        self.current_gas_price_vote_quorum_summary().2
    }

    /// Target treasury replenishment watermark cap (`10%` of current total supply).
    pub fn treasury_pool_cap_urta(&self) -> u64 {
        ((self.total_liquid_and_locked_supply_urta as u128 * TREASURY_POOL_CAP_BPS as u128)
            / 10_000u128) as u64
    }

    /// Target insurance reserve cap (`5%` of current total supply).
    pub fn insurance_pool_cap_urta(&self) -> u64 {
        ((self.total_liquid_and_locked_supply_urta as u128 * INSURANCE_POOL_CAP_BPS as u128)
            / 10_000u128) as u64
    }

    /// Target archive/mirror cosigner reserve cap (`2%` of current total supply).
    pub fn archive_pool_cap_urta(&self) -> u64 {
        ((self.total_liquid_and_locked_supply_urta as u128 * ARCHIVE_POOL_CAP_BPS as u128)
            / 10_000u128) as u64
    }

    /// Effective compliance audit treasury share in basis points (`0..=TREASURY_POOL_MAX_BPS`),
    /// defaulting to `POOL_SHARE_TREASURY_BPS` (`500`) unless overridden by `G2` governance.
    pub fn effective_treasury_pool_bps(&self) -> u64 {
        Self::treasury_pool_bps_for_records(self.records)
    }

    pub(crate) fn treasury_pool_bps_for_records(
        records: Option<crate::records::RecordsEconomics>,
    ) -> u64 {
        records
            .and_then(|r| r.protocol)
            .and_then(|p| p.treasury_pool_bps)
            .map_or(POOL_SHARE_TREASURY_BPS, |bps| {
                u64::from(bps).min(TREASURY_POOL_MAX_BPS)
            })
    }

    /// Effective minimum L2 threshold signer bond (`uRTA`), defaulting to `MIN_L2_SIGNER_BOND_URTA`
    /// unless raised by `G2` governance.
    pub fn effective_min_l2_signer_bond_urta(&self) -> u64 {
        Self::min_l2_signer_bond_for_records(self.records)
    }

    pub fn min_l2_signer_bond_for_records(
        records: Option<crate::records::RecordsEconomics>,
    ) -> u64 {
        records
            .and_then(|r| r.protocol)
            .map(|p| p.min_l2_signer_bond_urta)
            .filter(|&v| v >= MIN_L2_SIGNER_BOND_URTA)
            .unwrap_or(MIN_L2_SIGNER_BOND_URTA)
    }

    /// Self-bond an active L1 roster validator must keep, and a new roster member must hold.
    pub fn effective_min_l1_validator_bond_urta(&self) -> u64 {
        Self::min_l1_validator_bond_for_records(self.records)
    }

    pub fn min_l1_validator_bond_for_records(
        records: Option<crate::records::RecordsEconomics>,
    ) -> u64 {
        records
            .and_then(|r| r.protocol)
            .map_or(0, |p| p.min_l1_validator_bond_urta)
            .max(MIN_ACTIVE_L1_VALIDATOR_BOND_URTA)
    }

    /// Effective per-seat L2 signer bond cap counted toward `SIGNER_POOL` (`5 × effective_min_l2_signer_bond_urta`).
    pub fn effective_l2_reward_bond_cap_urta(&self) -> u64 {
        Self::l2_reward_bond_cap_for_records(self.records)
    }

    pub(crate) fn l2_reward_bond_cap_for_records(
        records: Option<crate::records::RecordsEconomics>,
    ) -> u64 {
        Self::min_l2_signer_bond_for_records(records).saturating_mul(MAX_L2_REWARD_BOND_MULTIPLIER)
    }

    /// Effective full-capacity L2 workload reference (`target_l2_workload_units`), defaulting to
    /// [`DEFAULT_TARGET_L2_WORKLOAD_UNITS`] (`160`) unless governed via `G2`.
    pub fn effective_target_l2_workload_units(&self) -> u64 {
        Self::target_l2_workload_units_for_records(self.records)
    }

    pub(crate) fn target_l2_workload_units_for_records(
        records: Option<crate::records::RecordsEconomics>,
    ) -> u64 {
        records
            .and_then(|r| r.protocol)
            .map(|p| p.target_l2_workload_units)
            .filter(|&v| {
                (MIN_GOVERNED_TARGET_L2_WORKLOAD_UNITS..=MAX_GOVERNED_TARGET_L2_WORKLOAD_UNITS)
                    .contains(&v)
            })
            .unwrap_or(DEFAULT_TARGET_L2_WORKLOAD_UNITS)
    }

    /// Forecast of the unified `RTA -> Gas` burn price (`uRTA` per `1 Gas`) applicable at UNIX
    /// timestamp `ts_ms` (wall-slot driven when `genesis_unix_ms > 0`, height-driven otherwise).
    pub fn gas_price_at_timestamp_ms(&self, ts_ms: u64) -> u64 {
        let med = self.current_reserve_vote_median_urta();
        let slot = if self.genesis_unix_ms > 0 {
            wall_slot(self.genesis_unix_ms, ts_ms.max(self.last_block_timestamp_ms))
        } else {
            self.height.saturating_add(1)
        };
        self.gas_rate.price_at_slot(slot, med)
    }

    /// Compatibility alias for [`Self::gas_price_at_timestamp_ms`].
    pub fn gas_mint_rate_at_timestamp_ms(&self, ts_ms: u64) -> u64 {
        self.gas_price_at_timestamp_ms(ts_ms)
    }

    /// Forecast of the `Gas` a threshold X.509 request with this base fee costs in the next block,
    /// including any congestion surge (measured against `x509_target_gas_per_window`).
    pub fn next_block_x509_gas(&self, base_x509_gas: u64) -> Result<u64, String> {
        let slot = if self.genesis_unix_ms > 0 {
            wall_slot(
                self.genesis_unix_ms,
                unix_now_ms().max(self.last_block_timestamp_ms),
            )
        } else {
            self.height.saturating_add(1)
        };
        if slot / GAS_RATE_WINDOW_BLOCKS > self.gas_rate.window_index {
            return Ok(base_x509_gas);
        }
        self.gas_rate.quote_x509_gas(base_x509_gas)
    }

    /// Live next-block prices served to clients by `/rpc/status`.
    pub fn next_block_gas_quote(&self) -> Result<crate::wire_codec::GasQuoteView, String> {
        Ok(crate::wire_codec::GasQuoteView {
            next_block_gas_price_urta: self.next_block_gas_price_urta(),
            next_block_threshold_x509: self.next_block_x509_gas(GAS_COST_THRESHOLD_X509)?,
            next_block_threshold_x509_shortlived: self
                .next_block_x509_gas(GAS_COST_THRESHOLD_X509_SHORTLIVED)?,
        })
    }

    /// Forecast of the projected [`GasRateState`] for the next block (advancing window counters
    /// and 4-hour price step if the wall slot / height crosses a boundary).
    pub fn projected_gas_rate(&self) -> GasRateState {
        let mut next = self.gas_rate;
        let next_h = self.height.saturating_add(1);
        let slot = if self.genesis_unix_ms > 0 {
            wall_slot(
                self.genesis_unix_ms,
                unix_now_ms().max(self.last_block_timestamp_ms),
            )
        } else {
            next_h
        };
        next.advance_to_slot_at_height(slot, next_h, self.current_reserve_vote_median_urta());
        next
    }

    /// Forecast of the unified `RTA -> Gas` burn price (`uRTA` per `1 Gas`) for the next block.
    pub fn next_block_gas_price_urta(&self) -> u64 {
        if self.genesis_unix_ms > 0 {
            self.gas_price_at_timestamp_ms(unix_now_ms())
        } else {
            let med = self.current_reserve_vote_median_urta();
            self.gas_rate
                .price_at_slot(self.height.saturating_add(1), med)
        }
    }

    /// Compatibility alias for [`Self::next_block_gas_price_urta`].
    pub fn next_block_gas_mint_rate_urta(&self) -> u64 {
        self.next_block_gas_price_urta()
    }

    /// Shared E-RoT five-pool Proof-of-Service distribution (`35 / <=40 / <=15 / <=5 / <=5`, with
    /// governed `treasury_pool_bps` trading off inside the `10%` treasury+insurance envelope):
    /// - 2 Active Work Pools: `VALIDATOR_POOL` (`35%`, incl. half-fee-capped proposer bonus) and
    ///   `SIGNER_POOL` (`raw_40% * min(active_l2_workload_units, target_l2_workload_units) / target_l2_workload_units`);
    /// - 3 Watermark Reserve Pools (all Cap-at-Mint by `%` of total supply): `ARCHIVE_POOL` (`<= 2%`),
    ///   `TREASURY_POOL` (`<= 10%`), and `INSURANCE_POOL` (`<= 5%`).
    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    pub(super) fn settle_five_pools_on<A: MapWrite<AccountId, PasskeyAccountState>>(
        &self,
        staged_accounts: &mut A,
        staged_rewards: &mut RewardLedgerOverlay,
        records: Option<crate::records::RecordsEconomics>,
        proposer_account: AccountId,
        block_gas_consumed: u64,
        active_gas_price_urta: u64,
        mut dirty_accounts: Option<&mut BTreeSet<AccountId>>,
        effective_slot: u64,
        emission_slots: u64,
        gas_mint_burned_urta: u64,
        tx_slash_burned_urta: u64,
    ) -> Result<PoolSettlement, String> {
        let treasury_bps = Self::treasury_pool_bps_for_records(records);
        let target_l2_units = Self::target_l2_workload_units_for_records(records);
        let active_l2_units = staged_rewards
            .header
            .active_l2_workload_units
            .min(target_l2_units);

        // Each paid slot increases the supply used to cap the next slot. Applying
        // any watermark percentage once to the batch would underpay a full pool.
        let mut new_total_supply = self
            .total_liquid_and_locked_supply_urta
            .checked_sub(gas_mint_burned_urta)
            .and_then(|s| s.checked_sub(tx_slash_burned_urta))
            .ok_or("supply conservation error")?;
        let opening_balance = |id| {
            staged_accounts
                .map_get(&id)
                .map(|a| a.liquid_urta)
                .ok_or("reward pool account missing")
        };
        let archive = opening_balance(self.archive_pool_account)?;
        let treasury = opening_balance(self.treasury_pool_account)?;
        let insurance = opening_balance(self.insurance_pool_account)?;
        let share = |amount: u64, bps: u64| ((amount as u128 * bps as u128) / 10_000) as u64;
        let mut base_emission = 0u64;
        let mut validator_pool_urta = 0u64;
        let mut signer_pool_urta = 0u64;
        let mut archive_pool_urta = 0u64;
        let mut treasury_pool_urta = 0u64;
        let mut insurance_pool_urta = 0u64;
        let mut remaining = emission_slots;
        while remaining > 0 {
            // Compute decay and rounding once per constant-rate segment.
            let slot = effective_slot.saturating_sub(remaining - 1);
            let len = remaining.min(EMISSION_DECAY_STEP_BLOCKS - slot % EMISSION_DECAY_STEP_BLOCKS);
            let base = block_base_emission_urta(slot);
            let val = share(base, POOL_SHARE_VALIDATOR_BPS);
            let raw_sig = share(base, POOL_SHARE_SIGNER_BPS);
            let sig = if target_l2_units == 0 {
                0
            } else {
                ((raw_sig as u128 * active_l2_units as u128) / (target_l2_units as u128)) as u64
            };
            let arc = share(base, POOL_SHARE_ARCHIVE_BPS);
            let treas = share(base, treasury_bps);
            let ins = base - val - raw_sig - arc - treas;
            let fixed = val + sig;

            let accrue = |sum: u64, amount: u64| {
                amount
                    .checked_mul(len)
                    .and_then(|n| sum.checked_add(n))
                    .ok_or("emission overflow")
            };
            base_emission = accrue(base_emission, base)?;
            validator_pool_urta = accrue(validator_pool_urta, val)?;
            signer_pool_urta = accrue(signer_pool_urta, sig)?;
            for _ in 0..len {
                new_total_supply = new_total_supply
                    .checked_add(fixed)
                    .ok_or("supply overflow")?;
                let mut credit_capped = |balance: u64, total: &mut u64, cap_bps, raw: u64| {
                    let cap = share(new_total_supply, cap_bps);
                    let credit = raw.min(cap.saturating_sub(balance).saturating_sub(*total));
                    *total = total.checked_add(credit).ok_or("pool overflow")?;
                    new_total_supply = new_total_supply
                        .checked_add(credit)
                        .ok_or("supply overflow")?;
                    Ok::<_, &str>(())
                };
                credit_capped(archive, &mut archive_pool_urta, ARCHIVE_POOL_CAP_BPS, arc)?;
                credit_capped(
                    treasury,
                    &mut treasury_pool_urta,
                    TREASURY_POOL_CAP_BPS,
                    treas,
                )?;
                credit_capped(
                    insurance,
                    &mut insurance_pool_urta,
                    INSURANCE_POOL_CAP_BPS,
                    ins,
                )?;
            }
            remaining -= len;
        }

        // Proposer inclusion bonus (`<= 10%` of ONE slot's validator share, proportional to
        // `block_gas_consumed` up to `PROPOSER_INCLUSION_TARGET_GAS`, and strictly capped at
        // `block_gas_consumed * active_gas_price_urta / 2` so self-paid filler transactions always
        // lose money at every `gas_price_urta` down to `MIN_GAS_MINT_RATE_URTA`).
        let proposer_can_receive = !proposer_account.is_system_reserved()
            && block_gas_consumed > 0
            && staged_accounts
                .map_get(&proposer_account)
                .is_some_and(|a| !a.is_unactivated_counterfactual());
        let proposer_inclusion_bonus_urta = if proposer_can_receive {
            let capped_gas = block_gas_consumed.min(PROPOSER_INCLUSION_TARGET_GAS) as u128;
            let num = ((validator_pool_urta / emission_slots.max(1)) as u128)
                * (PROPOSER_INCLUSION_SHARE_BPS as u128)
                * capped_gas;
            let den = 10_000u128 * (PROPOSER_INCLUSION_TARGET_GAS as u128);
            let raw_bonus = (num / den) as u64;
            let half_fee_cap = u64::try_from(
                (block_gas_consumed as u128).saturating_mul(active_gas_price_urta as u128) / 2,
            )
            .unwrap_or(u64::MAX);
            raw_bonus.min(half_fee_cap)
        } else {
            0
        };
        if proposer_inclusion_bonus_urta > 0 {
            let prop_acct = staged_accounts
                .map_get_mut(&proposer_account)
                .ok_or("proposer account missing")?;
            prop_acct.liquid_urta = prop_acct
                .liquid_urta
                .checked_add(proposer_inclusion_bonus_urta)
                .ok_or("proposer inclusion bonus overflow")?;
            if let Some(ref mut d) = dirty_accounts {
                d.insert(proposer_account);
            }
        }
        let f1_validator_pool_urta = validator_pool_urta - proposer_inclusion_bonus_urta;

        let validator_acct = staged_accounts
            .map_get_mut(&self.validator_pool_account)
            .ok_or("validator pool account missing")?;
        validator_acct.liquid_urta = validator_acct
            .liquid_urta
            .checked_add(f1_validator_pool_urta)
            .ok_or("validator reward overflow")?;
        let signer_acct = staged_accounts
            .map_get_mut(&self.signer_pool_account)
            .ok_or("signer pool account missing")?;
        signer_acct.liquid_urta = signer_acct
            .liquid_urta
            .checked_add(signer_pool_urta)
            .ok_or("signer reward overflow")?;
        let archive_acct = staged_accounts
            .map_get_mut(&self.archive_pool_account)
            .ok_or("archive pool account missing")?;
        archive_acct.liquid_urta = archive_acct
            .liquid_urta
            .checked_add(archive_pool_urta)
            .ok_or("archive reward overflow")?;
        let treasury_acct = staged_accounts
            .map_get_mut(&self.treasury_pool_account)
            .ok_or("treasury pool account missing")?;
        treasury_acct.liquid_urta = treasury_acct
            .liquid_urta
            .checked_add(treasury_pool_urta)
            .ok_or("treasury reward overflow")?;
        let ins_acct = staged_accounts
            .map_get_mut(&self.insurance_pool_account)
            .ok_or("insurance pool account missing")?;
        ins_acct.liquid_urta = ins_acct
            .liquid_urta
            .checked_add(insurance_pool_urta)
            .ok_or("insurance reward overflow")?;

        let new_cum_burned = self
            .cumulative_burned_urta
            .checked_add(gas_mint_burned_urta)
            .and_then(|c| c.checked_add(tx_slash_burned_urta))
            .ok_or("cumulative burn overflow")?;
        // Distribute using pre-block F1 stake weights so same-block `BondStake` cannot snipe
        // elapsed idle-slot emissions and same-block unbonders keep their accrued share.
        staged_rewards.distribute_block(f1_validator_pool_urta, signer_pool_urta)?;
        Ok(PoolSettlement {
            base_emission,
            validator_pool_urta,
            proposer_inclusion_bonus_urta,
            signer_pool_urta,
            archive_pool_urta,
            treasury_pool_urta,
            insurance_pool_urta,
            burned_urta: gas_mint_burned_urta,
            new_total_supply,
            new_cum_burned,
        })
    }

    /// Slashes a misbehaving validator/signer account (50% burned, 50% to the PKI Insurance Pool)
    /// and journals [`SystemOp::SlashValidator`] so the next block seals and replays it.
    /// Draws from `l1_self_bond_urta` first and spills into L1 `unbond_slots` so pending unbonds
    /// cannot evade slashing.
    pub fn slash_validator(
        &mut self,
        validator_account: AccountId,
        slash_urta: u64,
    ) -> Result<(u64, u64), String> {
        let burned = slash_urta / 2;
        let to_insurance = slash_urta - burned;
        self.apply_system_op(SystemOp::SlashValidator {
            account: validator_account,
            slash_urta,
        })?;
        Ok((burned, to_insurance))
    }

    pub(crate) fn slash_validator_inner(
        &mut self,
        validator_account: AccountId,
        slash_urta: u64,
        dirty: Option<&mut DirtyStateTracker>,
    ) -> Result<(u64, u64), String> {
        if validator_account.is_system_reserved() {
            return Err("ACCOUNT_ID_SYSTEM_RESERVED: cannot slash a system pool account".into());
        }
        // Compute every new value with checked arithmetic first, then apply atomically.
        let acct = self
            .accounts
            .get(&validator_account)
            .ok_or("unknown validator account")?;
        let (_, slashable) = acct.slashable(false)?;
        if slash_urta > slashable {
            return Err("slash amount exceeds validator bonded and unbonding stake".into());
        }
        let burned = slash_urta / 2;
        let to_insurance = slash_urta - burned;
        let new_insurance = self
            .accounts
            .get(&self.insurance_pool_account)
            .ok_or("insurance pool account missing")?
            .liquid_urta
            .checked_add(to_insurance)
            .ok_or("insurance pool overflow")?;
        let new_supply = self
            .total_liquid_and_locked_supply_urta
            .checked_sub(burned)
            .ok_or("total supply underflow")?;
        let new_cum_burned = self
            .cumulative_burned_urta
            .checked_add(burned)
            .ok_or("cumulative burn overflow")?;
        let new_cum_slashed = self
            .cumulative_slashed_urta
            .checked_add(slash_urta)
            .ok_or("cumulative slash overflow")?;
        self.system_stake_change(validator_account, 0, slash_urta, true, dirty)?;
        if let Some(a) = self.accounts.get_mut(&self.insurance_pool_account) {
            a.liquid_urta = new_insurance;
        }
        self.total_liquid_and_locked_supply_urta = new_supply;
        self.cumulative_burned_urta = new_cum_burned;
        self.cumulative_slashed_urta = new_cum_slashed;
        Ok((burned, to_insurance))
    }

    /// Total actively staked `RTA` (self-bonded + delegated) securing the PoS-BFT network.
    pub fn total_active_stake_urta(&self) -> u64 {
        self.staking_rewards.header.global.principal
    }

    /// Returns total stake delegated to `validator_account`.
    pub fn validator_delegated_stake_urta(&self, validator_account: &AccountId) -> u64 {
        self.accounts
            .get(validator_account)
            .map_or(0, AccountState::inbound_delegated)
    }
}
