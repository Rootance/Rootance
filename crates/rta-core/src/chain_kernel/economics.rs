//! Integer emission, Gas pricing, staking and pool settlement.

use super::*;

/// Fixed-point token precision: `1 QTN = 1_000_000 micro-QTN (uQTN)`.
pub const MICRO_QTN: u64 = 1_000_000;
/// Recommended minimum L1 validator/account PoS stake bond reference: `10.0 QTN`.
pub const ACCOUNT_STAKE_BOND_UQTN: u64 = 10 * MICRO_QTN;
/// Recommended minimum L2 threshold-HSM signer bond reference: `100.0 QTN` (higher liability tier).
pub const MIN_L2_SIGNER_BOND_UQTN: u64 = 100 * MICRO_QTN;
/// Mainnet genesis reference supply (`100,000,000 QTN`, fully vested/locked on-chain per spec).
pub const MAINNET_GENESIS_SUPPLY_UQTN: u64 = 100_000_000 * MICRO_QTN;
/// Mainnet genesis allocation shares in basis points (sum == `10_000`).
pub const GENESIS_ALLOC_ECOSYSTEM_BPS: u64 = 3_500; // 35% community, dev grants, mirror cold-start
pub const GENESIS_ALLOC_FOUNDATION_BPS: u64 = 2_000; // 20% non-profit Rootance Authority (Track A)
pub const GENESIS_ALLOC_TEAM_BPS: u64 = 1_800; // 18% core contributors (1y cliff + 4y linear)
pub const GENESIS_ALLOC_SUPPORTERS_BPS: u64 = 1_500; // 15% early infra/strategic supporters (1y + 3y)
pub const GENESIS_ALLOC_LIQUIDITY_BPS: u64 = 700; // 7% initial liquidity
pub const GENESIS_ALLOC_INSURANCE_SEED_BPS: u64 = 500; // 5% day-one INSURANCE_POOL seed (7% + 5% = 12%)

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
    let slash = compute_slash_amount_uqtn(slashable, bps);
    let from_bond = active.min(slash);
    let burned = slash / 2;
    Ok((from_bond, slash - from_bond, slash, burned, slash - burned))
}

/// Soft per-operator reward weight cap (`15%`) preserving multi-cloud & jurisdictional diversity.
pub const OPERATOR_REWARD_CAP_BPS: u64 = 1_500;

// =============================================================================
// E-RoT Smooth Exponential Emission + 30-Day EMA Burn Recycling + Five Pools
// =============================================================================

/// Initial base block emission at height 0: `1.50 QTN/block` (~21.35M QTN in Year 1 after smooth decay).
pub const INITIAL_BLOCK_REWARD_UQTN: u64 = 1_500_000;
/// Compatibility alias for [`INITIAL_BLOCK_REWARD_UQTN`].
pub const BASE_BLOCK_REWARD_UQTN: u64 = INITIAL_BLOCK_REWARD_UQTN;
/// Perpetual tail base block emission floor: `0.25 QTN/block` (`3.942M QTN/year`).
pub const TAIL_BLOCK_REWARD_UQTN: u64 = 250_000;
/// Smooth decay step interval: `30 days` (`1,296,000` 2s blocks) — eliminates cliff halving shocks.
pub const EMISSION_DECAY_STEP_BLOCKS: u64 = 30 * EPOCH_BLOCKS;
/// Fixed-point scale (`10^9`) for integer-only exponential decay.
pub const EMISSION_DECAY_SCALE: u128 = 1_000_000_000;
/// Exact 30-day decay multiplier `round(10^9 * 2^(-30 / 912.5))` for half-life `T_half = 2.5 years`.
pub const EMISSION_DECAY_STEP_MUL: u128 = 977_469_294;

/// Demand-elastic burn recycling ratio `α = 25%` (`2,500 bps`) of the 30-day EMA daily `QTN` burn.
/// The remaining `75%` is always permanently net-burned; strictly anti-self-dealing (EIP-1559).
pub const BURN_RECYCLE_BPS: u64 = 2_500;
/// Rolling EMA horizon (`30` daily epochs ≈ 30 days) smoothing recycled security budgets.
pub const BURN_EMA_WINDOW_EPOCHS: u64 = 30;

/// Five-pool Proof-of-Service distribution shares in basis points (sum == `10_000`).
pub const POOL_SHARE_VALIDATOR_BPS: u64 = 3_500; // 35% L1 PoS validators & multi-vantage dACME
pub const POOL_SHARE_SIGNER_BPS: u64 = 4_000; // 40% L2 threshold ML-DSA-65 / HSM & PQ-TKD
pub const POOL_SHARE_ARCHIVE_BPS: u64 = 1_500; // 15% MTC-CT archive & independent mirror cosigners
pub const POOL_SHARE_TREASURY_BPS: u64 = 700; // 7% compliance audit treasury (Track A WebTrust/HSM)
pub const POOL_SHARE_INSURANCE_BPS: u64 = 300; // 3% PKI misissuance insurance reserve
/// Hard protocol governance ceiling on the compliance audit treasury share (`10%`).
pub const TREASURY_POOL_MAX_BPS: u64 = 1_000;
/// Target reserve cap for `INSURANCE_POOL` (`5%` of total `QTN` supply); overflow is auto-burned!
pub const INSURANCE_POOL_CAP_BPS: u64 = 500;

// =============================================================================
// E-RoT Dual-Layer One-Hop `Gas` Constants (Zero External Fiat Oracle)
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

/// Additional per-window `Gas` target contributed by each active horizontal `PQ-TKD` shard beyond shard 0
/// (`RFC-005` §7.1: `T_per_shard = 100,000 Gas/h`).
pub const TKD_SHARD_WINDOW_GAS_CAPACITY: u64 = 100_000;

/// Dynamic `QTN -> Gas` rate-adjustment window (`1,800` 2s blocks ≈ `1 hour`).
pub const GAS_RATE_WINDOW_BLOCKS: u64 = 1_800;
/// Realistic genesis target signing capacity per 1-hour window (`10,000 Gas/h` ≈ `876k` X.509/yr
/// at 100-Gas equiv, or `17.52M` 90d MTC/yr); scales via governance as L2 HSM committees expand.
pub const DEFAULT_TARGET_GAS_PER_WINDOW: u64 = 10_000;
/// Hard per-window `Gas` mint cap multiplier (`2 × target_gas_per_window`), bounding hoard spikes.
pub const GAS_WINDOW_MINT_CAP_MULTIPLIER: u64 = 2;
/// Safe unspent `Gas` backlog buffer (`24` windows ≈ 24h of target signing capacity).
pub const GAS_OVERHANG_BUFFER_WINDOWS: u64 = 24;
/// Stock-Flow dual-pressure drain divisor (`K_drain = 8` windows): unspent `Gas` above the buffer
/// adds `max(0, liquid_gas_supply - buffer) / 8` to effective demand, defeating exact-target hoarding.
pub const GAS_OVERHANG_DRAIN_WINDOWS: u64 = 8;
/// Maximum step per window for `mint_rate_uqtn` and per 24h epoch for `reserve_rate_uqtn` (`±12.5%`).
pub const GAS_RATE_MAX_CHANGE_DENOM: u64 = 8;

/// Genesis `QTN -> Gas` burn rate & initial validator reserve floor (`0.01 QTN` per `1 Gas`).
pub const INITIAL_GAS_MINT_RATE_UQTN: u64 = 10_000;
/// Absolute protocol minimum `QTN -> Gas` burn rate floor (`0.0001 QTN` per `1 Gas`).
pub const MIN_GAS_MINT_RATE_UQTN: u64 = 100;
/// Absolute protocol maximum `QTN -> Gas` burn rate ceiling (`10.0 QTN` per `1 Gas`).
pub const MAX_GAS_MINT_RATE_UQTN: u64 = 10 * MICRO_QTN;

/// Computes the stake-weighted 50% lower median of validator `r_reserve` votes (`< 1/3` BFT safe
/// from both upward and downward Byzantine manipulation, zero floating point).
pub fn compute_stake_weighted_median_rate(votes: &[(u64, u64)]) -> Option<u64> {
    let mut entries: Vec<(u64, u128)> = votes
        .iter()
        .filter(|(_, w)| *w > 0)
        .map(|(r, w)| ((*r).clamp(MIN_GAS_MINT_RATE_UQTN, MAX_GAS_MINT_RATE_UQTN), *w as u128))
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

/// Deterministic 30-day EMA tracker for demand-elastic burn recycling (`α = 25%`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct EmissionEmaState {
    /// Active 24h epoch index (`height / EPOCH_BLOCKS`).
    #[cbor(key = 1)]
    pub ema_epoch: u64,
    /// Cumulative `uQTN` burned by `Gas` minting during `ema_epoch` (fed into EMA on epoch close).
    #[cbor(key = 2)]
    pub epoch_burned_uqtn: u64,
    /// Smoothed 30-day EMA of daily burned `uQTN`.
    #[cbor(key = 3)]
    pub ema_daily_burned_uqtn: u64,
}

impl EmissionEmaState {
    pub fn genesis(start_height: u64) -> Self {
        Self {
            ema_epoch: start_height / EPOCH_BLOCKS,
            epoch_burned_uqtn: 0,
            ema_daily_burned_uqtn: 0,
        }
    }

    /// Additional per-block security reward recycled from `ema_daily_burned_uqtn` (`α = 25%`).
    pub fn per_block_recycle_uqtn(&self) -> u64 {
        let num = (self.ema_daily_burned_uqtn as u128).saturating_mul(BURN_RECYCLE_BPS as u128);
        let den = 10_000u128 * (EPOCH_BLOCKS as u128);
        (num / den) as u64
    }

    /// Rolls closed 24h epochs into the 30-day integer EMA (`new = (ema * 29 + daily) / 30`).
    pub fn advance_to_height(&mut self, height: u64) {
        let new_epoch = height / EPOCH_BLOCKS;
        if new_epoch <= self.ema_epoch {
            return;
        }
        let n = BURN_EMA_WINDOW_EPOCHS as u128;
        self.ema_daily_burned_uqtn = ((self.ema_daily_burned_uqtn as u128)
            .saturating_mul(n - 1)
            .saturating_add(self.epoch_burned_uqtn as u128)
            / n) as u64;
        self.epoch_burned_uqtn = 0;
        let remaining_empty = new_epoch - self.ema_epoch - 1;
        self.ema_epoch = new_epoch;
        for _ in 0..remaining_empty {
            if self.ema_daily_burned_uqtn == 0 {
                break;
            }
            self.ema_daily_burned_uqtn =
                ((self.ema_daily_burned_uqtn as u128).saturating_mul(n - 1) / n) as u64;
        }
    }
}

/// Deterministic, dual-layer zero-oracle on-chain `QTN -> Gas` BME exchange-rate controller:
/// 1. **Lower Floor (`reserve_rate_uqtn`)**: BFT stake-weighted 50% median validator reserve vote
///    (updated every 24h epoch, clamped `±12.5%`). Prevents cold-start collapse without a fiat oracle.
/// 2. **Stock-Flow Dual-Pressure (`mint_rate_uqtn`)**: Adjusts every 1h window (`1,800` blocks) from
///    `max(minted, consumed) + overhang_pressure`, eliminating silent exact-target hoarding attacks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct GasRateState {
    /// Active 1h rate-adjustment window index (`height / GAS_RATE_WINDOW_BLOCKS`).
    #[cbor(key = 1)]
    pub window_index: u64,
    /// Current burn price of `1 Gas` in `micro-QTN (uQTN)` (`100%` permanently burned on mint).
    #[cbor(key = 2)]
    pub mint_rate_uqtn: u64,
    /// Target signing capacity (`Gas` per `GAS_RATE_WINDOW_BLOCKS` window).
    #[cbor(key = 3)]
    pub target_gas_per_window: u64,
    /// Cumulative `Gas` minted by burning `QTN` in `window_index`.
    #[cbor(key = 4)]
    pub window_gas_minted: u64,
    /// Cumulative `Gas` consumed by state/signing operations in `window_index`.
    #[cbor(key = 5)]
    pub window_gas_consumed: u64,
    /// Active 24h epoch index (`height / EPOCH_BLOCKS`) for `reserve_rate_uqtn`.
    #[cbor(key = 6)]
    pub reserve_epoch: u64,
    /// Dynamic BFT validator stake-weighted median reserve price floor (`uQTN` per `1 Gas`).
    #[cbor(key = 7)]
    pub reserve_rate_uqtn: u64,
    /// Block height at which `window_index` opened (`0` at genesis); guarantees exact refund
    /// subtraction even when burst block heights decouple from 2-second wall-clock slots.
    #[cbor(key = 8)]
    #[serde(default)]
    pub window_open_height: u64,
}

impl GasRateState {
    pub fn genesis(start_height: u64) -> Self {
        Self {
            window_index: start_height / GAS_RATE_WINDOW_BLOCKS,
            mint_rate_uqtn: INITIAL_GAS_MINT_RATE_UQTN,
            target_gas_per_window: DEFAULT_TARGET_GAS_PER_WINDOW,
            window_gas_minted: 0,
            window_gas_consumed: 0,
            reserve_epoch: start_height / EPOCH_BLOCKS,
            reserve_rate_uqtn: INITIAL_GAS_MINT_RATE_UQTN,
            window_open_height: start_height,
        }
    }

    /// Effective window target scaling linearly with active `PQ-TKD` horizontal shards (`RFC-005` §7.1):
    /// `T_eff = target_gas_per_window` when `active_tkd_shards <= 1`, or
    /// `target_gas_per_window + active_tkd_shards * TKD_SHARD_WINDOW_GAS_CAPACITY` when sharded.
    pub fn effective_target_gas_per_window_for_shards(&self, active_tkd_shards: usize) -> u64 {
        if active_tkd_shards <= 1 {
            self.target_gas_per_window
        } else {
            self.target_gas_per_window.saturating_add(
                (active_tkd_shards as u64).saturating_mul(TKD_SHARD_WINDOW_GAS_CAPACITY),
            )
        }
    }

    /// Maximum `Gas` that may be minted inside a single window (`2 × target_gas_per_window`).
    pub fn max_mint_per_window(&self) -> u64 {
        self.max_mint_per_window_for_shards(0)
    }

    /// Maximum `Gas` that may be minted inside a single window given `active_tkd_shards` (`RFC-005` §7.1).
    pub fn max_mint_per_window_for_shards(&self, active_tkd_shards: usize) -> u64 {
        self.effective_target_gas_per_window_for_shards(active_tkd_shards)
            .saturating_mul(GAS_WINDOW_MINT_CAP_MULTIPLIER)
    }

    /// Remaining mintable `Gas` headroom in the active window.
    pub fn remaining_mint_capacity(&self) -> u64 {
        self.remaining_mint_capacity_for_shards(0)
    }

    /// Remaining mintable `Gas` headroom in the active window given `active_tkd_shards`.
    pub fn remaining_mint_capacity_for_shards(&self, active_tkd_shards: usize) -> u64 {
        self.max_mint_per_window_for_shards(active_tkd_shards)
            .saturating_sub(self.window_gas_minted)
    }

    /// Safe unspent `Gas` backlog threshold (`24 × target_gas_per_window`).
    pub fn overhang_buffer_gas(&self) -> u64 {
        self.target_gas_per_window
            .saturating_mul(GAS_OVERHANG_BUFFER_WINDOWS)
    }

    /// Additional stock-pressure demand added when `liquid_gas_supply > overhang_buffer_gas()`.
    pub fn overhang_pressure_gas(&self, liquid_gas_supply: u64) -> u64 {
        let buffer = self.overhang_buffer_gas();
        if liquid_gas_supply <= buffer {
            0
        } else {
            ((liquid_gas_supply - buffer) / GAS_OVERHANG_DRAIN_WINDOWS).max(1)
        }
    }

    /// Active rate floor `max(MIN_GAS_MINT_RATE_UQTN, reserve_rate_uqtn)`.
    pub fn effective_floor_uqtn(&self) -> u64 {
        self.reserve_rate_uqtn
            .clamp(MIN_GAS_MINT_RATE_UQTN, MAX_GAS_MINT_RATE_UQTN)
    }

    /// Exact `uQTN` required to burn-and-mint `gas_amount` at the active window's `mint_rate_uqtn`.
    pub fn quote_burn_uqtn(&self, gas_amount: u64) -> Result<u64, String> {
        gas_amount
            .checked_mul(self.mint_rate_uqtn)
            .ok_or_else(|| "gas burn quote overflow".to_string())
    }

    /// Single-epoch clamped step (`±12.5%`) moving `current` toward `target_median`.
    pub fn step_reserve_rate(current: u64, target_median: Option<u64>) -> u64 {
        let cur = current.clamp(MIN_GAS_MINT_RATE_UQTN, MAX_GAS_MINT_RATE_UQTN);
        let Some(raw_tgt) = target_median else {
            return cur;
        };
        let tgt = raw_tgt.clamp(MIN_GAS_MINT_RATE_UQTN, MAX_GAS_MINT_RATE_UQTN);
        let max_step = (cur / GAS_RATE_MAX_CHANGE_DENOM).max(1);
        if tgt > cur {
            cur.saturating_add((tgt - cur).min(max_step))
                .min(MAX_GAS_MINT_RATE_UQTN)
        } else if tgt < cur {
            cur.saturating_sub((cur - tgt).min(max_step))
                .max(MIN_GAS_MINT_RATE_UQTN)
        } else {
            cur
        }
    }

    fn compute_step_rate(
        rate: u64,
        floor_rate: u64,
        target: u64,
        window_minted: u64,
        window_consumed: u64,
        liquid_gas_supply: u64,
    ) -> u64 {
        let floor = floor_rate.clamp(MIN_GAS_MINT_RATE_UQTN, MAX_GAS_MINT_RATE_UQTN);
        if target == 0 {
            return rate.clamp(floor, MAX_GAS_MINT_RATE_UQTN);
        }
        let denom = GAS_RATE_MAX_CHANGE_DENOM as u128;
        let max_step = ((rate / GAS_RATE_MAX_CHANGE_DENOM).max(1)) as u128;
        let buffer = target.saturating_mul(GAS_OVERHANG_BUFFER_WINDOWS);
        let overhang = if liquid_gas_supply > buffer {
            ((liquid_gas_supply - buffer) / GAS_OVERHANG_DRAIN_WINDOWS).max(1)
        } else {
            0
        };
        let flow = window_minted.max(window_consumed);
        let effective = flow.saturating_add(overhang);
        let target_u128 = target as u128;
        let rate_u128 = rate as u128;

        if effective > target {
            let excess = (effective - target) as u128;
            let raw_delta = rate_u128
                .saturating_mul(excess)
                / target_u128.saturating_mul(denom);
            let step = raw_delta.max(1).min(max_step);
            rate_u128
                .saturating_add(step)
                .clamp(floor as u128, MAX_GAS_MINT_RATE_UQTN as u128) as u64
        } else if effective < target {
            // Overhang brake: never decay downward while unspent Gas exceeds the 24h buffer.
            if liquid_gas_supply > buffer {
                return rate.clamp(floor, MAX_GAS_MINT_RATE_UQTN);
            }
            let slack = (target - effective) as u128;
            let raw_delta = rate_u128
                .saturating_mul(slack)
                / target_u128.saturating_mul(denom);
            let step = raw_delta.max(1).min(max_step);
            rate_u128
                .saturating_sub(step)
                .clamp(floor as u128, MAX_GAS_MINT_RATE_UQTN as u128) as u64
        } else {
            rate.clamp(floor, MAX_GAS_MINT_RATE_UQTN)
        }
    }

    /// Projected `mint_rate_uqtn` once the current 1h window closes under current counters.
    pub fn next_window_rate(&self, liquid_gas_supply: u64) -> u64 {
        Self::compute_step_rate(
            self.mint_rate_uqtn,
            self.reserve_rate_uqtn,
            self.target_gas_per_window,
            self.window_gas_minted,
            self.window_gas_consumed,
            liquid_gas_supply,
        )
    }

    /// Projected `reserve_rate_uqtn` at the next 24h epoch rollover given validator vote median.
    pub fn next_epoch_reserve_rate(&self, median_vote: Option<u64>) -> u64 {
        Self::step_reserve_rate(self.reserve_rate_uqtn, median_vote)
    }

    /// Pure forecast of the active `mint_rate_uqtn` that will apply at `height`.
    pub fn rate_at_height(
        &self,
        height: u64,
        liquid_gas_supply: u64,
        median_vote: Option<u64>,
    ) -> u64 {
        let mut copy = *self;
        copy.advance_to_height_with_reserve(height, liquid_gas_supply, median_vote);
        copy.mint_rate_uqtn
    }

    /// Convenience wrapper advancing closed windows with no validator reserve-vote change.
    pub fn advance_to_height(&mut self, height: u64, liquid_gas_supply: u64) {
        self.advance_to_height_with_reserve(height, liquid_gas_supply, None);
    }

    /// Deterministically advances 24h `reserve_rate_uqtn` epochs and 1h `mint_rate_uqtn` windows
    /// up to `height`.
    pub fn advance_to_height_with_reserve(
        &mut self,
        height: u64,
        liquid_gas_supply: u64,
        median_vote: Option<u64>,
    ) {
        self.advance_to_slot_at_height_with_reserve(height, height, liquid_gas_supply, median_vote);
    }

    /// Deterministically advances 24h `reserve_rate_uqtn` epochs and 1h `mint_rate_uqtn` windows
    /// driven by 2-second wall-clock `slot_index`, recording `block_height` when a new window opens.
    pub fn advance_to_slot_at_height_with_reserve(
        &mut self,
        slot_index: u64,
        block_height: u64,
        liquid_gas_supply: u64,
        median_vote: Option<u64>,
    ) {
        self.advance_to_slot_at_height_with_reserve_for_shards(
            slot_index,
            block_height,
            liquid_gas_supply,
            median_vote,
            0,
        );
    }

    /// Shard-aware variant scaling the 1h demand target linearly with active horizontal `PQ-TKD`
    /// shards (`RFC-005` §7.1); bit-identical to [`Self::advance_to_slot_at_height_with_reserve`]
    /// whenever `active_tkd_shards <= 1`.
    pub fn advance_to_slot_at_height_with_reserve_for_shards(
        &mut self,
        slot_index: u64,
        block_height: u64,
        liquid_gas_supply: u64,
        median_vote: Option<u64>,
        active_tkd_shards: usize,
    ) {
        let new_epoch = slot_index / EPOCH_BLOCKS;
        if new_epoch > self.reserve_epoch {
            let elapsed_epochs = new_epoch - self.reserve_epoch;
            self.reserve_epoch = new_epoch;
            if let Some(tgt) = median_vote {
                let clamped_tgt = tgt.clamp(MIN_GAS_MINT_RATE_UQTN, MAX_GAS_MINT_RATE_UQTN);
                for _ in 0..elapsed_epochs {
                    let next = Self::step_reserve_rate(self.reserve_rate_uqtn, Some(clamped_tgt));
                    self.reserve_rate_uqtn = next;
                    if next == clamped_tgt {
                        break;
                    }
                }
            }
        }
        let floor = self.effective_floor_uqtn();
        let new_window = slot_index / GAS_RATE_WINDOW_BLOCKS;
        if new_window <= self.window_index {
            self.mint_rate_uqtn = self.mint_rate_uqtn.clamp(floor, MAX_GAS_MINT_RATE_UQTN);
            return;
        }
        let effective_target = self.effective_target_gas_per_window_for_shards(active_tkd_shards);
        // Close the active 1h window using its recorded mint/consumption counters + stock overhang.
        self.mint_rate_uqtn = Self::compute_step_rate(
            self.mint_rate_uqtn,
            floor,
            effective_target,
            self.window_gas_minted,
            self.window_gas_consumed,
            liquid_gas_supply,
        );
        self.window_gas_minted = 0;
        self.window_gas_consumed = 0;
        self.window_open_height = block_height;
        let remaining_empty = new_window - self.window_index - 1;
        self.window_index = new_window;

        // Close any intervening empty 1h windows (short-circuiting at equilibrium/bounds).
        for _ in 0..remaining_empty {
            let next = Self::compute_step_rate(
                self.mint_rate_uqtn,
                floor,
                effective_target,
                0,
                0,
                liquid_gas_supply,
            );
            if next == self.mint_rate_uqtn {
                break;
            }
            self.mint_rate_uqtn = next;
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
/// Decays smoothly from `1.50 QTN/block` (`~21.35M QTN` in Year 1) down to perpetual
/// `0.25 QTN/block` (`3.942M QTN/year`) tail security floor without cliff halving shocks.
pub fn block_base_emission_uqtn(height: u64) -> u64 {
    let steps = height / EMISSION_DECAY_STEP_BLOCKS;
    if steps >= 1_000 {
        return TAIL_BLOCK_REWARD_UQTN;
    }
    let factor = fixed_pow_1e9(EMISSION_DECAY_STEP_MUL, steps);
    let span = (INITIAL_BLOCK_REWARD_UQTN - TAIL_BLOCK_REWARD_UQTN) as u128;
    TAIL_BLOCK_REWARD_UQTN + ((span * factor) / EMISSION_DECAY_SCALE) as u64
}

/// Result of the five-pool E-RoT emission settlement for one block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolSettlement {
    pub base_emission: u64,
    pub burn_recycled_uqtn: u64,
    pub validator_pool_uqtn: u64,
    pub signer_pool_uqtn: u64,
    pub archive_pool_uqtn: u64,
    pub treasury_pool_uqtn: u64,
    pub insurance_pool_uqtn: u64,
    pub insurance_overflow_burned_uqtn: u64,
    pub burned_uqtn: u64,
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
    pub fn effective_validator_stake_uqtn(&self, validator: &AccountId) -> u64 {
        Self::effective_validator_stake_on(&self.accounts, self.delegations.iter(), validator)
    }

    /// Computes live voting stake (`self_bonded + delegated_in`) for `validator` on an account map.
    pub(super) fn effective_validator_stake_on<'d, A: MapRead<AccountId, PasskeyAccountState>>(
        accounts: &A,
        delegations: impl Iterator<Item = (&'d (AccountId, AccountId), &'d u64)>,
        validator: &AccountId,
    ) -> u64 {
        if let Some(s) = accounts
            .map_get(validator)
            .and_then(|a| a.stake_sheet.as_ref())
        {
            return s
                .l1_self_bond_uqtn
                .checked_add(s.inbound_delegated_uqtn)
                .expect("validated stake supply");
        }
        let self_bond = accounts
            .map_get(validator)
            .map(|a| a.locked_bond_uqtn)
            .unwrap_or(0);
        let del_in = delegations
            .filter(|((_, v), _)| v == validator)
            .fold(0u64, |acc, (_, &amt)| acc.saturating_add(amt));
        self_bond.saturating_add(del_in)
    }

    /// Current live stake-weighted 50% median `r_reserve` vote across all active validators.
    pub fn current_reserve_vote_median_uqtn(&self) -> Option<u64> {
        let weighted: Vec<(u64, u64)> = self
            .reserve_rate_votes
            .iter()
            .map(|(acct, &rate)| {
                (
                    rate,
                    Self::effective_validator_stake_on(
                        &self.accounts,
                        self.delegations.iter(),
                        acct,
                    ),
                )
            })
            .filter(|(_, w)| *w > 0)
            .collect();
        compute_stake_weighted_median_rate(&weighted)
    }

    pub(super) fn reserve_vote_median_overlay(
        accounts: &OverlayMap<'_, AccountId, PasskeyAccountState>,
        delegations: &OverlayMap<'_, (AccountId, AccountId), u64>,
        votes: &OverlayMap<'_, AccountId, u64>,
    ) -> Option<u64> {
        let weighted: Vec<(u64, u64)> = votes
            .iter()
            .map(|(acct, &rate)| {
                (
                    rate,
                    Self::effective_validator_stake_on(accounts, delegations.iter(), acct),
                )
            })
            .filter(|(_, w)| *w > 0)
            .collect();
        compute_stake_weighted_median_rate(&weighted)
    }

    /// Target insurance reserve cap (`5%` of current total supply).
    pub fn insurance_pool_cap_uqtn(&self) -> u64 {
        ((self.total_liquid_and_locked_supply_uqtn as u128 * INSURANCE_POOL_CAP_BPS as u128)
            / 10_000u128) as u64
    }

    /// Read-only projection for quotes and status. The ledger stores the base target.
    pub(crate) fn projected_gas_rate(&self) -> GasRateState {
        GasRateState {
            target_gas_per_window: self
                .gas_rate
                .effective_target_gas_per_window_for_shards(self.active_tkd_shard_count()),
            ..self.gas_rate
        }
    }

    /// Forecast of the `QTN -> Gas` burn rate (`uQTN` per `1 Gas`) applicable at UNIX timestamp
    /// `ts_ms` (wall-slot driven when `genesis_unix_ms > 0`, height-driven otherwise — `B19`).
    pub fn gas_mint_rate_at_timestamp_ms(&self, ts_ms: u64) -> u64 {
        let med = self.current_reserve_vote_median_uqtn();
        let slot = if self.genesis_unix_ms > 0 {
            wall_slot(self.genesis_unix_ms, ts_ms.max(self.last_block_timestamp_ms))
        } else {
            self.height.saturating_add(1)
        };
        self.projected_gas_rate()
            .rate_at_height(slot, self.liquid_gas_supply(), med)
    }

    /// Forecast of the `QTN -> Gas` burn rate (`uQTN` per `1 Gas`) applicable to the next block.
    pub fn next_block_gas_mint_rate_uqtn(&self) -> u64 {
        if self.genesis_unix_ms > 0 {
            self.gas_mint_rate_at_timestamp_ms(unix_now_ms())
        } else {
            let med = self.current_reserve_vote_median_uqtn();
            self.projected_gas_rate()
                .rate_at_height(self.height.saturating_add(1), self.liquid_gas_supply(), med)
        }
    }

    /// Shared E-RoT five-pool Proof-of-Service distribution (`35 / 40 / 15 / 7 / 3`) with
    /// 30-day EMA burn recycling (`α = 25%`) and `INSURANCE_POOL` `5%` supply cap auto-burn.
    /// E-RoT emission settlement for one block: base emission and EMA burn recycling for every
    /// elapsed slot (`emission_slots`), the 35/40/15/7/3 split, the 5% insurance cap auto-burn,
    /// and the pro-rata distribution of the validator and signer pools to stakers.
    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    pub(super) fn settle_five_pools_on<A: MapWrite<AccountId, PasskeyAccountState>>(
        &self,
        staged_accounts: &mut A,
        staged_ema: &mut EmissionEmaState,
        staged_rewards: &mut RewardLedgerOverlay<'_>,
        dirty_rewards: Option<&mut BTreeSet<AccountId>>,
        effective_slot: u64,
        emission_slots: u64,
        gas_mint_burned_uqtn: u64,
        tx_slash_burned_uqtn: u64,
    ) -> Result<PoolSettlement, String> {
        // `B13`: Split elapsed `[first_paid_slot..=effective_slot]` across `EPOCH_BLOCKS` day
        // boundaries so cross-day catch-up applies each day's exact EMA burn-recycling rate
        // identically to per-block settlement (at most 2 segments since `emission_slots <= 1_800`).
        let mut base_emission = 0u64;
        let mut burn_recycled_uqtn = 0u64;
        if emission_slots > 0 {
            let first_paid_slot = effective_slot.saturating_sub(emission_slots - 1);
            let mut cur = first_paid_slot;
            while cur <= effective_slot {
                staged_ema.advance_to_height(cur);
                let day_end = (cur / EPOCH_BLOCKS)
                    .saturating_add(1)
                    .saturating_mul(EPOCH_BLOCKS)
                    .saturating_sub(1)
                    .min(effective_slot);
                let seg_len = day_end - cur + 1;
                for s in cur..=day_end {
                    base_emission = base_emission
                        .checked_add(block_base_emission_uqtn(s))
                        .ok_or("base emission overflow")?;
                }
                let seg_recycle = staged_ema
                    .per_block_recycle_uqtn()
                    .checked_mul(seg_len)
                    .ok_or("burn recycle overflow")?;
                burn_recycled_uqtn = burn_recycled_uqtn
                    .checked_add(seg_recycle)
                    .ok_or("burn recycle overflow")?;
                if day_end == u64::MAX {
                    break;
                }
                cur = day_end + 1;
            }
        }
        staged_ema.advance_to_height(effective_slot);
        let gross_emission = base_emission
            .checked_add(burn_recycled_uqtn)
            .ok_or("gross emission overflow")?;

        // Accumulate this block's Gas-mint burn for the NEXT 24h epoch EMA close (zero self-dealing).
        staged_ema.epoch_burned_uqtn = staged_ema
            .epoch_burned_uqtn
            .checked_add(gas_mint_burned_uqtn)
            .ok_or("epoch burn accumulator overflow")?;

        let validator_pool_uqtn =
            ((gross_emission as u128 * POOL_SHARE_VALIDATOR_BPS as u128) / 10_000u128) as u64;
        let signer_pool_uqtn =
            ((gross_emission as u128 * POOL_SHARE_SIGNER_BPS as u128) / 10_000u128) as u64;
        let archive_pool_uqtn =
            ((gross_emission as u128 * POOL_SHARE_ARCHIVE_BPS as u128) / 10_000u128) as u64;
        let treasury_pool_uqtn =
            ((gross_emission as u128 * POOL_SHARE_TREASURY_BPS as u128) / 10_000u128) as u64;
        let raw_insurance_uqtn = gross_emission
            - validator_pool_uqtn
            - signer_pool_uqtn
            - archive_pool_uqtn
            - treasury_pool_uqtn;

        let pre_overflow_supply = self
            .total_liquid_and_locked_supply_uqtn
            .checked_add(gross_emission)
            .and_then(|s| s.checked_sub(gas_mint_burned_uqtn))
            .and_then(|s| s.checked_sub(tx_slash_burned_uqtn))
            .ok_or("supply conservation error")?;
        let insurance_cap =
            ((pre_overflow_supply as u128 * INSURANCE_POOL_CAP_BPS as u128) / 10_000u128) as u64;
        let cur_ins = staged_accounts
            .map_get(&self.insurance_pool_account)
            .ok_or("insurance pool account missing")?
            .liquid_uqtn;
        let headroom = insurance_cap.saturating_sub(cur_ins);
        let insurance_pool_uqtn = raw_insurance_uqtn.min(headroom);
        let insurance_overflow_burned_uqtn = raw_insurance_uqtn - insurance_pool_uqtn;

        // 35% validator pool: reserved in VALIDATOR_POOL and distributed to stakers below (it used to
        // be credited to the system proposer account, where it was permanently locked).
        let validator_acct = staged_accounts
            .map_get_mut(&self.validator_pool_account)
            .ok_or("validator pool account missing")?;
        validator_acct.liquid_uqtn = validator_acct
            .liquid_uqtn
            .checked_add(validator_pool_uqtn)
            .ok_or("validator reward overflow")?;
        let signer_acct = staged_accounts
            .map_get_mut(&self.signer_pool_account)
            .ok_or("signer pool account missing")?;
        signer_acct.liquid_uqtn = signer_acct
            .liquid_uqtn
            .checked_add(signer_pool_uqtn)
            .ok_or("signer reward overflow")?;
        let archive_acct = staged_accounts
            .map_get_mut(&self.archive_pool_account)
            .ok_or("archive pool account missing")?;
        archive_acct.liquid_uqtn = archive_acct
            .liquid_uqtn
            .checked_add(archive_pool_uqtn)
            .ok_or("archive reward overflow")?;
        let treasury_acct = staged_accounts
            .map_get_mut(&self.treasury_pool_account)
            .ok_or("treasury pool account missing")?;
        treasury_acct.liquid_uqtn = treasury_acct
            .liquid_uqtn
            .checked_add(treasury_pool_uqtn)
            .ok_or("treasury reward overflow")?;
        let ins_acct = staged_accounts
            .map_get_mut(&self.insurance_pool_account)
            .ok_or("insurance pool account missing")?;
        ins_acct.liquid_uqtn = ins_acct
            .liquid_uqtn
            .checked_add(insurance_pool_uqtn)
            .ok_or("insurance reward overflow")?;

        let total_block_burned_uqtn = gas_mint_burned_uqtn
            .checked_add(insurance_overflow_burned_uqtn)
            .ok_or("block burn overflow")?;
        let new_total_supply = pre_overflow_supply
            .checked_sub(insurance_overflow_burned_uqtn)
            .ok_or("supply conservation overflow burn error")?;
        let new_cum_burned = self
            .cumulative_burned_uqtn
            .checked_add(total_block_burned_uqtn)
            .and_then(|c| c.checked_add(tx_slash_burned_uqtn))
            .ok_or("cumulative burn overflow")?;
        // Distribute using pre-block stake weights (`&self.accounts`) so same-block `BondStake`
        // cannot snipe elapsed idle-slot emissions and same-block unbonders keep accrued share.
        let touched = staged_rewards.distribute_block_tracking(
            &self.accounts,
            validator_pool_uqtn,
            signer_pool_uqtn,
        )?;
        if let Some(dr) = dirty_rewards {
            dr.extend(touched);
        }
        Ok(PoolSettlement {
            base_emission,
            burn_recycled_uqtn,
            validator_pool_uqtn,
            signer_pool_uqtn,
            archive_pool_uqtn,
            treasury_pool_uqtn,
            insurance_pool_uqtn,
            insurance_overflow_burned_uqtn,
            burned_uqtn: total_block_burned_uqtn,
            new_total_supply,
            new_cum_burned,
        })
    }

    /// Slashes a misbehaving validator/signer account (50% burned, 50% to the PKI Insurance Pool)
    /// and journals [`SystemOp::SlashValidator`] so the next block seals and replays it.
    /// Draws from `locked_bond_uqtn` first and spills into `unbonding_uqtn` so pending unbonds
    /// cannot evade slashing.
    pub fn slash_validator(
        &mut self,
        validator_account: AccountId,
        slash_uqtn: u64,
    ) -> Result<(u64, u64), String> {
        let burned = slash_uqtn / 2;
        let to_insurance = slash_uqtn - burned;
        self.apply_system_op(SystemOp::SlashValidator {
            account: validator_account,
            slash_uqtn,
        })?;
        Ok((burned, to_insurance))
    }

    pub(crate) fn slash_validator_inner(
        &mut self,
        validator_account: AccountId,
        slash_uqtn: u64,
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
        let (active, slashable) = acct.slashable(false)?;
        if slash_uqtn > slashable {
            return Err("slash amount exceeds validator bonded and unbonding stake".into());
        }
        let from_bond = active.min(slash_uqtn);
        let from_unbonding = slash_uqtn - from_bond;
        let new_bond = acct.locked_bond_uqtn - from_bond;
        let new_unbonding = acct.unbonding_uqtn - from_unbonding;
        let burned = slash_uqtn / 2;
        let to_insurance = slash_uqtn - burned;
        let new_insurance = self
            .accounts
            .get(&self.insurance_pool_account)
            .ok_or("insurance pool account missing")?
            .liquid_uqtn
            .checked_add(to_insurance)
            .ok_or("insurance pool overflow")?;
        let new_supply = self
            .total_liquid_and_locked_supply_uqtn
            .checked_sub(burned)
            .ok_or("total supply underflow")?;
        let new_cum_burned = self
            .cumulative_burned_uqtn
            .checked_add(burned)
            .ok_or("cumulative burn overflow")?;
        let new_cum_slashed = self
            .cumulative_slashed_uqtn
            .checked_add(slash_uqtn)
            .ok_or("cumulative slash overflow")?;
        if self.staking_rewards.g0.is_some() {
            self.system_stake_change(validator_account, 0, slash_uqtn, dirty)?;
        } else if let Some(mut a) = self.accounts.get_mut(&validator_account) {
            a.locked_bond_uqtn = new_bond;
            a.unbonding_uqtn = new_unbonding;
        }
        if let Some(mut a) = self.accounts.get_mut(&self.insurance_pool_account) {
            a.liquid_uqtn = new_insurance;
        }
        self.total_liquid_and_locked_supply_uqtn = new_supply;
        self.cumulative_burned_uqtn = new_cum_burned;
        self.cumulative_slashed_uqtn = new_cum_slashed;
        Ok((burned, to_insurance))
    }

    /// Total actively staked `QTN` (self-bonded + delegated) securing the PoS-BFT network.
    pub fn total_active_stake_uqtn(&self) -> u64 {
        if let Some(h) = &self.staking_rewards.g0 {
            return h.global.principal;
        }
        self.accounts.stakers().fold(0u64, |acc, a| {
            acc.saturating_add(a.locked_bond_uqtn)
                .saturating_add(a.delegated_uqtn)
        })
    }

    /// Returns total stake delegated to `validator_account`.
    pub fn validator_delegated_stake_uqtn(&self, validator_account: &AccountId) -> u64 {
        if let Some(s) = self.accounts.get(validator_account).and_then(|a| a.stake_sheet.as_ref()) {
            return s.inbound_delegated_uqtn;
        }
        self.delegations
            .iter()
            .filter(|((_, v), _)| v == validator_account)
            .fold(0u64, |acc, (_, &amt)| acc.saturating_add(amt))
    }
}
