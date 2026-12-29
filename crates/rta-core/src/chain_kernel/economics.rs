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
/// Recommended minimum L2 threshold-HSM signer bond floor (`Devnet`: `100.0 RTA`; governable via `G2`).
pub const MIN_L2_SIGNER_BOND_URTA: u64 = 100 * MICRO_RTA;
/// Mainnet production reference L1 active consensus validator self-bond (`10,000.0 RTA`).
pub const MAINNET_MIN_L1_VALIDATOR_BOND_URTA: u64 = 10_000 * MICRO_RTA;
/// Mainnet production reference L2 threshold committee signer self-bond (`100,000.0 RTA`).
pub const MAINNET_MIN_L2_SIGNER_BOND_URTA: u64 = 100_000 * MICRO_RTA;
/// Maximum governed `min_l2_signer_bond_urta` ceiling (`1,000,000.0 RTA`).
pub const MAX_GOVERNED_L2_SIGNER_BOND_URTA: u64 = 1_000_000 * MICRO_RTA;
/// Per-seat `SIGNER_POOL` effective bond cap multiplier (`5 × effective_min_l2_signer_bond_urta`),
/// preventing a single whale seat from crowding out independent threshold institutions.
pub const MAX_L2_REWARD_BOND_MULTIPLIER: u64 = 5;
/// Maximum inbound delegation multiple over a validator's own slashable `l1_self_bond_urta` (`20×`),
/// blocking low-self-bond proxy validators from commanding disproportionate consensus / vote weight.
pub const MAX_VALIDATOR_DELEGATION_MULTIPLIER: u64 = 20;
/// Mainnet genesis reference supply (`100,000,000 RTA`, fully vested/locked on-chain per spec).
pub const MAINNET_GENESIS_SUPPLY_URTA: u64 = 100_000_000 * MICRO_RTA;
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
// E-RoT Smooth Exponential Emission + 30-Day EMA Burn Recycling + Five Pools
// =============================================================================

/// Initial base block emission at height 0: `1.50 RTA/block` (~21.35M RTA in Year 1 after smooth decay).
pub const INITIAL_BLOCK_REWARD_URTA: u64 = 1_500_000;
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

/// Demand-elastic burn recycling ratio `α = 25%` (`2,500 bps`) of the 30-day EMA daily `RTA` burn.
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
/// Hard protocol governance ceiling on the compliance audit treasury share (`10%` = combined
/// `TREASURY_POOL + INSURANCE_POOL` budget so `G2` `treasury_pool_bps` trades off 1-for-1 with insurance).
pub const TREASURY_POOL_MAX_BPS: u64 = 1_000;
/// Target reserve cap for `INSURANCE_POOL` (`5%` of total `RTA` supply); overflow is auto-burned!
pub const INSURANCE_POOL_CAP_BPS: u64 = 500;
/// Target reserve cap for `ARCHIVE_POOL` (`2%` of total `RTA` supply); overflow above undisbursed
/// mirror-cosigner reserves is auto-burned instead of trapping dead tokens indefinitely.
pub const ARCHIVE_POOL_CAP_BPS: u64 = 200;
/// Maximum share of `validator_pool_urta` (`10%` = `1,000 bps`) paid directly to a non-system block
/// proposer proportional to `min(block_gas_consumed, PROPOSER_INCLUSION_TARGET_GAS)`, eliminating
/// empty-block free-riding without minting extra tokens or creating self-burn arbitrage.
pub const PROPOSER_INCLUSION_SHARE_BPS: u64 = 1_000;
/// Block `Gas` consumption (`100 Gas`) at which a non-system proposer earns the full `10%` inclusion share.
pub const PROPOSER_INCLUSION_TARGET_GAS: u64 = 100;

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

/// Dynamic `RTA -> Gas` rate-adjustment window (`1,800` 2s blocks ≈ `1 hour`).
pub const GAS_RATE_WINDOW_BLOCKS: u64 = 1_800;
/// Dynamic `reserve_rate_urta` BFT median step interval (`7,200` 2s slots = `4 hours`, 6 steps/day),
/// allowing fiat-cost re-anchoring across `5×` market moves within ~48 hours while damping wicks.
pub const RESERVE_RATE_STEP_BLOCKS: u64 = 4 * GAS_RATE_WINDOW_BLOCKS;
/// Maximum congestion surge multiplier (`4×`) applied independently to unsharded `Ica` X.509 issuance
/// whenever hourly X.509 `Gas` demand exceeds base `target_gas_per_window`.
pub const X509_MAX_SURGE_MULTIPLIER: u64 = 4;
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
/// Maximum step per window for `mint_rate_urta` and per 24h epoch for `reserve_rate_urta` (`±12.5%`).
pub const GAS_RATE_MAX_CHANGE_DENOM: u64 = 8;

/// Genesis `RTA -> Gas` burn rate & initial validator reserve floor (`0.01 RTA` per `1 Gas`).
pub const INITIAL_GAS_MINT_RATE_URTA: u64 = 10_000;
/// Absolute protocol minimum `RTA -> Gas` burn rate floor (`0.0001 RTA` per `1 Gas`).
pub const MIN_GAS_MINT_RATE_URTA: u64 = 100;
/// Absolute protocol maximum `RTA -> Gas` burn rate ceiling (`10.0 RTA` per `1 Gas`).
pub const MAX_GAS_MINT_RATE_URTA: u64 = 10 * MICRO_RTA;

/// Computes the stake-weighted 50% lower median of validator `r_reserve` votes (`< 1/3` BFT safe
/// from both upward and downward Byzantine manipulation, zero floating point).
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

/// Deterministic 30-day EMA tracker for demand-elastic burn recycling (`α = 25%`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct EmissionEmaState {
    /// Active 24h epoch index (`height / EPOCH_BLOCKS`).
    #[cbor(key = 1)]
    pub ema_epoch: u64,
    /// Cumulative `uRTA` burned by `Gas` minting during `ema_epoch` (fed into EMA on epoch close).
    #[cbor(key = 2)]
    pub epoch_burned_urta: u64,
    /// Smoothed 30-day EMA of daily burned `uRTA`.
    #[cbor(key = 3)]
    pub ema_daily_burned_urta: u64,
}

impl EmissionEmaState {
    pub fn genesis(start_height: u64) -> Self {
        Self {
            ema_epoch: start_height / EPOCH_BLOCKS,
            epoch_burned_urta: 0,
            ema_daily_burned_urta: 0,
        }
    }

    /// Additional per-block security reward recycled from `ema_daily_burned_urta` (`α = 25%`).
    pub fn per_block_recycle_urta(&self) -> u64 {
        let num = (self.ema_daily_burned_urta as u128).saturating_mul(BURN_RECYCLE_BPS as u128);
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
        self.ema_daily_burned_urta = ((self.ema_daily_burned_urta as u128)
            .saturating_mul(n - 1)
            .saturating_add(self.epoch_burned_urta as u128)
            / n) as u64;
        self.epoch_burned_urta = 0;
        let remaining_empty = new_epoch - self.ema_epoch - 1;
        self.ema_epoch = new_epoch;
        for _ in 0..remaining_empty {
            if self.ema_daily_burned_urta == 0 {
                break;
            }
            self.ema_daily_burned_urta =
                ((self.ema_daily_burned_urta as u128).saturating_mul(n - 1) / n) as u64;
        }
    }
}

/// Deterministic, dual-layer zero-oracle on-chain `RTA -> Gas` BME exchange-rate controller:
/// 1. **Lower Floor (`reserve_rate_urta`)**: BFT stake-weighted 50% median validator reserve vote
///    (updated every 24h epoch, clamped `±12.5%`). Prevents cold-start collapse without a fiat oracle.
/// 2. **Stock-Flow Dual-Pressure (`mint_rate_urta`)**: Adjusts every 1h window (`1,800` blocks) from
///    `max(minted, consumed) + overhang_pressure`, eliminating silent exact-target hoarding attacks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct GasRateState {
    /// Active 1h rate-adjustment window index (`height / GAS_RATE_WINDOW_BLOCKS`).
    #[cbor(key = 1)]
    pub window_index: u64,
    /// Current burn price of `1 Gas` in `micro-RTA (uRTA)` (`100%` permanently burned on mint).
    #[cbor(key = 2)]
    pub mint_rate_urta: u64,
    /// Target signing capacity (`Gas` per `GAS_RATE_WINDOW_BLOCKS` window).
    #[cbor(key = 3)]
    pub target_gas_per_window: u64,
    /// Cumulative `Gas` minted by burning `RTA` in `window_index`.
    #[cbor(key = 4)]
    pub window_gas_minted: u64,
    /// Cumulative `Gas` consumed by state/signing operations in `window_index`.
    #[cbor(key = 5)]
    pub window_gas_consumed: u64,
    /// Active 4h sub-epoch index (`slot / RESERVE_RATE_STEP_BLOCKS`) for `reserve_rate_urta`.
    #[cbor(key = 6)]
    pub reserve_epoch: u64,
    /// Dynamic BFT validator stake-weighted median reserve price floor (`uRTA` per `1 Gas`).
    #[cbor(key = 7)]
    pub reserve_rate_urta: u64,
    /// Block height at which `window_index` opened (`0` at genesis); guarantees exact refund
    /// subtraction even when burst block heights decouple from 2-second wall-clock slots.
    #[cbor(key = 8)]
    #[serde(default)]
    pub window_open_height: u64,
    /// Cumulative `Gas` consumed specifically by unsharded `Ica` X.509 issuance in `window_index`,
    /// driving independent per-bucket X.509 surge pricing even when `PQ-TKD` horizontal shards expand.
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub window_x509_gas_consumed: u64,
}

impl GasRateState {
    pub fn genesis(start_height: u64) -> Self {
        Self {
            window_index: start_height / GAS_RATE_WINDOW_BLOCKS,
            mint_rate_urta: INITIAL_GAS_MINT_RATE_URTA,
            target_gas_per_window: DEFAULT_TARGET_GAS_PER_WINDOW,
            window_gas_minted: 0,
            window_gas_consumed: 0,
            reserve_epoch: start_height / RESERVE_RATE_STEP_BLOCKS,
            reserve_rate_urta: INITIAL_GAS_MINT_RATE_URTA,
            window_open_height: start_height,
            window_x509_gas_consumed: 0,
        }
    }

    /// Quotes the isolated per-bucket `Gas` cost for a threshold X.509 certificate request given
    /// `base_x509_gas` (`80` or `120 Gas`) against the unsharded base `target_gas_per_window`.
    /// Remains `1.0×` while `window_x509_gas_consumed <= base_target`, and surges linearly up to
    /// `4×` (`X509_MAX_SURGE_MULTIPLIER`) under X.509 bucket overload regardless of `PQ-TKD` shards.
    pub fn quote_x509_gas(&self, base_x509_gas: u64, base_target: u64) -> Result<u64, String> {
        let tgt = base_target.max(1);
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

    /// Active rate floor `max(MIN_GAS_MINT_RATE_URTA, reserve_rate_urta)`.
    pub fn effective_floor_urta(&self) -> u64 {
        self.reserve_rate_urta
            .clamp(MIN_GAS_MINT_RATE_URTA, MAX_GAS_MINT_RATE_URTA)
    }

    /// Exact `uRTA` required to burn-and-mint `gas_amount` at the active window's `mint_rate_urta`.
    pub fn quote_burn_urta(&self, gas_amount: u64) -> Result<u64, String> {
        gas_amount
            .checked_mul(self.mint_rate_urta)
            .ok_or_else(|| "gas burn quote overflow".to_string())
    }

    /// Single-epoch clamped step (`±12.5%`) moving `current` toward `target_median`.
    pub fn step_reserve_rate(current: u64, target_median: Option<u64>) -> u64 {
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

    fn compute_step_rate(
        rate: u64,
        floor_rate: u64,
        target: u64,
        window_minted: u64,
        window_consumed: u64,
        liquid_gas_supply: u64,
    ) -> u64 {
        let floor = floor_rate.clamp(MIN_GAS_MINT_RATE_URTA, MAX_GAS_MINT_RATE_URTA);
        if target == 0 {
            return rate.clamp(floor, MAX_GAS_MINT_RATE_URTA);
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
                .clamp(floor as u128, MAX_GAS_MINT_RATE_URTA as u128) as u64
        } else if effective < target {
            // Overhang brake: never decay downward while unspent Gas exceeds the 24h buffer.
            if liquid_gas_supply > buffer {
                return rate.clamp(floor, MAX_GAS_MINT_RATE_URTA);
            }
            let slack = (target - effective) as u128;
            let raw_delta = rate_u128
                .saturating_mul(slack)
                / target_u128.saturating_mul(denom);
            let step = raw_delta.max(1).min(max_step);
            rate_u128
                .saturating_sub(step)
                .clamp(floor as u128, MAX_GAS_MINT_RATE_URTA as u128) as u64
        } else {
            rate.clamp(floor, MAX_GAS_MINT_RATE_URTA)
        }
    }

    /// Projected `mint_rate_urta` once the current 1h window closes under current counters.
    pub fn next_window_rate(&self, liquid_gas_supply: u64) -> u64 {
        Self::compute_step_rate(
            self.mint_rate_urta,
            self.reserve_rate_urta,
            self.target_gas_per_window,
            self.window_gas_minted,
            self.window_gas_consumed,
            liquid_gas_supply,
        )
    }

    /// Projected `reserve_rate_urta` at the next 24h epoch rollover given validator vote median.
    pub fn next_epoch_reserve_rate(&self, median_vote: Option<u64>) -> u64 {
        Self::step_reserve_rate(self.reserve_rate_urta, median_vote)
    }

    /// Pure forecast of the active `mint_rate_urta` that will apply at `height`.
    pub fn rate_at_height(
        &self,
        height: u64,
        liquid_gas_supply: u64,
        median_vote: Option<u64>,
    ) -> u64 {
        let mut copy = *self;
        copy.advance_to_height_with_reserve(height, liquid_gas_supply, median_vote);
        copy.mint_rate_urta
    }

    /// Convenience wrapper advancing closed windows with no validator reserve-vote change.
    pub fn advance_to_height(&mut self, height: u64, liquid_gas_supply: u64) {
        self.advance_to_height_with_reserve(height, liquid_gas_supply, None);
    }

    /// Deterministically advances 24h `reserve_rate_urta` epochs and 1h `mint_rate_urta` windows
    /// up to `height`.
    pub fn advance_to_height_with_reserve(
        &mut self,
        height: u64,
        liquid_gas_supply: u64,
        median_vote: Option<u64>,
    ) {
        self.advance_to_slot_at_height_with_reserve(height, height, liquid_gas_supply, median_vote);
    }

    /// Deterministically advances 24h `reserve_rate_urta` epochs and 1h `mint_rate_urta` windows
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
        let new_epoch = slot_index / RESERVE_RATE_STEP_BLOCKS;
        if new_epoch > self.reserve_epoch {
            let elapsed_epochs = new_epoch - self.reserve_epoch;
            self.reserve_epoch = new_epoch;
            if let Some(tgt) = median_vote {
                let clamped_tgt = tgt.clamp(MIN_GAS_MINT_RATE_URTA, MAX_GAS_MINT_RATE_URTA);
                for _ in 0..elapsed_epochs {
                    let next = Self::step_reserve_rate(self.reserve_rate_urta, Some(clamped_tgt));
                    self.reserve_rate_urta = next;
                    if next == clamped_tgt {
                        break;
                    }
                }
            }
        }
        let floor = self.effective_floor_urta();
        let new_window = slot_index / GAS_RATE_WINDOW_BLOCKS;
        if new_window <= self.window_index {
            self.mint_rate_urta = self.mint_rate_urta.clamp(floor, MAX_GAS_MINT_RATE_URTA);
            return;
        }
        let effective_target = self.effective_target_gas_per_window_for_shards(active_tkd_shards);
        // Close the active 1h window using its recorded mint/consumption counters + stock overhang.
        self.mint_rate_urta = Self::compute_step_rate(
            self.mint_rate_urta,
            floor,
            effective_target,
            self.window_gas_minted,
            self.window_gas_consumed,
            liquid_gas_supply,
        );
        self.window_gas_minted = 0;
        self.window_gas_consumed = 0;
        self.window_x509_gas_consumed = 0;
        self.window_open_height = block_height;
        let remaining_empty = new_window - self.window_index - 1;
        self.window_index = new_window;

        // Close any intervening empty 1h windows (short-circuiting at equilibrium/bounds).
        for _ in 0..remaining_empty {
            let next = Self::compute_step_rate(
                self.mint_rate_urta,
                floor,
                effective_target,
                0,
                0,
                liquid_gas_supply,
            );
            if next == self.mint_rate_urta {
                break;
            }
            self.mint_rate_urta = next;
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
/// Decays smoothly from `1.50 RTA/block` (`~21.35M RTA` in Year 1) down to perpetual
/// `0.25 RTA/block` (`3.942M RTA/year`) tail security floor without cliff halving shocks.
pub fn block_base_emission_urta(height: u64) -> u64 {
    let steps = height / EMISSION_DECAY_STEP_BLOCKS;
    if steps >= 1_000 {
        return TAIL_BLOCK_REWARD_URTA;
    }
    let factor = fixed_pow_1e9(EMISSION_DECAY_STEP_MUL, steps);
    let span = (INITIAL_BLOCK_REWARD_URTA - TAIL_BLOCK_REWARD_URTA) as u128;
    TAIL_BLOCK_REWARD_URTA + ((span * factor) / EMISSION_DECAY_SCALE) as u64
}

/// Result of the five-pool E-RoT emission settlement for one block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolSettlement {
    pub base_emission: u64,
    pub burn_recycled_urta: u64,
    pub validator_pool_urta: u64,
    pub proposer_inclusion_bonus_urta: u64,
    pub signer_pool_urta: u64,
    pub archive_pool_urta: u64,
    pub archive_overflow_burned_urta: u64,
    pub treasury_pool_urta: u64,
    pub insurance_pool_urta: u64,
    pub insurance_overflow_burned_urta: u64,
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

    /// Current live stake-weighted 50% median `r_reserve` vote across all active validators.
    /// System operations already updated the opening balances. All nonzero weights
    /// are resident, so former voters need no cold account reads or witnesses.
    pub fn current_reserve_vote_median_urta(&self) -> Option<u64> {
        let weighted: Vec<(u64, u64)> = self
            .reserve_rate_votes
            .iter()
            .map(|(acct, &rate)| (rate, Self::effective_validator_stake_on(&self.accounts, acct)))
            .filter(|(_, w)| *w > 0)
            .collect();
        compute_stake_weighted_median_rate(&weighted)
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
    /// defaulting to `POOL_SHARE_TREASURY_BPS` (`700`) unless overridden by `G2` governance.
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

    pub(crate) fn min_l2_signer_bond_for_records(
        records: Option<crate::records::RecordsEconomics>,
    ) -> u64 {
        records
            .and_then(|r| r.protocol)
            .map(|p| p.min_l2_signer_bond_urta)
            .filter(|&v| v >= MIN_L2_SIGNER_BOND_URTA)
            .unwrap_or(MIN_L2_SIGNER_BOND_URTA)
    }

    /// Effective per-seat L2 signer bond cap counted toward `SIGNER_POOL` (`5 × effective_min_l2_signer_bond_urta`).
    pub fn effective_l2_reward_bond_cap_urta(&self) -> u64 {
        self.effective_min_l2_signer_bond_urta()
            .saturating_mul(MAX_L2_REWARD_BOND_MULTIPLIER)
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

    /// Forecast of the `RTA -> Gas` burn rate (`uRTA` per `1 Gas`) applicable at UNIX timestamp
    /// `ts_ms` (wall-slot driven when `genesis_unix_ms > 0`, height-driven otherwise — `B19`).
    pub fn gas_mint_rate_at_timestamp_ms(&self, ts_ms: u64) -> u64 {
        let med = self.current_reserve_vote_median_urta();
        let slot = if self.genesis_unix_ms > 0 {
            wall_slot(self.genesis_unix_ms, ts_ms.max(self.last_block_timestamp_ms))
        } else {
            self.height.saturating_add(1)
        };
        self.projected_gas_rate()
            .rate_at_height(slot, self.liquid_gas_supply(), med)
    }

    /// Forecast of the `Gas` a threshold X.509 request with this base fee costs in the next block,
    /// including any congestion surge (measured against the unsharded base target).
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
        self.gas_rate
            .quote_x509_gas(base_x509_gas, self.gas_rate.target_gas_per_window)
    }

    /// Forecast of the `RTA -> Gas` burn rate (`uRTA` per `1 Gas`) applicable to the next block.
    pub fn next_block_gas_mint_rate_urta(&self) -> u64 {
        if self.genesis_unix_ms > 0 {
            self.gas_mint_rate_at_timestamp_ms(unix_now_ms())
        } else {
            let med = self.current_reserve_vote_median_urta();
            self.projected_gas_rate()
                .rate_at_height(self.height.saturating_add(1), self.liquid_gas_supply(), med)
        }
    }

    /// Shared E-RoT five-pool Proof-of-Service distribution (`35 / 40 / 15 / 7 / 3`, with governed
    /// `treasury_pool_bps` trading off inside the `10%` treasury+insurance envelope), 30-day EMA
    /// burn recycling (`α = 25%`), `ARCHIVE_POOL` `2%` & `INSURANCE_POOL` `5%` supply cap auto-burns,
    /// non-system proposer block-inclusion bonus (`<= 10%` of validator share), and F1 distribution.
    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    pub(super) fn settle_five_pools_on<A: MapWrite<AccountId, PasskeyAccountState>>(
        &self,
        staged_accounts: &mut A,
        staged_ema: &mut EmissionEmaState,
        staged_rewards: &mut RewardLedgerOverlay,
        records: Option<crate::records::RecordsEconomics>,
        proposer_account: AccountId,
        block_gas_consumed: u64,
        mut dirty_accounts: Option<&mut BTreeSet<AccountId>>,
        effective_slot: u64,
        emission_slots: u64,
        gas_mint_burned_urta: u64,
        tx_slash_burned_urta: u64,
    ) -> Result<PoolSettlement, String> {
        // `B13`: Split elapsed `[first_paid_slot..=effective_slot]` across `EPOCH_BLOCKS` day
        // boundaries so cross-day catch-up applies each day's exact EMA burn-recycling rate
        // identically to per-block settlement (at most 2 segments since `emission_slots <= 1_800`).
        let mut base_emission = 0u64;
        let mut burn_recycled_urta = 0u64;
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
                        .checked_add(block_base_emission_urta(s))
                        .ok_or("base emission overflow")?;
                }
                let seg_recycle = staged_ema
                    .per_block_recycle_urta()
                    .checked_mul(seg_len)
                    .ok_or("burn recycle overflow")?;
                burn_recycled_urta = burn_recycled_urta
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
            .checked_add(burn_recycled_urta)
            .ok_or("gross emission overflow")?;

        // Accumulate this block's Gas-mint burn for the NEXT 24h epoch EMA close (zero self-dealing).
        staged_ema.epoch_burned_urta = staged_ema
            .epoch_burned_urta
            .checked_add(gas_mint_burned_urta)
            .ok_or("epoch burn accumulator overflow")?;

        let treasury_bps = Self::treasury_pool_bps_for_records(records);
        let validator_pool_urta =
            ((gross_emission as u128 * POOL_SHARE_VALIDATOR_BPS as u128) / 10_000u128) as u64;
        let signer_pool_urta =
            ((gross_emission as u128 * POOL_SHARE_SIGNER_BPS as u128) / 10_000u128) as u64;
        let raw_archive_urta =
            ((gross_emission as u128 * POOL_SHARE_ARCHIVE_BPS as u128) / 10_000u128) as u64;
        let treasury_pool_urta =
            ((gross_emission as u128 * treasury_bps as u128) / 10_000u128) as u64;
        let raw_insurance_urta = gross_emission
            - validator_pool_urta
            - signer_pool_urta
            - raw_archive_urta
            - treasury_pool_urta;

        let pre_overflow_supply = self
            .total_liquid_and_locked_supply_urta
            .checked_add(gross_emission)
            .and_then(|s| s.checked_sub(gas_mint_burned_urta))
            .and_then(|s| s.checked_sub(tx_slash_burned_urta))
            .ok_or("supply conservation error")?;

        let archive_cap =
            ((pre_overflow_supply as u128 * ARCHIVE_POOL_CAP_BPS as u128) / 10_000u128) as u64;
        let cur_arc = staged_accounts
            .map_get(&self.archive_pool_account)
            .ok_or("archive pool account missing")?
            .liquid_urta;
        let archive_headroom = archive_cap.saturating_sub(cur_arc);
        let archive_pool_urta = raw_archive_urta.min(archive_headroom);
        let archive_overflow_burned_urta = raw_archive_urta - archive_pool_urta;

        let insurance_cap =
            ((pre_overflow_supply as u128 * INSURANCE_POOL_CAP_BPS as u128) / 10_000u128) as u64;
        let cur_ins = staged_accounts
            .map_get(&self.insurance_pool_account)
            .ok_or("insurance pool account missing")?
            .liquid_urta;
        let headroom = insurance_cap.saturating_sub(cur_ins);
        let insurance_pool_urta = raw_insurance_urta.min(headroom);
        let insurance_overflow_burned_urta = raw_insurance_urta - insurance_pool_urta;

        // Proposer inclusion bonus (`<= 10%` of ONE slot's validator share, proportional to
        // `block_gas_consumed` up to `PROPOSER_INCLUSION_TARGET_GAS`) paid directly to non-system
        // validator proposers so packing real user transactions strictly dominates producing empty
        // blocks. A catch-up block settles up to 1,800 slots at once; scaling the bonus with them
        // would make self-paid filler transactions profitable at the stakers' expense.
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
            (num / den) as u64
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

        // 35% validator pool (net of direct proposer inclusion share): reserved in VALIDATOR_POOL
        // and distributed to F1 stakers below.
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

        let total_block_burned_urta = gas_mint_burned_urta
            .checked_add(archive_overflow_burned_urta)
            .and_then(|b| b.checked_add(insurance_overflow_burned_urta))
            .ok_or("block burn overflow")?;
        let new_total_supply = pre_overflow_supply
            .checked_sub(archive_overflow_burned_urta)
            .and_then(|s| s.checked_sub(insurance_overflow_burned_urta))
            .ok_or("supply conservation overflow burn error")?;
        let new_cum_burned = self
            .cumulative_burned_urta
            .checked_add(total_block_burned_urta)
            .and_then(|c| c.checked_add(tx_slash_burned_urta))
            .ok_or("cumulative burn overflow")?;
        // Distribute using pre-block F1 stake weights so same-block `BondStake` cannot snipe
        // elapsed idle-slot emissions and same-block unbonders keep their accrued share.
        staged_rewards.distribute_block(f1_validator_pool_urta, signer_pool_urta)?;
        Ok(PoolSettlement {
            base_emission,
            burn_recycled_urta,
            validator_pool_urta,
            proposer_inclusion_bonus_urta,
            signer_pool_urta,
            archive_pool_urta,
            archive_overflow_burned_urta,
            treasury_pool_urta,
            insurance_pool_urta,
            insurance_overflow_burned_urta,
            burned_urta: total_block_burned_urta,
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
