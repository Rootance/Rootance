//! Deterministic per-master policy. All coordinates are finalized chain inputs.
//! A budget is an aggregate. The order/target owning each hold must be checked
//! by the caller (Protocol 21 reconciles pending holds against the queue).
use super::TkdIdentityScope;
use crate::{
    threshold::{Id, MASTER_LIMIT},
    time_util::days_from_civil,
};
use cbor2::Cbor;

pub const ATTEMPTS: u64 = 5;
pub const BASE_ENQUEUE_GAS: u64 = 5;
pub const MAINTENANCE: u64 = 4096;
pub const IDENTITY_CAP: u64 = MASTER_LIMIT / 4 * 3;
pub const BEACON_ROUNDS: u64 = 1 << 17;
pub const PULSE_SECONDS: u64 = 600;
/// Short-horizon (`0..1y`) public UTC pulse granularity (`10 minutes`).
pub const PULSE_SHORT_SECS: u64 = 600;
/// Medium-horizon (`1..5y`) public UTC pulse granularity (`1 hour`).
pub const PULSE_MEDIUM_SECS: u64 = 3_600;
/// Long-horizon (`5..30y`) public UTC pulse granularity (`1 day`).
pub const PULSE_LONG_SECS: u64 = 86_400;
/// Default shared retry insurance pool (`15%` of `MASTER_LIMIT = 157,286` attempts) for
/// `Purpose::UtcLong` masters so a single master covers 15 years at 600 s or 30 years tiered.
pub const RETRY_POOL_DEFAULT: u64 = (MASTER_LIMIT * 15) / 100;
/// Hard ceiling on long-horizon UTC master span in years.
pub const MAX_UTC_LONG_SPAN_YEARS: u8 = 30;
/// Maximum bit-prefix depth for consistent-prefix `Purpose::IdentitySharded` routing
/// (`1..=10` bits => `2..=1,024` parallel shards, `RFC-005` §6.2).
pub const MAX_TKD_SHARD_PREFIX_BITS: u8 = 10;
const SECS_PER_DAY: u64 = 86_400;
const SHORT_HORIZON_SECS: u64 = 365 * SECS_PER_DAY;
const MEDIUM_HORIZON_SECS: u64 = 5 * 365 * SECS_PER_DAY;

/// Validates a non-zero sharded `PQ-TKD` coordinate (`1 <= shard_prefix_bits <= 10`, `shard_id < 2^b`).
#[inline]
pub fn validate_tkd_shard_coordinate(shard_prefix_bits: u8, shard_id: u16) -> Result<(), String> {
    if !(1..=MAX_TKD_SHARD_PREFIX_BITS).contains(&shard_prefix_bits) {
        return Err(format!(
            "INVALID_TKD_SHARD_PREFIX_BITS: {shard_prefix_bits} (expected 1..={MAX_TKD_SHARD_PREFIX_BITS})"
        ));
    }
    if shard_id >= (1u16 << shard_prefix_bits) {
        return Err(format!(
            "INVALID_TKD_SHARD_ID: {shard_id} >= {}",
            1u16 << shard_prefix_bits
        ));
    }
    Ok(())
}

/// Deterministically maps an [`crate::account_id::AccountId`] onto its `PQ-TKD` shard `[0, 2^shard_prefix_bits)` using
/// the most-significant `shard_prefix_bits` bits of its 128-bit `SHA-256`-derived `AccountId` (`RFC-005` §6.2).
#[inline]
pub fn tkd_shard_for_account(
    acct: &crate::account_id::AccountId,
    shard_prefix_bits: u8,
) -> Result<u16, String> {
    if shard_prefix_bits > MAX_TKD_SHARD_PREFIX_BITS {
        return Err(format!(
            "INVALID_TKD_SHARD_PREFIX_BITS: {shard_prefix_bits} > {MAX_TKD_SHARD_PREFIX_BITS}"
        ));
    }
    if shard_prefix_bits == 0 {
        return Ok(0);
    }
    let raw = acct.as_bytes();
    Ok(u16::from_be_bytes([raw[0], raw[1]]) >> (16 - shard_prefix_bits))
}

/// Deterministically maps a verifiable-record [`crate::records::NamespaceOwner`] onto its `PQ-TKD` shard `[0, 2^b)`.
#[inline]
pub fn tkd_shard_for_ns_owner(
    ns_owner: &crate::records::NamespaceOwner,
    shard_prefix_bits: u8,
) -> Result<u16, String> {
    if shard_prefix_bits > MAX_TKD_SHARD_PREFIX_BITS {
        return Err(format!(
            "INVALID_TKD_SHARD_PREFIX_BITS: {shard_prefix_bits} > {MAX_TKD_SHARD_PREFIX_BITS}"
        ));
    }
    if shard_prefix_bits == 0 {
        return Ok(0);
    }
    match ns_owner {
        crate::records::NamespaceOwner::Account { owner_account } => {
            tkd_shard_for_account(owner_account, shard_prefix_bits)
        }
        crate::records::NamespaceOwner::SystemAuthority { authority_slug } => {
            use sha2::{Digest, Sha256};
            let d = Sha256::digest(authority_slug.as_bytes());
            Ok(u16::from_be_bytes([d[0], d[1]]) >> (16 - shard_prefix_bits))
        }
    }
}

/// Deterministically maps any `Purpose::Identity` / `Purpose::IdentitySharded` [`TkdIdentityScope`]
/// onto its `PQ-TKD` shard `[0, 2^shard_prefix_bits)`.
pub fn tkd_shard_for_scope(
    scope: &TkdIdentityScope,
    shard_prefix_bits: u8,
) -> Result<u16, String> {
    if shard_prefix_bits > MAX_TKD_SHARD_PREFIX_BITS {
        return Err(format!(
            "INVALID_TKD_SHARD_PREFIX_BITS: {shard_prefix_bits} > {MAX_TKD_SHARD_PREFIX_BITS}"
        ));
    }
    if shard_prefix_bits == 0 {
        return Ok(0);
    }
    match scope {
        TkdIdentityScope::AccountPrivate { owner } => {
            tkd_shard_for_account(owner, shard_prefix_bits)
        }
        TkdIdentityScope::AppStateGuarded { ns_owner, .. } => {
            tkd_shard_for_ns_owner(ns_owner, shard_prefix_bits)
        }
        TkdIdentityScope::VerifiedDomain { identity_uri } => {
            use sha2::{Digest, Sha256};
            let d = Sha256::digest(identity_uri.as_bytes());
            Ok(u16::from_be_bytes([d[0], d[1]]) >> (16 - shard_prefix_bits))
        }
        _ => Err("KEY_SCOPE_MISMATCH".into()),
    }
}

/// Returns `true` when two prefix-sharded regions `(bits_a, id_a)` and `(bits_b, id_b)` cover an
/// overlapping prefix interval (same shard or ancestor/descendant under power-of-2 shard splitting).
#[inline]
pub const fn tkd_shards_overlap(bits_a: u8, id_a: u16, bits_b: u8, id_b: u16) -> bool {
    if bits_a == bits_b {
        id_a == id_b
    } else if bits_a > bits_b {
        (id_a >> (bits_a - bits_b)) == id_b
    } else {
        (id_b >> (bits_b - bits_a)) == id_a
    }
}

/// Consensus-neutral WAN geo-affinity quorum selector for horizontally sharded `PQ-TKD` committees
/// (`RFC-005` §9.1).
///
/// Prefers same-region, lowest-RTT healthy replicas when forming an online `t`-of-`n` `SampleG` /
/// share-derivation quorum so inter-continental WAN RTT does not sit on the user's critical path,
/// while preserving consensus replay neutrality (replay verifies the recorded receipt, never who signed).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TkdShardAffinityPolicy {
    pub local_region: String,
    pub replica_regions: std::collections::BTreeMap<crate::shamir::NodeId, String>,
    pub replica_rtt_ewma_ms: std::collections::BTreeMap<crate::shamir::NodeId, u32>,
}

impl TkdShardAffinityPolicy {
    pub fn new(local_region: impl Into<String>) -> Self {
        Self {
            local_region: local_region.into(),
            replica_regions: std::collections::BTreeMap::new(),
            replica_rtt_ewma_ms: std::collections::BTreeMap::new(),
        }
    }

    pub fn record_replica(
        &mut self,
        node_id: crate::shamir::NodeId,
        region: impl Into<String>,
        rtt_ewma_ms: u32,
    ) {
        self.replica_regions.insert(node_id, region.into());
        self.replica_rtt_ewma_ms.insert(node_id, rtt_ewma_ms);
    }

    /// Selects an exact `threshold`-member quorum `S ⊆ live_members \ excluded`, prioritized by
    /// `(region != local_region, rtt_ewma_ms, node_id)` and returned in canonical ascending `NodeId` order.
    pub fn select_affinity_quorum(
        &self,
        threshold: usize,
        live_members: &[crate::shamir::NodeId],
        excluded: &std::collections::BTreeSet<crate::shamir::NodeId>,
    ) -> Result<Vec<crate::shamir::NodeId>, String> {
        if threshold < 2 || threshold > crate::pq_tkd::MAX_TKD_THRESHOLD {
            return Err(format!("INVALID_TKD_AFFINITY_THRESHOLD: {threshold}"));
        }
        let mut candidates: Vec<crate::shamir::NodeId> = live_members
            .iter()
            .copied()
            .filter(|&id| id != 0 && !excluded.contains(&id))
            .collect();
        candidates.sort_unstable();
        candidates.dedup();
        if candidates.len() < threshold {
            return Err(format!(
                "INSUFFICIENT_LIVE_SHARD_REPLICAS: have {}, need {threshold}",
                candidates.len()
            ));
        }
        candidates.sort_by_key(|id| {
            let remote = self
                .replica_regions
                .get(id)
                .map_or(true, |r| r != &self.local_region);
            let rtt = self.replica_rtt_ewma_ms.get(id).copied().unwrap_or(u32::MAX);
            (remote, rtt, *id)
        });
        candidates.truncate(threshold);
        candidates.sort_unstable();
        Ok(candidates)
    }
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// Explicit opt-in. The default legacy CLI continues to mean exact seconds.
pub fn public_pulse(earliest: u64) -> Result<u64, String> {
    earliest
        .div_ceil(PULSE_SECONDS)
        .checked_mul(PULSE_SECONDS)
        .ok_or_else(|| "TIMELOCK_OVERFLOW".into())
}

/// Tiered long-horizon public UTC pulse alignment relative to `now_unix_secs`:
/// - `< 1 year`: `600 s` (10-minute pulses)
/// - `1..5 years`: `3,600 s` (1-hour pulses)
/// - `>= 5 years`: `86,400 s` (1-day pulses)
pub fn tiered_public_pulse(now_unix_secs: u64, earliest: u64) -> Result<u64, String> {
    let horizon = earliest.saturating_sub(now_unix_secs);
    let step = if horizon < SHORT_HORIZON_SECS {
        PULSE_SHORT_SECS
    } else if horizon < MEDIUM_HORIZON_SECS {
        PULSE_MEDIUM_SECS
    } else {
        PULSE_LONG_SECS
    };
    earliest
        .div_ceil(step)
        .checked_mul(step)
        .ok_or_else(|| "TIMELOCK_OVERFLOW".into())
}

/// Exact integer count of tiered public pulses in `[start_unix_secs, end_unix_secs)` anchored at
/// `anchor_unix_secs` (`< 1y`: 600 s, `1..5y`: 3,600 s, `>= 5y`: 86,400 s).
pub fn count_tiered_pulses(
    start_unix_secs: u64,
    end_unix_secs: u64,
    anchor_unix_secs: u64,
) -> u64 {
    if end_unix_secs <= start_unix_secs {
        return 0;
    }
    let b1 = anchor_unix_secs.saturating_add(SHORT_HORIZON_SECS);
    let b2 = anchor_unix_secs.saturating_add(MEDIUM_HORIZON_SECS);
    let count_step = |lo: u64, hi: u64, step: u64| -> u64 {
        if hi <= lo {
            0
        } else {
            hi.div_ceil(step) - lo.div_ceil(step)
        }
    };
    let s1_end = end_unix_secs.min(b1);
    let s2_start = start_unix_secs.max(b1);
    let s2_end = end_unix_secs.min(b2);
    let s3_start = start_unix_secs.max(b2);
    count_step(start_unix_secs, s1_end, PULSE_SHORT_SECS)
        .saturating_add(count_step(s2_start, s2_end, PULSE_MEDIUM_SECS))
        .saturating_add(count_step(s3_start, end_unix_secs, PULSE_LONG_SECS))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub enum MasterLifecycleStatus {
    Active,
    ExtractOnly {
        #[cbor(key = 1)]
        sunset_height: u64,
    },
    Retired {
        #[cbor(key = 2)]
        retired_height: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub enum Purpose {
    Beacon {
        #[cbor(key = 1)]
        first: u64,
    },
    Utc {
        #[cbor(key = 2)]
        first_year: u16,
    },
    Height {
        #[cbor(key = 3)]
        start: u64,
        #[cbor(key = 4)]
        end: u64,
    },
    Identity,
    /// Long-horizon UTC timelock master (`1..=30` years) backed by `1x` scheduled base plus a
    /// shared `retry_pool` (and optional tiered `10m / 1h / 1d` public pulse schedule).
    UtcLong {
        #[cbor(key = 2)]
        first_year: u16,
        #[cbor(key = 5)]
        span_years: u8,
        #[cbor(key = 6)]
        tiered: bool,
    },
    /// Consistent-prefix horizontally sharded `Identity` master (`RFC-005` §6.2, `1..=10` prefix
    /// bits => `2..=1,024` independent shards routing by `AccountId` / `NamespaceOwner` prefix).
    IdentitySharded {
        #[cbor(key = 7)]
        shard_prefix_bits: u8,
        #[cbor(key = 8)]
        shard_id: u16,
    },
}

impl Purpose {
    #[inline]
    pub const fn is_identity(self) -> bool {
        matches!(self, Self::Identity | Self::IdentitySharded { .. })
    }

    #[inline]
    pub const fn is_identity_sharded(self) -> bool {
        matches!(self, Self::IdentitySharded { .. })
    }

    /// Returns `true` when two identity masters cover overlapping account-prefix keyspaces.
    #[inline]
    pub const fn identity_shard_overlaps(self, other: Self) -> bool {
        match (self, other) {
            (Self::Identity, Self::Identity)
            | (Self::Identity, Self::IdentitySharded { .. })
            | (Self::IdentitySharded { .. }, Self::Identity) => true,
            (
                Self::IdentitySharded {
                    shard_prefix_bits: ba,
                    shard_id: ia,
                },
                Self::IdentitySharded {
                    shard_prefix_bits: bb,
                    shard_id: ib,
                },
            ) => tkd_shards_overlap(ba, ia, bb, ib),
            _ => false,
        }
    }

    /// Check against every earlier publication of this purpose, including retired keys.
    pub fn follows(
        self,
        generation: u64,
        previous: Self,
        prev_generation: u64,
    ) -> Result<(), String> {
        use Purpose::*;
        let same = match (self, previous) {
            (Identity | IdentitySharded { .. }, Identity | IdentitySharded { .. }) => {
                if let (
                    IdentitySharded {
                        shard_prefix_bits: new_bits,
                        ..
                    },
                    IdentitySharded {
                        shard_prefix_bits: old_bits,
                        ..
                    },
                ) = (self, previous)
                {
                    if self.identity_shard_overlaps(previous) && new_bits < old_bits {
                        return Err("CANNOT_COARSEN_TKD_SHARD_PREFIX".into());
                    }
                } else if matches!((self, previous), (Identity, IdentitySharded { .. })) {
                    return Err("CANNOT_COARSEN_TKD_SHARD_PREFIX".into());
                }
                self.identity_shard_overlaps(previous)
            }
            (Height { .. }, Height { .. })
            | (Beacon { .. }, Beacon { .. })
            | (Utc { .. } | UtcLong { .. }, Utc { .. } | UtcLong { .. }) => true,
            _ => false,
        };
        if same {
            if let (Some(new), Some(old)) = (self.range()?, previous.range()?) {
                if new.start < old.end {
                    return Err("OVERLAPPING_TKD_MASTER_RANGE".into());
                }
            }
            if generation <= prev_generation {
                return Err("STALE_TKD_DIRECTORY".into());
            }
        }
        Ok(())
    }

    /// Half-open interval. No wall-clock/height conversion is allowed.
    pub fn range(self) -> Result<Option<std::ops::Range<u64>>, String> {
        let range = match self {
            Self::Identity => return Ok(None),
            Self::IdentitySharded {
                shard_prefix_bits,
                shard_id,
            } => {
                validate_tkd_shard_coordinate(shard_prefix_bits, shard_id)?;
                return Ok(None);
            }
            Self::Height { start, end } if start < end => start..end,
            Self::Beacon { first } if first != 0 => {
                first..first.checked_add(BEACON_ROUNDS).ok_or("ROUND_OVERFLOW")?
            }
            Self::Utc { first_year } if (1970..=9996).contains(&first_year) => {
                let jan = |year| days_from_civil(year, 1, 1) as u64 * 86_400;
                jan(i64::from(first_year))..jan(i64::from(first_year) + 3)
            }
            Self::UtcLong {
                first_year,
                span_years,
                ..
            } if (1..=MAX_UTC_LONG_SPAN_YEARS).contains(&span_years)
                && (1970..=9999 - u16::from(span_years)).contains(&first_year) =>
            {
                let jan = |year| days_from_civil(year, 1, 1) as u64 * 86_400;
                jan(i64::from(first_year))..jan(i64::from(first_year) + i64::from(span_years))
            }
            _ => return Err("INVALID_MASTER_RANGE".into()),
        };
        Ok(Some(range))
    }

    pub fn check_scope(self, scope: &TkdIdentityScope) -> Result<(), String> {
        use TkdIdentityScope::*;
        let coordinate = match (self, scope) {
            (Self::Beacon { .. }, BeaconRound { round }) => *round,
            (Self::Utc { .. } | Self::UtcLong { .. }, TimeLockUnixSec { unlock_unix_secs }) => {
                *unlock_unix_secs
            }
            (Self::Height { .. }, TimeLock { unlock_height }) => *unlock_height,
            (Self::Identity, AccountPrivate { .. } | VerifiedDomain { .. }) => return Ok(()),
            (Self::Identity, AppStateGuarded { .. }) => return scope.app_reference().map(|_| ()),
            (
                Self::IdentitySharded {
                    shard_prefix_bits,
                    shard_id,
                },
                AccountPrivate { .. } | VerifiedDomain { .. } | AppStateGuarded { .. },
            ) => {
                if matches!(scope, AppStateGuarded { .. }) {
                    scope.app_reference()?;
                }
                validate_tkd_shard_coordinate(shard_prefix_bits, shard_id)?;
                let target_shard = tkd_shard_for_scope(scope, shard_prefix_bits)?;
                if target_shard != shard_id {
                    return Err("TKD_SHARD_ROUTE_MISMATCH".into());
                }
                return Ok(());
            }
            _ => return Err("KEY_SCOPE_MISMATCH".into()),
        };
        if !self.range()?.is_some_and(|r| r.contains(&coordinate)) {
            return Err("KEY_SCOPE_MISMATCH".into());
        }
        Ok(())
    }

    /// Aligns `earliest` strictly onto this UTC master's budgeted public pulse grid so
    /// tiered long-horizon masters (`Purpose::UtcLong { tiered: true }`) never receive
    /// unbudgeted fine-grained pulses in years 2..30.
    pub fn align_public_pulse(self, earliest: u64) -> Result<u64, String> {
        match self {
            Self::Utc { .. } | Self::UtcLong { tiered: false, .. } => public_pulse(earliest),
            Self::UtcLong { tiered: true, .. } => {
                let range = self.range()?.ok_or("INVALID_MASTER_RANGE")?;
                tiered_public_pulse(range.start, earliest)
            }
            _ => Err("KEY_SCOPE_MISMATCH".into()),
        }
    }
}

/// 30-day billing & expiration period in BFT wall-clock milliseconds (`genesis_unix_ms > 0`).
pub const TKD_LIMIT_PERIOD_MS: u64 = 30 * 86_400 * 1_000;
/// 30-day billing & expiration period in 2-second block heights on clockless test chains (`genesis_unix_ms == 0`).
pub const TKD_LIMIT_PERIOD_BLOCKS: u64 = 30 * 43_200;
/// Maximum billing periods (`30..=360` days) for `RegisterTkdTransportKey`.
pub const MAX_TPK_PERIODS: u8 = 12;
/// Maximum billing periods (`30..=1,080` days, covering 3-year exact-second UTC timelocks) for `ReserveTkdUse`.
pub const MAX_RESERVATION_PERIODS: u8 = 36;
/// Gas cost per 30-day period for `RegisterTkdTransportKey` (`84.6 KiB` Ring-LWE transport key).
pub const GAS_PER_TPK_PERIOD: u64 = 50;
/// Gas cost per 30-day period for `ReserveTkdUse` (one 5-attempt slot).
pub const GAS_PER_RESERVATION_PERIOD: u64 = 10;
/// Chain-wide active `RegisteredTransportKey` cap (`~85 MiB` worst-case resident memory).
pub const MAX_ACTIVE_REGISTERED_TPKS: usize = 1_024;
/// Per-account active `RegisteredTransportKey` cap.
pub const MAX_ACCOUNT_REGISTERED_TPKS: usize = 16;
/// Maximum concurrent reservation slots (`0..8`) per `(master_key_id, AccountId)`.
pub const MAX_RESERVATION_SLOTS_PER_ACCOUNT: usize = 8;

/// Returns `(now_coordinate, period_step)` in BFT wall-clock milliseconds when `clocked`,
/// or in block heights on clockless test snapshots (`genesis_unix_ms == 0`).
#[inline]
pub fn tkd_limit_coordinate(clocked: bool, height: u64, timestamp_unix_ms: u64) -> (u64, u64) {
    if clocked {
        (timestamp_unix_ms, TKD_LIMIT_PERIOD_MS)
    } else {
        (height, TKD_LIMIT_PERIOD_BLOCKS)
    }
}

/// Source of a hold. Free space is always recomputed, never incremented.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Free,
    Scheduled,
    Targeted,
    TargetedRecovery,
    Maintenance,
    Recovery,
    NewIdentity,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MasterBudget {
    #[cbor(key = 1)]
    pub key_id: Id,
    #[cbor(key = 2)]
    pub used: u64,
    #[cbor(key = 3)]
    pub scheduled: u64,
    #[cbor(key = 4)]
    pub targeted: u64,
    #[cbor(key = 5)]
    pub pending: u64,
    #[cbor(key = 6)]
    pub maintenance: u64,
    #[cbor(key = 7)]
    pub recovery: u64,
    #[cbor(key = 8)]
    pub used_new: u64,
    #[cbor(key = 9)]
    pub pending_new: u64,
    /// Shared retry insurance pool for long-horizon scheduled pulses (`Purpose::UtcLong`).
    /// Omitted in CBOR when zero to preserve bit-identical legacy encodings.
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "is_zero")]
    pub retry_pool: u64,
    /// Portion of idle `targeted` attempts drawn from `recovery` (`ExtractOnly` reservations).
    /// `targeted_free() == targeted - targeted_recovery`; omitted in CBOR when zero.
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "is_zero")]
    pub targeted_recovery: u64,
}

impl MasterBudget {
    pub fn legacy(key_id: Id, used: u64, pending: u64) -> Result<Self, String> {
        let mut b = Self {
            key_id,
            used,
            pending,
            scheduled: 0,
            targeted: 0,
            maintenance: 0,
            recovery: 0,
            used_new: 0,
            pending_new: 0,
            retry_pool: 0,
            targeted_recovery: 0,
        };
        b.maintenance = MAINTENANCE.min(b.free()?);
        Ok(b)
    }

    #[inline]
    pub fn targeted_free(&self) -> u64 {
        self.targeted.saturating_sub(self.targeted_recovery)
    }

    #[inline]
    pub fn unreserved_return_source(
        purpose: Purpose,
        status: MasterLifecycleStatus,
        from_recovery: bool,
    ) -> Source {
        if from_recovery || (purpose.is_identity() && status != MasterLifecycleStatus::Active) {
            Source::Recovery
        } else {
            Source::Free
        }
    }

    pub fn prepare(key_id: Id, purpose: Purpose) -> Result<Self, String> {
        let mut b = Self::legacy(key_id, 0, 0)?;
        let range = purpose.range()?;
        match purpose {
            Purpose::Beacon { .. } => b.scheduled = ATTEMPTS * BEACON_ROUNDS,
            Purpose::Utc { .. } => {
                let range = range.ok_or("INVALID_MASTER_RANGE")?;
                b.scheduled = (range.end - range.start) / PULSE_SECONDS * ATTEMPTS;
            }
            Purpose::UtcLong { tiered, .. } => {
                let range = range.ok_or("INVALID_MASTER_RANGE")?;
                let pulses = if tiered {
                    count_tiered_pulses(range.start, range.end, range.start)
                } else {
                    (range.end - range.start) / PULSE_SECONDS
                };
                b.scheduled = pulses;
                b.retry_pool = pulses
                    .saturating_mul(ATTEMPTS - 1)
                    .min(RETRY_POOL_DEFAULT);
            }
            Purpose::Identity | Purpose::IdentitySharded { .. } => {
                b.recovery = MASTER_LIMIT - IDENTITY_CAP - MAINTENANCE;
            }
            Purpose::Height { .. } => {}
        }
        b.free()?;
        Ok(b)
    }

    pub fn free(&self) -> Result<u64, String> {
        if *self.key_id == [0; 32]
            || self.used_new > self.used
            || self.pending_new > self.pending
            || self.targeted_recovery > self.targeted
            || self
                .used_new
                .checked_add(self.pending_new)
                .is_none_or(|n| n > IDENTITY_CAP)
        {
            return Err("INVALID_MASTER_BUDGET".into());
        }
        [
            self.used,
            self.scheduled,
            self.targeted,
            self.pending,
            self.maintenance,
            self.recovery,
            self.retry_pool,
        ]
        .into_iter()
        .try_fold(MASTER_LIMIT, |n, v| n.checked_sub(v))
        .ok_or_else(|| "NO_UNRESERVED_CAPACITY".into())
    }

    pub fn plan_identity_successor(&self) -> Result<bool, String> {
        let free = self.free()?;
        let committed_new = self
            .used_new
            .max(IDENTITY_CAP.saturating_sub(free.saturating_add(self.pending)));
        // Plan once finalized + targeted-reserved identity capacity reaches 60% of MASTER_LIMIT,
        // or earlier if free capacity is permanently exhausted even if all pending holds were
        // released back to Free.
        Ok(100 * committed_new >= 60 * MASTER_LIMIT || free.saturating_add(self.pending) < ATTEMPTS)
    }

    pub fn should_switch_identity(&self) -> Result<bool, String> {
        Ok(self.free()? < ATTEMPTS || IDENTITY_CAP - self.used_new - self.pending_new < ATTEMPTS)
    }

    /// Either commit the complete transition or leave all fields untouched.
    fn apply(&mut self, f: impl FnOnce(&mut Self) -> Result<(), String>) -> Result<(), String> {
        self.free()?;
        let mut next = self.clone();
        f(&mut next)?;
        next.free()?;
        *self = next;
        Ok(())
    }

    /// Reserves `ATTEMPTS` (`5`) into the free-targeted or recovery-targeted sub-pool, enforcing
    /// that the unreserved balance remaining in that source pool stays `>=` its targeted total
    /// (so reservations can lock at most half of `Free` or half of `Recovery`, independently).
    pub fn reserve(&mut self, from_recovery: bool) -> Result<(), String> {
        self.apply(|b| {
            if from_recovery {
                b.recovery = b
                    .recovery
                    .checked_sub(ATTEMPTS)
                    .ok_or("NO_UNRESERVED_CAPACITY")?;
                b.targeted = b
                    .targeted
                    .checked_add(ATTEMPTS)
                    .ok_or("NO_UNRESERVED_CAPACITY")?;
                b.targeted_recovery = b
                    .targeted_recovery
                    .checked_add(ATTEMPTS)
                    .ok_or("NO_UNRESERVED_CAPACITY")?;
                if b.recovery < b.targeted_recovery {
                    return Err("TKD_RESERVATION_POOL_CAP_EXCEEDED".into());
                }
            } else {
                b.targeted = b
                    .targeted
                    .checked_add(ATTEMPTS)
                    .ok_or("NO_UNRESERVED_CAPACITY")?;
                let free_after = b.free()?;
                if free_after < b.targeted_free() {
                    return Err("TKD_RESERVATION_POOL_CAP_EXCEEDED".into());
                }
            }
            Ok(())
        })
    }

    /// Reclaims one expired idle reservation slot (`ATTEMPTS = 5`) back into the live unreserved pool.
    pub fn unreserve(
        &mut self,
        from_recovery: bool,
        purpose: Purpose,
        status: MasterLifecycleStatus,
    ) -> Result<(), String> {
        self.apply(|b| {
            b.targeted = b
                .targeted
                .checked_sub(ATTEMPTS)
                .ok_or("UNRESERVED_ATTEMPT")?;
            if from_recovery {
                b.targeted_recovery = b
                    .targeted_recovery
                    .checked_sub(ATTEMPTS)
                    .ok_or("UNRESERVED_ATTEMPT")?;
            } else if b.targeted < b.targeted_recovery {
                return Err("UNRESERVED_ATTEMPT".into());
            }
            if Self::unreserved_return_source(purpose, status, from_recovery) == Source::Recovery {
                b.recovery += ATTEMPTS;
            }
            Ok(())
        })
    }

    /// Clears remaining idle targeted reservations when a master reaches terminal `Retired`.
    #[inline]
    pub fn clear_targeted_on_retire(&mut self) {
        self.targeted = 0;
        self.targeted_recovery = 0;
    }

    pub fn hold(&mut self, source: Source, n: u64) -> Result<(), String> {
        if !(1..=ATTEMPTS).contains(&n) {
            return Err("INVALID_ATTEMPT_COUNT".into());
        }
        self.apply(|b| {
            match source {
                Source::Scheduled => {
                    b.scheduled = b.scheduled.checked_sub(n).ok_or("NO_UNRESERVED_CAPACITY")?;
                }
                Source::Targeted => {
                    if b.targeted_free() < n {
                        return Err("NO_UNRESERVED_CAPACITY".into());
                    }
                    b.targeted -= n;
                }
                Source::TargetedRecovery => {
                    b.targeted_recovery = b
                        .targeted_recovery
                        .checked_sub(n)
                        .ok_or("NO_UNRESERVED_CAPACITY")?;
                    b.targeted = b.targeted.checked_sub(n).ok_or("NO_UNRESERVED_CAPACITY")?;
                }
                Source::Recovery => {
                    b.recovery = b.recovery.checked_sub(n).ok_or("NO_UNRESERVED_CAPACITY")?;
                }
                Source::Maintenance => {
                    b.maintenance = b
                        .maintenance
                        .checked_sub(n)
                        .ok_or("NO_UNRESERVED_CAPACITY")?;
                }
                Source::NewIdentity => {
                    b.pending_new += n;
                }
                Source::Free => {}
            }
            b.pending += n;
            Ok(())
        })
    }

    pub fn authorize(&mut self, source: Source) -> Result<u64, String> {
        self.apply(|b| {
            b.pending = b.pending.checked_sub(1).ok_or("UNRESERVED_ATTEMPT")?;
            if source == Source::NewIdentity {
                b.pending_new = b.pending_new.checked_sub(1).ok_or("UNRESERVED_ATTEMPT")?;
                b.used_new += 1;
            }
            b.used += 1;
            Ok(())
        })?;
        Ok(self.used)
    }

    /// Holds `1` attempt from `scheduled` plus `n - 1` attempts from `retry_pool` into `pending`
    /// for a long-horizon scheduled UTC pulse (`Purpose::UtcLong`).
    pub fn hold_pooled_scheduled(&mut self, n: u64) -> Result<(), String> {
        if !(1..=ATTEMPTS).contains(&n) {
            return Err("INVALID_ATTEMPT_COUNT".into());
        }
        self.apply(|b| {
            b.scheduled = b.scheduled.checked_sub(1).ok_or("NO_UNRESERVED_CAPACITY")?;
            let retries = n - 1;
            b.retry_pool = b
                .retry_pool
                .checked_sub(retries)
                .ok_or("NO_UNRESERVED_CAPACITY")?;
            b.pending += n;
            Ok(())
        })
    }

    /// Releases unused attempts from a pooled scheduled hold.
    pub fn release_pooled_scheduled(
        &mut self,
        unused: u64,
        zero_authorized: bool,
        return_base_to_scheduled: bool,
    ) -> Result<(), String> {
        if unused > ATTEMPTS
            || (!zero_authorized && unused >= ATTEMPTS)
            || (return_base_to_scheduled && (!zero_authorized || unused == 0))
        {
            return Err("INVALID_RETURN_BUCKET".into());
        }
        self.apply(|b| {
            b.pending = b.pending.checked_sub(unused).ok_or("UNRESERVED_ATTEMPT")?;
            if zero_authorized && unused > 0 {
                if return_base_to_scheduled {
                    b.scheduled += 1;
                }
                b.retry_pool += unused - 1;
            } else {
                b.retry_pool += unused;
            }
            Ok(())
        })
    }

    /// Deterministically releases `count` unused `scheduled` base pulses whose UTC windows have
    /// passed without ever triggering an extraction, reclaiming them into `free()`.
    pub fn reclaim_expired_scheduled(&mut self, count: u64) -> Result<(), String> {
        self.apply(|b| {
            b.scheduled = b
                .scheduled
                .checked_sub(count)
                .ok_or("NO_UNRESERVED_CAPACITY")?;
            Ok(())
        })
    }

    /// Return only the *unused* attempts. The caller selects the destination
    /// from the order's immutable source, expiry and settlement outcome.
    pub fn release(&mut self, source: Source, destination: Source, n: u64) -> Result<(), String> {
        if n > ATTEMPTS
            || !matches!(
                (source, destination),
                (Source::Free, Source::Free)
                    | (Source::Maintenance, Source::Maintenance)
                    | (Source::Recovery, Source::Recovery)
                    | (
                        Source::Targeted,
                        Source::Targeted | Source::Free | Source::Recovery
                    )
                    | (
                        Source::TargetedRecovery,
                        Source::TargetedRecovery | Source::Recovery
                    )
                    | (Source::Scheduled, Source::Scheduled | Source::Free)
                    | (Source::NewIdentity, Source::Free | Source::Recovery)
            )
        {
            return Err("INVALID_RETURN_BUCKET".into());
        }
        self.apply(|b| {
            b.pending = b.pending.checked_sub(n).ok_or("UNRESERVED_ATTEMPT")?;
            if source == Source::NewIdentity {
                b.pending_new = b.pending_new.checked_sub(n).ok_or("UNRESERVED_ATTEMPT")?;
            }
            match destination {
                Source::Maintenance => b.maintenance += n,
                Source::Recovery => b.recovery += n,
                Source::Scheduled => b.scheduled += n,
                Source::Targeted => b.targeted += n,
                Source::TargetedRecovery => {
                    b.targeted += n;
                    b.targeted_recovery += n;
                }
                Source::Free => {}
                Source::NewIdentity => unreachable!(),
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn last_five_and_reservation() {
        let mut b = MasterBudget::legacy(Id::new([1; 32]), MASTER_LIMIT - 15, 0).unwrap();
        b.maintenance = 0;
        b.scheduled = 5;
        // `free == 10`: reserving `5` leaves `free == 5 == targeted_free` (half-pool cap exact boundary).
        b.reserve(false).unwrap();
        assert_eq!(
            b.reserve(false).unwrap_err(),
            "TKD_RESERVATION_POOL_CAP_EXCEEDED"
        );
        b.hold(Source::Free, 5).unwrap();
        let snapshot = b.clone();
        assert!(b.hold(Source::Free, 5).is_err());
        assert_eq!(b, snapshot);
        b.release(Source::Free, Source::Free, 5).unwrap();
        b.hold(Source::Targeted, 5).unwrap();
        for _ in 0..2 {
            b.authorize(Source::Targeted).unwrap();
        }
        b.release(Source::Targeted, Source::Free, 3).unwrap();
        assert_eq!(
            (b.used, b.scheduled, b.pending, b.free().unwrap()),
            (MASTER_LIMIT - 13, 5, 0, 8)
        );
        let mut last = MasterBudget::legacy(b.key_id, MASTER_LIMIT - 1, 1).unwrap();
        assert_eq!(last.authorize(Source::Free).unwrap(), MASTER_LIMIT);
        assert!(last.authorize(Source::Free).is_err());
        last.pending = u64::MAX;
        assert!(last.free().is_err());
    }

    #[test]
    fn calendar_boundaries_and_purpose_isolation() {
        let id = Id::new([2; 32]);
        let a = Purpose::Utc { first_year: 2027 };
        let b = Purpose::Utc { first_year: 2030 };
        let utc = |unlock_unix_secs| TkdIdentityScope::TimeLockUnixSec { unlock_unix_secs };
        let end = a.range().unwrap().unwrap().end;
        assert_eq!(end, 1_893_456_000);
        assert_eq!(public_pulse(end - 299).unwrap(), end);
        assert_eq!(public_pulse(end).unwrap(), end);
        assert!(public_pulse(u64::MAX).is_err());
        a.check_scope(&utc(end - 299)).unwrap();
        assert!(a.check_scope(&utc(end)).is_err());
        b.check_scope(&utc(end)).unwrap();
        assert!(b
            .check_scope(&TkdIdentityScope::TimeLock { unlock_height: end })
            .is_err());
        assert_eq!(
            MasterBudget::prepare(id, a).unwrap().free().unwrap(),
            255_360
        );
        assert_eq!(
            MasterBudget::prepare(id, b).unwrap().free().unwrap(),
            255_360
        );
        assert_eq!(
            MasterBudget::prepare(id, Purpose::Utc { first_year: 2029 })
                .unwrap()
                .free()
                .unwrap(),
            256_080
        );
        let beacon = Purpose::Beacon { first: 1 };
        let mut budget = MasterBudget::prepare(id, beacon).unwrap();
        assert_eq!(budget.scheduled, 655_360);
        budget.hold(Source::Scheduled, 5).unwrap();
        budget.release(Source::Scheduled, Source::Free, 5).unwrap();
        assert_eq!(
            (budget.used, budget.pending, budget.scheduled),
            (0, 0, 655_355)
        );
    }

    #[test]
    fn planning_counts_only_finalized_business() {
        let mut b = MasterBudget::prepare(Id::new([3; 32]), Purpose::Identity).unwrap();
        b.hold(Source::Maintenance, 1).unwrap();
        b.authorize(Source::Maintenance).unwrap();
        assert_eq!(
            (b.used, b.maintenance, b.free().unwrap()),
            (1, 4095, IDENTITY_CAP)
        );
        b.used_new = 629_145;
        b.used += b.used_new;
        b.hold(Source::NewIdentity, 5).unwrap();
        assert!(!b.plan_identity_successor().unwrap());
        b.authorize(Source::NewIdentity).unwrap();
        assert!(b.plan_identity_successor().unwrap());
        b.release(Source::NewIdentity, Source::Free, 4).unwrap();
        b.used_new = IDENTITY_CAP - 5;
        b.used = 1 + b.used_new;
        b.hold(Source::NewIdentity, 5).unwrap();
        assert!(b.should_switch_identity().unwrap());
        let held = b.clone();
        assert!(b.hold(Source::NewIdentity, 5).is_err());
        assert_eq!(b, held);
        b.release(Source::NewIdentity, Source::Recovery, 5).unwrap();
        assert_eq!(b.free().unwrap(), 0);
    }

    #[test]
    fn long_horizon_utc_15y_uniform_and_30y_tiered_with_retry_pool() {
        let id = Id::new([4; 32]);
        // 15-year uniform 600s master fits cleanly in ONE 2^20 master key with ~98k free!
        let p15 = Purpose::UtcLong {
            first_year: 2027,
            span_years: 15,
            tiered: false,
        };
        let mut b15 = MasterBudget::prepare(id, p15).unwrap();
        assert!(b15.scheduled > 780_000 && b15.scheduled < 800_000);
        assert_eq!(b15.retry_pool, RETRY_POOL_DEFAULT);
        assert!(b15.free().unwrap() > 95_000);

        // Hold 5 (1 scheduled + 4 retry_pool), succeed on 1st attempt, return 4 to retry_pool!
        let orig_retry = b15.retry_pool;
        let orig_sched = b15.scheduled;
        b15.hold_pooled_scheduled(ATTEMPTS).unwrap();
        assert_eq!(b15.scheduled, orig_sched - 1);
        assert_eq!(b15.retry_pool, orig_retry - 4);
        assert_eq!(b15.pending, 5);
        assert_eq!(b15.authorize(Source::Scheduled).unwrap(), 1);
        b15.release_pooled_scheduled(4, false, false).unwrap();
        assert_eq!(b15.retry_pool, orig_retry, "unused retries return to pool");
        assert_eq!(b15.pending, 0);

        // Reject stealing scheduled base into retry_pool when an attempt was authorized.
        assert_eq!(
            b15.release_pooled_scheduled(ATTEMPTS, false, false)
                .unwrap_err(),
            "INVALID_RETURN_BUCKET"
        );

        // 30-year tiered master (10m <1y, 1h 1-5y, 1d 5-30y): ~96,899 pulses total!
        let p30 = Purpose::UtcLong {
            first_year: 2027,
            span_years: 30,
            tiered: true,
        };
        for boundary in [SHORT_HORIZON_SECS, MEDIUM_HORIZON_SECS] {
            let start = boundary - 613;
            let end = boundary + 4011;
            let counted = (start..end)
                .filter(|&t| tiered_public_pulse(0, t).unwrap() == t)
                .count() as u64;
            assert_eq!(count_tiered_pulses(start, end, 0), counted);
        }
        let r30 = p30.range().unwrap().unwrap();
        assert_eq!(p30.align_public_pulse(r30.start + 1).unwrap() % PULSE_SHORT_SECS, 0);
        assert_eq!(
            p30.align_public_pulse(r30.start + SHORT_HORIZON_SECS + 1).unwrap() % PULSE_MEDIUM_SECS,
            0
        );
        assert_eq!(
            p30.align_public_pulse(r30.start + MEDIUM_HORIZON_SECS + 1).unwrap() % PULSE_LONG_SECS,
            0
        );
        let mut b30 = MasterBudget::prepare(id, p30).unwrap();
        assert!(b30.scheduled < 98_000, "30y tiered pulses = {}", b30.scheduled);
        assert!(
            b30.scheduled * ATTEMPTS < MASTER_LIMIT / 2,
            "even 5x worst-case stays under 50% of 2^20"
        );
        let free_before = b30.free().unwrap();
        b30.reclaim_expired_scheduled(100).unwrap();
        assert_eq!(b30.free().unwrap(), free_before + 100);

        // Tiered alignment checks:
        let now = 1_800_000_000u64;
        assert_eq!(
            tiered_public_pulse(now, now + 1).unwrap() % PULSE_SHORT_SECS,
            0
        );
        assert_eq!(
            tiered_public_pulse(now, now + SHORT_HORIZON_SECS + 1).unwrap() % PULSE_MEDIUM_SECS,
            0
        );
        assert_eq!(
            tiered_public_pulse(now, now + MEDIUM_HORIZON_SECS + 1).unwrap() % PULSE_LONG_SECS,
            0
        );

        // Span > 30 years must be rejected.
        assert!(MasterBudget::prepare(
            id,
            Purpose::UtcLong {
                first_year: 2027,
                span_years: 31,
                tiered: true,
            }
        )
        .is_err());
    }
}
