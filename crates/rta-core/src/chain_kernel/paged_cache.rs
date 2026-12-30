//! Byte-bounded hot row cache and deterministic 2-round static + indirect prefetch planner
//! for QMDB-backed single-source-of-truth execution (`Phase 5`: `Tasks 5.1` & `5.2`).

use super::*;
use crate::mtc_plants::PrefetchedBacking;
use crate::pq_tkd::TkdIdentityScope;
use crate::records::{
    accreditation_ref, app_collection_state_key, app_record_state_key, governance_proxy_key,
    AppValue, GovernanceAction, GovernanceCommand, GovernanceProposal, GovernanceState, GuardNode,
    ModuleRole, NamespaceOwner, RecordAction, RecordRequest, SecurityAction, SystemGovAction,
    VoteRole, VoteWeightSource, BULLETINS, CONFIG_KEY, COUNCIL, FORMAL_SLOT, G2_TABLES, MANDATES,
    STAGED_SLOT, UPGRADE,
};
use crate::stake::{StakeHeader, StakeKey, StakeObject, StakeRow};

/// Default hot row cache memory ceiling (`256 MiB`) for `APPC`/`APPR`/`STKE`/`STKCP`/`BEACON` entries.
pub const DEFAULT_PAGED_ROW_CACHE_BYTES: usize = 256 * 1024 * 1024;
/// Number of recent `StrongBeaconRecord` rounds kept resident in `Chain.beacon_entries` in paged mode;
/// older rounds remain permanently queryable in `StateDb` while occupying `0 B` in `Chain` RAM (`F-01`).
pub const RESIDENT_STRONG_BEACON_ROUNDS: u64 = 64;
const ENTRY_META_OVERHEAD_BYTES: usize = 96;

/// Returns `true` for active/bounded `BeaconNamespaceEntry` rows that stay resident in
/// `Chain.beacon_entries` in paged mode, and `false` for unbounded write-once archive rows
/// (`TimestampAnchor` `TSA|`, `26,880 B` `PublicTimelockKey` `TL|`/`TL2|`, and `StrongBeacon`
/// rounds older than [`RESIDENT_STRONG_BEACON_ROUNDS`], `F-01`).
pub fn is_resident_core_beacon_entry(
    entry: &crate::state_delta::BeaconNamespaceEntry,
    latest_strong_round: u64,
) -> bool {
    use crate::state_delta::BeaconNamespaceEntry;
    match entry {
        BeaconNamespaceEntry::DacmeCheckpoint { .. }
        | BeaconNamespaceEntry::EphemeralBatch { .. }
        | BeaconNamespaceEntry::RegisteredTransportKey { .. }
        | BeaconNamespaceEntry::TkdUseReservation { .. }
        | BeaconNamespaceEntry::SpentPublicPulse { .. }
        | BeaconNamespaceEntry::PlannedTkdMaster { .. } => true,
        BeaconNamespaceEntry::StrongBeacon { strong_beacon } => {
            strong_beacon
                .round
                .saturating_add(RESIDENT_STRONG_BEACON_ROUNDS)
                >= latest_strong_round
        }
        BeaconNamespaceEntry::PublicTimelockKey { .. }
        | BeaconNamespaceEntry::TimestampAnchor { .. } => false,
    }
}

pub fn beacon_entry_wire_bytes(entry: &crate::state_delta::BeaconNamespaceEntry) -> usize {
    use crate::state_delta::BeaconNamespaceEntry;
    match entry {
        BeaconNamespaceEntry::PublicTimelockKey { timelock_key } => {
            128 + timelock_key.packed_sk_cbor.len()
        }
        BeaconNamespaceEntry::TimestampAnchor { .. } => 160,
        BeaconNamespaceEntry::StrongBeacon { .. } => 192,
        _ => 256,
    }
}

/// Deterministic byte-bounded LRU cache keyed by `K` (`O(log N)` hit/evict, zero external deps).
#[derive(Clone, Debug)]
pub struct BoundedRowCache<K, V> {
    max_bytes: usize,
    used_bytes: usize,
    tick: u64,
    entries: BTreeMap<K, (u64, usize, V)>,
    order: BTreeSet<(u64, K)>,
}

impl<K: Ord + Clone, V: Clone> BoundedRowCache<K, V> {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            used_bytes: 0,
            tick: 0,
            entries: BTreeMap::new(),
            order: BTreeSet::new(),
        }
    }

    #[inline]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    #[inline]
    pub const fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.used_bytes = 0;
        self.tick = 0;
        self.entries.clear();
        self.order.clear();
    }

    pub fn peek(&self, key: &K) -> Option<&V> {
        self.entries.get(key).map(|(_, _, v)| v)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.entries.iter().map(|(k, (_, _, v))| (k, v))
    }

    pub fn get(&mut self, key: &K) -> Option<&V> {
        let (old_tick, _, _) = *self.entries.get(key)?;
        self.order.remove(&(old_tick, key.clone()));
        self.tick = self.tick.wrapping_add(1);
        let new_tick = self.tick;
        self.order.insert((new_tick, key.clone()));
        let slot = self.entries.get_mut(key)?;
        slot.0 = new_tick;
        Some(&slot.2)
    }

    pub fn remove(&mut self, key: &K) -> Option<(usize, V)> {
        let (old_tick, cost, val) = self.entries.remove(key)?;
        self.order.remove(&(old_tick, key.clone()));
        self.used_bytes = self.used_bytes.saturating_sub(cost);
        Some((cost, val))
    }

    pub fn put(&mut self, key: K, wire_bytes: usize, val: V) {
        let _ = self.remove(&key);
        let cost = wire_bytes.saturating_add(ENTRY_META_OVERHEAD_BYTES);
        if self.max_bytes == 0 || cost > self.max_bytes {
            return;
        }
        while self.used_bytes.saturating_add(cost) > self.max_bytes {
            let Some((_, oldest_k)) = self.order.pop_first() else {
                break;
            };
            if let Some((_, evicted_cost, _)) = self.entries.remove(&oldest_k) {
                self.used_bytes = self.used_bytes.saturating_sub(evicted_cost);
            }
        }
        self.tick = self.tick.wrapping_add(1);
        self.order.insert((self.tick, key.clone()));
        self.entries.insert(key, (self.tick, cost, val));
        self.used_bytes = self.used_bytes.saturating_add(cost);
    }
}

/// Paged cache state attached to `Chain` when QMDB is the sole full-dataset store (`Task 5.2`).
///
/// Caches `Option<V>` (`Some(V)` for hot live rows, `None` for negative lookups) within a hard
/// byte ceiling so validator memory remains `O(1)` regardless of total `APPC`/`APPR`/`STKE` count.
#[derive(Clone, Debug)]
pub struct PagedChainCache {
    pub account_cache: BoundedRowCache<AccountId, Option<PasskeyAccountState>>,
    pub app_cache: BoundedRowCache<Hash256, Option<AppValue>>,
    pub stake_cache: BoundedRowCache<StakeKey, Option<StakeRow>>,
    pub beacon_cache: BoundedRowCache<Hash256, Option<crate::state_delta::BeaconNamespaceEntry>>,
    /// Compact active stake checkpoint key index (`<= 65,536` keys total) so `StakeHeader::cleanup`
    /// selects expired checkpoints in `O(log C)` without holding `stake_rows` in RAM.
    pub checkpoint_keys: BTreeSet<StakeKey>,
    pub total_paged_accounts: usize,
    pub total_app_rows: usize,
    pub total_stake_rows: usize,
    pub total_paged_beacon_entries: usize,
    /// Active G3 sealed-ballot proposal rows (`<= 4,096`) retained so `ChainAuthSnapshot::from_chain`
    /// can rebuild `RevealIndex` on fast paged restart without scanning all `app_rows`.
    pub active_sealed_proposals: BTreeMap<Hash256, AppValue>,
    /// Pending unrevealed G3 sealed-ballot rows (`<= MAX_RESERVED_REVEALS = 4,096`) belonging to
    /// currently active `active_sealed_proposals`, retained so `ChainAuthSnapshot::from_chain`
    /// admits `RevealGovernanceVote` transactions after a paged cold restart.
    pub active_sealed_ballots: rpds::RedBlackTreeMapSync<Hash256, AppValue>,
    /// Reverse index `proposal_state_key -> pending ballot_state_keys` so closing a proposal
    /// immediately evicts any unrevealed ballots without scanning.
    pub sealed_ballots_by_proposal:
        rpds::RedBlackTreeMapSync<Hash256, rpds::RedBlackTreeSetSync<Hash256>>,
    /// Archive keys (`TL|`/`TL2|...`) referenced by `active_sealed_proposals` so `RevealIndex` observes them.
    pub active_sealed_timelock_keys: BTreeSet<Hash256>,
    /// Share packed timelock keys with speculative undo snapshots. Only proposals
    /// still reserving reveal capacity need a resident copy.
    pub active_sealed_timelocks:
        rpds::RedBlackTreeMapSync<Hash256, crate::state_delta::BeaconNamespaceEntry>,
    pub strict_audit: bool,
    pub panic_on_miss: bool,
}

#[derive(Clone, Debug, Default)]
pub struct PagedCacheUndo {
    prev_accounts: Vec<(AccountId, Option<Option<PasskeyAccountState>>)>,
    prev_apps: Vec<(Hash256, Option<Option<AppValue>>, Option<AppValue>)>,
    prev_stakes: Vec<(StakeKey, bool, Option<Option<StakeRow>>)>,
    prev_beacons: Vec<(
        Hash256,
        Option<Option<crate::state_delta::BeaconNamespaceEntry>>,
    )>,
    prev_active_sealed_ballots: rpds::RedBlackTreeMapSync<Hash256, AppValue>,
    prev_sealed_ballots_by_proposal:
        rpds::RedBlackTreeMapSync<Hash256, rpds::RedBlackTreeSetSync<Hash256>>,
    prev_active_sealed_timelocks:
        rpds::RedBlackTreeMapSync<Hash256, crate::state_delta::BeaconNamespaceEntry>,
    prev_total_paged_accounts: usize,
    prev_total_app_rows: usize,
    prev_total_stake_rows: usize,
    prev_total_paged_beacon_entries: usize,
}

/// Only voting and reveal can read the archived pulse. Closed proposals still
/// contain the seal for audit, but no longer reserve capacity or need its key.
pub fn sealed_archive_key(row: &AppValue) -> Option<Hash256> {
    let AppValue::Record(r) = row else {
        return None;
    };
    if r.record.module_role != Some(ModuleRole::Proposals) {
        return None;
    }
    let proposal = GovernanceProposal::decode(&r.record).ok()?;
    if !proposal.reserves_capacity() {
        return None;
    }
    Some(proposal.sealed.as_ref()?.request.archive_key())
}

/// For a G3 sealed ballot row (`ModuleRole::Ballots`), returns `(parent_proposal_state_key, is_unrevealed)`
/// (`is_unrevealed == opening.is_none()`), or `None` for any non-sealed-ballot row.
pub fn sealed_ballot_target_proposal(row: &AppValue) -> Option<(Hash256, bool)> {
    let AppValue::Record(r) = row else {
        return None;
    };
    if r.slot_kind != 0
        || r.record.module_role != Some(ModuleRole::Ballots)
        || r.record_key.len() < 8
    {
        return None;
    }
    let crate::records::GovernanceBallot::Sealed { opening, .. } =
        crate::records::GovernanceBallot::decode(&r.record).ok()?
    else {
        return None;
    };
    let props_slug = if r.ns_owner.is_gov() {
        if r.collection_slug != "ballots" {
            return None;
        }
        "proposals".to_string()
    } else {
        let name = r.collection_slug.strip_suffix("-ballots")?;
        ModuleRole::Proposals.slug(name).ok()?
    };
    let prop_key =
        crate::records::app_record_state_key(&r.ns_owner, &props_slug, 0, &r.record_key[..8])
            .ok()?;
    Some((prop_key, opening.is_none()))
}

pub fn account_cache_row_bytes(acct: &PasskeyAccountState) -> usize {
    // Pending replacement credentials and mirror hints also occupy the row cache.
    crate::state_delta::acct_wire_len(acct).unwrap_or(usize::MAX)
}

impl PagedChainCache {
    pub fn new(total_budget_bytes: usize, strict_audit: bool, panic_on_miss: bool) -> Self {
        let account_budget = total_budget_bytes / 3;
        let rem = total_budget_bytes.saturating_sub(account_budget);
        let app_budget = (rem * 11) / 16;
        let stake_budget = (rem * 3) / 16;
        let beacon_budget = rem.saturating_sub(app_budget).saturating_sub(stake_budget);
        Self {
            account_cache: BoundedRowCache::new(account_budget),
            app_cache: BoundedRowCache::new(app_budget),
            stake_cache: BoundedRowCache::new(stake_budget),
            beacon_cache: BoundedRowCache::new(beacon_budget),
            checkpoint_keys: BTreeSet::new(),
            total_paged_accounts: 0,
            total_app_rows: 0,
            total_stake_rows: 0,
            total_paged_beacon_entries: 0,
            active_sealed_proposals: BTreeMap::new(),
            active_sealed_ballots: rpds::RedBlackTreeMapSync::new_sync(),
            sealed_ballots_by_proposal: rpds::RedBlackTreeMapSync::new_sync(),
            active_sealed_timelock_keys: BTreeSet::new(),
            active_sealed_timelocks: rpds::RedBlackTreeMapSync::new_sync(),
            strict_audit,
            panic_on_miss,
        }
    }

    pub fn used_bytes(&self) -> usize {
        self.account_cache
            .used_bytes()
            .saturating_add(self.app_cache.used_bytes())
            .saturating_add(self.stake_cache.used_bytes())
            .saturating_add(self.beacon_cache.used_bytes())
    }

    /// Evicts all cached account, app, stake, and archive beacon row payloads while preserving exact
    /// partition cardinalities, active stake `checkpoint_keys`, and `active_sealed_proposals` (`RFC-005` §4.5).
    pub fn clear_hot_rows(&mut self) {
        self.account_cache.clear();
        self.app_cache.clear();
        self.stake_cache.clear();
        self.beacon_cache.clear();
    }

    /// Mirrors one app row into `active_sealed_proposals` and the archive keys derived from it,
    /// evicting any pending unrevealed ballots mapped under `key` when the proposal closes.
    pub(crate) fn update_sealed_proposal(&mut self, key: Hash256, opt: Option<&AppValue>) {
        let sealed = opt.and_then(|row| Some((row, sealed_archive_key(row)?)));
        let old = match sealed {
            Some((row, _)) => self.active_sealed_proposals.insert(key, row.clone()),
            None => self.active_sealed_proposals.remove(&key),
        };
        match sealed {
            None => {
                if let Some(b_set) = self.sealed_ballots_by_proposal.get(&key).cloned() {
                    self.sealed_ballots_by_proposal.remove_mut(&key);
                    for bk in b_set.iter() {
                        self.active_sealed_ballots.remove_mut(bk);
                    }
                }
            }
            Some((AppValue::Record(new_p), _)) => {
                if let Some(b_set) = self.sealed_ballots_by_proposal.get(&key).cloned() {
                    let mut next_set = b_set.clone();
                    let mut changed = false;
                    for bk in b_set.iter() {
                        let ok = self.active_sealed_ballots.get(bk).is_some_and(|b| {
                            matches!(b, AppValue::Record(br) if new_p.instance_id.checked_add(1) == Some(br.instance_id))
                        });
                        if !ok {
                            self.active_sealed_ballots.remove_mut(bk);
                            next_set.remove_mut(bk);
                            changed = true;
                        }
                    }
                    if changed {
                        if next_set.is_empty() {
                            self.sealed_ballots_by_proposal.remove_mut(&key);
                        } else {
                            self.sealed_ballots_by_proposal.insert_mut(key, next_set);
                        }
                    }
                }
            }
            _ => {}
        }
        let archive_key = sealed.map(|(_, k)| k);
        if old.is_some_and(|row| sealed_archive_key(&row) != archive_key) {
            // Another proposal may still use the old key, so derive the set again.
            self.rebuild_active_sealed_timelock_keys();
        } else if let Some(k) = archive_key {
            self.track_sealed_timelock_key(k);
        }
    }

    pub fn insert_active_sealed_ballot(
        &mut self,
        proposal_key: Hash256,
        ballot_key: Hash256,
        val: AppValue,
    ) -> bool {
        let Some(AppValue::Record(p_rec)) = self.active_sealed_proposals.get(&proposal_key) else {
            return false;
        };
        let AppValue::Record(ref b_rec) = val else {
            return false;
        };
        if p_rec.instance_id.checked_add(1) != Some(b_rec.instance_id) {
            return false;
        }
        self.active_sealed_ballots.insert_mut(ballot_key, val);
        let mut set = self
            .sealed_ballots_by_proposal
            .get(&proposal_key)
            .cloned()
            .unwrap_or_else(rpds::RedBlackTreeSetSync::new_sync);
        set.insert_mut(ballot_key);
        self.sealed_ballots_by_proposal.insert_mut(proposal_key, set);
        true
    }

    pub fn remove_active_sealed_ballot(&mut self, ballot_key: &Hash256) {
        if let Some(old_val) = self.active_sealed_ballots.get(ballot_key).cloned() {
            self.active_sealed_ballots.remove_mut(ballot_key);
            if let Some((p_key, _)) = sealed_ballot_target_proposal(&old_val) {
                if let Some(mut set) = self.sealed_ballots_by_proposal.get(&p_key).cloned() {
                    set.remove_mut(ballot_key);
                    if set.is_empty() {
                        self.sealed_ballots_by_proposal.remove_mut(&p_key);
                    } else {
                        self.sealed_ballots_by_proposal.insert_mut(p_key, set);
                    }
                }
            }
        }
    }

    /// Reconciles pending unrevealed ballots seeded in arbitrary `Sha256` key order so only
    /// ballots belonging to currently active `active_sealed_proposals` remain resident.
    pub fn finalize_seeded_sealed_rows(&mut self) {
        let all_props: Vec<Hash256> = self.sealed_ballots_by_proposal.keys().copied().collect();
        for p_key in all_props {
            let valid_prop_inst = self.active_sealed_proposals.get(&p_key).and_then(|p| {
                let AppValue::Record(r) = p else {
                    return None;
                };
                Some(r.instance_id)
            });
            let Some(b_set) = self.sealed_ballots_by_proposal.get(&p_key).cloned() else {
                continue;
            };
            if let Some(p_inst) = valid_prop_inst {
                let mut next_set = b_set.clone();
                let mut changed = false;
                for bk in b_set.iter() {
                    let ok = self.active_sealed_ballots.get(bk).is_some_and(|b| {
                        matches!(b, AppValue::Record(br) if p_inst.checked_add(1) == Some(br.instance_id))
                    });
                    if !ok {
                        self.active_sealed_ballots.remove_mut(bk);
                        next_set.remove_mut(bk);
                        changed = true;
                    }
                }
                if changed {
                    if next_set.is_empty() {
                        self.sealed_ballots_by_proposal.remove_mut(&p_key);
                    } else {
                        self.sealed_ballots_by_proposal.insert_mut(p_key, next_set);
                    }
                }
            } else {
                self.sealed_ballots_by_proposal.remove_mut(&p_key);
                for bk in b_set.iter() {
                    self.active_sealed_ballots.remove_mut(bk);
                }
            }
        }
    }

    fn track_sealed_timelock_key(&mut self, k: Hash256) {
        self.active_sealed_timelock_keys.insert(k);
        if !self.active_sealed_timelocks.contains_key(&k) {
            if let Some(Some(entry)) = self.beacon_cache.peek(&k) {
                self.active_sealed_timelocks.insert_mut(k, entry.clone());
            }
        }
    }

    /// Decodes every sealed proposal, so call it once per batch and never per row.
    pub fn rebuild_active_sealed_timelock_keys(&mut self) {
        let keys: Vec<Hash256> = self
            .active_sealed_proposals
            .values()
            .filter_map(sealed_archive_key)
            .collect();
        let previous = std::mem::take(&mut self.active_sealed_timelock_keys);
        for k in keys {
            self.track_sealed_timelock_key(k);
        }
        for key in previous.difference(&self.active_sealed_timelock_keys) {
            self.active_sealed_timelocks.remove_mut(key);
        }
    }

    pub fn seed_beacon_row(
        &mut self,
        key: Hash256,
        entry: crate::state_delta::BeaconNamespaceEntry,
    ) {
        self.total_paged_beacon_entries += 1;
        if self.active_sealed_timelock_keys.contains(&key) {
            self.active_sealed_timelocks.insert_mut(key, entry.clone());
        }
        let wlen = beacon_entry_wire_bytes(&entry);
        self.beacon_cache.put(key, wlen, Some(entry));
    }

    pub fn seed_account_row(&mut self, id: AccountId, acct: PasskeyAccountState) {
        self.total_paged_accounts += 1;
        let wlen = account_cache_row_bytes(&acct);
        self.account_cache.put(id, wlen, Some(acct));
    }

    pub fn seed_app_row(&mut self, key: Hash256, val: AppValue) {
        self.total_app_rows += 1;
        self.update_sealed_proposal(key, Some(&val));
        if let Some((p_key, true)) = sealed_ballot_target_proposal(&val) {
            self.active_sealed_ballots.insert_mut(key, val.clone());
            let mut set = self
                .sealed_ballots_by_proposal
                .get(&p_key)
                .cloned()
                .unwrap_or_else(rpds::RedBlackTreeSetSync::new_sync);
            set.insert_mut(key);
            self.sealed_ballots_by_proposal.insert_mut(p_key, set);
        }
        let wlen = val.wire_len().unwrap_or(256);
        self.app_cache.put(key, wlen, Some(val));
    }

    pub fn seed_stake_row(&mut self, key: StakeKey, row: StakeRow) {
        self.total_stake_rows += 1;
        if matches!(key, StakeKey::Checkpoint(_, _)) {
            self.checkpoint_keys.insert(key);
        }
        let wlen = row.wire_len().unwrap_or(128);
        self.stake_cache.put(key, wlen, Some(row));
    }

    /// `exact_row_deltas` holds the `(app, stake)` row changes from the block's pre-commit hints.
    /// Without them, a row the cache has never seen may be new or merely evicted, so only changes
    /// to rows it knows about are counted.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_delta_reversible(
        &mut self,
        paged_account_delta: &BTreeMap<AccountId, Option<PasskeyAccountState>>,
        paged_count_delta: isize,
        stake_delta: &BTreeMap<StakeKey, Option<StakeRow>>,
        app_delta: &BTreeMap<Hash256, Option<AppValue>>,
        paged_beacon_delta: &BTreeMap<Hash256, Option<crate::state_delta::BeaconNamespaceEntry>>,
        paged_beacon_count_delta: isize,
        exact_row_deltas: Option<(i64, i64)>,
    ) -> PagedCacheUndo {
        let mut undo = PagedCacheUndo {
            prev_accounts: Vec::with_capacity(paged_account_delta.len()),
            prev_apps: Vec::with_capacity(app_delta.len()),
            prev_stakes: Vec::with_capacity(stake_delta.len()),
            prev_beacons: Vec::with_capacity(paged_beacon_delta.len()),
            prev_active_sealed_ballots: self.active_sealed_ballots.clone(),
            prev_sealed_ballots_by_proposal: self.sealed_ballots_by_proposal.clone(),
            prev_active_sealed_timelocks: self.active_sealed_timelocks.clone(),
            prev_total_paged_accounts: self.total_paged_accounts,
            prev_total_app_rows: self.total_app_rows,
            prev_total_stake_rows: self.total_stake_rows,
            prev_total_paged_beacon_entries: self.total_paged_beacon_entries,
        };
        // The beacon rows below need the new archive keys, so proposals go first. Save each old
        // row before replacing it: `rollback_undo` restores exactly these.
        let mut prev_sealed = Vec::with_capacity(app_delta.len());
        for (&k, opt) in app_delta {
            prev_sealed.push(self.active_sealed_proposals.get(&k).cloned());
            self.update_sealed_proposal(k, opt.as_ref());
        }
        for (&k, opt) in app_delta {
            self.remove_active_sealed_ballot(&k);
            if let Some(val) = opt.as_ref() {
                if let Some((p_key, true)) = sealed_ballot_target_proposal(val) {
                    self.insert_active_sealed_ballot(p_key, k, (*val).clone());
                }
            }
        }
        if paged_beacon_count_delta >= 0 {
            self.total_paged_beacon_entries = self
                .total_paged_beacon_entries
                .saturating_add(paged_beacon_count_delta as usize);
        } else {
            self.total_paged_beacon_entries = self
                .total_paged_beacon_entries
                .saturating_sub(paged_beacon_count_delta.unsigned_abs());
        }
        for (&k, opt) in paged_beacon_delta {
            let old_cached = self.beacon_cache.peek(&k).cloned();
            undo.prev_beacons.push((k, old_cached));
            match opt {
                Some(entry) => {
                    if self.active_sealed_timelock_keys.contains(&k) {
                        self.active_sealed_timelocks.insert_mut(k, entry.clone());
                    }
                    let wlen = beacon_entry_wire_bytes(entry);
                    self.beacon_cache.put(k, wlen, Some(entry.clone()));
                }
                None => {
                    self.active_sealed_timelocks.remove_mut(&k);
                    self.beacon_cache.put(k, 0, None);
                }
            }
        }
        if paged_count_delta >= 0 {
            self.total_paged_accounts = self
                .total_paged_accounts
                .saturating_add(paged_count_delta as usize);
        } else {
            self.total_paged_accounts = self
                .total_paged_accounts
                .saturating_sub(paged_count_delta.unsigned_abs());
        }
        for (&id, opt) in paged_account_delta {
            let old_cached = self.account_cache.peek(&id).cloned();
            undo.prev_accounts.push((id, old_cached));
            match opt {
                Some(acct) => {
                    let wlen = account_cache_row_bytes(acct);
                    self.account_cache.put(id, wlen, Some(acct.clone()));
                }
                None => {
                    self.account_cache.put(id, 0, None);
                }
            }
        }
        for (&k, opt) in stake_delta {
            let was_checkpoint = self.checkpoint_keys.contains(&k);
            let old_cached = self.stake_cache.peek(&k).cloned();
            undo.prev_stakes.push((k, was_checkpoint, old_cached.clone()));
            match opt {
                Some(row) => {
                    if matches!(old_cached, Some(None)) {
                        self.total_stake_rows += 1;
                    }
                    if matches!(k, StakeKey::Checkpoint(_, _)) {
                        if !was_checkpoint && old_cached.is_none() {
                            self.total_stake_rows += 1;
                        }
                        self.checkpoint_keys.insert(k);
                    }
                    let wlen = row.wire_len().unwrap_or(128);
                    self.stake_cache.put(k, wlen, Some(row.clone()));
                }
                None => {
                    if was_checkpoint || matches!(old_cached, Some(Some(_))) {
                        self.total_stake_rows = self.total_stake_rows.saturating_sub(1);
                    }
                    self.checkpoint_keys.remove(&k);
                    self.stake_cache.put(k, 0, None);
                }
            }
        }
        for ((&k, opt), old_sealed) in app_delta.iter().zip(prev_sealed) {
            let old_cached = self.app_cache.peek(&k).cloned();
            undo.prev_apps
                .push((k, old_cached.clone(), old_sealed.clone()));
            match opt {
                Some(val) => {
                    if matches!(old_cached, Some(None)) {
                        self.total_app_rows += 1;
                    }
                    let wlen = val.wire_len().unwrap_or(256);
                    self.app_cache.put(k, wlen, Some(val.clone()));
                }
                None => {
                    let had_sealed_ballot = undo.prev_active_sealed_ballots.contains_key(&k);
                    if old_sealed.is_some()
                        || had_sealed_ballot
                        || matches!(old_cached, Some(Some(_)))
                    {
                        self.total_app_rows = self.total_app_rows.saturating_sub(1);
                    }
                    self.app_cache.put(k, 0, None);
                }
            }
        }
        if let Some((apps, stakes)) = exact_row_deltas {
            self.total_app_rows = undo.prev_total_app_rows.saturating_add_signed(apps as isize);
            self.total_stake_rows = undo
                .prev_total_stake_rows
                .saturating_add_signed(stakes as isize);
        }
        undo
    }

    pub fn rollback_undo(&mut self, undo: PagedCacheUndo) {
        self.total_paged_accounts = undo.prev_total_paged_accounts;
        self.total_app_rows = undo.prev_total_app_rows;
        self.total_stake_rows = undo.prev_total_stake_rows;
        self.total_paged_beacon_entries = undo.prev_total_paged_beacon_entries;
        for (k, old_cached) in undo.prev_beacons.into_iter().rev() {
            match old_cached {
                Some(Some(entry)) => {
                    let wlen = beacon_entry_wire_bytes(&entry);
                    self.beacon_cache.put(k, wlen, Some(entry));
                }
                Some(None) => {
                    self.beacon_cache.put(k, 0, None);
                }
                None => {
                    let _ = self.beacon_cache.remove(&k);
                }
            }
        }
        for (id, old_cached) in undo.prev_accounts.into_iter().rev() {
            match old_cached {
                Some(Some(acct)) => {
                    let wlen = account_cache_row_bytes(&acct);
                    self.account_cache.put(id, wlen, Some(acct));
                }
                Some(None) => {
                    self.account_cache.put(id, 0, None);
                }
                None => {
                    let _ = self.account_cache.remove(&id);
                }
            }
        }
        for (k, was_checkpoint, old_cached) in undo.prev_stakes.into_iter().rev() {
            if was_checkpoint {
                self.checkpoint_keys.insert(k);
            } else {
                self.checkpoint_keys.remove(&k);
            }
            match old_cached {
                Some(Some(row)) => {
                    let wlen = row.wire_len().unwrap_or(128);
                    self.stake_cache.put(k, wlen, Some(row));
                }
                Some(None) => {
                    self.stake_cache.put(k, 0, None);
                }
                None => {
                    let _ = self.stake_cache.remove(&k);
                }
            }
        }
        let mut sealed_changed = false;
        for (k, old_cached, old_sealed) in undo.prev_apps.into_iter().rev() {
            if let Some(sealed_val) = old_sealed {
                self.active_sealed_proposals.insert(k, sealed_val);
                sealed_changed = true;
            } else {
                sealed_changed |= self.active_sealed_proposals.remove(&k).is_some();
            }
            match old_cached {
                Some(Some(val)) => {
                    let wlen = val.wire_len().unwrap_or(256);
                    self.app_cache.put(k, wlen, Some(val));
                }
                Some(None) => {
                    self.app_cache.put(k, 0, None);
                }
                None => {
                    let _ = self.app_cache.remove(&k);
                }
            }
        }
        if sealed_changed {
            self.rebuild_active_sealed_timelock_keys();
        }
        self.active_sealed_ballots = undo.prev_active_sealed_ballots;
        self.sealed_ballots_by_proposal = undo.prev_sealed_ballots_by_proposal;
        self.active_sealed_timelocks = undo.prev_active_sealed_timelocks;
    }
}

/// Pre-loaded block execution view passed into `Chain` (`Tasks 5.1` & `5.2`).
#[derive(Clone, Debug, Default)]
pub struct BlockPrefetchContext {
    pub accounts: PrefetchedBacking<AccountId, PasskeyAccountState>,
    pub apps: PrefetchedBacking<Hash256, AppValue>,
    pub stake: PrefetchedBacking<StakeKey, StakeRow>,
    pub beacon: PrefetchedBacking<Hash256, crate::state_delta::BeaconNamespaceEntry>,
    pub expired_checkpoints: Vec<StakeKey>,
}

impl BlockPrefetchContext {
    pub fn total_miss_count(&self) -> usize {
        self.accounts
            .missed_count()
            .saturating_add(self.apps.missed_count())
            .saturating_add(self.stake.missed_count())
            .saturating_add(self.beacon.missed_count())
    }

    pub fn missed_account_ids(&self) -> Vec<AccountId> {
        self.accounts.missed_keys()
    }

    pub fn missed_app_keys(&self) -> Vec<Hash256> {
        self.apps.missed_keys()
    }

    pub fn missed_stake_keys(&self) -> Vec<StakeKey> {
        self.stake.missed_keys()
    }

    pub fn missed_beacon_keys(&self) -> Vec<Hash256> {
        self.beacon.missed_keys()
    }
}

/// Static Round-1 key plan extracted from block candidates prior to QMDB batch fetch.
#[derive(Clone, Debug, Default)]
pub struct Round1PrefetchPlan {
    pub app_keys: BTreeSet<Hash256>,
    pub stake_keys: BTreeSet<StakeKey>,
    pub account_ids: BTreeSet<AccountId>,
    pub beacon_keys: BTreeSet<Hash256>,
    pub expired_checkpoints: Vec<StakeKey>,
}

fn add_open_window_stake_checkpoints(
    stake_header: Option<&StakeHeader>,
    stake_keys: &mut BTreeSet<StakeKey>,
    primary: AccountId,
    secondary: Option<AccountId>,
) {
    let Some(h) = stake_header else {
        return;
    };
    for w in &h.windows {
        let id = w.observation.id;
        stake_keys.insert(StakeKey::Checkpoint(id, StakeObject::Global));
        if !primary.is_system_reserved() {
            stake_keys.insert(StakeKey::Checkpoint(
                id,
                StakeObject::SelfBond { account: primary },
            ));
            stake_keys.insert(StakeKey::Checkpoint(
                id,
                StakeObject::Inbound { account: primary },
            ));
        }
        if let Some(sec) = secondary.filter(|a| !a.is_system_reserved()) {
            stake_keys.insert(StakeKey::Checkpoint(
                id,
                StakeObject::SelfBond { account: sec },
            ));
            stake_keys.insert(StakeKey::Checkpoint(
                id,
                StakeObject::Inbound { account: sec },
            ));
            if !primary.is_system_reserved() {
                stake_keys.insert(StakeKey::Checkpoint(
                    id,
                    StakeObject::Edge {
                        owner: primary,
                        validator: sec,
                    },
                ));
            }
        }
    }
}

fn add_governance_action_target_keys(
    action: &GovernanceAction,
    app_keys: &mut BTreeSet<Hash256>,
    account_ids: &mut BTreeSet<AccountId>,
) {
    if let Some(t) = action.target() {
        if let Ok(k) = t.key() {
            app_keys.insert(k);
        }
        match action {
            GovernanceAction::AppPutRecord { value, .. }
            | GovernanceAction::AppStageRecord { value, .. } => {
                if let Ok(fk) = t.record_key(FORMAL_SLOT, &value.record_key) {
                    app_keys.insert(fk);
                }
                if let Ok(sk) = t.record_key(STAGED_SLOT, &value.record_key) {
                    app_keys.insert(sk);
                }
            }
            GovernanceAction::AppRevokeOrDeleteRecord { record_key, .. } => {
                if let Ok(fk) = t.record_key(FORMAL_SLOT, record_key) {
                    app_keys.insert(fk);
                }
                if let Ok(sk) = t.record_key(STAGED_SLOT, record_key) {
                    app_keys.insert(sk);
                }
            }
            _ => {}
        }
    }
    match action {
        GovernanceAction::AccountTreasurySpend { recipient, .. } => {
            account_ids.insert(*recipient);
        }
        GovernanceAction::SignalingOrDecryptGrant {
            authorized_subject, ..
        } => {
            account_ids.insert(*authorized_subject);
        }
        GovernanceAction::UpdateGovernanceModuleConfig { next_config } => {
            if let VoteWeightSource::AppMemberCollection { collection, .. } =
                &next_config.weight_source
            {
                if let Ok(k) = collection.key() {
                    app_keys.insert(k);
                }
            }
            for r in &next_config.allowed_target_collections {
                if let Ok(k) = r.key() {
                    app_keys.insert(k);
                }
            }
        }
        GovernanceAction::System { system_action: sys } => match sys.as_ref() {
            SystemGovAction::DisburseSystemPool { recipient, .. } => {
                account_ids.insert(*recipient);
            }
            SystemGovAction::AuthorizeCommitteeMandate { key_slot, .. } => {
                let gov_ns = NamespaceOwner::gov();
                if let Ok(ck) = app_collection_state_key(&gov_ns, MANDATES) {
                    app_keys.insert(ck);
                }
                let slot_key = [*key_slot as u8];
                for slot in [FORMAL_SLOT, STAGED_SLOT] {
                    if let Ok(rk) = app_record_state_key(&gov_ns, MANDATES, slot, &slot_key) {
                        app_keys.insert(rk);
                    }
                }
            }
            SystemGovAction::UpdateAuthorityRecord { target, value } => {
                if let Ok(ck) = target.key() {
                    app_keys.insert(ck);
                }
                for slot in [FORMAL_SLOT, STAGED_SLOT] {
                    if let Ok(rk) = target.record_key(slot, &value.record_key) {
                        app_keys.insert(rk);
                    }
                }
            }
            SystemGovAction::RotateSecurityCouncil { members } => {
                account_ids.extend(members.iter().copied());
                let gov_ns = NamespaceOwner::gov();
                if let Ok(ck) = app_collection_state_key(&gov_ns, COUNCIL) {
                    app_keys.insert(ck);
                }
                if let Ok(rk) = app_record_state_key(&gov_ns, COUNCIL, FORMAL_SLOT, CONFIG_KEY) {
                    app_keys.insert(rk);
                }
            }
            SystemGovAction::ManageSystemCollection { target, .. } => {
                if let Ok(ck) = target.key() {
                    app_keys.insert(ck);
                }
                let gov_ns = NamespaceOwner::gov();
                if let Ok(bk) = app_collection_state_key(&gov_ns, BULLETINS) {
                    app_keys.insert(bk);
                }
            }
            SystemGovAction::ScheduleProtocolUpgrade { spec, .. } => {
                let gov_ns = NamespaceOwner::gov();
                if let Ok(ck) = app_collection_state_key(&gov_ns, UPGRADE) {
                    app_keys.insert(ck);
                }
                for slot in [FORMAL_SLOT, STAGED_SLOT] {
                    if let Ok(rk) = app_record_state_key(
                        &gov_ns,
                        UPGRADE,
                        slot,
                        &spec.upgrade_id.to_be_bytes(),
                    ) {
                        app_keys.insert(rk);
                    }
                }
            }
            SystemGovAction::UpdateDacmeOrBeaconRoster {
                next_beacon_l1_validators: Some(ids),
                ..
            } => {
                account_ids.extend(ids.iter().copied());
            }
            _ => {}
        },
        _ => {}
    }
}

fn collect_single_tx_round1(
    tx: &SignedPasskeyTx,
    stake_header: Option<&StakeHeader>,
    plan: &mut Round1PrefetchPlan,
) {
    plan.account_ids.insert(tx.sender);
    let global_k = crate::state_delta::global_state_key();
    let sender_acct_k = crate::state_delta::acct_state_key(&tx.sender);

    // Global stake adjustments (e.g. proposer / slashing) may touch Global checkpoint.
    add_open_window_stake_checkpoints(stake_header, &mut plan.stake_keys, tx.sender, None);

    match &tx.payload {
        SystemPrimitivePayload::Records { request } => {
            for co in &request.projection.co_signers {
                plan.account_ids.insert(co.account);
            }
            if let Ok(owner) = request.target.ns_owner.account() {
                plan.account_ids.insert(owner);
            }
            if let Ok(mut access) = request.access_set(tx.sender) {
                // Record access sets mix namespaces. Account proofs are fetched separately.
                for co in &request.projection.co_signers {
                    access.reads.remove(&crate::state_delta::acct_state_key(&co.account));
                }
                if let RecordAction::ReplaceSponsor { current_sponsor, new_sponsor, .. } = &request.action {
                    access.writes.remove(&crate::state_delta::acct_state_key(current_sponsor));
                    access.writes.remove(&crate::state_delta::acct_state_key(new_sponsor));
                }
                for k in access.reads.into_iter().chain(access.writes) {
                    if k != global_k && k != sender_acct_k {
                        plan.app_keys.insert(k);
                    }
                }
            } else {
                // Even if `access_set` rejects malformed input, prefetch target descriptor if syntactically valid.
                if let Ok(k) = request.target.key() {
                    plan.app_keys.insert(k);
                }
            }
            match &request.action {
                RecordAction::DeleteAppCollection => {
                    for suffix in ["-ballots", "-config", "-proposals"] {
                        if let Some(prefix) = request.target.collection_slug.strip_suffix(suffix) {
                            if let Ok(cfg_slug) = ModuleRole::Config.slug(prefix) {
                                if let Ok(ck) = app_collection_state_key(
                                    &request.target.ns_owner,
                                    &cfg_slug,
                                ) {
                                    plan.app_keys.insert(ck);
                                }
                                if let Ok(rk) = app_record_state_key(
                                    &request.target.ns_owner,
                                    &cfg_slug,
                                    FORMAL_SLOT,
                                    CONFIG_KEY,
                                ) {
                                    plan.app_keys.insert(rk);
                                }
                            }
                        }
                    }
                    if request.target.ns_owner.is_gov() {
                        if let Ok(ck) =
                            app_collection_state_key(&NamespaceOwner::gov(), G2_TABLES[0])
                        {
                            plan.app_keys.insert(ck);
                        }
                        if let Ok(rk) = app_record_state_key(
                            &NamespaceOwner::gov(),
                            G2_TABLES[0],
                            FORMAL_SLOT,
                            CONFIG_KEY,
                        ) {
                            plan.app_keys.insert(rk);
                        }
                    }
                }
                RecordAction::ReplaceSponsor {
                    current_sponsor,
                    new_sponsor,
                    ..
                } => {
                    plan.account_ids.extend([*current_sponsor, *new_sponsor]);
                }
                RecordAction::GovernanceV1 { command } => {
                    let gov_ns = NamespaceOwner::gov();
                    for slug in G2_TABLES.iter().copied().chain([BULLETINS]) {
                        if let Ok(ck) = app_collection_state_key(&gov_ns, slug) {
                            plan.app_keys.insert(ck);
                        }
                    }
                    if let Ok(rk) =
                        app_record_state_key(&gov_ns, G2_TABLES[0], FORMAL_SLOT, CONFIG_KEY)
                    {
                        plan.app_keys.insert(rk);
                    }
                    let ballots_slug_opt = if request.target.ns_owner.is_gov() {
                        Some(G2_TABLES[2].to_owned())
                    } else {
                        request
                            .target
                            .collection_slug
                            .strip_suffix("-config")
                            .and_then(|n| ModuleRole::Ballots.slug(n).ok())
                    };
                    match command.as_ref() {
                        GovernanceCommand::InstallAppModule { config, .. } => {
                            for r in &config.allowed_target_collections {
                                if let Ok(k) = r.key() {
                                    plan.app_keys.insert(k);
                                }
                            }
                        }
                        GovernanceCommand::SetGovernanceMember { member, .. } => {
                            plan.account_ids.insert(*member);
                        }
                        GovernanceCommand::SubmitGovernanceProposal { action, .. }
                        | GovernanceCommand::SubmitSealedGovernanceProposal { action, .. } => {
                            add_governance_action_target_keys(
                                action,
                                &mut plan.app_keys,
                                &mut plan.account_ids,
                            );
                        }
                        GovernanceCommand::CastGovernanceVote { role, .. }
                        | GovernanceCommand::CastSealedGovernanceVote { role, .. } => {
                            let val_opt = match role {
                                VoteRole::Validator => Some(tx.sender),
                                VoteRole::Delegator { validator } => {
                                    plan.stake_keys
                                        .insert(StakeKey::Delegation(tx.sender, *validator));
                                    Some(*validator)
                                }
                                _ => None,
                            };
                            add_open_window_stake_checkpoints(
                                stake_header,
                                &mut plan.stake_keys,
                                tx.sender,
                                val_opt,
                            );
                        }
                        GovernanceCommand::RevealGovernanceVote { proposal, opening } => {
                            plan.account_ids.insert(opening.voter);
                            let val_opt = match opening.role {
                                VoteRole::Validator => Some(opening.voter),
                                VoteRole::Delegator { validator } => {
                                    plan.stake_keys
                                        .insert(StakeKey::Delegation(opening.voter, validator));
                                    Some(validator)
                                }
                                _ => None,
                            };
                            if let (Some(v), Some(ref b_slug)) = (val_opt, &ballots_slug_opt) {
                                if let Ok(pk) = app_record_state_key(
                                    &request.target.ns_owner,
                                    b_slug,
                                    FORMAL_SLOT,
                                    &governance_proxy_key(proposal.proposal_id, v),
                                ) {
                                    plan.app_keys.insert(pk);
                                }
                            }
                            add_open_window_stake_checkpoints(
                                stake_header,
                                &mut plan.stake_keys,
                                opening.voter,
                                val_opt,
                            );
                        }
                        GovernanceCommand::EmergencyRestriction {
                            restriction: SecurityAction::RevokeAuthority { slug, .. },
                        } => {
                            let ra = accreditation_ref();
                            if let Ok(ck) = ra.key() {
                                plan.app_keys.insert(ck);
                            }
                            for slot in [FORMAL_SLOT, STAGED_SLOT] {
                                if let Ok(rk) = ra.record_key(slot, slug.as_bytes()) {
                                    plan.app_keys.insert(rk);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        SystemPrimitivePayload::DeriveTkdByKey {
            master_key_id,
            scope,
            app_read_deps,
            ..
        } => {
            for dep in app_read_deps {
                plan.app_keys.insert(**dep);
            }
            if let TkdIdentityScope::AppStateGuarded {
                ns_owner,
                collection_slug,
                ..
            } = scope
            {
                if let Ok(ck) = app_collection_state_key(ns_owner, collection_slug) {
                    plan.app_keys.insert(ck);
                }
            }
            if let TkdIdentityScope::TimeLockUnixSec { unlock_unix_secs } = scope {
                plan.beacon_keys
                    .insert(crate::state_delta::timelock_utc_state_key(*unlock_unix_secs));
                plan.beacon_keys.insert(
                    crate::state_delta::timelock_utc_key_scoped_state_key(
                        master_key_id.as_ref(),
                        *unlock_unix_secs,
                    ),
                );
            }
        }
        SystemPrimitivePayload::DeriveTkdIdentityKey {
            scope,
            app_read_deps,
            ..
        } => {
            for dep in app_read_deps {
                plan.app_keys.insert(**dep);
            }
            if let TkdIdentityScope::AppStateGuarded {
                ns_owner,
                collection_slug,
                ..
            } = scope
            {
                if let Ok(ck) = app_collection_state_key(ns_owner, collection_slug) {
                    plan.app_keys.insert(ck);
                }
            }
            if let TkdIdentityScope::TimeLockUnixSec { unlock_unix_secs } = scope {
                plan.beacon_keys
                    .insert(crate::state_delta::timelock_utc_state_key(*unlock_unix_secs));
            }
        }
        SystemPrimitivePayload::AnchorTimestampDigest { digest } => {
            plan.beacon_keys
                .insert(crate::state_delta::tsa_digest_state_key(&**digest));
        }
        SystemPrimitivePayload::RequestThresholdX509Cert {
            org_claim_ref: Some(claim),
            ..
        } => {
            if let Ok(keys) = claim.state_keys() {
                plan.app_keys.extend(keys);
            }
        }
        SystemPrimitivePayload::DelegateStake {
            validator_account, ..
        }
        | SystemPrimitivePayload::UndelegateStake {
            validator_account, ..
        } => {
            plan.account_ids.insert(*validator_account);
            plan.stake_keys
                .insert(StakeKey::Delegation(tx.sender, *validator_account));
            add_open_window_stake_checkpoints(
                stake_header,
                &mut plan.stake_keys,
                tx.sender,
                Some(*validator_account),
            );
        }
        SystemPrimitivePayload::RedelegateStake {
            validator_account,
            new_validator_account,
            ..
        } => {
            plan.account_ids
                .extend([*validator_account, *new_validator_account]);
            plan.stake_keys
                .insert(StakeKey::Delegation(tx.sender, *validator_account));
            plan.stake_keys
                .insert(StakeKey::Delegation(tx.sender, *new_validator_account));
            add_open_window_stake_checkpoints(
                stake_header,
                &mut plan.stake_keys,
                tx.sender,
                Some(*validator_account),
            );
            add_open_window_stake_checkpoints(
                stake_header,
                &mut plan.stake_keys,
                tx.sender,
                Some(*new_validator_account),
            );
        }
        SystemPrimitivePayload::SubmitSigningFraudProof {
            culprit_account, ..
        } => {
            plan.account_ids.insert(*culprit_account);
            add_open_window_stake_checkpoints(
                stake_header,
                &mut plan.stake_keys,
                *culprit_account,
                None,
            );
        }
        SystemPrimitivePayload::TransferRta { to, .. }
        | SystemPrimitivePayload::TransferGas { to, .. } => {
            plan.account_ids.insert(*to);
        }
        SystemPrimitivePayload::BurnRtaForGas { recipient, .. } => {
            plan.account_ids.insert(*recipient);
        }
        SystemPrimitivePayload::RegisterAccount {
            new_account_id, ..
        } => {
            plan.account_ids.insert(*new_account_id);
            add_open_window_stake_checkpoints(
                stake_header,
                &mut plan.stake_keys,
                *new_account_id,
                None,
            );
        }
        SystemPrimitivePayload::BatchRegisterAccounts { reg_items, .. } => {
            for item in reg_items {
                plan.account_ids.insert(item.new_account_id);
                add_open_window_stake_checkpoints(
                    stake_header,
                    &mut plan.stake_keys,
                    item.new_account_id,
                    None,
                );
            }
        }
        SystemPrimitivePayload::StageAccountRecovery { recovery } => {
            plan.account_ids.insert(recovery.target);
            if let Some(g) = recovery.guardian_account {
                plan.account_ids.insert(g);
            }
            for co in &recovery.projection.co_signers {
                plan.account_ids.insert(co.account);
            }
            if let Some(pref) = &recovery.policy_ref {
                plan.app_keys.insert(*pref.collection_key);
            }
        }
        SystemPrimitivePayload::ExecuteAccountRecovery {
            recovery_target, ..
        } => {
            plan.account_ids.insert(*recovery_target);
        }
        SystemPrimitivePayload::SetGuardianRecovery {
            guardian_account,
            guardian_policy_ref,
        } => {
            if let Some(g) = guardian_account {
                plan.account_ids.insert(*g);
            }
            if let Some(pref) = guardian_policy_ref {
                plan.app_keys.insert(*pref.collection_key);
            }
        }
        SystemPrimitivePayload::ProposeCommitteeRotation {
            target_members, ..
        } => {
            plan.account_ids.extend(target_members.values().copied());
        }
        _ => {}
    }
}

/// Extracts all direct static Round-1 keys (`app_keys`, `stake_keys`, `account_ids`, and `<= 64`
/// expired stake checkpoint keys) for a block candidate set.
pub fn collect_block_prefetch_round1(
    proposer_account: AccountId,
    timestamp_unix_ms: u64,
    stake_header: Option<&StakeHeader>,
    checkpoint_index: Option<&BTreeSet<StakeKey>>,
    full_stake_base: Option<&BTreeMap<StakeKey, StakeRow>>,
    candidate_txs: &[SignedPasskeyTx],
    candidate_orders: &[crate::threshold::GatewayOrder],
) -> Round1PrefetchPlan {
    let mut plan = Round1PrefetchPlan::default();
    plan.account_ids.insert(proposer_account);
    add_open_window_stake_checkpoints(stake_header, &mut plan.stake_keys, proposer_account, None);

    if let Some(h) = stake_header {
        if let Some(idx) = checkpoint_index {
            plan.expired_checkpoints = h.select_expired_checkpoints(idx, timestamp_unix_ms);
        } else if let Some(base) = full_stake_base {
            let mut budget = crate::stake::CHECKPOINT_GC_PER_BLOCK;
            for w in &h.windows {
                if w.end_ms > timestamp_unix_ms || w.rows == 0 || budget == 0 {
                    continue;
                }
                let id = w.observation.id;
                let start = StakeKey::Checkpoint(id, StakeObject::Global);
                for (&key, _) in base.range(start..).take(budget) {
                    if !matches!(key, StakeKey::Checkpoint(k, _) if k == id) {
                        break;
                    }
                    plan.expired_checkpoints.push(key);
                    budget -= 1;
                }
            }
        }
        plan.stake_keys
            .extend(plan.expired_checkpoints.iter().copied());
    }

    for tx in candidate_txs {
        collect_single_tx_round1(tx, stake_header, &mut plan);
    }
    for ord in candidate_orders {
        collect_single_tx_round1(&ord.request, stake_header, &mut plan);
        if let Some(ref fee) = ord.fee {
            collect_single_tx_round1(fee, stake_header, &mut plan);
        }
    }
    plan
}

/// Extracts indirect Round-2 keys discovered by inspecting the Round-1 fetched `AppValue` rows
/// (`GovernanceState` bound member collections & allowed targets, `GovernanceProposal` target
/// records & deposit refund proposers, `AppCollectionSpec` `DepRecordActive` & module bindings).
pub fn collect_block_prefetch_round2<'a>(
    round1_apps: impl IntoIterator<Item = (&'a Hash256, &'a AppValue)>,
    candidate_txs: &[SignedPasskeyTx],
    candidate_orders: &[crate::threshold::GatewayOrder],
    already_planned_apps: &BTreeSet<Hash256>,
) -> (BTreeSet<Hash256>, BTreeSet<AccountId>) {
    let mut extra_apps = BTreeSet::new();
    let mut extra_accounts = BTreeSet::new();
    let mut member_participants = Vec::new();
    for tx in candidate_txs
        .iter()
        .chain(candidate_orders.iter().map(|o| &o.request))
    {
        member_participants.push(tx.sender);
        if let SystemPrimitivePayload::Records { request } = &tx.payload {
            if let RecordAction::GovernanceV1 { command } = &request.action {
                match command.as_ref() {
                    GovernanceCommand::SetGovernanceMember { member, .. } => {
                        member_participants.push(*member);
                    }
                    GovernanceCommand::RevealGovernanceVote { opening, .. } => {
                        member_participants.push(opening.voter);
                    }
                    _ => {}
                }
            }
        }
    }
    member_participants.sort_unstable();
    member_participants.dedup();

    for (_k, val) in round1_apps {
        match val {
            AppValue::Collection(col_wire) => {
                let s = &col_wire.spec;
                extra_accounts.insert(s.vault_sponsor);
                if let Some(ref vg) = s.tkd_read_guard {
                    for node in &vg.nodes {
                        if let GuardNode::DepRecordActive {
                            expected_ns_owner,
                            expected_collection_slug,
                            ..
                        } = node
                        {
                            let owner = expected_ns_owner.as_ref().unwrap_or(&s.ns_owner);
                            if let Ok(ck) =
                                app_collection_state_key(owner, expected_collection_slug)
                            {
                                if !already_planned_apps.contains(&ck) {
                                    extra_apps.insert(ck);
                                }
                            }
                        }
                    }
                }
                if let Some(ref b) = s.module {
                    let cfg_slug_opt = if s.ns_owner.is_gov() {
                        Some(G2_TABLES[0].to_owned())
                    } else {
                        ModuleRole::Config.slug(&b.instance_slug).ok()
                    };
                    if let Some(cfg_slug) = cfg_slug_opt {
                        if let Ok(ck) = app_collection_state_key(&s.ns_owner, &cfg_slug) {
                            if !already_planned_apps.contains(&ck) {
                                extra_apps.insert(ck);
                            }
                        }
                        if let Ok(rk) =
                            app_record_state_key(&s.ns_owner, &cfg_slug, FORMAL_SLOT, CONFIG_KEY)
                        {
                            if !already_planned_apps.contains(&rk) {
                                extra_apps.insert(rk);
                            }
                        }
                    }
                }
            }
            AppValue::Record(rec_wire) => {
                let r = &rec_wire.record;
                if let Some(payer) = r.bond_payer {
                    extra_accounts.insert(payer);
                }
                match r.module_role {
                    Some(ModuleRole::Config) => {
                        if let Ok(st) = GovernanceState::decode(r) {
                            if let VoteWeightSource::AppMemberCollection { collection, .. } =
                                &st.config.weight_source
                            {
                                if let Ok(ck) = collection.key() {
                                    if !already_planned_apps.contains(&ck) {
                                        extra_apps.insert(ck);
                                    }
                                }
                                for acct in &member_participants {
                                    if let Ok(mk) =
                                        collection.record_key(FORMAL_SLOT, acct.as_bytes())
                                    {
                                        if !already_planned_apps.contains(&mk) {
                                            extra_apps.insert(mk);
                                        }
                                    }
                                }
                            }
                            for target_col in &st.config.allowed_target_collections {
                                if let Ok(ck) = target_col.key() {
                                    if !already_planned_apps.contains(&ck) {
                                        extra_apps.insert(ck);
                                    }
                                }
                            }
                        }
                    }
                    Some(ModuleRole::Proposals) => {
                        if let Ok(p) = GovernanceProposal::decode(r) {
                            extra_accounts.insert(p.proposer);
                            let mut discovered = BTreeSet::new();
                            add_governance_action_target_keys(
                                &p.action,
                                &mut discovered,
                                &mut extra_accounts,
                            );
                            for dk in discovered {
                                if !already_planned_apps.contains(&dk) {
                                    extra_apps.insert(dk);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            AppValue::Staged(st_wire) => {
                extra_accounts.insert(st_wire.candidate.proposer);
                if let Some(p) = st_wire.candidate.staged_bond_payer {
                    extra_accounts.insert(p);
                }
            }
        }
    }
    (extra_apps, extra_accounts)
}

/// Extracts indirect Round-2 keys (`policy_ref.collection_key` and `guardian_account`) referenced
/// by `pending_recovery` on targets of `ExecuteAccountRecovery` transactions.
pub fn collect_recovery_execution_round2_keys<'a>(
    fetched_accounts: impl IntoIterator<Item = (&'a AccountId, &'a PasskeyAccountState)>,
    candidate_txs: &[SignedPasskeyTx],
    already_planned_apps: &BTreeSet<Hash256>,
    already_planned_accounts: &BTreeSet<AccountId>,
) -> (BTreeSet<Hash256>, BTreeSet<AccountId>) {
    let mut targets = BTreeSet::new();
    for tx in candidate_txs {
        if let SystemPrimitivePayload::ExecuteAccountRecovery {
            recovery_target, ..
        } = &tx.payload
        {
            targets.insert(*recovery_target);
        }
    }
    if targets.is_empty() {
        return (BTreeSet::new(), BTreeSet::new());
    }
    let mut extra_apps = BTreeSet::new();
    let mut extra_accounts = BTreeSet::new();
    for (aid, acct) in fetched_accounts {
        if !targets.contains(aid) {
            continue;
        }
        if let Some(pending) = acct.pending_recovery() {
            if let Some(pref) = pending.policy_ref {
                if !already_planned_apps.contains(&*pref.collection_key) {
                    extra_apps.insert(*pref.collection_key);
                }
            }
            if let Some(g) = pending.guardian_account {
                if !already_planned_accounts.contains(&g) {
                    extra_accounts.insert(g);
                }
            }
        }
    }
    (extra_apps, extra_accounts)
}

impl Chain {
    /// Only accounts with system/consensus/staking/governance duties stay resident in paged mode.
    pub fn keep_account_resident(&self, acct: &PasskeyAccountState) -> bool {
        is_resident_core_account(acct)
    }
    /// Collects ambient accounts referenced by in-flight pending threshold syscalls, active
    /// dispute records, and queued/block `SystemOp`s so Stage 1–3 never miss an unpaged caller/payer.
    pub fn collect_ambient_prefetch_accounts(
        &self,
        extra_sys_ops: &[SystemOp],
        account_ids: &mut BTreeSet<AccountId>,
    ) {
        for call in &self.pending_syscalls {
            account_ids.insert(call.caller_account());
            if let Some(e) = call.execution() {
                account_ids.insert(e.debited_account);
            }
        }
        for (_, rec) in self.threshold_history.iter() {
            for payer in rec.referenced_accounts().into_iter().flatten() {
                account_ids.insert(payer);
            }
        }
        for anchor_id in self.threshold_history.open_tkd_challenge_ids() {
            if let Some(rec) = self.threshold_history.get(anchor_id) {
                if let crate::threshold_history::EvidenceRecord::TkdDelivery {
                    derivation_anchor,
                    ..
                } = &rec.body
                {
                    if let Some(crec) = self
                        .threshold_history
                        .get(derivation_anchor)
                        .and_then(|drec| match &drec.body {
                            crate::threshold_history::EvidenceRecord::Derivation {
                                roster, ..
                            } => self.threshold_history.get(roster),
                            _ => None,
                        })
                    {
                        if let crate::threshold_history::EvidenceRecord::Committee {
                            state, ..
                        } = &crec.body
                        {
                            account_ids.extend(state.members.values().copied());
                        }
                    }
                }
            }
        }
        for state in self.committee_epochs.values() {
            account_ids.extend(state.members.values().copied());
            for dispute in state.active_signing_disputes.values() {
                account_ids.extend(dispute.signer_accounts.values().copied());
            }
            if let Some(ref reshare) = state.pending_reshare {
                account_ids.extend(reshare.target_members.values().copied());
            }
        }
        account_ids.extend(self.beacon_l1_validators.iter().copied());
        for op in self.pending_system_ops.iter().chain(extra_sys_ops.iter()) {
            match op {
                SystemOp::FaucetCredit { account, .. }
                | SystemOp::RegisterAccount { account, .. }
                | SystemOp::SeedSponsorAccount { account, .. }
                | SystemOp::RotateCredential { account, .. }
                | SystemOp::SlashValidator { account, .. }
                | SystemOp::SubmitBeaconSeed { account, .. }
                | SystemOp::SubmitEphemeralBeaconSeed { account, .. } => {
                    account_ids.insert(*account);
                }
                SystemOp::MintGasByBurn {
                    payer, recipient, ..
                } => {
                    account_ids.insert(*payer);
                    account_ids.insert(*recipient);
                }
                SystemOp::SetCertOwner { owner, .. }
                | SystemOp::BindIdentity { owner, .. }
                | SystemOp::AppendMtcLogEntry { owner, .. } => {
                    account_ids.insert(*owner);
                }
                SystemOp::EnqueueGatewayOrder { order } => {
                    account_ids.insert(order.request.sender);
                    if let Some(ref f) = order.fee {
                        account_ids.insert(f.sender);
                    }
                }
                _ => {}
            }
        }
    }

    /// Enables QMDB-backed paged row cache mode on `self`, clearing full in-RAM `app_rows`,
    /// `stake_rows`, and non-staker `accounts` mirrors into a byte-bounded [`PagedChainCache`]
    /// (`Task 5.2` + `RFC-005` §4.2).
    pub fn enable_paged_row_cache(
        &mut self,
        total_budget_bytes: usize,
        strict_audit: bool,
        panic_on_miss: bool,
    ) {
        *self.state_tree.get_mut().unwrap() = Default::default();
        self.accounts.stop_tracking_changes();
        let mut pc = PagedChainCache::new(total_budget_bytes, strict_audit, panic_on_miss);
        let non_resident_ids: Vec<AccountId> = self
            .accounts
            .iter()
            .filter(|(_, a)| !self.keep_account_resident(a))
            .map(|(&id, _)| id)
            .collect();
        for id in non_resident_ids {
            if let Some(acct) = self.accounts.remove(&id) {
                pc.seed_account_row(id, acct);
            }
        }
        let old_apps = std::mem::take(&mut self.app_rows);
        for (k, v) in old_apps.into_map() {
            pc.seed_app_row(k, v);
        }
        pc.finalize_seeded_sealed_rows();
        let old_stake = std::mem::take(&mut self.stake_rows);
        for (k, v) in old_stake.into_map() {
            pc.seed_stake_row(k, v);
        }
        let latest_round = self.latest_strong_beacon_round;
        let non_res_beacon_keys: Vec<Hash256> = self
            .beacon_entries
            .iter()
            .filter(|(_, e)| !is_resident_core_beacon_entry(e, latest_round))
            .map(|(&k, _)| k)
            .collect();
        for k in non_res_beacon_keys {
            if let Some(entry) = self.beacon_entries.remove(&k) {
                pc.seed_beacon_row(k, entry);
            }
        }
        self.paged_cache = Some(Box::new(pc));
    }

    /// Count of non-staker ordinary user accounts currently resident in `self.accounts`
    /// (`0` at rest when `is_paged_mode() == true`).
    pub fn resident_non_staker_account_count(&self) -> usize {
        self.accounts
            .values()
            .filter(|a| !is_resident_core_account(a))
            .count()
    }

    #[inline]
    pub fn is_paged_mode(&self) -> bool {
        self.paged_cache.is_some()
    }

    pub fn paged_cache_used_bytes(&self) -> usize {
        self.paged_cache.as_ref().map_or(0, |pc| pc.used_bytes())
    }

    pub fn paged_cache_ref(&self) -> Option<&PagedChainCache> {
        self.paged_cache.as_deref()
    }

    pub fn paged_cache_mut(&mut self) -> Option<&mut PagedChainCache> {
        self.paged_cache.as_deref_mut()
    }

    /// Converts `self` in-place into a zero-index stateless verification core (`RFC-005` §4.5 & §9.1):
    /// strips all non-staker ordinary user accounts, `app_rows`, and `stake_rows` from RAM while
    /// attaching a `0`-byte [`PagedChainCache`] that retains exact partition cardinalities, active
    /// stake `checkpoint_keys`, and `active_sealed_proposals`.
    pub fn strip_to_stateless_core(&mut self) {
        if self.paged_cache.is_none() {
            self.enable_paged_row_cache(0, true, true);
        } else {
            let non_resident_ids: Vec<AccountId> = self
                .accounts
                .iter()
                .filter(|(_, a)| !self.keep_account_resident(a))
                .map(|(&id, _)| id)
                .collect();
            for id in non_resident_ids {
                let _ = self.accounts.remove(&id);
            }
            self.app_rows = TrackedMap::default();
            self.stake_rows = TrackedMap::default();
            let latest_round = self.latest_strong_beacon_round;
            let drop_b: Vec<Hash256> = self
                .beacon_entries
                .iter()
                .filter(|(_, e)| !is_resident_core_beacon_entry(e, latest_round))
                .map(|(&k, _)| k)
                .collect();
            for k in drop_b {
                let _ = self.beacon_entries.remove(&k);
            }
        }
        if let Some(ref mut pc) = self.paged_cache {
            pc.clear_hot_rows();
        }
    }

    /// Collects paged `NS_BEACON` archive keys (`TSA|` timestamp anchors, `TL|`/`TL2|` UTC
    /// timelock keys across all registered `tkd_masters`, and the pulse keys of sealed proposals)
    /// referenced by candidate transactions, gateway orders, pending threshold syscalls, and
    /// queued/block `SystemOp`s (`F-01`).
    pub fn collect_ambient_prefetch_beacon_keys(
        &self,
        extra_sys_ops: &[SystemOp],
        candidate_txs: &[SignedPasskeyTx],
        candidate_orders: &[crate::threshold::GatewayOrder],
        beacon_keys: &mut BTreeSet<Hash256>,
    ) {
        let master_keys: Vec<Hash256> = self.tkd_masters.keys().copied().collect();
        let add_timelock_keys = |out: &mut BTreeSet<Hash256>, unlock_unix_secs: u64| {
            out.insert(crate::state_delta::timelock_utc_state_key(unlock_unix_secs));
            for &mk in &master_keys {
                out.insert(crate::state_delta::timelock_utc_key_scoped_state_key(
                    &mk,
                    unlock_unix_secs,
                ));
            }
        };
        let sys_ops = || self.pending_system_ops.iter().chain(extra_sys_ops.iter());
        let queued_orders = sys_ops().filter_map(|op| match op {
            SystemOp::EnqueueGatewayOrder { order } => Some(&order.request),
            _ => None,
        });
        for tx in candidate_txs
            .iter()
            .chain(candidate_orders.iter().map(|o| &o.request))
            .chain(queued_orders)
        {
            match &tx.payload {
                SystemPrimitivePayload::DeriveTkdIdentityKey {
                    scope: TkdIdentityScope::TimeLockUnixSec { unlock_unix_secs },
                    ..
                }
                | SystemPrimitivePayload::DeriveTkdByKey {
                    scope: TkdIdentityScope::TimeLockUnixSec { unlock_unix_secs },
                    ..
                } => add_timelock_keys(beacon_keys, *unlock_unix_secs),
                SystemPrimitivePayload::AnchorTimestampDigest { digest } => {
                    beacon_keys.insert(crate::state_delta::tsa_digest_state_key(&**digest));
                }
                SystemPrimitivePayload::Records { request } => {
                    self.add_sealed_governance_archive_keys(tx.sender, request, beacon_keys);
                }
                _ => {}
            }
        }
        for call in &self.pending_syscalls {
            if let QueuedThresholdSyscall::TkdDerive { enforced_scope, .. } = call {
                if let Some(unlock_unix_secs) =
                    parse_chain_timelock_utc_scope(&self.chain_id, enforced_scope)
                {
                    add_timelock_keys(beacon_keys, unlock_unix_secs);
                }
            }
        }
        for op in sys_ops() {
            match op {
                SystemOp::AnchorTimestampDigest { digest, .. } => {
                    beacon_keys.insert(crate::state_delta::tsa_digest_state_key(&**digest));
                }
                SystemOp::ArchivePublicTimelockKey {
                    unlock_unix_secs,
                    master_key_id,
                    ..
                } => {
                    let tl_k = match master_key_id {
                        Some(kid) => crate::state_delta::timelock_utc_key_scoped_state_key(
                            kid.as_ref(),
                            *unlock_unix_secs,
                        ),
                        None => crate::state_delta::timelock_utc_state_key(*unlock_unix_secs),
                    };
                    beacon_keys.insert(tl_k);
                }
                _ => {}
            }
        }
    }

    /// G3 commands read the archived pulse key of the proposal they name or reserve. Archives are
    /// always paged out, and execution takes a missing key for "not archived yet".
    fn add_sealed_governance_archive_keys(
        &self,
        sender: AccountId,
        request: &RecordRequest,
        beacon_keys: &mut BTreeSet<Hash256>,
    ) {
        let RecordAction::GovernanceV1 { command } = &request.action else {
            return;
        };
        if let GovernanceCommand::SubmitSealedGovernanceProposal { reservation, .. }
        | GovernanceCommand::RequestGovernancePulse { reservation, .. } = command.as_ref()
        {
            beacon_keys.insert(reservation.archive_key());
        }
        // The access set always names the proposal row. Malformed requests never execute.
        let Ok(access) = request.access_set(sender) else {
            return;
        };
        for k in &access.writes {
            let row = match &self.paged_cache {
                Some(pc) => pc.active_sealed_proposals.get(k),
                None => self.app_rows.get(k),
            };
            beacon_keys.extend(row.and_then(sealed_archive_key));
        }
    }

    /// Returns `(self.app_rows.len(), self.stake_rows.len())` — both are `0` at rest when
    /// `is_paged_mode() == true`.
    pub fn resident_unpaged_row_counts(&self) -> (usize, usize) {
        (self.app_rows.len(), self.stake_rows.len())
    }

    /// Exposes the unpaged in-memory `stake_rows` map when `!self.is_paged_mode()` so Round-1
    /// prefetch planning can scan expired stake checkpoints on unpaged chains.
    pub fn unpaged_stake_rows_ref(&self) -> Option<&BTreeMap<StakeKey, StakeRow>> {
        (!self.is_paged_mode()).then_some(&*self.stake_rows)
    }

    /// Builds a strict 2-round [`BlockPrefetchContext`] from `self`'s in-memory maps so tests can
    /// prove 100% static + indirect key coverage (`missed_keys == []`) on any block (`Task 5.1`).
    pub fn build_in_memory_strict_prefetch_view(
        &self,
        proposer_account: AccountId,
        timestamp_unix_ms: u64,
        candidate_txs: &[SignedPasskeyTx],
        candidate_orders: &[crate::threshold::GatewayOrder],
        panic_on_miss: bool,
    ) -> BlockPrefetchContext {
        let mut r1 = collect_block_prefetch_round1(
            proposer_account,
            timestamp_unix_ms,
            Some(&self.staking_rewards.header),
            None,
            Some(&self.stake_rows),
            candidate_txs,
            candidate_orders,
        );
        let mut app_entries: BTreeMap<Hash256, Option<AppValue>> = BTreeMap::new();
        for &k in &r1.app_keys {
            app_entries.insert(k, self.app_rows.get(&k).cloned());
        }
        let (r2_apps, r2_accts) = collect_block_prefetch_round2(
            app_entries
                .iter()
                .filter_map(|(k, opt)| opt.as_ref().map(|v| (k, v))),
            candidate_txs,
            candidate_orders,
            &r1.app_keys,
        );
        r1.account_ids.extend(r2_accts);
        for k in r2_apps {
            r1.app_keys.insert(k);
            app_entries.insert(k, self.app_rows.get(&k).cloned());
        }
        // A proposal discovered in Round 2 can reference a member collection descriptor whose
        // record keys are added once the GovernanceState was already seen in Round 1. Run one
        // quick idempotent fixpoint pass over any newly fetched Round-2 rows as well.
        let (r3_apps, r3_accts) = collect_block_prefetch_round2(
            app_entries
                .iter()
                .filter_map(|(k, opt)| opt.as_ref().map(|v| (k, v))),
            candidate_txs,
            candidate_orders,
            &r1.app_keys,
        );
        r1.account_ids.extend(r3_accts);
        for k in r3_apps {
            r1.app_keys.insert(k);
            app_entries.insert(k, self.app_rows.get(&k).cloned());
        }

        self.collect_ambient_prefetch_accounts(&[], &mut r1.account_ids);
        let (rec_apps, rec_accts) = collect_recovery_execution_round2_keys(
            r1.account_ids
                .iter()
                .filter_map(|id| self.accounts.get(id).map(|a| (id, a))),
            candidate_txs,
            &r1.app_keys,
            &r1.account_ids,
        );
        for k in rec_apps {
            r1.app_keys.insert(k);
            app_entries.insert(k, self.app_rows.get(&k).cloned());
        }
        r1.account_ids.extend(rec_accts);
        let mut account_entries: BTreeMap<AccountId, Option<PasskeyAccountState>> = BTreeMap::new();
        for &id in &r1.account_ids {
            if !self.accounts.contains_key(&id) {
                account_entries.insert(id, None);
            } else if !self.keep_account_resident(&self.accounts[&id]) {
                account_entries.insert(id, self.accounts.get(&id).cloned());
            }
        }
        let non_res_count = self
            .accounts
            .values()
            .filter(|a| !self.keep_account_resident(a))
            .count();

        let mut stake_entries: BTreeMap<StakeKey, Option<StakeRow>> = BTreeMap::new();
        for &sk in &r1.stake_keys {
            stake_entries.insert(sk, self.stake_rows.get(&sk).cloned());
        }

        self.collect_ambient_prefetch_beacon_keys(
            &[],
            candidate_txs,
            candidate_orders,
            &mut r1.beacon_keys,
        );
        let latest_round = self.latest_strong_beacon_round;
        let mut beacon_entries = BTreeMap::new();
        for &bk in &r1.beacon_keys {
            match self.beacon_entries.get(&bk) {
                None => {
                    beacon_entries.insert(bk, None);
                }
                Some(e) if !is_resident_core_beacon_entry(e, latest_round) => {
                    beacon_entries.insert(bk, Some(e.clone()));
                }
                Some(_) => {}
            }
        }
        let non_res_beacon_count = self
            .beacon_entries
            .values()
            .filter(|e| !is_resident_core_beacon_entry(e, latest_round))
            .count();

        BlockPrefetchContext {
            accounts: PrefetchedBacking::new(account_entries, non_res_count, true, panic_on_miss),
            apps: PrefetchedBacking::new(app_entries, self.app_rows.len(), true, panic_on_miss),
            stake: PrefetchedBacking::new(
                stake_entries,
                self.stake_rows.len(),
                true,
                panic_on_miss,
            ),
            beacon: PrefetchedBacking::new_explicit_paged_audit(
                beacon_entries,
                non_res_beacon_count,
                true,
                panic_on_miss,
            ),
            expired_checkpoints: r1.expired_checkpoints,
        }
    }
}
