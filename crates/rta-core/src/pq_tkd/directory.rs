//! Offline routing over locally pinned, already approved MPKs. This is not a
//! verifier for a remote publication or for a DKG readiness certificate.
use super::{
    lifecycle::{
        tiered_public_pulse, tkd_shard_for_account, tkd_shard_for_scope, tkd_shards_overlap,
        validate_tkd_shard_coordinate, MasterBudget, Purpose,
    },
    *,
};

type Key = [u8; 32];

#[derive(Clone)]
struct Entry {
    purpose: Purpose,
    generation: u64,
    mpk: ValidatedTkdMpk,
}

/// A single-chain append-only view. Old identity keys remain addressable by
/// K and can never become default again. Active selection never guesses K.
pub struct PinnedDirectory {
    chain: String,
    rho: Key,
    version: u64,
    entries: BTreeMap<Key, Entry>,
    identity: Option<Key>,
    sharded_identity: BTreeMap<(u8, u16), Key>,
    utc: BTreeMap<u64, Key>,
    height: BTreeMap<u64, Key>,
    beacon: BTreeMap<u64, Key>,
}

impl PinnedDirectory {
    pub fn new(chain: &str, genesis: &ValidatedTkdMpk) -> Result<Self, String> {
        tkd_bind_chain_scope(chain, "check")?;
        Ok(Self {
            chain: chain.into(),
            rho: *genesis.raw_mpk().rho_a,
            version: 0,
            entries: BTreeMap::new(),
            identity: None,
            sharded_identity: BTreeMap::new(),
            utc: BTreeMap::new(),
            height: BTreeMap::new(),
            beacon: BTreeMap::new(),
        })
    }

    /// Import a pinned publication. Generation can skip aborted issuances.
    /// Callers must establish freshness of the first snapshot independently.
    pub fn publish(
        &mut self,
        version: u64,
        generation: u64,
        purpose: Purpose,
        expected: Key,
        mpk: ValidatedTkdMpk,
    ) -> Result<(), String> {
        if version <= self.version || generation == 0 {
            return Err("STALE_TKD_DIRECTORY".into());
        }
        if expected != mpk.master_key_id()
            || *mpk.raw_mpk().rho_a != self.rho
            || self.entries.contains_key(&expected)
        {
            return Err("INVALID_TKD_MASTER".into());
        }
        match purpose {
            Purpose::Utc { .. } | Purpose::UtcLong { .. } => {
                let range = purpose.range()?.ok_or("INVALID_MASTER_RANGE")?;
                if let Some((_, last)) = self.utc.last_key_value() {
                    let prev = &self.entries[last];
                    purpose.follows(generation, prev.purpose, prev.generation)?;
                }
                self.utc.insert(range.start, expected);
            }
            Purpose::Beacon { .. } => {
                let range = purpose.range()?.ok_or("INVALID_MASTER_RANGE")?;
                if let Some((_, last)) = self.beacon.last_key_value() {
                    let prev = &self.entries[last];
                    purpose.follows(generation, prev.purpose, prev.generation)?;
                }
                self.beacon.insert(range.start, expected);
            }
            Purpose::Height { .. } => {
                let range = purpose.range()?.ok_or("INVALID_MASTER_RANGE")?;
                if let Some((_, last)) = self.height.last_key_value() {
                    let prev = &self.entries[last];
                    purpose.follows(generation, prev.purpose, prev.generation)?;
                }
                self.height.insert(range.start, expected);
            }
            Purpose::Identity => {
                if self.identity.is_some() || !self.sharded_identity.is_empty() {
                    return Err("IDENTITY_SWITCH_REQUIRES_BUDGET".into());
                }
                self.identity = Some(expected);
            }
            Purpose::IdentitySharded {
                shard_prefix_bits,
                shard_id,
            } => {
                validate_tkd_shard_coordinate(shard_prefix_bits, shard_id)?;
                if self.identity.is_some()
                    || self
                        .sharded_identity
                        .keys()
                        .any(|&(b, s)| tkd_shards_overlap(shard_prefix_bits, shard_id, b, s))
                {
                    return Err("IDENTITY_SWITCH_REQUIRES_BUDGET".into());
                }
                for prev in self.entries.values() {
                    purpose.follows(generation, prev.purpose, prev.generation)?;
                }
                self.sharded_identity
                    .insert((shard_prefix_bits, shard_id), expected);
            }
        }
        self.entries.insert(
            expected,
            Entry {
                purpose,
                generation,
                mpk,
            },
        );
        self.version = version;
        Ok(())
    }

    /// Optional audit for clients that require all intervals between their
    /// first and last pins. Sparse clients may leave gaps, which never route.
    pub fn verify_contiguous(&self) -> Result<(), String> {
        for index in [&self.utc, &self.height, &self.beacon] {
            let mut expected = None;
            for (start, key) in index {
                if expected.is_some_and(|end| end != *start) {
                    return Err("NONCONTIGUOUS_TKD_DIRECTORY".into());
                }
                expected = Some(
                    self.entries[key]
                        .purpose
                        .range()?
                        .ok_or("INVALID_MASTER_RANGE")?
                        .end,
                );
            }
        }
        Ok(())
    }

    /// Apply a freshly authenticated budget and a ready successor together.
    pub fn switch_identity(
        &mut self,
        version: u64,
        generation: u64,
        previous: &MasterBudget,
        expected: Key,
        successor: ValidatedTkdMpk,
    ) -> Result<(), String> {
        let old = self.identity.ok_or("MASTER_NOT_READY")?;
        if *previous.key_id != old
            || generation <= self.entries[&old].generation
            || !previous.should_switch_identity()?
        {
            return Err("PREMATURE_IDENTITY_SWITCH".into());
        }
        self.identity = None;
        if let Err(e) = self.publish(version, generation, Purpose::Identity, expected, successor) {
            self.identity = Some(old);
            return Err(e);
        }
        Ok(())
    }

    /// Switches a single sharded `IdentitySharded` master (or splits an exhausted parent shard
    /// into finer sub-shards) once `previous.should_switch_identity()` holds (`RFC-005` §6.2).
    #[allow(clippy::too_many_arguments)]
    pub fn switch_sharded_identity(
        &mut self,
        version: u64,
        generation: u64,
        previous: &MasterBudget,
        shard_prefix_bits: u8,
        shard_id: u16,
        expected: Key,
        successor: ValidatedTkdMpk,
    ) -> Result<(), String> {
        validate_tkd_shard_coordinate(shard_prefix_bits, shard_id)?;
        let target_purpose = Purpose::IdentitySharded {
            shard_prefix_bits,
            shard_id,
        };
        let prev_key = *previous.key_id;
        let Some(prev_entry) = self.entries.get(&prev_key) else {
            return Err("MASTER_NOT_READY".into());
        };
        if !target_purpose.identity_shard_overlaps(prev_entry.purpose)
            || generation <= prev_entry.generation
            || !previous.should_switch_identity()?
        {
            return Err("PREMATURE_IDENTITY_SWITCH".into());
        }
        target_purpose.follows(generation, prev_entry.purpose, prev_entry.generation)?;
        let saved_identity = self.identity;
        let saved_shards = self.sharded_identity.clone();
        match prev_entry.purpose {
            Purpose::Identity => {
                if self.identity != Some(prev_key) && self.identity.is_some() {
                    return Err("PREMATURE_IDENTITY_SWITCH".into());
                }
                self.identity = None;
            }
            Purpose::IdentitySharded {
                shard_prefix_bits: old_b,
                shard_id: old_s,
            } => {
                if self.sharded_identity.get(&(old_b, old_s)) != Some(&prev_key)
                    && !self
                        .entries
                        .get(&prev_key)
                        .is_some_and(|e| shard_prefix_bits > old_b && e.purpose == prev_entry.purpose)
                {
                    return Err("PREMATURE_IDENTITY_SWITCH".into());
                }
                self.sharded_identity.remove(&(old_b, old_s));
            }
            _ => return Err("PREMATURE_IDENTITY_SWITCH".into()),
        }
        if let Err(e) = self.publish(version, generation, target_purpose, expected, successor) {
            self.identity = saved_identity;
            self.sharded_identity = saved_shards;
            return Err(e);
        }
        Ok(())
    }

    pub fn for_extraction(
        &self,
        key: Key,
        scope: &TkdIdentityScope,
    ) -> Result<&ValidatedTkdMpk, String> {
        let entry = self.entries.get(&key).ok_or("UNKNOWN_MASTER")?;
        entry.purpose.check_scope(scope)?;
        Ok(&entry.mpk)
    }

    /// Selects the active `ValidatedTkdMpk` covering `acct`'s private namespace (`RFC-005` §6.2).
    pub fn select_for_account(&self, acct: AccountId) -> Result<&ValidatedTkdMpk, String> {
        let scope = TkdIdentityScope::AccountPrivate { owner: acct };
        if let Some((&(_, _), &key)) = self
            .sharded_identity
            .iter()
            .rev()
            .find(|&(&(bits, sid), _)| tkd_shard_for_account(&acct, bits) == Ok(sid))
        {
            return self
                .for_extraction(key, &scope)
                .map_err(|_| "MASTER_NOT_READY".into());
        }
        self.select(&scope)
    }

    pub fn select(&self, scope: &TkdIdentityScope) -> Result<&ValidatedTkdMpk, String> {
        let find = |map: &BTreeMap<u64, Key>, n: u64| map.range(..=n).next_back().map(|(_, k)| *k);
        let key = match scope {
            TkdIdentityScope::TimeLock { unlock_height } => find(&self.height, *unlock_height),
            TkdIdentityScope::TimeLockUnixSec { unlock_unix_secs } => {
                find(&self.utc, *unlock_unix_secs)
            }
            TkdIdentityScope::BeaconRound { round } => find(&self.beacon, *round),
            TkdIdentityScope::AccountPrivate { .. }
            | TkdIdentityScope::AppStateGuarded { .. }
            | TkdIdentityScope::VerifiedDomain { .. } => self
                .sharded_identity
                .iter()
                .rev()
                .find_map(|(&(bits, sid), &k)| {
                    (tkd_shard_for_scope(scope, bits) == Ok(sid)).then_some(k)
                })
                .or(self.identity),
        }
        .ok_or("MASTER_NOT_READY")?;
        self.for_extraction(key, scope)
            .map_err(|_| "MASTER_NOT_READY".into())
    }

    pub fn seal_public_pulse<R: Rng>(
        &self,
        earliest: u64,
        plaintext: &[u8],
        rng: &mut R,
    ) -> Result<TkdEnvelope, String> {
        self.seal_tiered_public_pulse(earliest, earliest, plaintext, rng)
    }

    pub fn seal_tiered_public_pulse<R: Rng>(
        &self,
        now_unix_secs: u64,
        earliest: u64,
        plaintext: &[u8],
        rng: &mut R,
    ) -> Result<TkdEnvelope, String> {
        // Align strictly onto the covering UTC master's budgeted pulse grid so long-horizon
        // tiered masters (`Purpose::UtcLong { tiered: true }`) never receive off-grid 600 s
        // pulses in years 2..30. Fall back to `now_unix_secs` only when no master covers
        // `earliest` yet (which `select` then rejects with `MASTER_NOT_READY`).
        let aligned = if let Some((_, key)) = self.utc.range(..=earliest).next_back() {
            let entry = &self.entries[key];
            if entry
                .purpose
                .check_scope(&TkdIdentityScope::TimeLockUnixSec {
                    unlock_unix_secs: earliest,
                })
                .is_ok()
            {
                entry.purpose.align_public_pulse(earliest)?
            } else {
                tiered_public_pulse(now_unix_secs, earliest)?
            }
        } else {
            tiered_public_pulse(now_unix_secs, earliest)?
        };
        let scope = TkdIdentityScope::TimeLockUnixSec {
            unlock_unix_secs: aligned,
        };
        self.select(&scope)?.seal(
            &self.chain,
            scope,
            DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
            plaintext,
            rng,
        )
    }

    pub fn open(
        &self,
        sk: &TkdDerivedIdentityKeyV3,
        env: TkdEnvelope,
    ) -> Result<Vec<u8>, String> {
        self.for_extraction(*env.master_key_id, &env.scope)?
            .open(&self.chain, sk, env)
    }
}
