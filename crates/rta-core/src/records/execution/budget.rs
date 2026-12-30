//! A request declares a conservative set of statically known keys. Resolve
//! indirect reads against the actual transaction overlay, then account for
//! effects before publishing any write. Count each direction separately.
use super::*;
use crate::state_delta::*;
use std::cell::RefCell;

const MAX_READ_KEYS: usize = 192;
const MAX_WRITE_KEYS: usize = 32;
const MAX_READ_BYTES: usize = 4 * 1024 * 1024;
const MAX_WRITE_BYTES: usize = 1024 * 1024;

#[derive(Default)]
pub(crate) struct Budget {
    reads: RefCell<BTreeMap<Hash256, Result<usize, String>>>,
    reserved: BTreeMap<Hash256, usize>,
}
impl Budget {
    pub(crate) fn read(&self, key: Hash256, measure: impl FnOnce() -> Result<usize, String>) {
        self.reads.borrow_mut().entry(key).or_insert_with(measure);
    }
    /// A pulse expands to a named public extraction in the same savepoint.
    /// Reserve its queue entry and the two TKD values before releasing escrow.
    pub(crate) fn reserve_pulse(
        &mut self,
        pulse: SealRequest,
        call_id: u64,
        masters: &OverlayMap<'_, Hash256, TkdMasterRecord>,
        beacon: &OverlayMap<'_, Hash256, BeaconNamespaceEntry>,
        committees: &OverlayMap<
            '_,
            crate::committee::ThresholdKeySlot,
            crate::committee::CommitteeEpochState,
        >,
    ) -> Result<(), String> {
        let key = &*pulse.master;
        let master = masters.get(key).ok_or("unknown G3 master")?;
        let mk = tkd_master_state_key(key);
        let bk = tkd_budget_state_key(key);
        let spent = spent_pulse_state_key(key, pulse.end_secs);
        self.read(spent, || {
            beacon.get(&spent).map_or(Ok(0), beacon_entry_wire_len)
        });
        let slot = crate::committee::ThresholdKeySlot::Tkd;
        self.read(comm_state_key(slot), || {
            committees.get(&slot).map_or(Ok(0), comm_wire_len)
        });
        for (k, len) in [
            (mk, tkd_master_wire_len(master)?),
            (bk, tkd_budget_wire_len(&master.budget)?),
        ] {
            self.reads.get_mut().insert(k, Ok(len));
            // A hold advances existing counters only.
            self.reserved.insert(k, len + 128);
        }
        self.reserved.insert(
            syscall_state_key(call_id),
            crate::chain_kernel::MAX_TKD_PAYLOAD_BYTES,
        );
        Ok(())
    }
    pub(crate) fn map<'a, 'b, K, V>(
        &'a self,
        map: &'a OverlayMap<'b, K, V>,
        key: fn(&K) -> Hash256,
        wire_len: fn(&V) -> Result<usize, String>,
    ) -> Metered<'a, 'b, K, V> {
        Metered {
            budget: self,
            map,
            key,
            wire_len,
        }
    }

    fn check(&self, mut access: AccessSet, writes: BTreeMap<Hash256, usize>) -> Result<(), String> {
        let reads = self.reads.borrow();
        access.writes.extend(writes.keys());
        access.reads.extend(reads.keys());
        access.reads.extend(&access.writes);
        let mut read = access.reads.len() * 32;
        let mut write = access.writes.len() * 32;
        for len in reads.values() {
            read = read
                .checked_add(*len.as_ref().map_err(Clone::clone)?)
                .ok_or("record read overflow")?;
        }
        for len in writes.values() {
            write = write.checked_add(*len).ok_or("record write overflow")?;
        }
        if access.reads.len() > MAX_READ_KEYS
            || access.writes.len() > MAX_WRITE_KEYS
            || read > MAX_READ_BYTES
            || write > MAX_WRITE_BYTES
        {
            return Err("record resolved access budget exceeded".into());
        }
        Ok(())
    }
}

pub(crate) struct Metered<'a, 'b, K, V> {
    budget: &'a Budget,
    map: &'a OverlayMap<'b, K, V>,
    key: fn(&K) -> Hash256,
    wire_len: fn(&V) -> Result<usize, String>,
}
impl<K: Ord + Clone, V: Clone> Metered<'_, '_, K, V> {
    pub(super) fn get(&self, key: &K) -> Option<&V> {
        let value = self.map.get(key);
        self.budget.read((self.key)(key), || {
            value.map_or(Ok(0), self.wire_len)
        });
        value
    }
    pub(super) fn contains_key(&self, key: &K) -> bool {
        self.get(key).is_some()
    }
    pub(super) fn get_paged(&self, key: &K) -> Result<Option<&V>, String>
    where
        K: core::fmt::Debug,
    {
        let value = self.map.get_audited_paged_value(key)?;
        self.budget.read((self.key)(key), || {
            value.map_or(Ok(0), self.wire_len)
        });
        Ok(value)
    }
    pub(super) fn contains_paged_key(&self, key: &K) -> Result<bool, String>
    where
        K: core::fmt::Debug,
    {
        self.get_paged(key).map(|v| v.is_some())
    }
    pub(super) fn values(&self) -> impl Iterator<Item = &V> {
        self.map.iter().map(|(k, v)| {
            self.budget.read((self.key)(k), || (self.wire_len)(v));
            v
        })
    }
}

impl Plan {
    pub(crate) fn check_budget(
        &self,
        request: &RecordRequest,
        budget: &Budget,
        accounts: &OverlayMap<'_, AccountId, AccountState>,
        mut global: GlobalEconomicsState,
    ) -> Result<(), String> {
        let access = request.access_set(self.sender)?;
        let mut writes = budget.reserved.clone();
        for (&k, row) in &self.writes {
            writes.insert(
                k,
                row.as_ref().map_or(Ok(0), AppValue::wire_len)?,
            );
        }
        budget
            .reads
            .borrow_mut()
            .insert(global_state_key(), global.projected_wire_len());
        global.records = Some(self.next);
        if let Some(roster) = &self.effects.protocol.dacme {
            let wire_roster = dacme_wire(roster);
            writes.insert(
                dacme_roster_state_key(),
                1 + cbor2::serialized_size(&wire_roster).map_err(|e| e.to_string())? as usize,
            );
        }
        if let Some(beacon) = &self.effects.protocol.beacon {
            global.beacon_l1_validators = beacon.iter().copied().collect();
        }
        // Reserve the entire bounded stake header for new observation windows,
        // plus maximum growth of fixed-width economic counters.
        writes.insert(
            global_state_key(),
            global.projected_wire_len()? + crate::stake::MAX_STAKE_ROW + 512,
        );
        let accounts = budget.map(accounts, acct_state_key, acct_wire_len);
        for signer in &request.projection.co_signers {
            accounts.get(&signer.account);
        }
        let mut affected = self.effects.affected_accounts();
        affected.insert(self.sender);
        affected.extend(
            self.changes
                .iter()
                .filter_map(|(&id, (old, new))| (old != new).then_some(id)),
        );
        for id in affected {
            let a = accounts.get(&id).ok_or("missing record budget account")?;
            // Only replacement credentials can grow a variable-length account
            // field. The remaining changes touch at most eight u64 counters.
            let len = acct_wire_len(a)? + 8 * 10 + self.effects.credential_growth(id)?;
            writes.insert(acct_state_key(&id), len);
        }
        budget.check(access, writes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn records_resolved_budget_deduplicates_and_limits_both_directions() {
        let access = || AccessSet {
            reads: BTreeSet::from([[1; 32]]),
            writes: BTreeSet::from([[2; 32]]),
        };
        let b = Budget::default();
        b.read([1; 32], || Ok(MAX_READ_BYTES - 64));
        b.read([1; 32], || panic!("duplicate read"));
        b.check(access(), BTreeMap::from([([2; 32], MAX_WRITE_BYTES - 32)]))
            .unwrap();
        assert!(b
            .check(access(), BTreeMap::from([([2; 32], MAX_WRITE_BYTES)]))
            .is_err());
        b.read([3; 32], || Ok(0));
        assert!(b.check(access(), BTreeMap::new()).is_err());
        let b = Budget::default();
        let writes = (0..=MAX_WRITE_KEYS).map(|i| ([i as u8; 32], 0)).collect();
        assert!(b.check(access(), writes).is_err());
        for i in 0..=MAX_READ_KEYS {
            b.read([i as u8; 32], || Ok(0));
        }
        assert!(b.check(access(), BTreeMap::new()).is_err());
    }
}
