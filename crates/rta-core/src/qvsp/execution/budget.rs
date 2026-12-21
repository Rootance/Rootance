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
    pub(crate) fn read(&self, key: Hash256, encode: impl FnOnce() -> Result<Vec<u8>, String>) {
        self.reads
            .borrow_mut()
            .entry(key)
            .or_insert_with(|| encode().map(|b| b.len()));
    }
    /// A pulse expands to a named public extraction in the same savepoint.
    /// Reserve its queue entry and the two VK values before releasing escrow.
    pub(crate) fn reserve_pulse(
        &mut self,
        pulse: SealRequest,
        call_id: u64,
        masters: &OverlayMap<'_, Hash256, VetKdMasterRecord>,
        beacon: &OverlayMap<'_, Hash256, BeaconNamespaceEntry>,
        committees: &OverlayMap<
            '_,
            crate::committee::ThresholdKeySlot,
            crate::committee::CommitteeEpochState,
        >,
    ) -> Result<(), String> {
        let key = &*pulse.master;
        let master = masters.get(key).ok_or("unknown G3 master")?;
        let mk = vetkd_master_state_key(key);
        let bk = vetkd_budget_state_key(key);
        let spent = spent_pulse_state_key(key, pulse.end_secs);
        self.read(spent, || {
            beacon
                .get(&spent)
                .map_or(Ok(vec![]), encode_beacon_entry_value)
        });
        let slot = crate::committee::ThresholdKeySlot::VetKd;
        self.read(comm_state_key(slot), || {
            committees.get(&slot).map_or(Ok(vec![]), encode_comm_value)
        });
        for (k, len) in [
            (mk, encode_vetkd_master_value(master)?.len()),
            (bk, encode_vetkd_budget_value(&master.budget)?.len()),
        ] {
            self.reads.get_mut().insert(k, Ok(len));
            // A hold advances existing counters only.
            self.reserved.insert(k, len + 128);
        }
        self.reserved.insert(
            syscall_state_key(call_id),
            crate::chain_kernel::MAX_VETKD_PAYLOAD_BYTES,
        );
        Ok(())
    }
    pub(crate) fn map<'a, 'b, K, V>(
        &'a self,
        map: &'a OverlayMap<'b, K, V>,
        key: fn(&K) -> Hash256,
        wire: fn(&V) -> Result<Vec<u8>, String>,
    ) -> Metered<'a, 'b, K, V> {
        Metered {
            budget: self,
            map,
            key,
            wire,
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
                .ok_or("QVSP read overflow")?;
        }
        for len in writes.values() {
            write = write.checked_add(*len).ok_or("QVSP write overflow")?;
        }
        if access.reads.len() > MAX_READ_KEYS
            || access.writes.len() > MAX_WRITE_KEYS
            || read > MAX_READ_BYTES
            || write > MAX_WRITE_BYTES
        {
            return Err("QVSP resolved access budget exceeded".into());
        }
        Ok(())
    }
}

pub(crate) struct Metered<'a, 'b, K, V> {
    budget: &'a Budget,
    map: &'a OverlayMap<'b, K, V>,
    key: fn(&K) -> Hash256,
    wire: fn(&V) -> Result<Vec<u8>, String>,
}
impl<K: Ord + Clone, V: Clone> Metered<'_, '_, K, V> {
    pub(super) fn get(&self, key: &K) -> Option<&V> {
        let value = self.map.get(key);
        self.budget.read((self.key)(key), || {
            value.map_or_else(|| Ok(vec![]), self.wire)
        });
        value
    }
    pub(super) fn contains_key(&self, key: &K) -> bool {
        self.get(key).is_some()
    }
    pub(super) fn values(&self) -> impl Iterator<Item = &V> {
        self.map.iter().map(|(k, v)| {
            self.budget.read((self.key)(k), || (self.wire)(v));
            v
        })
    }
}

impl Plan {
    pub(crate) fn check_budget(
        &self,
        request: &QvspRequest,
        budget: &Budget,
        accounts: &OverlayMap<'_, AccountId, AccountState>,
        mut global: GlobalEconomicsState,
    ) -> Result<(), String> {
        let access = request.access_set(self.sender)?;
        let mut writes = budget.reserved.clone();
        for (&k, row) in &self.writes {
            writes.insert(
                k,
                row.as_ref()
                    .map_or(Ok(0), |v| v.encode().map(|b| b.len()))?,
            );
        }
        budget
            .reads
            .borrow_mut()
            .insert(global_state_key(), global.projected_wire_len());
        global.qvsp = Some(self.next);
        if let Some(roster) = &self.effects.protocol.dacme {
            global.governed_dacme = Some(dacme_wire(roster));
        }
        if let Some(beacon) = &self.effects.protocol.beacon {
            global.beacon_l1_validators = beacon.iter().copied().collect();
        }
        // Reserve the entire bounded G0 header for new observation windows,
        // plus maximum growth of fixed-width economic counters.
        writes.insert(
            global_state_key(),
            global.projected_wire_len()? + crate::stake::MAX_STAKE_ROW + 512,
        );
        let accounts = budget.map(accounts, acct_state_key, encode_acct_value);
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
            let a = accounts.get(&id).ok_or("missing QVSP budget account")?;
            // Only replacement credentials can grow a variable-length account
            // field. The remaining changes touch at most eight u64 counters.
            let len = encode_acct_value(a)?.len() + 8 * 10 + self.effects.credential_growth(id)?;
            writes.insert(acct_state_key(&id), len);
        }
        budget.check(access, writes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn qvsp_resolved_budget_deduplicates_and_limits_both_directions() {
        let access = || AccessSet {
            reads: BTreeSet::from([[1; 32]]),
            writes: BTreeSet::from([[2; 32]]),
        };
        let b = Budget::default();
        b.read([1; 32], || Ok(vec![0; MAX_READ_BYTES - 64]));
        b.read([1; 32], || panic!("duplicate read"));
        b.check(access(), BTreeMap::from([([2; 32], MAX_WRITE_BYTES - 32)]))
            .unwrap();
        assert!(b
            .check(access(), BTreeMap::from([([2; 32], MAX_WRITE_BYTES)]))
            .is_err());
        b.read([3; 32], || Ok(vec![]));
        assert!(b.check(access(), BTreeMap::new()).is_err());
        let b = Budget::default();
        let writes = (0..=MAX_WRITE_KEYS).map(|i| ([i as u8; 32], 0)).collect();
        assert!(b.check(access(), writes).is_err());
        for i in 0..=MAX_READ_KEYS {
            b.read([i as u8; 32], || Ok(vec![]));
        }
        assert!(b.check(access(), BTreeMap::new()).is_err());
    }
}
