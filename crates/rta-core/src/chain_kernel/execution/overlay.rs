//! One transaction savepoint covers ledger rows, counters and queued work.
use super::*;

// Define each overlay once so all three savepoint operations visit exactly the same rows.
macro_rules! ledger_maps {
    ($lifetime:lifetime; $($name:ident: $ty:ty,)+) => {
        pub(super) struct LedgerMaps<$lifetime> {
            $(pub(super) $name: $ty,)+
        }
        impl LedgerMaps<'_> {
            fn begin(&mut self) { $(self.$name.begin_savepoint();)+ }
            fn commit(&mut self) { $(self.$name.commit_savepoint();)+ }
            fn rollback(&mut self) { $(self.$name.rollback_savepoint();)+ }
        }
    };
}

ledger_maps! {
    'a;
    accounts: OverlayMap<'a, AccountId, AccountState>,
    delegations: OverlayMap<'a, (AccountId, AccountId), u64>,
    smt: CertRegistryOverlay<'a>,
    cert_owners: OverlayMap<'a, Vec<u8>, AccountId>,
    identities: OverlayMap<'a, String, IdentityRegistration>,
    beacon_buffer: OverlayMap<'a, (u64, AccountId), BeaconSeedCommitmentRecord>,
    beacon_entries: OverlayMap<'a, Hash256, BeaconNamespaceEntry>,
    tpk_expiries: OverlaySet<'a, (u64, Hash256)>,
    account_tpks: OverlaySet<'a, (AccountId, Hash256)>,
    vetkd_slot_expiries: OverlaySet<'a, (u64, Hash256, AccountId, u8)>,
    vetkd_master_reservations: OverlaySet<'a, (Hash256, AccountId)>,
    used_dacme: OverlayMap<'a, Hash256, u64>,
    l2_signers: OverlayMap<'a, AccountId, L2SignerRegistration>,
    committee_epochs: OverlayMap<'a, ThresholdKeySlot, CommitteeEpochState>,
    processed_fraud_proofs: OverlaySet<'a, (ThresholdKeySlot, u64, u32, AccountId)>,
    rewards: RewardLedgerOverlay<'a>,
    masters: OverlayMap<'a, Hash256, VetKdMasterRecord>,
    stake: OverlayMap<'a, StakeKey, StakeRow>,
    apps: OverlayMap<'a, Hash256, crate::qvsp::AppValue>,
    reserve_votes: OverlayMap<'a, AccountId, u64>,
}

impl LedgerMaps<'_> {
    #[inline]
    pub(crate) fn account_tpk_count(&self, owner: AccountId) -> usize {
        self.account_tpks
            .count_range((owner, [0u8; 32])..=(owner, [0xffu8; 32]))
    }

    /// Atomically updates a `RegisteredTransportKey` or `VetKdUseReservation` in `beacon_entries`
    /// while keeping all four derived limit/expiry `OverlaySet`s strictly aligned across savepoints.
    pub(crate) fn put_vetkd_limit_entry(
        &mut self,
        key: Hash256,
        next: Option<BeaconNamespaceEntry>,
    ) {
        let old = self.beacon_entries.get(&key).cloned();
        match &old {
            Some(BeaconNamespaceEntry::RegisteredTransportKey {
                tpk_id,
                owner,
                expires_at_unix_ms,
                ..
            }) => {
                self.tpk_expiries.remove(&(*expires_at_unix_ms, **tpk_id));
                self.account_tpks.remove(&(*owner, **tpk_id));
            }
            Some(BeaconNamespaceEntry::VetKdUseReservation {
                master_key_id,
                owner,
                slots,
            }) => {
                self.vetkd_master_reservations
                    .remove(&(**master_key_id, *owner));
                for s in slots {
                    if !s.in_use {
                        self.vetkd_slot_expiries.remove(&(
                            s.expires_at_unix_ms,
                            **master_key_id,
                            *owner,
                            s.slot_id,
                        ));
                    }
                }
            }
            _ => {}
        }
        match next {
            Some(entry) => {
                match &entry {
                    BeaconNamespaceEntry::RegisteredTransportKey {
                        tpk_id,
                        owner,
                        expires_at_unix_ms,
                        ..
                    } => {
                        self.tpk_expiries.insert((*expires_at_unix_ms, **tpk_id));
                        self.account_tpks.insert((*owner, **tpk_id));
                    }
                    BeaconNamespaceEntry::VetKdUseReservation {
                        master_key_id,
                        owner,
                        slots,
                    } if !slots.is_empty() => {
                        self.vetkd_master_reservations
                            .insert((**master_key_id, *owner));
                        for s in slots {
                            if !s.in_use {
                                self.vetkd_slot_expiries.insert((
                                    s.expires_at_unix_ms,
                                    **master_key_id,
                                    *owner,
                                    s.slot_id,
                                ));
                            }
                        }
                    }
                    _ => {}
                }
                self.beacon_entries.insert(key, entry);
            }
            None => {
                self.beacon_entries.remove(&key);
            }
        }
    }

    /// Settles the per-account reservation slot (if `e.registered_hold` is `Targeted`) at `now_coord`
    /// and returns `slot_expired` for [`VetKdMasterRecord::settle_order`].
    pub(super) fn settle_reservation_slot_for_order(
        &mut self,
        call: &QueuedThresholdSyscall,
        e: &crate::threshold::PendingSyscallEntry,
        now_coord: u64,
        dirty_beacon: &mut BTreeSet<Hash256>,
    ) -> bool {
        let Some(crate::threshold::RegisteredHold::Targeted { slot, .. }) = e.registered_hold
        else {
            return false;
        };
        let owner = call.caller_account();
        let key = crate::state_delta::vetkd_reservation_state_key(&e.context.key_id, &owner);
        let Some(BeaconNamespaceEntry::VetKdUseReservation {
            master_key_id,
            owner: rec_owner,
            slots,
        }) = self.beacon_entries.get(&key).cloned()
        else {
            return true;
        };
        let mut next_slots = slots;
        let mut slot_expired = true;
        if let Some(pos) = next_slots.iter().position(|s| s.slot_id == slot) {
            let exp = next_slots[pos].expires_at_unix_ms <= now_coord;
            slot_expired = exp;
            if e.next_attempt == 0 && !exp {
                next_slots[pos].in_use = false;
            } else {
                next_slots.remove(pos);
            }
        }
        let next_entry =
            (!next_slots.is_empty()).then_some(BeaconNamespaceEntry::VetKdUseReservation {
                master_key_id,
                owner: rec_owner,
                slots: next_slots,
            });
        self.put_vetkd_limit_entry(key, next_entry);
        dirty_beacon.insert(key);
        slot_expired
    }

    /// Reclaims all `RegisteredTransportKey` and idle `VetKdReservationSlot` entries with
    /// `expires_at_unix_ms <= now_coord` in `O(k log N)` at the start of Stage 1 block execution.
    pub(super) fn expire_vetkd_limits_at_block_start(
        &mut self,
        now_coord: u64,
        tx_dirty: &mut DirtyStateTracker,
    ) -> Result<(), String> {
        let due_tpks = self
            .tpk_expiries
            .collect_range(..=(now_coord, [0xffu8; 32]));
        for (_, tpk_id) in due_tpks {
            let key = crate::state_delta::registered_tpk_state_key(&tpk_id);
            self.put_vetkd_limit_entry(key, None);
            tx_dirty.beacon_entries.insert(key);
        }

        let due_slots = self.vetkd_slot_expiries.collect_range(
            ..=(
                now_coord,
                [0xffu8; 32],
                AccountId::MAX,
                u8::MAX,
            ),
        );
        for (_, master_id, owner, slot_id) in due_slots {
            let res_key = crate::state_delta::vetkd_reservation_state_key(&master_id, &owner);
            let Some(BeaconNamespaceEntry::VetKdUseReservation {
                master_key_id,
                owner: rec_owner,
                mut slots,
            }) = self.beacon_entries.get(&res_key).cloned()
            else {
                continue;
            };
            let Some(pos) = slots
                .iter()
                .position(|s| s.slot_id == slot_id && !s.in_use && s.expires_at_unix_ms <= now_coord)
            else {
                continue;
            };
            let removed = slots.remove(pos);
            let rec = self
                .masters
                .get_mut(&master_id)
                .ok_or("UNKNOWN_VETKD_MASTER")?;
            rec.budget
                .unreserve(removed.from_recovery, rec.purpose, rec.status)?;
            tx_dirty.vetkd_masters.insert(master_id);
            let next_entry =
                (!slots.is_empty()).then_some(BeaconNamespaceEntry::VetKdUseReservation {
                    master_key_id,
                    owner: rec_owner,
                    slots,
                });
            self.put_vetkd_limit_entry(res_key, next_entry);
            tx_dirty.beacon_entries.insert(res_key);
        }
        Ok(())
    }
}

#[derive(Default, Clone, Copy)]
pub(super) struct BlockAmounts {
    pub(super) gas_minted: u64,
    pub(super) gas_consumed: u64,
    pub(super) gas_mint_burned_uqtn: u64,
    pub(super) gas_refunded: u64,
    pub(super) slashed_uqtn: u64,
    pub(super) slash_burned_uqtn: u64,
}

pub(super) struct ExecutionOverlay<'a> {
    pub(super) maps: LedgerMaps<'a>,
    pub(super) amounts: BlockAmounts,
    pub(super) history: crate::threshold_history::History,
    pub(super) next_call_id: u64,
    pub(super) accounting: crate::threshold::Accounting,
    pub(super) gas_rate: GasRateState,
    pub(super) total_gas_supply: u64,
    pub(super) qvsp: Option<crate::qvsp::QvspEconomics>,
    pub(super) next_dacme: Option<Arc<crate::qvsp::DacmeMap>>,
    pub(super) next_beacon: Option<Arc<BTreeSet<AccountId>>>,
    pub(super) next_window: u64,
    pub(super) queued: Vec<QueuedThresholdSyscall>,
    pub(super) delivered: Vec<ThresholdSyscallReceipt>,
    pub(super) specs: BTreeMap<u64, (crate::orders::AuthorizedOrderSpec, u64)>,
    pub(super) payers: BTreeMap<u64, (AccountId, ByteArray<32>)>,
    pub(super) keyed_orders: BTreeMap<u64, (Hash256, crate::threshold::RegisteredHold)>,
    pub(super) submitted_rounds: BTreeSet<u64>,
}

/// Snapshot only the scalar state and append cursors. History shares its persistent root.
struct Savepoint {
    amounts: BlockAmounts,
    history: crate::threshold_history::History,
    next_call_id: u64,
    accounting: Option<crate::threshold::Accounting>,
    gas_rate: GasRateState,
    total_gas_supply: u64,
    qvsp: Option<crate::qvsp::QvspEconomics>,
    next_dacme: Option<Arc<crate::qvsp::DacmeMap>>,
    next_beacon: Option<Arc<BTreeSet<AccountId>>>,
    next_window: u64,
    queued: usize,
    delivered: usize,
    new_seed_round: Option<u64>,
}

impl ExecutionOverlay<'_> {
    /// Only filtering continues after a rejection. Strict execution drops the whole
    /// block on failure and never needs a per-transaction undo log.
    pub(super) fn attempt<T>(
        &mut self,
        filtering: bool,
        tx: SignedPasskeyTx,
        apply: impl FnOnce(&mut Self, SignedPasskeyTx) -> Result<T, String>,
    ) -> Result<T, String> {
        let saved = filtering.then(|| self.begin(&tx.payload));
        let result = apply(self, tx);
        if let Some(saved) = saved {
            if result.is_ok() {
                self.maps.commit();
            } else {
                self.rollback(saved);
            }
        }
        result
    }

    fn begin(&mut self, payload: &SystemPrimitivePayload) -> Savepoint {
        let changes_accounting = matches!(
            payload,
            SystemPrimitivePayload::ProposeCommitteeRotation { .. }
                | SystemPrimitivePayload::RespondReshareComplaint { .. }
                | SystemPrimitivePayload::AdvanceResharePhase { .. }
                | SystemPrimitivePayload::ActivateResharedEpoch { .. }
                | SystemPrimitivePayload::ReplenishVetKdPerturbationPool { .. }
        );
        let new_seed_round = match payload {
            SystemPrimitivePayload::SubmitBeaconSeed { beacon_round, .. }
                if !self.submitted_rounds.contains(beacon_round) =>
            {
                Some(*beacon_round)
            }
            _ => None,
        };
        self.maps.begin();
        Savepoint {
            amounts: self.amounts,
            history: self.history.clone(),
            next_call_id: self.next_call_id,
            accounting: changes_accounting.then(|| self.accounting.clone()),
            gas_rate: self.gas_rate.clone(),
            total_gas_supply: self.total_gas_supply,
            qvsp: self.qvsp,
            next_dacme: self.next_dacme.clone(),
            next_beacon: self.next_beacon.clone(),
            next_window: self.next_window,
            queued: self.queued.len(),
            delivered: self.delivered.len(),
            new_seed_round,
        }
    }

    fn rollback(&mut self, saved: Savepoint) {
        self.maps.rollback();
        self.amounts = saved.amounts;
        self.history = saved.history;
        self.next_call_id = saved.next_call_id;
        if let Some(accounting) = saved.accounting {
            self.accounting = accounting;
        }
        self.gas_rate = saved.gas_rate;
        self.total_gas_supply = saved.total_gas_supply;
        self.qvsp = saved.qvsp;
        self.next_dacme = saved.next_dacme;
        self.next_beacon = saved.next_beacon;
        self.next_window = saved.next_window;
        self.queued.truncate(saved.queued);
        self.delivered.truncate(saved.delivered);
        let _ = self.payers.split_off(&saved.next_call_id);
        let _ = self.specs.split_off(&saved.next_call_id);
        let _ = self.keyed_orders.split_off(&saved.next_call_id);
        if let Some(round) = saved.new_seed_round {
            self.submitted_rounds.remove(&round);
        }
    }
}
