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
